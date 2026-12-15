//! Strata's OCI artifact format; no registry I/O.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use oci_client::manifest::{OciDescriptor, OciImageManifest};
#[cfg(test)]
use oci_spec::image::Descriptor;
use oci_transport::ManifestDescriptors;
pub(crate) use oci_transport::config_descriptor;
#[cfg(test)]
pub(crate) use oci_transport::validate_descriptor;
pub use oci_transport::{MANIFEST, digest};
use serde::{Deserialize, Deserializer};

pub const SOURCE: &str = "application/vnd.strata.source.v1";
pub const SOURCE_CONFIG: &str = "application/vnd.strata.source.config.v1+json";
pub const SOURCE_CONFIG_V2: &str = "application/vnd.strata.source.config.v2+json";
pub const CACHE: &str = "application/vnd.strata.cache.v1";
pub const NARINFO: &str = "application/vnd.strata.narinfo.v1";
pub const NAR: &str = "application/vnd.nix.nar";

// Keep published manifests small; the independent metadata read/write limit
// remains unchanged. A larger config is still published as an ordinary blob.
const MAX_EMBEDDED_CONFIG_BYTES: usize = 32 * 1024;

// Embedded manifest bytes historically used lexicographic object keys.
// Field order is part of the published digest, including nested descriptors.
#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct WireManifest<C = ConfigData, D = OciDescriptor> {
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<std::collections::BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_type: Option<String>,
    config: C,
    layers: Vec<D>,
    #[serde(skip_serializing_if = "Option::is_none")]
    media_type: Option<String>,
    schema_version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<D>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct EmbeddedDescriptor<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<&'a std::collections::BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<String>,
    digest: &'a str,
    media_type: &'a str,
    size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    urls: Option<&'a [String]>,
}

impl<'a> From<&'a OciDescriptor> for EmbeddedDescriptor<'a> {
    fn from(d: &'a OciDescriptor) -> Self {
        Self {
            annotations: d.annotations.as_ref(),
            artifact_type: d.artifact_type.as_deref(),
            data: None,
            digest: &d.digest,
            media_type: &d.media_type,
            size: d.size,
            urls: d.urls.as_deref(),
        }
    }
}

#[derive(Deserialize)]
struct ConfigData {
    #[serde(flatten)]
    descriptor: OciDescriptor,
    // Distinguish absence from a present non-string (including null). Only
    // absence selects normal blob retrieval.
    #[serde(default, deserialize_with = "present_data")]
    data: Option<String>,
}

fn present_data<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

// The magic, parentheses, "type", root kind and their length words contain
// at least 23 distinct bytes. Without a dictionary, matches can only copy
// earlier output. Each new byte value must therefore come from a literal.
const MIN_NAR_SYMBOLS: u64 = 23;

// Raw and RLE need at least a byte per new value. For Huffman literals,
// count six bits per new value. A code of length n saves at most
// 6 - n <= 32 * 2^-n bits. By Kraft's inequality the total saving per
// table (including reuse) is at most 32 bits, covered by the initial
// three-byte literals header and one-byte sequence count. The first
// table also needs a description byte (legacy can encode weights in it).
// A sequence needs a modes byte and a nonempty bitstream. Without one,
// either another data block costs three bytes or all >= 96 output bytes
// need literal codes. Legacy frames already pay those two bytes in the
// five-byte header plus three-byte end block. Raw/RLE alone need at
// least 23 literal bytes. Count only one frame and one data block.
pub(crate) const MIN_ZSTD_NAR_SIZE: u64 = 6 + 3 + 1 + 2 + (6 * MIN_NAR_SYMBOLS).div_ceil(8);

// A nonempty XZ stream needs a header, footer, one-record index, and
// a padded block header with LZMA2 properties. The first compressed
// chunk needs six header bytes, five range-init bytes and an LZMA2 end
// marker. Stored chunks alone would need the entire NAR (>= 96 bytes).
const MIN_NATIVE_XZ_NAR_SIZE: u64 = 12 + 12 + 8 + 12 + (6 + 5 + 1);

#[derive(Clone, Copy)]
pub(crate) enum Decoder {
    Native,
    Auto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum Compression {
    None,
    Zstd,
    Xz,
}
impl Compression {
    pub(crate) fn parse(value: &str) -> Result<Self> {
        match value {
            "none" => Ok(Self::None),
            "zstd" => Ok(Self::Zstd),
            "xz" => Ok(Self::Xz),
            _ => bail!("unsupported NAR compression; use zstd, none or xz"),
        }
    }
    pub(crate) fn media_type(self) -> &'static str {
        match self {
            Self::None => NAR,
            Self::Zstd => "application/vnd.nix.nar+zstd",
            Self::Xz => "application/vnd.nix.nar+xz",
        }
    }
    // Cheap size admission only. The decoder still owns frame validation.
    pub(crate) fn possible_nar_size(self, size: u64, decoder: Decoder) -> bool {
        match self {
            Self::None => crate::nar::possible_size(size),
            Self::Zstd => size >= MIN_ZSTD_NAR_SIZE,
            Self::Xz if matches!(decoder, Decoder::Native) => {
                size >= MIN_NATIVE_XZ_NAR_SIZE && size.is_multiple_of(4)
            }
            // Retain the existing XZ size policy. The multi-decoder also
            // auto-detects LZMA-Alone, so XZ block overhead alone cannot
            // justify a stricter bound for every accepted stream.
            Self::Xz => size >= 52 && size.is_multiple_of(4),
        }
    }
    pub(crate) fn check_package_size(self, size: u64, decoder: Decoder) -> Result<()> {
        ensure!(
            self.possible_nar_size(size, decoder),
            "invalid cache NAR layer size"
        );
        Ok(())
    }
    pub(crate) fn from_media_type(value: &str) -> Result<Self> {
        match value {
            NAR => Ok(Self::None),
            "application/vnd.nix.nar+zstd" => Ok(Self::Zstd),
            "application/vnd.nix.nar+xz" => Ok(Self::Xz),
            _ => bail!("unsupported NAR layer media type"),
        }
    }
}
// pull_bound_manifest has already verified the reference and response claims
// against these exact bytes, or computed SHA-256 when neither was present.
pub(crate) fn decode_verified_manifest(
    bytes: &[u8],
    kind: &str,
    configs: &[&str],
    layers: &[&str],
) -> Result<(ManifestDescriptors, Option<String>)> {
    let wire: WireManifest = serde_json::from_slice(bytes)?;
    let m = OciImageManifest {
        schema_version: wire.schema_version,
        media_type: wire.media_type,
        artifact_type: wire.artifact_type,
        config: wire.config.descriptor,
        layers: wire.layers,
        subject: wire.subject,
        annotations: wire.annotations,
    };
    ensure!(
        m.schema_version == 2 && m.media_type.as_deref() == Some(MANIFEST),
        "unsupported OCI manifest"
    );
    ensure!(
        m.artifact_type.as_deref() == Some(kind) && configs.contains(&m.config.media_type.as_str()),
        "unexpected Strata artifact type"
    );
    ensure!(m.layers.len() == 1, "expected one artifact layer");
    let m = ManifestDescriptors::new(m)?;
    ensure!(
        layers.contains(&m.layers[0].media_type.as_str()),
        "unexpected artifact layer media type"
    );
    Ok((m, wire.config.data))
}

pub(crate) fn encode_manifest(
    kind: &str,
    config_type: &str,
    n: OciDescriptor,
    config: &[u8],
) -> Result<(Vec<u8>, OciDescriptor)> {
    let m = OciImageManifest {
        schema_version: 2,
        media_type: Some(MANIFEST.into()),
        artifact_type: Some(kind.into()),
        config: config_descriptor(config_type, config)?,
        layers: vec![n],
        ..Default::default()
    };
    serialize_manifest(m, config)
}

pub(crate) fn serialize_manifest(
    m: OciImageManifest,
    config: &[u8],
) -> Result<(Vec<u8>, OciDescriptor)> {
    let bytes = if config.len() <= MAX_EMBEDDED_CONFIG_BYTES {
        let mut descriptor = EmbeddedDescriptor::from(&m.config);
        descriptor.data = Some(STANDARD.encode(config));
        serde_json::to_vec(&WireManifest {
            annotations: m.annotations,
            artifact_type: m.artifact_type,
            config: descriptor,
            layers: m.layers.iter().map(EmbeddedDescriptor::from).collect(),
            media_type: m.media_type,
            schema_version: m.schema_version,
            subject: m.subject.as_ref().map(EmbeddedDescriptor::from),
        })?
    } else {
        // Preserve the original serialized form (and thus its identity)
        // exactly when embedding is not selected.
        serde_json::to_vec(&m)?
    };
    Ok((bytes, m.config))
}

// Caller has already applied the Strata metadata budget to the descriptor.
pub(crate) fn verify_embedded_config(d: &OciDescriptor, data: &str) -> Result<Vec<u8>> {
    let size = usize::try_from(d.size)?;
    let encoded_size = size
        .div_ceil(3)
        .checked_mul(4)
        .context("blob identity mismatch")?;
    ensure!(data.len() == encoded_size, "blob identity mismatch");
    let bytes = STANDARD
        .decode(data)
        .context("invalid OCI embedded config data")?;
    ensure!(
        bytes.len() == size && digest(&bytes) == d.digest,
        "blob identity mismatch"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_descriptors_require_canonical_sha256_and_known_size() {
        let mut descriptor = config_descriptor(NAR, b"ordinary bytes").unwrap();
        validate_descriptor(&descriptor, false).unwrap();
        descriptor.size = -1;
        assert!(validate_descriptor(&descriptor, false).is_err());
        validate_descriptor(&descriptor, true).unwrap();
        descriptor.size = 1;
        descriptor.digest = "sha512:unsupported".into();
        assert!(validate_descriptor(&descriptor, false).is_err());
    }

    fn decode_manifest(
        bytes: &[u8],
        claimed: &str,
        pin: Option<&str>,
        kind: &str,
        configs: &[&str],
        layers: &[&str],
    ) -> Result<(ManifestDescriptors, String, Option<String>)> {
        let id = oci_transport::verify_manifest_digest(bytes, claimed, pin)?;
        let (manifest, data) = decode_verified_manifest(bytes, kind, configs, layers)?;
        Ok((manifest, id, data))
    }

    fn check_embedded_roundtrip(
        kind: &str,
        config_type: &str,
        config_bytes: &[u8],
        layer_type: &str,
        payload: &[u8],
    ) -> (Vec<u8>, String) {
        let config = config_descriptor(config_type, config_bytes).unwrap();
        assert_eq!(config.size, config_bytes.len() as i64);
        assert_eq!(config.digest, digest(config_bytes));
        let layer = config_descriptor(layer_type, payload).unwrap();
        let (bytes, _) = encode_manifest(kind, config_type, layer.clone(), config_bytes).unwrap();
        let id = digest(&bytes);
        let (manifest, actual, data) =
            decode_manifest(&bytes, &id, Some(&id), kind, &[config_type], &[layer_type]).unwrap();
        assert_eq!(actual, id);
        assert_eq!(manifest.config.digest, config.digest);
        assert_eq!(manifest.config.size, config.size);
        assert_eq!(manifest.layers[0].digest, layer.digest);
        assert_eq!(manifest.layers[0].size, layer.size);
        assert_eq!(
            verify_embedded_config(&manifest.config, data.as_deref().unwrap())
                .unwrap()
                .as_slice(),
            config_bytes
        );
        (bytes, id)
    }

    fn legacy_embedded(m: &OciImageManifest, config: &[u8]) -> Vec<u8> {
        let mut manifest = serde_json::to_value(m).unwrap();
        let mut descriptor: Descriptor = serde_json::from_value(manifest["config"].take()).unwrap();
        descriptor.set_data(Some(STANDARD.encode(config)));
        manifest["config"] = serde_json::to_value(descriptor).unwrap();
        serde_json::to_vec(&manifest).unwrap()
    }

    #[test]
    fn signing_serialization_keeps_the_subject_and_annotations() {
        let layer = config_descriptor(NAR, &crate::nar::regular_file()).unwrap();
        let (bytes, _) = encode_manifest(CACHE, NARINFO, layer, b"prior").unwrap();
        let (m, _) = decode_verified_manifest(&bytes, CACHE, &[NARINFO], &[NAR]).unwrap();
        let mut m = m.into_inner();
        let annotations =
            std::collections::BTreeMap::from([("fixture".into(), "preserved".into())]);
        m.subject = Some(config_descriptor(MANIFEST, b"subject").unwrap());
        m.annotations = Some(annotations.clone());
        m.config = config_descriptor(NARINFO, b"signed").unwrap();
        m.config.annotations = Some(annotations.clone());
        m.layers[0].urls = Some(vec!["https://example.test/layer".into()]);
        m.layers[0].annotations = Some(annotations.clone());
        m.config.artifact_type = Some(CACHE.into());
        let expected = legacy_embedded(&m, b"signed");
        let (bytes, _) = serialize_manifest(m, b"signed").unwrap();
        assert_eq!(bytes, expected);
        let (m, data) = decode_verified_manifest(&bytes, CACHE, &[NARINFO], &[NAR]).unwrap();
        assert_eq!(m.subject.as_ref().unwrap().digest, digest(b"subject"));
        assert_eq!(m.annotations, Some(annotations.clone()));
        assert_eq!(m.config.annotations, Some(annotations));
        assert_eq!(
            verify_embedded_config(&m.config, &data.unwrap()).unwrap(),
            b"signed"
        );
    }

    #[test]
    fn source_and_cache_manifest_roundtrip() {
        for (kind, config_type) in [(SOURCE, SOURCE_CONFIG_V2), (CACHE, NARINFO)] {
            check_embedded_roundtrip(
                kind,
                config_type,
                b"metadata",
                NAR,
                &crate::nar::regular_file(),
            );
        }
    }

    #[test]
    fn zstd_floor_counts_required_symbols_and_framing() {
        for kind in ["directory", "regular", "symlink"] {
            let mut symbols = std::collections::BTreeSet::new();
            for tag in ["nix-archive-1", "(", "type", kind, ")"] {
                symbols.extend((tag.len() as u64).to_le_bytes());
                symbols.extend(tag.bytes());
            }
            assert!(symbols.len() as u64 >= MIN_NAR_SYMBOLS);
        }
        for decoder in [Decoder::Native, Decoder::Auto] {
            assert!(!Compression::Zstd.possible_nar_size(27, decoder));
            assert!(!Compression::Zstd.possible_nar_size(MIN_ZSTD_NAR_SIZE - 1, decoder));
            assert!(Compression::Zstd.possible_nar_size(MIN_ZSTD_NAR_SIZE, decoder));
        }
    }

    #[test]
    fn native_xz_framing_is_not_an_auto_decoder_requirement() {
        assert!(!Compression::Xz.possible_nar_size(52, Decoder::Native));
        assert!(Compression::Xz.possible_nar_size(52, Decoder::Auto));
        assert!(Compression::Xz.possible_nar_size(MIN_NATIVE_XZ_NAR_SIZE, Decoder::Native));
    }

    #[test]
    fn impossible_package_sizes_stop_at_manifest_admission() {
        let rt = crate::runtime().unwrap();
        let pool = crate::ReadPool::default();
        let key = "00000000000000000000000000000000.narinfo";
        for (codec, size) in [
            (Compression::None, 0),
            (Compression::Zstd, 0),
            (Compression::Xz, 0),
            (Compression::None, 88),
            (Compression::None, 97),
            (Compression::Zstd, 5),
            (Compression::Zstd, 9),
            (Compression::Zstd, 10),
            (Compression::Zstd, 11),
            (Compression::Zstd, 27),
            (Compression::Xz, 11),
            (Compression::Xz, 40),
            (Compression::Xz, 44),
            (Compression::Xz, 45),
            (Compression::Xz, 48),
            (Compression::Xz, 52),
            (Compression::Xz, 53),
        ] {
            let media = codec.media_type();
            let layer = config_descriptor(media, &vec![0; size]).unwrap();
            let (bytes, _) = encode_manifest(CACHE, NARINFO, layer, b"metadata").unwrap();
            let (repo, server) = crate::tests::registry_responses(vec![("GET", 200, bytes)]);
            let error = rt
                .block_on(crate::cache_has_read(
                    &repo,
                    &Default::default(),
                    key,
                    Some(&pool),
                ))
                .unwrap_err();
            let expected = if size == 0 {
                "empty cache NAR layer"
            } else {
                "invalid cache NAR layer size"
            };
            assert_eq!(error.to_string(), expected);
            server.join().unwrap();
        }
    }

    #[test]
    fn cache_side_files_use_the_same_typed_manifest_checks() {
        let kind = "application/vnd.strata.cache-file.v1";
        let config_type = "application/vnd.strata.cache-file.config.v1+json";
        check_embedded_roundtrip(kind, config_type, b"metadata", "text/plain", b"");
        let (bytes, id) = check_embedded_roundtrip(
            kind,
            config_type,
            b"metadata",
            "application/json",
            b"native listing",
        );
        assert!(decode_manifest(&bytes, &id, Some(&id), CACHE, &[NARINFO], &[NAR]).is_err());
        assert!(
            decode_manifest(
                &bytes,
                &id,
                Some(&id),
                kind,
                &[config_type],
                &["text/plain"]
            )
            .is_err()
        );
        assert!(
            decode_manifest(
                &bytes,
                &digest(b"other bytes"),
                None,
                kind,
                &[config_type],
                &["application/json"]
            )
            .is_err()
        );
    }

    #[test]
    fn config_embedding_size_boundary_and_legacy_bytes() {
        for size in [0, MAX_EMBEDDED_CONFIG_BYTES, MAX_EMBEDDED_CONFIG_BYTES + 1] {
            let config = vec![b'x'; size];
            let c = config_descriptor(NARINFO, &config).unwrap();
            let n = config_descriptor(NAR, &crate::nar::regular_file()).unwrap();
            let (bytes, _) = encode_manifest(CACHE, NARINFO, n.clone(), &config).unwrap();
            let id = digest(&bytes);
            let (manifest, actual, data) =
                decode_manifest(&bytes, &id, Some(&id), CACHE, &[NARINFO], &[NAR]).unwrap();
            assert_eq!(actual, id);
            assert_eq!(manifest.config.digest, c.digest);
            assert_eq!(manifest.config.size, c.size);
            if size <= MAX_EMBEDDED_CONFIG_BYTES {
                assert_eq!(bytes, legacy_embedded(&manifest, &config));
                let spec: oci_spec::image::ImageManifest = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(spec.config().data().as_deref(), data.as_deref());
                assert_eq!(
                    verify_embedded_config(&manifest.config, data.as_deref().unwrap()).unwrap(),
                    config
                );
            } else {
                assert!(data.is_none());
                assert_eq!(
                    bytes,
                    serde_json::to_vec(&OciImageManifest {
                        schema_version: 2,
                        media_type: Some(MANIFEST.into()),
                        artifact_type: Some(CACHE.into()),
                        config: c,
                        layers: vec![n],
                        ..Default::default()
                    })
                    .unwrap()
                );
            }
        }
    }

    #[test]
    fn independent_manifest_pins_and_unique_descriptor_fields_are_required() {
        let layer = config_descriptor(NAR, &crate::nar::regular_file()).unwrap();
        let (bytes, _) = encode_manifest(CACHE, NARINFO, layer, b"config").unwrap();
        assert!(
            decode_manifest(
                &bytes,
                &digest(&bytes),
                Some(&digest(b"other")),
                CACHE,
                &[NARINFO],
                &[NAR]
            )
            .is_err()
        );
        let json = String::from_utf8(bytes).unwrap();
        for duplicate in [r#""data":"","#, r#""size":0,"#, r#""digest":"other","#] {
            let invalid = json.replacen(r#""config":{"#, &format!(r#""config":{{{duplicate}"#), 1);
            let bytes = invalid.as_bytes();
            assert!(decode_verified_manifest(bytes, CACHE, &[NARINFO], &[NAR]).is_err());
        }
    }

    #[test]
    fn optional_descriptor_data_requires_a_string_when_present() {
        let config = config_descriptor(NARINFO, b"").unwrap();
        let mut value = serde_json::to_value(config).unwrap();
        assert!(
            serde_json::from_value::<ConfigData>(value.clone())
                .unwrap()
                .data
                .is_none()
        );
        value["data"] = "".into();
        assert_eq!(
            serde_json::from_value::<ConfigData>(value.clone())
                .unwrap()
                .data
                .as_deref(),
            Some("")
        );
        value["data"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<ConfigData>(value).is_err());
    }

    #[test]
    fn embedded_config_requires_matching_content_identity() {
        let descriptor = config_descriptor(NARINFO, b"metadata").unwrap();
        assert!(verify_embedded_config(&descriptor, &STANDARD.encode(b"metadatu")).is_err());
        assert!(verify_embedded_config(&descriptor, &STANDARD.encode(b"metadata ")).is_err());
        assert!(verify_embedded_config(&descriptor, "not base64").is_err());
    }

    #[test]
    fn embedded_native_metadata_is_byte_preserving() {
        let config =
            b"References: a b\nSig: first:one\nSig: second:two\nCA: fixed:r:sha256:example\n";
        check_embedded_roundtrip(CACHE, NARINFO, config, NAR, &crate::nar::regular_file());
    }
}
