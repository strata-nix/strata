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

// Necessary wire checks, never a claim that an encoding exists at the
// bound. Count mandatory literals without predicting any compressor output.
//
// In the NAR prefix through the root kind no three-byte substring containing
// a nonzero prefix byte occurs earlier (see the grammar test below). Zstd
// matches copy at least three bytes and we supply no dictionary. Count those
// nonzero bytes, the first zero and the first ')'. These literals have at
// least 23 distinct values, no adjacent repeats and multiplicity at most 3.
const NAR_LITERALS: u64 = 4 + b"nix-archive-1(typeregular".len() as u64 + 2;
const NAR_SYMBOLS: u64 = 23;

// Raw/RLE need a byte per counted literal. For k = 1..=3 occurrences
// of a Huffman symbol of length n, k*n + 32*2^-n >= 3*(k+1). By Kraft,
// the shortfall is at most 32 bits per table, covered by its first
// literals header and sequence count (3+1 bytes). Splitting symbols
// across tables only increases this bound. Count one frame, one block
// and one table description byte. Legacy frames with end blocks cost
// at least as much. No sequence, checksum or compression-ratio estimate.
pub(crate) const ZSTD_WIRE_FLOOR: u64 = 6 + 3 + 1 + (3 * (NAR_LITERALS + NAR_SYMBOLS)).div_ceil(8);

// XZ header, footer, one-record index and padded LZMA2 block header.
const XZ_CONTAINER: u64 = 12 + 12 + 8 + 12;
// The first compressed chunk needs properties, range initialization,
// coded data and an end marker. With a fresh dictionary even the first
// literal takes nine unbiased decisions, forcing a refill before further
// output. Stored chunks alone must carry the whole NAR.
const NATIVE_XZ_FLOOR: u64 = (XZ_CONTAINER + 6 + 5 + 1 + 1).next_multiple_of(4);
// Keep the existing nonempty XZ envelope policy for the auto decoder:
// a stored chunk header, one byte and an end marker, with block padding.
// It can also recognize LZMA-Alone, so the native proof does not apply.
const AUTO_XZ_FLOOR: u64 = (XZ_CONTAINER + 3 + 1 + 1).next_multiple_of(4);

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
    // Passing this filter authorizes metadata work only. Payload validity
    // belongs to the consuming decoder and archive reader.
    pub(crate) fn admits_layer_size(self, size: u64, decoder: Decoder) -> bool {
        match self {
            Self::None => crate::nar::possible_size(size),
            Self::Zstd => size >= ZSTD_WIRE_FLOOR,
            Self::Xz => {
                let floor = match decoder {
                    Decoder::Native => NATIVE_XZ_FLOOR,
                    Decoder::Auto => AUTO_XZ_FLOOR,
                };
                size >= floor && size.is_multiple_of(4)
            }
        }
    }
    pub(crate) fn check_package_size(self, size: u64, decoder: Decoder) -> Result<()> {
        ensure!(
            self.admits_layer_size(size, decoder),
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
    fn nar_prefix_requires_distinct_literal_introductions() {
        for (kind, next) in [
            ("directory", ")"),
            ("directory", "entry"),
            ("regular", "contents"),
            ("regular", "executable"),
            ("symlink", "target"),
        ] {
            let mut prefix = Vec::new();
            for tag in ["nix-archive-1", "(", "type", kind] {
                prefix.extend((tag.len() as u64).to_le_bytes());
                prefix.extend(tag.bytes());
                prefix.resize(prefix.len().next_multiple_of(8), 0);
            }
            // Include enough lookahead to cover matches starting at the
            // last byte of the root kind. No nonzero prefix byte can be
            // part of a three-byte copy from earlier output.
            let last = prefix.iter().rposition(|&b| b != 0).unwrap();
            prefix.push(next.len() as u8);
            let mut seen = std::collections::BTreeSet::new();
            for triple in prefix.windows(3).take(last + 1) {
                assert!(triple == [0; 3] || seen.insert(triple));
            }
            let mut literals = prefix[..=last].to_vec();
            literals.retain(|&b| b != 0);
            literals.insert(1, 0);
            literals.push(b')');
            assert!(literals.windows(2).all(|w| w[0] != w[1]));
            assert!(literals.len() as u64 >= NAR_LITERALS);
            literals.sort_unstable();
            assert!(literals.windows(4).all(|w| w[0] != w[3]));
            literals.dedup();
            assert!(literals.len() as u64 >= NAR_SYMBOLS);
        }
    }

    #[test]
    fn native_xz_framing_is_not_an_auto_decoder_requirement() {
        // This distinguishes metadata policies only, not decodability.
        assert!(Compression::Xz.admits_layer_size(AUTO_XZ_FLOOR, Decoder::Auto));
        assert!(!Compression::Xz.admits_layer_size(AUTO_XZ_FLOOR, Decoder::Native));
    }

    #[test]
    fn compressed_size_checks_accept_real_archives() {
        let raw = crate::nar::regular_file_with_contents("");
        for codec in [Compression::Zstd, Compression::Xz] {
            let file = oci_transport::spool(&mut raw.as_slice()).unwrap();
            let encoded = crate::streaming::encode(file, codec).unwrap();
            for decoder in [Decoder::Native, Decoder::Auto] {
                assert!(codec.admits_layer_size(encoded.metadata().unwrap().len(), decoder));
            }
        }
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
            (Compression::Zstd, 30),
            (Compression::Xz, 11),
            (Compression::Xz, 40),
            (Compression::Xz, 44),
            (Compression::Xz, 45),
            (Compression::Xz, 48),
            (Compression::Xz, 52),
            (Compression::Xz, 53),
            (Compression::Xz, 56),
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
