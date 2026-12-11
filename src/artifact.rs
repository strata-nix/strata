//! Strata's OCI artifact format; no registry I/O.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use oci_client::manifest::{OciDescriptor, OciImageManifest};
use oci_spec::image::Descriptor;
use oci_transport::verify_manifest_digest;
pub use oci_transport::{MANIFEST, digest};
pub(crate) use oci_transport::{config_descriptor, validate_descriptor};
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

#[derive(Deserialize)]
struct ManifestConfigData {
    config: ConfigData,
}

#[derive(Deserialize)]
struct ConfigData {
    // Distinguish absence from a present non-string (including null). Only
    // absence selects normal blob retrieval.
    #[serde(default, deserialize_with = "present_data")]
    data: Option<String>,
}

fn present_data<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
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
    pub(crate) fn from_media_type(value: &str) -> Result<Self> {
        match value {
            NAR => Ok(Self::None),
            "application/vnd.nix.nar+zstd" => Ok(Self::Zstd),
            "application/vnd.nix.nar+xz" => Ok(Self::Xz),
            _ => bail!("unsupported NAR layer media type"),
        }
    }
}
pub(crate) fn decode_manifest(
    bytes: &[u8],
    claimed: &str,
    pin: Option<&str>,
    kind: &str,
    configs: &[&str],
    layers: &[&str],
) -> Result<(OciImageManifest, String, Option<String>)> {
    let actual = verify_manifest_digest(bytes, claimed, pin)?;
    let m: OciImageManifest = serde_json::from_slice(bytes)?;
    ensure!(
        m.schema_version == 2 && m.media_type.as_deref() == Some(MANIFEST),
        "unsupported OCI manifest"
    );
    ensure!(
        m.artifact_type.as_deref() == Some(kind) && configs.contains(&m.config.media_type.as_str()),
        "unexpected Strata artifact type"
    );
    ensure!(m.layers.len() == 1, "expected one artifact layer");
    validate_descriptor(&m.config, false)?;
    validate_descriptor(&m.layers[0], false)?;
    ensure!(
        layers.contains(&m.layers[0].media_type.as_str()),
        "unexpected artifact layer media type"
    );
    // Inspect optional OCI descriptor data only in the verified raw
    // manifest bytes, after all typed descriptor and layer checks.
    let data = serde_json::from_slice::<ManifestConfigData>(bytes)?
        .config
        .data;
    Ok((m, actual, data))
}

pub(crate) fn encode_manifest(
    kind: &str,
    c: OciDescriptor,
    n: OciDescriptor,
    config: &[u8],
) -> Result<(Vec<u8>, String)> {
    let m = OciImageManifest {
        schema_version: 2,
        media_type: Some(MANIFEST.into()),
        artifact_type: Some(kind.into()),
        config: c,
        layers: vec![n],
        ..Default::default()
    };
    let bytes = if config.len() <= MAX_EMBEDDED_CONFIG_BYTES {
        ensure!(
            m.config.size == i64::try_from(config.len())? && m.config.digest == digest(config),
            "blob identity mismatch"
        );
        // Use the standard OCI descriptor type only at the wire boundary.
        // The original descriptors and all blob transport APIs stay intact.
        let mut manifest = serde_json::to_value(&m)?;
        let mut descriptor: Descriptor = serde_json::from_value(manifest["config"].take())?;
        descriptor.set_data(Some(STANDARD.encode(config)));
        manifest["config"] = serde_json::to_value(descriptor)?;
        serde_json::to_vec(&manifest)?
    } else {
        // Preserve the original serialized form (and thus its identity)
        // exactly when embedding is not selected.
        serde_json::to_vec(&m)?
    };
    let id = digest(&bytes);
    Ok((bytes, id))
}

// Caller has already applied the Strata metadata budget to the descriptor.
pub(crate) fn verify_embedded_config(d: &OciDescriptor, data: &str) -> Result<Vec<u8>> {
    validate_descriptor(d, false)?;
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
    #[test]
    fn source_and_cache_manifest_roundtrip() {
        for (kind, config_type) in [(SOURCE, SOURCE_CONFIG_V2), (CACHE, NARINFO)] {
            let config_bytes = b"metadata";
            let config = config_descriptor(config_type, config_bytes).unwrap();
            assert_eq!(config.size, config_bytes.len() as i64);
            assert_eq!(config.digest, digest(config_bytes));
            let layer = config_descriptor(NAR, b"native NAR").unwrap();

            let (bytes, id) =
                encode_manifest(kind, config.clone(), layer.clone(), config_bytes).unwrap();
            assert_eq!(id, digest(&bytes));
            let (manifest, actual, data) =
                decode_manifest(&bytes, &id, Some(&id), kind, &[config_type], &[NAR]).unwrap();
            assert_eq!(actual, id);
            assert_eq!(
                verify_embedded_config(&manifest.config, data.as_deref().unwrap())
                    .unwrap()
                    .as_slice(),
                config_bytes
            );
            assert_eq!(manifest.config.digest, config.digest);
            assert_eq!(manifest.config.size, config.size);
            assert_eq!(manifest.layers[0].digest, layer.digest);
            assert_eq!(manifest.layers[0].size, layer.size);
        }
    }

    #[test]
    fn cache_side_files_use_the_same_typed_manifest_checks() {
        let kind = "application/vnd.strata.cache-file.v1";
        let config_type = "application/vnd.strata.cache-file.config.v1+json";
        let config_bytes = b"metadata";
        let config = config_descriptor(config_type, config_bytes).unwrap();
        let layer = config_descriptor("application/json", b"native listing").unwrap();
        let (bytes, id) = encode_manifest(kind, config, layer, config_bytes).unwrap();
        let (manifest, _, data) = decode_manifest(
            &bytes,
            &id,
            Some(&id),
            kind,
            &[config_type],
            &["application/json"],
        )
        .unwrap();
        assert_eq!(
            verify_embedded_config(&manifest.config, data.as_deref().unwrap())
                .unwrap()
                .as_slice(),
            config_bytes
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
            let n = config_descriptor(NAR, b"native NAR").unwrap();
            let (bytes, id) = encode_manifest(CACHE, c.clone(), n.clone(), &config).unwrap();
            let (manifest, actual, data) =
                decode_manifest(&bytes, &id, Some(&id), CACHE, &[NARINFO], &[NAR]).unwrap();
            assert_eq!(actual, id);
            assert_eq!(manifest.config.digest, c.digest);
            assert_eq!(manifest.config.size, c.size);
            if size <= MAX_EMBEDDED_CONFIG_BYTES {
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
    fn optional_descriptor_data_requires_a_string_when_present() {
        let absent: ManifestConfigData = serde_json::from_str(r#"{"config":{}}"#).unwrap();
        assert!(absent.config.data.is_none());
        let present: ManifestConfigData =
            serde_json::from_str(r#"{"config":{"data":""}}"#).unwrap();
        assert_eq!(present.config.data.as_deref(), Some(""));
        assert!(serde_json::from_str::<ManifestConfigData>(r#"{"config":{"data":null}}"#).is_err());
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
        let c = config_descriptor(NARINFO, config).unwrap();
        let n = config_descriptor(NAR, b"native NAR").unwrap();
        let (bytes, id) = encode_manifest(CACHE, c, n, config).unwrap();
        let (m, _, data) =
            decode_manifest(&bytes, &id, Some(&id), CACHE, &[NARINFO], &[NAR]).unwrap();
        assert_eq!(
            verify_embedded_config(&m.config, data.as_deref().unwrap())
                .unwrap()
                .as_slice(),
            config
        );
    }
}
