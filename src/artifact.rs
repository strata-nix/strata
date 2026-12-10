//! Strata's OCI artifact format; no registry I/O.
use anyhow::{Result, bail, ensure};
use oci_client::manifest::{OciDescriptor, OciImageManifest};
use sha2::{Digest, Sha256};

pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const SOURCE: &str = "application/vnd.strata.source.v1";
pub const SOURCE_CONFIG: &str = "application/vnd.strata.source.config.v1+json";
pub const SOURCE_CONFIG_V2: &str = "application/vnd.strata.source.config.v2+json";
pub const CACHE: &str = "application/vnd.strata.cache.v1";
pub const NARINFO: &str = "application/vnd.strata.narinfo.v1";
pub const NAR: &str = "application/vnd.nix.nar";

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
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

pub(crate) fn validate_descriptor(d: &OciDescriptor, unknown_size: bool) -> Result<()> {
    let hex = d.digest.strip_prefix("sha256:").unwrap_or("");
    ensure!(
        hex.len() == 64
            && hex
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            && (d.size >= 0 || (unknown_size && d.size == -1)),
        "unsupported OCI blob descriptor"
    );
    Ok(())
}

pub(crate) fn decode_manifest(
    bytes: &[u8],
    claimed: &str,
    pin: Option<&str>,
    kind: &str,
    configs: &[&str],
) -> Result<(OciImageManifest, String)> {
    let actual = digest(bytes);
    ensure!(
        actual == claimed,
        "manifest digest does not match received bytes"
    );
    if let Some(pin) = pin {
        ensure!(pin == actual, "manifest does not match pinned digest");
    }
    let m: OciImageManifest = serde_json::from_slice(bytes)?;
    ensure!(
        m.schema_version == 2 && m.media_type.as_deref() == Some(MANIFEST),
        "unsupported OCI manifest"
    );
    ensure!(
        m.artifact_type.as_deref() == Some(kind) && configs.contains(&m.config.media_type.as_str()),
        "unexpected Strata artifact type"
    );
    ensure!(m.layers.len() == 1, "expected one native NAR layer");
    validate_descriptor(&m.config, false)?;
    validate_descriptor(&m.layers[0], false)?;
    Compression::from_media_type(&m.layers[0].media_type)?;
    Ok((m, actual))
}

pub(crate) fn config_descriptor(config_type: &str, config: &[u8]) -> Result<OciDescriptor> {
    Ok(OciDescriptor {
        media_type: config_type.into(),
        digest: digest(config),
        size: config.len().try_into()?,
        ..Default::default()
    })
}

pub(crate) fn encode_manifest(
    kind: &str,
    c: OciDescriptor,
    n: OciDescriptor,
) -> Result<(Vec<u8>, String)> {
    let m = OciImageManifest {
        schema_version: 2,
        media_type: Some(MANIFEST.into()),
        artifact_type: Some(kind.into()),
        config: c,
        layers: vec![n],
        ..Default::default()
    };
    let bytes = serde_json::to_vec(&m)?;
    let id = digest(&bytes);
    Ok((bytes, id))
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

            let (bytes, id) = encode_manifest(kind, config.clone(), layer.clone()).unwrap();
            assert_eq!(id, digest(&bytes));
            let (manifest, actual) =
                decode_manifest(&bytes, &id, Some(&id), kind, &[config_type]).unwrap();
            assert_eq!(actual, id);
            assert_eq!(manifest.config.digest, config.digest);
            assert_eq!(manifest.config.size, config.size);
            assert_eq!(manifest.layers[0].digest, layer.digest);
            assert_eq!(manifest.layers[0].size, layer.size);
        }
    }
}
