//! Native binary-cache side files, carried unchanged in typed OCI artifacts.
use crate::transport::ReadPool;
use crate::{ExistingCacheArtifact, Registry, TransportSettings, artifact, store_hash};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs::File;

const ARTIFACT: &str = "application/vnd.strata.cache-file.v1";
const CONFIG: &str = "application/vnd.strata.cache-file.config.v1+json";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Kind {
    Realisation,
    BuildLog,
    NarListing,
    DebugInfo,
}

impl Kind {
    fn media_type(self) -> &'static str {
        match self {
            Self::BuildLog => "text/plain",
            _ => "application/json",
        }
    }

    pub(crate) fn is_metadata(self) -> bool {
        self != Self::BuildLog
    }
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    key: String,
    kind: Kind,
}

fn native_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 211
        && value != "."
        && value != ".."
        && !value.starts_with(".-")
        && !value.starts_with("..-")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-._?=".contains(&b))
}

fn store_basename(value: &str) -> bool {
    value
        .split_once('-')
        .is_some_and(|(hash, name)| store_hash(hash).is_ok() && native_name(name))
}

/// Recognize exactly the side-file families produced by both pinned SDKs.
pub(crate) fn kind(key: &str) -> Option<Kind> {
    if let Some(path) = key.strip_prefix("log/") {
        return store_basename(path).then_some(Kind::BuildLog);
    }
    if let Some(hash) = key.strip_suffix(".ls") {
        return store_hash(hash).ok().map(|_| Kind::NarListing);
    }
    if let Some(id) = key
        .strip_prefix("debuginfo/")
        .and_then(|s| s.strip_suffix(".debug"))
    {
        return (id.len() == 40
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then_some(Kind::DebugInfo);
    }
    let (path, output) = key.strip_prefix("build-trace-v2/")?.split_once('/')?;
    let output = output.strip_suffix(".doi")?;
    (store_basename(path) && path.ends_with(".drv") && native_name(output))
        .then_some(Kind::Realisation)
}

fn config(key: &str, kind: Kind) -> Config {
    Config {
        version: 1,
        key: key.into(),
        kind,
    }
}

fn tag(key: &str) -> String {
    let hash = artifact::digest(key.as_bytes());
    format!("cache-file-{}", &hash[7..])
}

fn reference(repository: &str, key: &str) -> String {
    format!("{repository}:{}", tag(key))
}

pub(crate) async fn put(
    repository: crate::RegistryTarget<'_>,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    mut file: File,
    encoded: Option<crate::FileIdentity>,
    pool: Option<&ReadPool>,
) -> Result<()> {
    let identity = match encoded {
        Some(identity) => identity,
        None => crate::interrupt::identity(&mut file)?,
    };
    if kind.is_metadata() {
        crate::ensure_metadata_length(identity.size)?;
    }
    let descriptor = identity.descriptor(kind.media_type())?;
    let r = repository.tagged(tag(key))?.open(settings, pool).await?;
    r.upload_blob(file, &descriptor).await?;
    r.publish_metadata(
        ARTIFACT,
        CONFIG,
        serde_json::to_vec(&config(key, kind))?,
        descriptor,
    )
    .await?;
    Ok(())
}

pub(crate) async fn put_bytes(
    repository: crate::RegistryTarget<'_>,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    bytes: Vec<u8>,
    pool: Option<&ReadPool>,
) -> Result<()> {
    ensure!(kind.is_metadata(), "build logs require streaming upload");
    // Both native adapters admit these bytes through read_metadata_upload.
    let descriptor = artifact::config_descriptor(kind.media_type(), &bytes)?;
    let r = repository.tagged(tag(key))?.open(settings, pool).await?;
    if !r.available(&descriptor).await? {
        r.transport
            .push_blob(&r.reference, bytes, &descriptor.digest)
            .await?;
    }
    r.publish_metadata(
        ARTIFACT,
        CONFIG,
        serde_json::to_vec(&config(key, kind))?,
        descriptor,
    )
    .await?;
    Ok(())
}

async fn object_manifest(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    pool: Option<&ReadPool>,
) -> Result<(Registry, oci_transport::OciImageManifest, Option<String>)> {
    let r = Registry::open(&reference(repository, key), settings, pool).await?;
    let (manifest, _, data) = r
        .manifest_with_layer_types(&r.reference, ARTIFACT, &[CONFIG], &[kind.media_type()])
        .await?;
    Ok((r, manifest, data))
}

async fn check_config(
    r: &Registry,
    descriptor: &oci_transport::OciDescriptor,
    data: Option<String>,
    key: &str,
    kind: Kind,
) -> Result<()> {
    // Once a manifest exists, missing blobs describe an incomplete artifact.
    // They must propagate as errors through fileExists and getFile.
    let metadata = r
        .config_bytes(descriptor, data)
        .await
        .context(ExistingCacheArtifact)?;
    let actual: Config = serde_json::from_slice(&metadata)?;
    ensure!(
        actual == config(key, kind),
        "native cache-file key or kind mismatch"
    );
    Ok(())
}

pub(crate) async fn get_bytes(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    pool: Option<&ReadPool>,
) -> Result<Vec<u8>> {
    ensure!(kind.is_metadata(), "cache file is not bounded metadata");
    let (r, manifest, data) = object_manifest(repository, settings, key, kind, pool).await?;
    // Reject an oversized layer before fetching even an external side-file config.
    let payload = crate::metadata_blob(&manifest.layers[0])?;
    check_config(&r, &manifest.config, data, key, kind).await?;
    crate::recovery::read(|| payload.pull(&r.transport, &r.reference))
        .await
        .context(ExistingCacheArtifact)
}

pub(crate) async fn exists_verified(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    pool: Option<&ReadPool>,
) -> Result<()> {
    let (r, manifest, data) = object_manifest(repository, settings, key, kind, pool).await?;
    let payload = &manifest.layers[0];
    if kind.is_metadata() {
        crate::ensure_metadata_size(payload)?;
    }
    check_config(&r, &manifest.config, data, key, kind).await?;
    // Existence is a fresh availability observation. A consuming read
    // separately authenticates the complete payload.
    let present = r.available(payload).await.context(ExistingCacheArtifact)?;
    ensure!(present, ExistingCacheArtifact);
    Ok(())
}

pub(crate) async fn get(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    pool: Option<&ReadPool>,
) -> Result<File> {
    if kind.is_metadata() {
        let bytes = get_bytes(repository, settings, key, kind, pool).await?;
        return oci_transport::spool(&mut bytes.as_slice());
    }
    let (r, manifest, data) = object_manifest(repository, settings, key, kind, pool).await?;
    check_config(&r, &manifest.config, data, key, kind).await?;
    r.blob(&manifest.layers[0])
        .await
        .context(ExistingCacheArtifact)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_metadata_layer_fails_before_external_config_lookup() {
        let key = "00000000000000000000000000000000.ls";
        let kind = Kind::NarListing;
        let mut layer = artifact::config_descriptor(kind.media_type(), b"{}").unwrap();
        layer.size = crate::MAX_METADATA_BYTES as i64 + 1;
        let (manifest, _) =
            artifact::encode_manifest(ARTIFACT, CONFIG, layer, &vec![b' '; 65536]).unwrap();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, manifest.clone()),
            ("GET", 200, manifest),
        ]);
        let settings = TransportSettings::default();
        crate::runtime().unwrap().block_on(async {
            let read = get_bytes(&repo, &settings, key, kind, None)
                .await
                .unwrap_err();
            let exists = exists_verified(&repo, &settings, key, kind, None)
                .await
                .unwrap_err();
            for error in [read, exists] {
                assert_eq!(error.to_string(), "Strata metadata exceeds 16 MiB limit");
            }
        });
        server.join().unwrap();
    }

    #[test]
    fn repeated_existence_checks_require_fresh_payload_availability() {
        let key = "debuginfo/0000000000000000000000000000000000000000.debug";
        let kind = Kind::DebugInfo;
        let layer = artifact::config_descriptor(kind.media_type(), b"{}").unwrap();
        let config = serde_json::to_vec(&config(key, kind)).unwrap();
        let (manifest, _) = artifact::encode_manifest(ARTIFACT, CONFIG, layer, &config).unwrap();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, manifest.clone()),
            ("HEAD", 200, b"{}".to_vec()),
            ("GET", 200, manifest),
            ("HEAD", 404, vec![]),
        ]);
        let pool = ReadPool::default();
        crate::runtime().unwrap().block_on(async {
            let settings = TransportSettings::default();
            exists_verified(&repo, &settings, key, kind, Some(&pool))
                .await
                .unwrap();
            let error = exists_verified(&repo, &settings, key, kind, Some(&pool))
                .await
                .unwrap_err();
            assert!(error.is::<ExistingCacheArtifact>());
        });
        server.join().unwrap();
    }

    #[test]
    fn recognizes_native_keys_and_separates_package_namespace() {
        let hash = "0123456789abcdfghijklmnpqrsvwxyz";
        let drv = format!("{hash}-ordinary.drv");
        assert_eq!(kind(&format!("{hash}.ls")), Some(Kind::NarListing));
        assert_eq!(kind(&format!("log/{drv}")), Some(Kind::BuildLog));
        assert_eq!(
            kind(&format!("build-trace-v2/{drv}/out.doi")),
            Some(Kind::Realisation)
        );
        assert_eq!(
            kind("debuginfo/0123456789abcdef0123456789abcdef01234567.debug"),
            Some(Kind::DebugInfo)
        );
        assert_eq!(kind(&format!("{hash}.narinfo")), None);
        assert_eq!(kind(&format!("log/{hash}-output")), Some(Kind::BuildLog));
        assert_eq!(kind(&format!("build-trace-v2/{drv}/out/extra.doi")), None);
        assert_eq!(kind("debuginfo/ordinary.debug"), None);
        assert_eq!(
            kind(&format!("log/{hash}-example.ls")),
            Some(Kind::BuildLog)
        );
        let first = reference("oci://example.test/cache", &format!("{hash}.ls"));
        assert!(first.starts_with("oci://example.test/cache:cache-file-"));
        assert_ne!(
            first,
            reference("oci://example.test/cache", &format!("log/{drv}"))
        );
        assert_eq!(
            first,
            reference("oci://example.test/cache", &format!("{hash}.ls"))
        );
    }
}
