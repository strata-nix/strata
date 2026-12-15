//! Native binary-cache side files, carried unchanged in typed OCI artifacts.
use crate::transport::ReadPool;
use crate::{ExistingCacheArtifact, SharedRegistry, TransportSettings, artifact, store_hash};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Seek},
};

const METADATA: &str = "application/json";
const LOG: &str = "text/plain";
const ARTIFACT: &str = "application/vnd.strata.cache-file.v1";
const CONFIG_VERSION: u32 = 1;
pub(super) const CONFIG: &str = "application/vnd.strata.cache-file.config.v1+json";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Kind {
    Realisation,
    BuildLog,
    NarListing,
    DebugInfo,
}

impl Kind {
    // Serde accepts [version,key,kind] as well as the named struct.
    // Every admitted key is ASCII and needs no JSON escapes.
    fn config_minimum(self, key: &str) -> usize {
        let kind = match self {
            Self::Realisation => "realisation",
            Self::BuildLog => "build-log",
            Self::NarListing => "nar-listing",
            Self::DebugInfo => "debug-info",
        };
        br#"[1,"",""]"#.len() + key.len() + kind.len()
    }

    pub(crate) fn is_metadata(self) -> bool {
        self != Self::BuildLog
    }
}

#[derive(Deserialize, Serialize)]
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
        version: CONFIG_VERSION,
        key: key.into(),
        kind,
    }
}

fn tag(key: &str) -> String {
    let hash = artifact::digest(key.as_bytes());
    format!("cache-file-{}", &hash[7..])
}

fn metadata_identity(file: &mut File) -> Result<crate::FileIdentity> {
    file.rewind()?;
    let mut input = crate::interrupt::Reader(file).take(crate::MAX_METADATA_BYTES + 1);
    let identity = oci_transport::reader_identity(&mut input)?;
    crate::ensure_metadata_length(identity.size)?;
    Ok(identity)
}

pub(crate) async fn put(
    repository: crate::CacheDestination<'_>,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    mut file: File,
    encoded: Option<crate::FileIdentity>,
    pool: Option<&ReadPool>,
) -> Result<()> {
    let descriptor = match &encoded {
        // Of the auxiliary keys, only build logs reach the native spool.
        Some(identity) => identity.descriptor(LOG)?,
        None if kind.is_metadata() => metadata_identity(&mut file)?.descriptor(METADATA)?,
        None => crate::interrupt::identity(&mut file)?.descriptor(LOG)?,
    };
    let r = repository.0.tagged(tag(key)).open(settings, pool).await?;
    crate::interrupt::check()?;
    if !r.available(&descriptor).await? {
        file.rewind()?;
        r.transport
            .push_positioned_blob_file(&r.reference, file, &descriptor)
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

pub(crate) async fn put_bytes(
    repository: crate::CacheDestination<'_>,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    bytes: Vec<u8>,
    pool: Option<&ReadPool>,
) -> Result<()> {
    // Both native adapters admit these bytes through UploadSize::read_metadata.
    let descriptor = artifact::config_descriptor(METADATA, &bytes)?;
    let r = repository.0.tagged(tag(key)).open(settings, pool).await?;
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
    repository: &crate::RegistryEndpoint,
    settings: &TransportSettings,
    key: &str,
    media_type: &str,
    pool: Option<&ReadPool>,
) -> Result<(
    SharedRegistry,
    oci_transport::ManifestDescriptors,
    Option<String>,
)> {
    let r = repository.tagged(tag(key)).open(settings, pool).await?;
    let (manifest, _, data) = r
        .manifest_with_layer_types(&r.reference, ARTIFACT, &[CONFIG], &[media_type])
        .await?;
    Ok((r, manifest, data))
}

async fn check_config(
    r: &SharedRegistry,
    manifest: &oci_transport::ManifestDescriptors,
    data: Option<String>,
    key: &str,
    kind: Kind,
) -> Result<()> {
    // Once a manifest exists, missing blobs describe an incomplete artifact.
    // They must propagate as errors through fileExists and getFile.
    let metadata = r
        .config_bytes(manifest, data, kind.config_minimum(key))
        .await
        .context(ExistingCacheArtifact)?;
    let actual: Config = serde_json::from_slice(&metadata)?;
    ensure!(
        actual.version == CONFIG_VERSION && actual.kind == kind && actual.key == key,
        "native cache-file key or kind mismatch"
    );
    Ok(())
}

pub(crate) async fn get_bytes(
    repository: &crate::RegistryEndpoint,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    pool: Option<&ReadPool>,
) -> Result<Vec<u8>> {
    let (r, manifest, data) = object_manifest(repository, settings, key, METADATA, pool).await?;
    // Reject an oversized layer before fetching even an external side-file config.
    let payload = manifest
        .layer_blob(0, crate::MAX_METADATA_BYTES)
        .context("Strata metadata exceeds 16 MiB limit")?;
    check_config(&r, &manifest, data, key, kind).await?;
    crate::recovery::read(|| payload.pull(&r.transport, &r.reference))
        .await
        .context(ExistingCacheArtifact)
}

pub(crate) async fn exists_verified(
    repository: &crate::RegistryEndpoint,
    settings: &TransportSettings,
    key: &str,
    kind: Kind,
    pool: Option<&ReadPool>,
) -> Result<()> {
    let metadata = kind.is_metadata();
    let media_type = if metadata { METADATA } else { LOG };
    let (r, manifest, data) = object_manifest(repository, settings, key, media_type, pool).await?;
    let payload = &manifest.layers[0];
    if metadata {
        crate::ensure_metadata_size(payload)?;
    }
    check_config(&r, &manifest, data, key, kind).await?;
    // Existence is a fresh availability observation. A consuming read
    // separately authenticates the complete payload.
    let present = r.available(payload).await.context(ExistingCacheArtifact)?;
    ensure!(present, ExistingCacheArtifact);
    Ok(())
}

pub(crate) async fn get_build_log(
    repository: &crate::RegistryEndpoint,
    settings: &TransportSettings,
    key: &str,
    pool: Option<&ReadPool>,
) -> Result<File> {
    let (r, manifest, data) = object_manifest(repository, settings, key, LOG, pool).await?;
    check_config(&r, &manifest, data, key, Kind::BuildLog).await?;
    r.checked_file(manifest.layer_transfer(0)?)
        .await
        .context(ExistingCacheArtifact)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auxiliary_reads_preserve_file_and_metadata_routes() {
        use std::io::Read;
        let hash = "0123456789abcdfghijklmnpqrsvwxyz";
        let settings = TransportSettings::default();
        let rt = crate::runtime().unwrap();
        for (key, kind) in [
            (format!("{hash}.ls"), Kind::NarListing),
            (
                format!("build-trace-v2/{hash}-test.drv/out.doi"),
                Kind::Realisation,
            ),
            (
                "debuginfo/0123456789abcdef0123456789abcdef01234567.debug".into(),
                Kind::DebugInfo,
            ),
            (format!("log/{hash}-test.narinfo"), Kind::BuildLog),
            (format!("log/{hash}-test.ls"), Kind::BuildLog),
        ] {
            let body = if key.starts_with("log/") && key.ends_with(".ls") {
                b"".as_slice()
            } else {
                b"native bytes".as_slice()
            };
            let media_type = if kind == Kind::BuildLog {
                LOG
            } else {
                METADATA
            };
            let layer = artifact::config_descriptor(media_type, body).unwrap();
            let metadata = serde_json::to_vec(&config(&key, kind)).unwrap();
            let (manifest, _) =
                artifact::encode_manifest(ARTIFACT, CONFIG, layer, &metadata).unwrap();
            let mut responses = vec![("GET", 200, manifest.clone()), ("GET", 200, body.to_vec())];
            if kind != Kind::BuildLog {
                responses.extend([("GET", 200, manifest), ("GET", 200, body.to_vec())]);
            }
            let (repo, server) = crate::tests::registry_responses(responses);
            let mut file = rt
                .block_on(crate::cache_get(&repo, &settings, &key))
                .unwrap();
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, body);
            let read = rt.block_on(crate::cache_get_bytes(&repo, &settings, &key));
            if kind == Kind::BuildLog {
                assert_eq!(
                    read.unwrap_err().to_string(),
                    "unbounded cache payload requires a file"
                );
            } else {
                assert_eq!(read.unwrap(), body);
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn auxiliary_dispatch_rejects_unknown_keys_and_mismatched_manifests() {
        let settings = TransportSettings::default();
        let rt = crate::runtime().unwrap();
        let repo = "oci+http://127.0.0.1:1/cache";
        for key in [
            "bad.ls",
            "log/bad",
            "debuginfo/bad.debug",
            "build-trace-v2/bad/out.doi",
        ] {
            assert!(crate::WriteKey::parse(key).is_err());
            for err in [
                rt.block_on(crate::cache_has(repo, &settings, key))
                    .unwrap_err(),
                rt.block_on(crate::cache_get(repo, &settings, key))
                    .unwrap_err(),
                rt.block_on(crate::cache_get_bytes(repo, &settings, key))
                    .unwrap_err(),
            ] {
                assert_eq!(err.to_string(), "unsupported cache key");
            }
        }
        let key = "00000000000000000000000000000000.ls";
        for actual in [
            Config {
                version: 2,
                ..config(key, Kind::NarListing)
            },
            config(key, Kind::DebugInfo),
            config("11111111111111111111111111111111.ls", Kind::NarListing),
        ] {
            let layer = artifact::config_descriptor("application/json", b"{}").unwrap();
            let metadata = serde_json::to_vec(&actual).unwrap();
            let (manifest, _) =
                artifact::encode_manifest(ARTIFACT, CONFIG, layer, &metadata).unwrap();
            let (repo, server) = crate::tests::registry_responses(vec![("GET", 200, manifest)]);
            let err = rt
                .block_on(crate::cache_get(&repo, &settings, key))
                .unwrap_err();
            assert_eq!(err.to_string(), "native cache-file key or kind mismatch");
            server.join().unwrap();
        }
    }

    #[test]
    fn empty_external_config_is_an_incomplete_artifact_on_read_and_probe() {
        check_short_external_config(b"", "empty Strata config");
    }

    #[test]
    fn undersized_external_config_stops_before_blob_lookup() {
        check_short_external_config(b"{}", "undersized Strata config");
        check_short_external_config(br#"{"version":1}"#, "undersized Strata config");
    }

    #[test]
    fn compact_configs_match_the_requested_key_and_kind() {
        let hash = "0".repeat(32);
        let rt = crate::runtime().unwrap();
        for key in [
            format!("{hash}.ls"),
            format!("build-trace-v2/{hash}-test.drv/out.doi"),
            format!("debuginfo/{}.debug", "0".repeat(40)),
            format!("log/{hash}-test.drv"),
        ] {
            let kind = kind(&key).unwrap();
            let config = serde_json::to_vec(&(CONFIG_VERSION, &key, kind)).unwrap();
            assert_eq!(kind.config_minimum(&key), config.len());
            let media = if kind.is_metadata() { METADATA } else { LOG };
            let layer = artifact::config_descriptor(media, b"").unwrap();
            let (inline, _) = artifact::encode_manifest(ARTIFACT, CONFIG, layer, &config).unwrap();
            let (repo, server) = crate::tests::registry_responses(vec![
                ("GET", 200, inline.clone()),
                ("GET", 200, vec![]),
            ]);
            rt.block_on(crate::cache_get(&repo, &Default::default(), &key))
                .unwrap();
            server.join().unwrap();

            for bytes in crate::tests::short_configs(&inline) {
                let (repo, server) = crate::tests::registry_responses(vec![("GET", 200, bytes)]);
                let error = rt
                    .block_on(crate::cache_has(&repo, &Default::default(), &key))
                    .unwrap_err();
                assert_eq!(error.root_cause().to_string(), "undersized Strata config");
                server.join().unwrap();
            }
        }
    }

    fn check_short_external_config(config: &[u8], expected: &str) {
        let key = "00000000000000000000000000000000.ls";
        let layer = artifact::config_descriptor(METADATA, b"{}").unwrap();
        let (inline, _) = artifact::encode_manifest(ARTIFACT, CONFIG, layer, config).unwrap();
        let manifest: oci_transport::OciImageManifest = serde_json::from_slice(&inline).unwrap();
        let external = serde_json::to_vec(&manifest).unwrap();
        let settings = TransportSettings::default();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, external.clone()),
            ("GET", 200, external),
        ]);
        crate::runtime().unwrap().block_on(async {
            let read = crate::cache_get_bytes(&repo, &settings, key)
                .await
                .unwrap_err();
            let exists = crate::cache_has(&repo, &settings, key).await.unwrap_err();
            for error in [read, exists] {
                assert!(error.is::<ExistingCacheArtifact>());
                assert_eq!(error.root_cause().to_string(), expected);
            }
        });
        server.join().unwrap();
    }

    #[test]
    fn oversized_metadata_layer_fails_before_external_config_lookup() {
        let key = "00000000000000000000000000000000.ls";
        let kind = Kind::NarListing;
        let mut layer = artifact::config_descriptor(METADATA, b"{}").unwrap();
        layer.size = crate::MAX_METADATA_BYTES as i64 + 1;
        let (manifest, _) =
            artifact::encode_manifest(ARTIFACT, CONFIG, layer, &vec![b' '; 65536]).unwrap();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, manifest.clone()),
            ("GET", 200, manifest),
        ]);
        let settings = TransportSettings::default();
        crate::runtime().unwrap().block_on(async {
            let read = get_bytes(
                &crate::CacheDestination::parse(&repo).unwrap().0,
                &settings,
                key,
                kind,
                None,
            )
            .await
            .unwrap_err();
            let exists = crate::cache_has(&repo, &settings, key).await.unwrap_err();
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
        let layer = artifact::config_descriptor(METADATA, b"{}").unwrap();
        let config = serde_json::to_vec(&config(key, kind)).unwrap();
        let (manifest, _) = artifact::encode_manifest(ARTIFACT, CONFIG, layer, &config).unwrap();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, manifest.clone()),
            ("HEAD", 200, b"{}".to_vec()),
            ("GET", 200, manifest.clone()),
            ("HEAD", 404, vec![]),
            ("GET", 200, manifest),
            ("HEAD", 410, vec![]),
        ]);
        let pool = ReadPool::default();
        crate::runtime().unwrap().block_on(async {
            let settings = TransportSettings::default();
            let exists = || crate::cache_has_read(&repo, &settings, key, Some(&pool));
            assert!(exists().await.unwrap());
            for _ in 0..2 {
                let error = exists().await.unwrap_err();
                assert!(error.is::<ExistingCacheArtifact>());
            }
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
        let first = tag(&format!("{hash}.ls"));
        assert!(first.starts_with("cache-file-"));
        assert_ne!(first, tag(&format!("log/{drv}")));
        assert_eq!(first, tag(&format!("{hash}.ls")));
    }

    #[test]
    fn auxiliary_identities_hash_through_the_last_byte_and_leave_eof() {
        use std::io::Write;
        let mut file = tempfile::tempfile().unwrap();
        file.set_len(crate::MAX_METADATA_BYTES - 1).unwrap();
        file.seek(std::io::SeekFrom::End(0)).unwrap();
        file.write_all(b"x").unwrap();
        let expected = crate::file_identity(&mut file).unwrap();
        file.seek(std::io::SeekFrom::Start(7)).unwrap();
        assert_eq!(metadata_identity(&mut file).unwrap(), expected);
        assert_eq!(file.stream_position().unwrap(), expected.size);
        assert_eq!(crate::interrupt::identity(&mut file).unwrap(), expected);
        assert_eq!(file.stream_position().unwrap(), expected.size);
    }

    #[test]
    fn generated_tags_preserve_explicit_authority_and_require_a_repository() {
        for repository in [
            "oci://registry/team/cache",
            "oci+http://localhost:5000/cache",
            "oci://reg.example/a__b",
        ] {
            for native in [false, true] {
                let target = || crate::RegistryTarget::parse(repository, native).unwrap();
                for tag in ["0".repeat(32), tag(&format!("{}.ls", "0".repeat(32)))] {
                    let expected =
                        crate::RegistryTarget::parse(&format!("{repository}:{tag}"), false)
                            .unwrap()
                            .reference;
                    assert_eq!(
                        target().repository().unwrap().0.tagged(tag).reference,
                        expected
                    );
                }
                for suffix in [":latest".into(), format!("@sha256:{}", "0".repeat(64))] {
                    assert!(
                        crate::RegistryTarget::parse(&format!("{repository}{suffix}"), native)
                            .unwrap()
                            .repository()
                            .is_err()
                    );
                }
            }
        }
    }
}
