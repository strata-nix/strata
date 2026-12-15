use super::*;

/// Bridge one bounded asynchronous transfer into the synchronous codecs.
/// The runtime drives the producer while the blocking worker drains this pipe.
pub(crate) struct SourceReader {
    pipe: tokio::io::DuplexStream,
    runtime: tokio::runtime::Handle,
}
impl SourceReader {
    pub(crate) fn new(pipe: tokio::io::DuplexStream) -> Self {
        Self {
            pipe,
            runtime: tokio::runtime::Handle::current(),
        }
    }
}
impl Read for SourceReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.runtime
            .block_on(tokio::io::AsyncReadExt::read(&mut self.pipe, bytes))
    }
}

/// Keep the reader alive until its result is observable. This lets an
/// early decoder/spool error cancel the producer without a secondary pipe
/// error, while producer failures still take precedence over truncated EOF.
pub(super) async fn consume_blob<T: Send + 'static, A>(
    registry: &Registry<A>,
    blob: CheckedBlob<'_>,
    consume: impl FnOnce(&mut SourceReader) -> Result<T> + Send + 'static,
) -> Result<(T, u64)> {
    let (reader, writer) = tokio::io::duplex(256 * 1024);
    let mut reader = SourceReader::new(reader);
    let mut checked = tokio::task::spawn_blocking(move || {
        let result = consume(&mut reader);
        (reader, result)
    });
    let policy = recovery::policy();
    let pull = blob.pull_verified(
        &registry.transport,
        &registry.reference,
        writer,
        policy.policy(),
        |retry| tokio::time::sleep(policy.delay(retry)),
    );
    tokio::pin!(pull);
    tokio::select! {
        parsed = &mut checked => Ok((parsed?.1?,pull.await?)),
        size = &mut pull => {
            let size=size?;
            Ok((checked.await?.1?,size))
        }
    }
}

/// Upload backing and byte identities for one complete, caller-supplied NAR.
/// Both constructors require a native dump or an already validated archive.
/// They hash and optionally compress the bytes without parsing NAR framing.
pub struct PreparedSource {
    file: File,
    proof: NarProof,
    nar_hash: String,
}
impl PreparedSource {
    /// Prepare a native dump in one pass, retaining only its upload backing.
    pub fn from_reader(raw: &mut dyn Read, compression: Compression) -> Result<Self> {
        let writer = oci_transport::IdentityWriter::new(tempfile::tempfile()?);
        let (file, encoded, identity) = match compression {
            Compression::None => {
                let mut writer = writer;
                std::io::copy(raw, &mut writer)?;
                let (file, encoded) = writer.finish();
                (file, encoded.clone(), encoded)
            }
            Compression::Zstd => {
                let mut encoder = zstd::stream::write::Encoder::new(writer, 3)?;
                let identity = oci_transport::copy_identity(raw, &mut encoder)?;
                let (file, encoded) = encoder.finish()?.finish();
                (file, encoded, identity)
            }
            Compression::Xz => {
                let mut encoder = xz2::write::XzEncoder::new(writer, 6);
                let identity = oci_transport::copy_identity(raw, &mut encoder)?;
                let (file, encoded) = encoder.finish()?.finish();
                (file, encoded, identity)
            }
        };
        Ok(Self {
            file,
            nar_hash: identity.sri(),
            proof: NarProof {
                encoded,
                raw: identity,
                compression,
            },
        })
    }

    pub fn new(mut raw: File, compression: Compression) -> Result<Self> {
        raw.rewind()?;
        if compression != Compression::None {
            return Self::from_reader(&mut raw, compression);
        }
        let identity = oci_transport::reader_identity(&mut raw)?;
        Ok(Self {
            file: raw,
            nar_hash: identity.sri(),
            proof: NarProof {
                encoded: identity.clone(),
                raw: identity,
                compression,
            },
        })
    }
    pub fn nar_hash(&self) -> &str {
        &self.nar_hash
    }
}

impl<A> Registry<A> {
    pub async fn publish_source(&self, source: PreparedSource) -> Result<String> {
        ensure!(
            self.reference.tag().is_some() && self.reference.digest().is_none(),
            "source publication requires a tag destination without a digest"
        );
        let descriptor = source.proof.descriptor()?;
        self.upload_blob(source.file, &descriptor).await?;
        let config = serde_json::to_vec(
            &serde_json::json!({"version":2,"narHash":source.nar_hash,"narSize":source.proof.raw.size}),
        )?;
        let digest = self
            .publish_metadata(SOURCE, SOURCE_CONFIG_V2, config, descriptor)
            .await?;
        Ok(self.immutable_uri(&digest))
    }
}

pub async fn source_get(reference: &str, settings: &TransportSettings) -> Result<(File, String)> {
    source_get_checked(reference, settings, None).await
}

/// Bind an optional URI narHash to the verified, decoded NAR.
pub async fn source_get_checked(
    reference: &str,
    settings: &TransportSettings,
    uri_hash: Option<&str>,
) -> Result<(File, String)> {
    SourceRequest::parse(reference, uri_hash)?
        .read(settings)
        .await
}

const URI_MISMATCH: &str = "source narHash does not match fetched native NAR";

#[cfg(test)]
thread_local! {
    static SOURCE_HASH_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// Standalone source declarations must match FileIdentity::sri() exactly.
fn source_hash(value: &str) -> Option<[u8; 32]> {
    use base64::Engine;
    #[cfg(test)]
    SOURCE_HASH_DECODES.set(SOURCE_HASH_DECODES.get() + 1);
    let mut hash = [0; 32];
    let n = base64::engine::general_purpose::STANDARD
        .decode_slice(value.strip_prefix("sha256-")?, &mut hash)
        .ok()?;
    (n == hash.len()).then_some(hash)
}

// Keep the canonical SRI inline so the request need not borrow the caller's
// hash after parse. SHA-256 has 44 padded base64 characters.
pub(super) struct SourceHash {
    sri: [u8; "sha256-".len() + 44],
    hash: [u8; 32],
}

pub struct SourceRequest<'a> {
    target: RegistryTarget<'a>,
    hash: Option<SourceHash>,
}

impl<'a> SourceRequest<'a> {
    pub fn parse(reference: &'a str, uri_hash: Option<&str>) -> Result<Self> {
        let hash = uri_hash
            .map(|s| -> Result<_> {
                Ok(SourceHash {
                    sri: s.as_bytes().try_into().context(URI_MISMATCH)?,
                    hash: source_hash(s).context(URI_MISMATCH)?,
                })
            })
            .transpose()?;
        let target = RegistryTarget::parse(reference, false)?;
        if let Some(pin) = target.reference.digest() {
            // The OCI parser already checks hex syntax and length.
            ensure!(
                pin.starts_with("sha256:") && !pin.bytes().any(|b| b.is_ascii_uppercase()),
                "expected matching SHA-256 manifest digest"
            );
        }
        Ok(Self { target, hash })
    }

    pub(super) async fn resolve(
        self,
        settings: &TransportSettings,
    ) -> Result<(ResolvedSource, String)> {
        let r = self.target.open(settings, None).await?;
        let (m, id, data) = r
            .manifest_with_config(SOURCE, &[SOURCE_CONFIG, SOURCE_CONFIG_V2])
            .await?;
        let source = ResolvedSource {
            registry: r,
            manifest: m,
            data,
        };
        Ok((source, id))
    }

    pub async fn read(mut self, settings: &TransportSettings) -> Result<(File, String)> {
        let hash = self.hash.take();
        let (source, id) = self.resolve(settings).await?;
        let (file, _) = source.fetch(SourceRead::Standalone(hash)).await?;
        Ok((file, id))
    }
}

pub async fn source_get_with_identity(
    reference: &str,
    settings: &TransportSettings,
) -> Result<(File, String, FileIdentity)> {
    let (source, id) = SourceRequest::parse(reference, None)?
        .resolve(settings)
        .await?;
    let (file, identity) = source.fetch(SourceRead::WithIdentity).await?;
    Ok((file, id, identity.context("missing source identity")?))
}

pub(super) enum SourceRead<'a> {
    Native {
        expected: Option<[u8; 32]>,
        mismatch: &'a mut String,
    },
    Standalone(Option<SourceHash>),
    WithIdentity,
}

pub(super) struct ResolvedSource {
    registry: SharedRegistry,
    manifest: ManifestDescriptors,
    data: Option<String>,
}

impl ResolvedSource {
    pub(super) async fn fetch(self, mode: SourceRead<'_>) -> Result<(File, Option<FileIdentity>)> {
        let standalone = !matches!(mode, SourceRead::Native { .. });
        let return_identity = matches!(mode, SourceRead::WithIdentity);
        let (uri_hash, uri_sri, mismatch) = match mode {
            SourceRead::Native { expected, mismatch } => (expected, None, Some(mismatch)),
            SourceRead::Standalone(Some(hash)) => (Some(hash.hash), Some(hash.sri), None),
            SourceRead::Standalone(None) | SourceRead::WithIdentity => (None, None, None),
        };
        let Self {
            registry: r,
            manifest: m,
            data,
        } = self;
        let layer = &m.layers[0];
        let blob = m.layer_transfer(0)?;
        let compression = Compression::from_media_type(&layer.media_type)?;
        let legacy = m.config.media_type == SOURCE_CONFIG;
        ensure!(
            !legacy || compression == Compression::None,
            "unsupported legacy source config"
        );
        ensure!(layer.size > 0, "empty source layer");
        ensure!(
            compression.admits_layer_size(layer.size as u64, artifact::Decoder::Auto),
            "invalid source NAR layer size"
        );
        // A declaration may disprove a lock. Only Nix can accept the fetched object.
        if let (Compression::None, Some(hash)) = (compression, uri_hash) {
            let declared = descriptor_identity(layer, None)?;
            if hash != declared.hash {
                if let Some(out) = mismatch {
                    *out = declared.sri();
                }
                bail!(URI_MISMATCH);
            }
        }
        let minimum = if legacy {
            br#"{"version":1}"#.len()
        } else {
            // Only a plain layer tells us the decoded size. Otherwise the
            // smallest archive is 96 bytes. SHA-256 SRI uses 44 base64 bytes.
            let size = if compression == Compression::None {
                layer.size
            } else {
                96
            };
            br#"{"version":2,"narSize":0,"narHash":"sha256-"}"#.len() + size.ilog10() as usize + 44
        };
        let config: serde_json::Value =
            serde_json::from_slice(&r.config_bytes(&m, data, minimum).await?)?;
        let identity = if legacy {
            ensure!(
                config == serde_json::json!({"version":1}),
                "unsupported legacy source config"
            );
            // pull_verified checks the digest even when nobody needs its decoded form.
            return_identity
                .then(|| descriptor_identity(layer, None))
                .transpose()?
        } else {
            ensure!(
                config.get("version").and_then(|v| v.as_u64()) == Some(2),
                "unsupported source config version"
            );
            let expected_size = config
                .get("narSize")
                .and_then(|v| v.as_u64())
                .context("missing source narSize")?;
            let nar_hash = config
                .get("narHash")
                .and_then(|v| v.as_str())
                .context("missing source narHash")?;
            ensure!(expected_size > 0, "invalid source narSize");
            let expected_hash = if uri_sri
                .as_ref()
                .is_some_and(|sri| sri == nar_hash.as_bytes())
            {
                uri_hash
            } else {
                source_hash(nar_hash)
            };
            if uri_hash.is_some() && uri_hash != expected_hash {
                if let Some(out) = mismatch {
                    // A raw layer already matched its descriptor. A conflicting config is invalid.
                    ensure!(
                        compression != Compression::None && expected_hash.is_some(),
                        "decoded source NAR identity mismatch"
                    );
                    *out = nar_hash.to_owned();
                }
                bail!(URI_MISMATCH);
            }
            if compression != Compression::None {
                let size = streaming::SourceSize::new(expected_size)?;
                ensure!(nar::possible_size(expected_size), "invalid source narSize");
                let expected_hash =
                    expected_hash.context("decoded source NAR identity mismatch")?;
                let ((raw, identity), _) = consume_blob(&r, blob, move |reader| {
                    crate::streaming::decode_source_reader(reader, compression, size, standalone)
                })
                .await?;
                ensure!(
                    expected_hash == identity.hash,
                    "decoded source NAR identity mismatch"
                );
                return Ok((raw, Some(identity)));
            }
            ensure!(expected_size == layer.size as u64, "encoded size mismatch");
            // A supplied hash was bound to both the descriptor and config above.
            if uri_hash.is_some() {
                None
            } else {
                let declared = descriptor_identity(layer, None)?;
                ensure!(
                    expected_hash == Some(declared.hash),
                    "decoded source NAR identity mismatch"
                );
                Some(declared)
            }
        };

        // Standalone exports validate framing while producing their spool.
        // The plugin performs this parse with its own pinned libutil instead.
        let (file, size) = if standalone {
            consume_blob(&r, blob, |reader| {
                let mut file = tempfile::tempfile()?;
                nar::validate(&mut nar::Tee(reader, &mut file))?;
                file.rewind()?;
                Ok(file)
            })
            .await?
        } else {
            let policy = recovery::policy();
            let mut file = tokio::fs::File::from_std(tempfile::tempfile()?);
            let size = blob
                .pull_verified(
                    &r.transport,
                    &r.reference,
                    &mut file,
                    policy.policy(),
                    |retry| tokio::time::sleep(policy.delay(retry)),
                )
                .await?;
            let mut file = file.into_std().await;
            file.rewind()?;
            (file, size)
        };
        // Source descriptors always have a known size. Both paths await the
        // pinned pull_verified, which enforces that size through EOF.
        debug_assert_eq!(size, layer.size as u64);
        Ok((file, identity))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impossible_uri_hashes_stop_before_manifest_or_credentials() {
        let rt = runtime().unwrap();
        let settings = TransportSettings {
            netrc_file: "/missing/source-test-netrc".into(),
            ..Default::default()
        };
        for hash in [
            "different",
            "sha256-",
            "sha256-YQ==",
            "sha512-AAAA",
            "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=",
        ] {
            let error = rt
                .block_on(source_get_checked(
                    "oci://registry.example/source:fixture",
                    &settings,
                    Some(hash),
                ))
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "source narHash does not match fetched native NAR"
            );
        }
    }

    #[test]
    fn unsupported_manifest_pins_precede_source_connection() {
        let rt = runtime().unwrap();
        let settings = TransportSettings {
            netrc_file: "/missing/source-test-netrc".into(),
            ..Default::default()
        };
        for (algorithm, width) in [("sha384", 96), ("sha512", 128)] {
            let reference = format!(
                "oci://registry.example/source@{algorithm}:{}",
                "a".repeat(width)
            );
            let error = SourceRequest::parse(&reference, None).err().unwrap();
            assert_eq!(
                error.to_string(),
                "expected matching SHA-256 manifest digest"
            );
            let error = rt
                .block_on(source_get_with_identity(&reference, &settings))
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "expected matching SHA-256 manifest digest"
            );
        }
    }

    #[test]
    fn source_resolution_binds_the_manifest_bytes_to_the_requested_pin() {
        use oci_client::errors::{DigestError, OciDistributionError};

        let layer = artifact::config_descriptor(NAR, &nar::regular_file()).unwrap();
        let (bytes, _) =
            artifact::encode_manifest(SOURCE, SOURCE_CONFIG, layer, br#"{"version":1}"#).unwrap();
        let actual = digest(&bytes);
        let rt = runtime().unwrap();
        let resolve = |pin: &str| {
            let (repo, server) =
                crate::tests::registry_responses(vec![("GET", 200, bytes.clone())]);
            let reference = format!("{repo}@{pin}");
            let request = SourceRequest::parse(&reference, None).unwrap();
            let result = rt.block_on(request.resolve(&Default::default()));
            server.join().unwrap();
            result.map(|(_, id)| id)
        };
        assert_eq!(resolve(&actual).unwrap(), actual);
        let other = digest(b"another manifest");
        let error = resolve(&other).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<OciDistributionError>(),
            Some(OciDistributionError::DigestError(DigestError::VerificationError {
                expected, actual: received
            })) if expected == &other && received == &actual
        ));
    }

    #[test]
    fn source_pins_require_lowercase_sha256_hex() {
        for tag in ["", ":fixture"] {
            let reference = format!(
                "oci://registry.example/source{tag}@sha256:{}",
                "a1".repeat(32)
            );
            SourceRequest::parse(&reference, None).unwrap();
            let mixed = reference.replacen("a1", "A1", 1);
            assert!(SourceRequest::parse(&mixed, None).is_err());
        }
    }

    #[test]
    fn empty_source_config_is_rejected_only_when_consumed() {
        check_short_source_config(
            &[SOURCE_CONFIG, SOURCE_CONFIG_V2],
            b"",
            "empty Strata config",
        );
    }

    #[test]
    fn undersized_source_config_is_rejected_only_when_consumed() {
        check_short_source_config(
            &[SOURCE_CONFIG, SOURCE_CONFIG_V2],
            b"1",
            "undersized Strata config",
        );
        check_short_source_config(
            &[SOURCE_CONFIG_V2],
            br#"{"version":2}"#,
            "undersized Strata config",
        );
    }

    fn check_short_source_config(kinds: &[&str], config: &[u8], expected: &str) {
        let rt = runtime().unwrap();
        for kind in kinds {
            let layer = artifact::config_descriptor(NAR, &nar::regular_file()).unwrap();
            let (inline, _) = artifact::encode_manifest(SOURCE, kind, layer, config).unwrap();
            let external: OciImageManifest = serde_json::from_slice(&inline).unwrap();
            let bytes = serde_json::to_vec(&external).unwrap();
            let (repo, server) = crate::tests::registry_responses(vec![("GET", 200, bytes)]);
            let reference = format!("{repo}:fixture");
            let request = SourceRequest::parse(&reference, None).unwrap();
            let (resolved, _) = rt.block_on(request.resolve(&Default::default())).unwrap();
            server.join().unwrap();
            let error = rt
                .block_on(resolved.fetch(SourceRead::Standalone(None)))
                .unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn compact_source_config_uses_decoded_size_only_when_known() {
        let rt = runtime().unwrap();
        let mut directory = vec![];
        for field in ["nix-archive-1", "(", "type", "directory", ")"] {
            directory.extend_from_slice(&(field.len() as u64).to_le_bytes());
            directory.extend_from_slice(field.as_bytes());
            directory.resize(directory.len().next_multiple_of(8), 0);
        }
        for (kind, codec, raw) in [
            (SOURCE_CONFIG, Compression::None, nar::regular_file()),
            (SOURCE_CONFIG_V2, Compression::None, nar::regular_file()),
            (SOURCE_CONFIG_V2, Compression::Xz, directory),
        ] {
            let mut source = PreparedSource::from_reader(&mut raw.as_slice(), codec).unwrap();
            let config = if kind == SOURCE_CONFIG {
                r#"{"version":1}"#.to_owned()
            } else {
                format!(
                    r#"{{"version":2,"narSize":{},"narHash":"{}"}}"#,
                    raw.len(),
                    source.nar_hash()
                )
            };
            let (inline, _) = artifact::encode_manifest(
                SOURCE,
                kind,
                source.proof.descriptor().unwrap(),
                config.as_bytes(),
            )
            .unwrap();
            let mut encoded = Vec::new();
            source.file.rewind().unwrap();
            source.file.read_to_end(&mut encoded).unwrap();
            let (repo, server) = crate::tests::registry_responses(vec![
                ("GET", 200, inline.clone()),
                ("GET", 200, encoded),
            ]);
            rt.block_on(source_get(&format!("{repo}:fixture"), &Default::default()))
                .unwrap();
            server.join().unwrap();
            for bytes in crate::tests::short_configs(&inline) {
                let (repo, server) = crate::tests::registry_responses(vec![("GET", 200, bytes)]);
                let reference = format!("{repo}:fixture");
                let request = SourceRequest::parse(&reference, None).unwrap();
                let (resolved, _) = rt.block_on(request.resolve(&Default::default())).unwrap();
                let error = rt
                    .block_on(resolved.fetch(SourceRead::Standalone(None)))
                    .unwrap_err();
                assert_eq!(error.to_string(), "undersized Strata config");
                server.join().unwrap();
            }
        }
    }

    #[test]
    fn automatic_decoder_accepts_lzma_alone_sources() {
        use xz2::stream::{LzmaOptions, Stream};

        let raw = nar::regular_file();
        let identity = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
        let options = LzmaOptions::new_preset(6).unwrap();
        let stream = Stream::new_lzma_encoder(&options).unwrap();
        let mut encoder = xz2::write::XzEncoder::new_stream(Vec::new(), stream);
        encoder.write_all(&raw).unwrap();
        let encoded = encoder.finish().unwrap();
        let layer = artifact::config_descriptor(Compression::Xz.media_type(), &encoded).unwrap();
        let config =
            serde_json::json!({"version":2, "narSize":identity.size, "narHash":identity.sri()});
        let (manifest, _) = artifact::encode_manifest(
            SOURCE,
            SOURCE_CONFIG_V2,
            layer,
            &serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        let rt = runtime().unwrap();
        let mut mismatch = String::new();
        for mode in [
            SourceRead::Standalone(None),
            SourceRead::Native {
                expected: None,
                mismatch: &mut mismatch,
            },
        ] {
            let (repo, server) = crate::tests::registry_responses(vec![
                ("GET", 200, manifest.clone()),
                ("GET", 200, encoded.clone()),
            ]);
            let reference = format!("{repo}:fixture");
            let request = SourceRequest::parse(&reference, None).unwrap();
            let (resolved, _) = rt.block_on(request.resolve(&Default::default())).unwrap();
            let (_, decoded) = rt.block_on(resolved.fetch(mode)).unwrap();
            assert_eq!(decoded.as_ref(), Some(&identity));
            server.join().unwrap();
        }
    }

    #[test]
    fn impossible_layer_sizes_stop_before_external_config() {
        let rt = runtime().unwrap();
        let check = |kind, media_type, size, expected: &str| {
            let layer = artifact::config_descriptor(media_type, &vec![0; size]).unwrap();
            let (inline, _) = artifact::encode_manifest(SOURCE, kind, layer, b"unused").unwrap();
            let external: OciImageManifest = serde_json::from_slice(&inline).unwrap();
            let (repo, server) = crate::tests::registry_responses(vec![(
                "GET",
                200,
                serde_json::to_vec(&external).unwrap(),
            )]);
            let reference = format!("{repo}:fixture");
            let request = SourceRequest::parse(&reference, None).unwrap();
            let (resolved, _) = rt.block_on(request.resolve(&Default::default())).unwrap();
            let error = rt
                .block_on(resolved.fetch(SourceRead::Standalone(None)))
                .unwrap_err();
            assert_eq!(error.to_string(), expected);
            server.join().unwrap();
        };
        for compression in [Compression::None, Compression::Xz, Compression::Zstd] {
            check(
                SOURCE_CONFIG_V2,
                compression.media_type(),
                0,
                "empty source layer",
            );
        }
        for (codec, size) in [
            (Compression::Zstd, 10),
            (Compression::Zstd, 11),
            (Compression::Zstd, 27),
            (Compression::Zstd, 30),
            (Compression::Xz, 44),
            (Compression::Xz, 48),
            (Compression::Xz, 53),
        ] {
            check(
                SOURCE_CONFIG_V2,
                codec.media_type(),
                size,
                "invalid source NAR layer size",
            );
        }
        for kind in [SOURCE_CONFIG, SOURCE_CONFIG_V2] {
            for size in [88, 97, 104] {
                check(kind, NAR, size, "invalid source NAR layer size");
            }
        }
    }

    #[test]
    fn impossible_compressed_source_hash_stops_before_body() {
        let rt = runtime().unwrap();
        for compression in [Compression::Xz, Compression::Zstd] {
            let source =
                PreparedSource::from_reader(&mut nar::regular_file().as_slice(), compression)
                    .unwrap();
            let layer = source.proof.descriptor().unwrap();
            let config = serde_json::json!({"version":2,"narSize":144,"narHash":"x".repeat(51)});
            let config = serde_json::to_vec(&config).unwrap();
            let (inline, _) =
                artifact::encode_manifest(SOURCE, SOURCE_CONFIG_V2, layer, &config).unwrap();
            let external: OciImageManifest = serde_json::from_slice(&inline).unwrap();
            for external_config in [false, true] {
                let mut replies = vec![(
                    "GET",
                    200,
                    if external_config {
                        serde_json::to_vec(&external).unwrap()
                    } else {
                        inline.clone()
                    },
                )];
                if external_config {
                    replies.push(("GET", 200, config.clone()));
                }
                let (repo, server) = crate::tests::registry_responses(replies);
                let error = rt
                    .block_on(source_get(&format!("{repo}:fixture"), &Default::default()))
                    .unwrap_err();
                assert_eq!(error.to_string(), "decoded source NAR identity mismatch");
                server.join().unwrap();
            }
        }
    }

    #[test]
    fn legacy_compressed_source_stops_at_the_manifest() {
        let rt = runtime().unwrap();
        for compression in [Compression::Xz, Compression::Zstd] {
            let layer = artifact::config_descriptor(compression.media_type(), b"layer").unwrap();
            // A config parse error or a request for the external config would
            // obscure the unsupported pairing already known from the manifest.
            let (inline, _) =
                artifact::encode_manifest(SOURCE, SOURCE_CONFIG, layer, b"not JSON").unwrap();
            let external: OciImageManifest = serde_json::from_slice(&inline).unwrap();
            for manifest in [serde_json::to_vec(&external).unwrap(), inline] {
                let (repo, server) = crate::tests::registry_responses(vec![("GET", 200, manifest)]);
                let error = rt
                    .block_on(source_get(&format!("{repo}:fixture"), &Default::default()))
                    .unwrap_err();
                assert_eq!(error.to_string(), "unsupported legacy source config");
                server.join().unwrap();
            }
        }
    }

    #[test]
    fn compressed_source_rejects_invalid_size_before_transfer() {
        let rt = runtime().unwrap();
        for compression in [Compression::Xz, Compression::Zstd] {
            let source =
                PreparedSource::from_reader(&mut nar::regular_file().as_slice(), compression)
                    .unwrap();
            let layer = source.proof.descriptor().unwrap();
            for (size, expected) in [
                (0, "invalid source narSize"),
                (88, "invalid source narSize"),
                (97, "invalid source narSize"),
                (104, "invalid source narSize"),
                (u64::MAX, "source narSize is too large"),
            ] {
                let config = serde_json::json!({"version":2,"narSize":size,"narHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="});
                let (manifest, _) = artifact::encode_manifest(
                    SOURCE,
                    SOURCE_CONFIG_V2,
                    layer.clone(),
                    &serde_json::to_vec_pretty(&config).unwrap(),
                )
                .unwrap();
                let (repo, server) = crate::tests::registry_responses(vec![("GET", 200, manifest)]);
                let error = rt
                    .block_on(source_get(&format!("{repo}:fixture"), &Default::default()))
                    .unwrap_err();
                assert_eq!(error.to_string(), expected);
                server.join().unwrap();
            }
        }
    }

    #[test]
    fn legacy_raw_source_returns_descriptor_identity_on_request() {
        let raw = nar::regular_file();
        let expected = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
        let (manifest, _) = artifact::encode_manifest(
            SOURCE,
            SOURCE_CONFIG,
            expected.descriptor(NAR).unwrap(),
            br#"{"version":1}"#,
        )
        .unwrap();
        let rt = runtime().unwrap();
        let id = digest(&manifest);
        let replies = vec![("GET", 200, manifest), ("GET", 200, raw)];
        let mut mismatch = String::new();
        for mode in [
            SourceRead::Native {
                expected: None,
                mismatch: &mut mismatch,
            },
            SourceRead::Standalone(None),
        ] {
            let (repo, server) = crate::tests::registry_responses(replies.clone());
            let (source, _) = rt
                .block_on(
                    SourceRequest::parse(&format!("{repo}:fixture"), None)
                        .unwrap()
                        .resolve(&Default::default()),
                )
                .unwrap();
            let (_, identity) = rt.block_on(source.fetch(mode)).unwrap();
            assert!(identity.is_none());
            server.join().unwrap();
        }
        let (repo, server) = crate::tests::registry_responses(replies);
        let (_, resolved, identity) = rt
            .block_on(source_get_with_identity(
                &format!("{repo}:fixture"),
                &Default::default(),
            ))
            .unwrap();
        assert_eq!(resolved, id);
        assert_eq!(identity, expected);
        server.join().unwrap();
    }

    #[test]
    fn source_uri_hash_gates_layer_transfer_for_every_format() {
        let raw = nar::regular_file();
        let wrong = oci_transport::reader_identity(&mut b"other".as_slice())
            .unwrap()
            .sri();
        let rt = runtime().unwrap();
        for (kind, compression, external) in [
            (SOURCE_CONFIG, Compression::None, false),
            (SOURCE_CONFIG, Compression::None, true),
            (SOURCE_CONFIG_V2, Compression::None, false),
            (SOURCE_CONFIG_V2, Compression::None, true),
            (SOURCE_CONFIG_V2, Compression::Xz, false),
            (SOURCE_CONFIG_V2, Compression::Xz, true),
            (SOURCE_CONFIG_V2, Compression::Zstd, false),
            (SOURCE_CONFIG_V2, Compression::Zstd, true),
        ] {
            let mut source = PreparedSource::from_reader(&mut raw.as_slice(), compression).unwrap();
            let config = if kind == SOURCE_CONFIG {
                serde_json::json!({"version":1})
            } else {
                serde_json::json!({"version":2,"narSize":raw.len(),"narHash":source.nar_hash()})
            };
            let config = serde_json::to_vec(&config).unwrap();
            let (mut manifest, _) = artifact::encode_manifest(
                SOURCE,
                kind,
                source.proof.descriptor().unwrap(),
                &config,
            )
            .unwrap();
            // Exercise a separately fetched config as well as inline data.
            if external {
                let parsed: OciImageManifest = serde_json::from_slice(&manifest).unwrap();
                manifest = serde_json::to_vec(&parsed).unwrap();
            }
            // A raw mismatch must stop at the manifest. Compressed layers
            // still need the config to identify the decoded NAR.
            let mut encoded = Vec::new();
            source.file.rewind().unwrap();
            source.file.read_to_end(&mut encoded).unwrap();
            let mut replies = vec![("GET", 200, manifest.clone())];
            if external {
                replies.push(("GET", 200, config.clone()));
            }
            replies.push(("GET", 200, encoded));
            for _ in 0..2 {
                replies.push(("GET", 200, manifest.clone()));
                if external && compression != Compression::None {
                    replies.push(("GET", 200, config.clone()));
                }
            }
            let (repo, server) = crate::tests::registry_responses(replies);
            let reference = format!("{repo}:fixture");
            let fetch = |hash: &str| {
                rt.block_on(source_get_checked(
                    &reference,
                    &Default::default(),
                    Some(hash),
                ))
            };
            SOURCE_HASH_DECODES.set(0);
            let (mut file, id) = fetch(source.nar_hash()).unwrap();
            assert_eq!(SOURCE_HASH_DECODES.get(), 1);
            assert_eq!(id, digest(&manifest));
            let mut received = Vec::new();
            file.read_to_end(&mut received).unwrap();
            assert_eq!(received, raw);
            SOURCE_HASH_DECODES.set(0);
            let error = fetch(&wrong).unwrap_err();
            assert_eq!(
                SOURCE_HASH_DECODES.get(),
                if compression == Compression::None {
                    1
                } else {
                    2
                }
            );
            assert!(
                error.to_string().contains("source narHash does not match"),
                "{error:#}"
            );
            let (resolved, _) = rt
                .block_on(
                    SourceRequest::parse(&reference, None)
                        .unwrap()
                        .resolve(&Default::default()),
                )
                .unwrap();
            let mut mismatch = String::new();
            let error = rt
                .block_on(resolved.fetch(SourceRead::Native {
                    expected: source_hash(&wrong),
                    mismatch: &mut mismatch,
                }))
                .unwrap_err();
            assert_eq!(error.to_string(), URI_MISMATCH);
            assert_eq!(mismatch, source.nar_hash());
            server.join().unwrap();
        }
    }

    #[test]
    fn matching_uri_and_config_still_require_the_decoded_source_hash() {
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let layer = artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
        let other = oci_transport::reader_identity(&mut b"other".as_slice())
            .unwrap()
            .sri();
        let config = serde_json::json!({"version":2,"narSize":raw.len(),"narHash":other});
        let (manifest, _) = artifact::encode_manifest(
            SOURCE,
            SOURCE_CONFIG_V2,
            layer,
            &serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        let (repo, server) =
            crate::tests::registry_responses(vec![("GET", 200, manifest), ("GET", 200, encoded)]);
        SOURCE_HASH_DECODES.set(0);
        let error = runtime()
            .unwrap()
            .block_on(source_get_checked(
                &format!("{repo}:fixture"),
                &Default::default(),
                Some(&other),
            ))
            .unwrap_err();
        assert_eq!(error.to_string(), "decoded source NAR identity mismatch");
        assert_eq!(SOURCE_HASH_DECODES.get(), 1);
        server.join().unwrap();
    }

    #[test]
    fn matching_raw_source_uri_still_requires_config_agreement() {
        let raw = nar::regular_file();
        let identity = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
        let hash = identity.sri();
        let rt = runtime().unwrap();
        for (size, configured_hash, error) in [
            (identity.size + 1, hash.as_str(), "encoded size mismatch"),
            (
                identity.size,
                "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "source narHash does not match",
            ),
        ] {
            let config = serde_json::json!({"version":2,"narSize":size,"narHash":configured_hash});
            let (manifest, _) = artifact::encode_manifest(
                SOURCE,
                SOURCE_CONFIG_V2,
                identity.descriptor(NAR).unwrap(),
                &serde_json::to_vec(&config).unwrap(),
            )
            .unwrap();
            let (repo, server) = crate::tests::registry_responses(vec![("GET", 200, manifest)]);
            let result = rt.block_on(source_get_checked(
                &format!("{repo}:fixture"),
                &Default::default(),
                Some(&hash),
            ));
            let err = result.unwrap_err();
            assert!(err.to_string().contains(error), "{err:#}");
            server.join().unwrap();
        }
    }

    #[test]
    fn raw_file_preparation_hashes_from_start_and_leaves_upload_at_eof() {
        let content = crate::nar::regular_file();
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&content).unwrap();
        let mut source = PreparedSource::new(file, Compression::None).unwrap();
        let expected = oci_transport::reader_identity(&mut content.as_slice()).unwrap();
        assert_eq!(source.proof.raw, expected);
        assert_eq!(source.proof.encoded, expected);
        assert_eq!(source.file.stream_position().unwrap(), expected.size);
    }

    #[test]
    fn streamed_preparation_preserves_raw_and_encoded_identity_for_every_codec() {
        let content = b"one native source dump streamed into its final backing";
        let expected = oci_transport::reader_identity(&mut content.as_slice()).unwrap();
        for compression in [Compression::None, Compression::Zstd, Compression::Xz] {
            let mut source =
                PreparedSource::from_reader(&mut content.as_slice(), compression).unwrap();
            assert_eq!(source.proof.raw, expected);
            assert_eq!(
                source.file.stream_position().unwrap(),
                source.proof.encoded.size
            );
            assert_eq!(
                NarProof::inspect(&mut source.file, compression).unwrap(),
                source.proof
            );
        }
    }

    #[test]
    fn streamed_preparation_rejects_failure_after_partial_output() {
        struct Failing(bool);
        impl Read for Failing {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(std::io::Error::other("native dump failed"));
                }
                let count = bytes.len().min(7);
                bytes[..count].fill(b'x');
                Ok(count)
            }
        }
        for compression in [Compression::None, Compression::Zstd, Compression::Xz] {
            assert!(PreparedSource::from_reader(&mut Failing(false), compression).is_err());
        }
    }

    #[test]
    fn compressed_transfer_reports_the_producer_or_consumer_failure() {
        for failure in [true, false] {
            let encoded = zstd::stream::encode_all(b"fixture".as_slice(), 3).unwrap();
            let layer =
                artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
            let (repo, server) = crate::tests::registry_responses(vec![(
                "GET",
                if failure { 503 } else { 200 },
                encoded,
            )]);
            let r = Registry::new(&repo, &Default::default()).unwrap();
            let error = runtime()
                .unwrap()
                .block_on(consume_blob(
                    &r,
                    CheckedBlob::new(&layer).unwrap(),
                    |reader| {
                        let mut decoder = streaming::decoder(reader, Compression::Zstd)?;
                        decoder.read_exact(&mut [0])?;
                        Err::<(), _>(anyhow::anyhow!("fixture spool failed"))
                    },
                ))
                .unwrap_err();
            if failure {
                assert!(matches!(
                    error.downcast_ref::<oci_client::errors::OciDistributionError>(),
                    Some(oci_client::errors::OciDistributionError::ServerError { code: 503, .. })
                ));
            } else {
                assert_eq!(error.to_string(), "fixture spool failed");
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn bounded_async_bridge_drains_and_rejects_truncated_compressed_input() {
        crate::runtime().unwrap().block_on(async {
            use tokio::io::AsyncWriteExt;
            let content = vec![b'x'; 512 * 1024];
            for compression in [Compression::Zstd, Compression::Xz] {
                let mut source =
                    PreparedSource::from_reader(&mut content.as_slice(), compression).unwrap();
                let mut encoded = Vec::new();
                source.file.rewind().unwrap();
                source.file.read_to_end(&mut encoded).unwrap();
                for truncated in [false, true] {
                    let bytes = if truncated {
                        &encoded[..encoded.len() - 1]
                    } else {
                        &encoded
                    };
                    let (reader, mut writer) = tokio::io::duplex(17);
                    let mut reader = SourceReader::new(reader);
                    let decoded = tokio::task::spawn_blocking(move || {
                        crate::streaming::decode_source_reader(
                            &mut reader,
                            compression,
                            streaming::SourceSize::new(512 * 1024)?,
                            false,
                        )
                    });
                    let produce = async {
                        writer.write_all(bytes).await.unwrap();
                        drop(writer);
                    };
                    let ((), result) = tokio::join!(produce, decoded);
                    let result = result.unwrap();
                    if truncated {
                        assert!(result.is_err());
                    } else {
                        let (mut raw, identity) = result.unwrap();
                        assert_eq!(identity, source.proof.raw);
                        assert_eq!(raw.stream_position().unwrap(), 0);
                        let mut received = Vec::new();
                        raw.read_to_end(&mut received).unwrap();
                        assert_eq!(received, content);
                    }
                }
            }
        });
    }
}

#[cfg(test)]
#[test]
fn source_layer_resumes_in_one_decoder_with_one_budget() {
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        thread,
    };
    for compression in [Compression::None, Compression::Zstd, Compression::Xz] {
        let raw = nar::regular_file();
        let mut source = PreparedSource::from_reader(&mut raw.as_slice(), compression).unwrap();
        let mut bytes = Vec::new();
        source.file.rewind().unwrap();
        source.file.read_to_end(&mut bytes).unwrap();
        let config = serde_json::to_vec(
            &serde_json::json!({"version":2, "narHash":source.nar_hash(),"narSize":raw.len()}),
        )
        .unwrap();
        let layer = source.proof.descriptor().unwrap();
        let (manifest, _) =
            artifact::encode_manifest(SOURCE, SOURCE_CONFIG_V2, layer.clone(), &config).unwrap();
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("oci+http://{}/src:tag", server.local_addr().unwrap());
        let worker = thread::spawn(move || {
            let n = bytes.len();
            let cut = n / 2;
            for step in 0..4 {
                let (mut socket, _) = server.accept().unwrap();
                let headers = BufReader::new(&socket)
                    .lines()
                    .map(|line| line.unwrap())
                    .take_while(|line| !line.is_empty())
                    .collect::<Vec<_>>();
                if step < 2 {
                    assert_eq!(headers[0], "GET /v2/src/manifests/tag HTTP/1.1");
                } else {
                    assert_eq!(
                        headers[0],
                        format!("GET /v2/src/blobs/{} HTTP/1.1", layer.digest)
                    );
                }
                match step {
                    0 => write!(socket,"HTTP/1.1 503 Busy\r\nRetry-After: invalid\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap(),
                    1 => {
                        // An alternate digest may be advertised before the verified SHA-256.
                        let headers = if compression == Compression::None {
                            use sha2::Digest as _;
                            format!("Docker-Content-Digest: sha384:{:x}\r\nDocker-Content-Digest: {}\r\n",
                                sha2::Sha384::digest(&manifest), artifact::digest(&manifest))
                        } else {
                            String::new()
                        };
                        write!(socket,"HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",manifest.len()).unwrap();
                        socket.write_all(&manifest).unwrap();
                    }
                    2 => {
                        write!(socket,"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n").unwrap();
                        socket.write_all(&bytes[..cut]).unwrap();
                    }
                    _ => {
                        assert!(headers.iter().any(|h| h.eq_ignore_ascii_case(&format!("range: bytes={cut}-"))));
                        write!(socket,"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {cut}-{}/{n}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",n-1,n-cut).unwrap();
                        socket.write_all(&bytes[cut..]).unwrap();
                    }
                }
            }
        });
        let recovery = recovery::Recovery::new(
            transport::NarRecoverySettings {
                attempts: 2,
                ..Default::default()
            },
            false,
        );
        let (mut file, _) = runtime()
            .unwrap()
            .block_on(recovery.run(source_get(&url, &Default::default())))
            .unwrap();
        let mut got = Vec::new();
        file.read_to_end(&mut got).unwrap();
        assert_eq!(got, raw);
        worker.join().unwrap();
    }
}
