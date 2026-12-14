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

pub struct PreparedSource {
    file: File,
    proof: NarProof,
}
impl PreparedSource {
    /// Prepare a native dump in one pass, retaining only its upload backing.
    pub fn from_reader(raw: &mut dyn Read, compression: Compression) -> Result<Self> {
        let writer = oci_transport::IdentityWriter::new(tempfile::tempfile()?);
        let (mut file, encoded, identity) = match compression {
            Compression::None => {
                let mut writer = writer;
                let identity = oci_transport::copy_identity(raw, &mut writer)?;
                let (file, encoded) = writer.finish();
                (file, encoded, identity)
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
        file.rewind()?;
        Ok(Self {
            file,
            proof: NarProof {
                encoded,
                raw: identity,
                compression,
            },
        })
    }

    pub fn new(mut raw: File, compression: Compression) -> Result<Self> {
        if compression != Compression::None {
            raw.rewind()?;
            return Self::from_reader(&mut raw, compression);
        }
        let identity = file_identity(&mut raw)?;
        Ok(Self {
            file: raw,
            proof: NarProof {
                encoded: identity.clone(),
                raw: identity,
                compression,
            },
        })
    }
    pub fn nar_hash(&self) -> String {
        self.proof.raw.sri()
    }
}

impl Registry {
    pub async fn publish_source(&self, source: PreparedSource) -> Result<String> {
        ensure!(
            self.reference.tag().is_some() && self.reference.digest().is_none(),
            "source publication requires a tag destination without a digest"
        );
        self.transport
            .auth(&self.reference, &self.auth, RegistryOperation::Push)
            .await?;
        let descriptor = source.proof.descriptor()?;
        self.upload_blob(source.file, &descriptor).await?;
        let config = serde_json::to_vec(
            &serde_json::json!({"version":2,"narHash":source.proof.raw.sri(),"narSize":source.proof.raw.size}),
        )?;
        self.publish_metadata(SOURCE, SOURCE_CONFIG_V2, config, descriptor)
            .await
    }
}

pub async fn source_get(reference: &str, settings: &TransportSettings) -> Result<(File, String)> {
    let (file, id, _) = source_get_with_identity(reference, settings).await?;
    Ok((file, id))
}

pub async fn source_get_with_identity(
    reference: &str,
    settings: &TransportSettings,
) -> Result<(File, String, Option<FileIdentity>)> {
    let r = Registry::new(reference, settings)?;
    let (m, id, data) = r
        .manifest_with_config(SOURCE, &[SOURCE_CONFIG, SOURCE_CONFIG_V2])
        .await?;
    let config: serde_json::Value =
        serde_json::from_slice(&r.config_bytes(&m.config, data).await?)?;
    let compression = Compression::from_media_type(&m.layers[0].media_type)?;
    if m.config.media_type == SOURCE_CONFIG {
        ensure!(
            compression == Compression::None && config == serde_json::json!({"version":1}),
            "unsupported legacy source config"
        );
        return Ok((r.blob(&m.layers[0]).await?, id, None));
    }
    ensure!(
        config.get("version").and_then(|v| v.as_u64()) == Some(2),
        "unsupported source config version"
    );
    let expected_size = config
        .get("narSize")
        .and_then(|v| v.as_u64())
        .context("missing source narSize")?;
    ensure!(expected_size < u64::MAX, "source narSize is too large");
    ensure!(
        config.get("narHash").and_then(|v| v.as_str()).is_some(),
        "missing source narHash"
    );
    let (raw, identity) = if compression == Compression::None {
        let mut encoded = r.blob(&m.layers[0]).await?;
        let identity = interrupt::identity(&mut encoded)?;
        (encoded, identity)
    } else {
        recovery::read(|| async {
            let (reader, writer) = tokio::io::duplex(256 * 1024);
            let mut reader = SourceReader::new(reader);
            let decoded = tokio::task::spawn_blocking(move || {
                crate::streaming::decode_source_reader(&mut reader, compression, expected_size)
            });
            let staged = r.transport.stage_blob(
                &r.reference,
                &m.layers[0],
                writer,
                oci_client::client::BlobRecovery {
                    max_attempts: 1,
                    replay_without_ranges: false,
                    retry_timeouts: false,
                },
                |_| std::future::ready(()),
            );
            let (staged, decoded) = tokio::join!(staged, decoded);
            staged?;
            // Returning the private raw backing requires both decoder EOF and
            // the producer's size, digest and transfer completion checks.
            decoded.context("source decoder worker failed")?
        })
        .await?
    };
    ensure!(
        config.get("narHash").and_then(|v| v.as_str()) == Some(identity.sri().as_str())
            && expected_size == identity.size,
        "decoded source NAR identity mismatch"
    );
    Ok((raw, id, Some(identity)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_preparation_preserves_raw_and_encoded_identity_for_every_codec() {
        let content = b"one native source dump streamed into its final backing";
        let expected = oci_transport::reader_identity(&mut content.as_slice()).unwrap();
        for compression in [Compression::None, Compression::Zstd, Compression::Xz] {
            let mut source =
                PreparedSource::from_reader(&mut content.as_slice(), compression).unwrap();
            assert_eq!(source.proof.raw, expected);
            assert_eq!(source.file.stream_position().unwrap(), 0);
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
    fn bounded_async_bridge_drains_and_rejects_truncated_compressed_input() {
        crate::runtime().unwrap().block_on(async {
            use tokio::io::AsyncWriteExt;
            let content = vec![b'x'; 512 * 1024];
            for compression in [Compression::Zstd, Compression::Xz] {
                let mut source =
                    PreparedSource::from_reader(&mut content.as_slice(), compression).unwrap();
                let mut encoded = Vec::new();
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
                        crate::streaming::decode_source_reader(&mut reader, compression, 512 * 1024)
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
