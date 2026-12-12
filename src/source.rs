use super::*;

pub struct PreparedSource {
    file: File,
    proof: NarProof,
}
impl PreparedSource {
    pub fn new(mut raw: File, compression: Compression) -> Result<Self> {
        let identity = file_identity(&mut raw)?;
        let mut file = encode(raw, compression)?;
        let encoded = file_identity(&mut file)?;
        Ok(Self {
            file,
            proof: NarProof {
                encoded,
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
    let r = Registry::new(reference, settings)?;
    let (m, id, data) = r
        .manifest_with_config(SOURCE, &[SOURCE_CONFIG, SOURCE_CONFIG_V2])
        .await?;
    let config: serde_json::Value = serde_json::from_reader(r.config_blob(&m.config, data).await?)?;
    let compression = Compression::from_media_type(&m.layers[0].media_type)?;
    let mut encoded = r.blob(&m.layers[0]).await?;
    if m.config.media_type == SOURCE_CONFIG {
        ensure!(
            compression == Compression::None && config == serde_json::json!({"version":1}),
            "unsupported legacy source config"
        );
        return Ok((encoded, id));
    }
    ensure!(
        config.get("version").and_then(|v| v.as_u64()) == Some(2),
        "unsupported source config version"
    );
    let expected_size = config
        .get("narSize")
        .and_then(|v| v.as_u64())
        .context("missing source narSize")?;
    let (raw, identity) = if compression == Compression::None {
        let identity = interrupt::identity(&mut encoded)?;
        (encoded, identity)
    } else {
        decode_source(&mut encoded, compression, expected_size)?
    };
    ensure!(
        config.get("narHash").and_then(|v| v.as_str()) == Some(identity.sri().as_str())
            && expected_size == identity.size,
        "decoded source NAR identity mismatch"
    );
    Ok((raw, id))
}
