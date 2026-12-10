//! Concrete boundary around the existing OCI Distribution client.
use crate::{TransportSettings, artifact::MANIFEST};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use oci_client::{
    Reference,
    client::{Certificate, CertificateEncoding, Client, ClientConfig, ClientProtocol},
    manifest::OciDescriptor,
    secrets::RegistryAuth,
    token_cache::RegistryOperation,
};
use std::{
    fs::File,
    io::{Seek, SeekFrom},
};
use tokio_util::io::ReaderStream;

pub(crate) struct Transport {
    client: Client,
}

impl Transport {
    pub(crate) fn new(plaintext: bool, settings: &TransportSettings) -> Result<Self> {
        let config = client_config(plaintext, settings)?;
        // Client::new falls back to defaults on error; policy must fail closed.
        let client = Client::try_from(config)?;
        Ok(Self { client })
    }

    pub(crate) async fn auth(
        &self,
        reference: &Reference,
        auth: &RegistryAuth,
        operation: RegistryOperation,
    ) -> Result<()> {
        self.client.auth(reference, auth, operation).await?;
        Ok(())
    }

    pub(crate) async fn pull_manifest_raw(
        &self,
        reference: &Reference,
        auth: &RegistryAuth,
        accepted_media_types: &[&str],
    ) -> Result<(impl AsRef<[u8]>, String)> {
        Ok(self
            .client
            .pull_manifest_raw(reference, auth, accepted_media_types)
            .await?)
    }

    pub(crate) async fn pull_blob(&self, reference: &Reference, d: &OciDescriptor) -> Result<File> {
        crate::artifact::validate_descriptor(d, true)?;
        let output = tokio::fs::File::from_std(tempfile::tempfile()?);
        let mut output = crate::streaming::ExpectedSizeWriter::new(
            output,
            (d.size >= 0).then_some(d.size as u64),
        );
        // AsLayerDescriptor for &str has no external URL fallback.
        self.client
            .pull_blob(reference, d.digest.as_str(), &mut output)
            .await?;
        // Pinned oci-client pull_blob verifies the descriptor digest and flushes the file.
        // Only the encoded size and returned file position remain to be checked here.
        let mut file = output.into_inner().into_std().await;
        let size = file.metadata()?.len();
        ensure!(
            d.size == -1 || size == d.size as u64,
            "blob identity mismatch"
        );
        file.seek(SeekFrom::Start(0))?;
        Ok(file)
    }

    pub(crate) async fn upload_blob(
        &self,
        reference: &Reference,
        mut file: File,
        descriptor: &OciDescriptor,
    ) -> Result<()> {
        if self
            .client
            .blob_exists(reference, &descriptor.digest)
            .await?
        {
            return Ok(());
        }
        file.seek(SeekFrom::Start(0))?;
        let stream = ReaderStream::new(tokio::fs::File::from_std(file))
            .map_err(oci_client::errors::OciDistributionError::IoError);
        self.client
            .push_blob_stream(
                reference,
                stream,
                &descriptor.digest,
                Some(descriptor.size.try_into()?),
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn blob_exists(&self, reference: &Reference, digest: &str) -> Result<bool> {
        Ok(self.client.blob_exists(reference, digest).await?)
    }

    pub(crate) async fn push_blob(
        &self,
        reference: &Reference,
        config: Vec<u8>,
        digest: &str,
    ) -> Result<()> {
        self.client.push_blob(reference, config, digest).await?;
        Ok(())
    }

    pub(crate) async fn push_manifest_raw(
        &self,
        reference: &Reference,
        bytes: Vec<u8>,
    ) -> Result<()> {
        self.client
            .push_manifest_raw(reference, bytes, MANIFEST.parse()?)
            .await?;
        Ok(())
    }
}

fn client_config(plaintext: bool, settings: &TransportSettings) -> Result<ClientConfig> {
    let mut config = ClientConfig {
        protocol: if plaintext {
            ClientProtocol::Http
        } else {
            ClientProtocol::Https
        },
        platform_resolver: None,
        use_monolithic_push: true,
        connect_timeout: (settings.connect_timeout != 0)
            .then(|| std::time::Duration::from_secs(settings.connect_timeout)),
        read_timeout: (settings.stalled_download_timeout != 0)
            .then(|| std::time::Duration::from_secs(settings.stalled_download_timeout)),
        ..Default::default()
    };
    if !settings.ca_file.is_empty() {
        let pem = std::fs::read_to_string(&settings.ca_file).context("read Nix ssl-cert-file")?;
        config.tls_certs_only = ca_certificates(&pem)?;
    }
    Ok(config)
}

// A Nix CA bundle may contain multiple PEM certificates. Pass each certificate
// separately so the OCI client's single-certificate parser does not drop roots.
fn ca_certificates(mut pem: &str) -> Result<Vec<Certificate>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certificates = Vec::new();
    while let Some(start) = pem.find(BEGIN) {
        pem = &pem[start..];
        let end = pem.find(END).context("incomplete Nix CA certificate")? + END.len();
        certificates.push(Certificate {
            encoding: CertificateEncoding::Pem,
            data: pem.as_bytes()[..end].to_vec(),
        });
        pem = &pem[end..];
    }
    ensure!(
        !certificates.is_empty(),
        "Nix CA bundle contains no certificates"
    );
    Ok(certificates)
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn ca_bundle_keeps_every_certificate_and_rejects_empty_input() {
        let first = "-----BEGIN CERTIFICATE-----\nfirst\n-----END CERTIFICATE-----";
        let second = "-----BEGIN CERTIFICATE-----\nsecond\n-----END CERTIFICATE-----";
        let certs = ca_certificates(&format!("# comment\n{first}\n{second}\n")).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[1].data, second.as_bytes());
        assert!(ca_certificates("").is_err());
        assert!(ca_certificates("-----BEGIN CERTIFICATE-----").is_err());
    }

    #[test]
    fn native_timeout_and_protocol_policy_mapping() {
        let settings = TransportSettings {
            connect_timeout: 7,
            stalled_download_timeout: 23,
            ..Default::default()
        };
        let config = client_config(false, &settings).unwrap();
        assert!(matches!(config.protocol, ClientProtocol::Https));
        assert_eq!(
            config.connect_timeout,
            Some(std::time::Duration::from_secs(7))
        );
        assert_eq!(
            config.read_timeout,
            Some(std::time::Duration::from_secs(23))
        );
        let unlimited = TransportSettings {
            connect_timeout: 0,
            stalled_download_timeout: 0,
            ..Default::default()
        };
        let config = client_config(true, &unlimited).unwrap();
        assert!(matches!(config.protocol, ClientProtocol::Http));
        assert_eq!(config.connect_timeout, None);
        assert_eq!(config.read_timeout, None);
    }

    #[test]
    fn invalid_native_ca_configuration_fails_closed() {
        let settings = TransportSettings {
            ca_file: "/nonexistent/strata-ca.pem".into(),
            ..Default::default()
        };
        assert!(Transport::new(false, &settings).is_err());
    }
}
