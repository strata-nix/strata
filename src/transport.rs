//! Concrete boundary around the existing OCI Distribution client.
use crate::artifact::MANIFEST;
use anyhow::{Result, ensure};
use futures_util::TryStreamExt;
use oci_client::{
    Reference,
    client::{Client, ClientConfig, ClientProtocol},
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
    pub(crate) fn new(plaintext: bool) -> Self {
        let client = Client::new(ClientConfig {
            protocol: if plaintext {
                ClientProtocol::Http
            } else {
                ClientProtocol::Https
            },
            platform_resolver: None,
            use_monolithic_push: true,
            ..Default::default()
        });
        Self { client }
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
        let mut output = tokio::fs::File::from_std(tempfile::tempfile()?);
        self.client.pull_blob(reference, d, &mut output).await?;
        // Pinned oci-client pull_blob verifies the descriptor digest and flushes the file.
        // Only the encoded size and returned file position remain to be checked here.
        let mut file = output.into_std().await;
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
