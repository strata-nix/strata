//! Ordinary OCI Distribution manifest/blob transfers with file-backed streaming.
//! Registry authentication and TLS are delegated to the existing OCI client;
//! callers supply their own reference, credentials and client configuration.
mod http_transport;
mod identity;
mod streaming;
use anyhow::{Result, ensure};
use futures_util::TryStreamExt;
pub use http_transport::{PoolPolicy, ReadPool, RequestOptions, read_attempt};
pub use identity::{
    FileIdentity, config_descriptor, copy_identity, digest, file_identity, inspect_identity,
    reader_identity, spool, validate_descriptor, verify_manifest_digest,
};
use oci_client::client::Client;
pub use oci_client::{
    Reference,
    client::ClientConfig,
    manifest::{OciDescriptor, OciImageManifest},
    secrets::RegistryAuth,
    token_cache::RegistryOperation,
};
use std::{
    fs::File,
    io::{Seek, SeekFrom},
};
use tokio_util::io::ReaderStream;

pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

pub struct Transport {
    client: Client,
}

impl Transport {
    pub fn new(config: ClientConfig) -> Result<Self> {
        // Configure the standard HTTP client before constructing OCI's transport.
        // Configuration errors are returned rather than falling back to defaults.
        let client = http_transport::new(config)?;
        Ok(Self { client })
    }

    /// Constrain credential-bearing requests (including token exchanges) to one HTTPS origin.
    pub fn for_credential_origin(config: ClientConfig, authority: &str) -> Result<Self> {
        let client = http_transport::for_credential_origin(config, authority)?;
        Ok(Self { client })
    }

    /// Reuse only a matching standard HTTP transport in an owned read session.
    /// The OCI client itself is fresh for each call. The pool owner must keep
    /// the same I/O runtime alive until all pooled reads have completed.
    pub fn new_pooled(config: ClientConfig, pool: &ReadPool, scope: &str) -> Result<Self> {
        let client = http_transport::new_pooled(config, pool, scope)?;
        Ok(Self { client })
    }

    /// Share this client's HTTP and token state only if its registry
    /// credentials match. A fresh client binds them before publication.
    pub fn try_clone_for_read(&self, reference: &Reference, auth: &RegistryAuth) -> Option<Self> {
        self.client
            .try_bind_auth(reference.resolve_registry(), auth)
            .then(|| Self {
                client: self.client.clone(),
            })
    }

    pub async fn auth(
        &self,
        reference: &Reference,
        auth: &RegistryAuth,
        operation: RegistryOperation,
    ) -> Result<()> {
        self.client.auth(reference, auth, operation).await?;
        Ok(())
    }

    /// Register credentials for a direct blob read without starting a separate exchange.
    pub async fn store_auth_if_needed(&self, reference: &Reference, auth: &RegistryAuth) {
        self.client
            .store_auth_if_needed(reference.resolve_registry(), auth)
            .await;
    }

    pub async fn pull_manifest_raw(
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

    /// Fetch a known-size descriptor in memory, enforcing the caller's limit
    /// before allocating and the exact descriptor length during the transfer.
    pub async fn pull_blob_bytes(
        &self,
        reference: &Reference,
        d: &OciDescriptor,
        limit: u64,
    ) -> Result<Vec<u8>> {
        crate::validate_descriptor(d, false)?;
        let size = u64::try_from(d.size)?;
        ensure!(size <= limit, "blob exceeds memory limit");
        let mut output = streaming::ExpectedSizeWriter::new(Vec::new(), Some(size));
        self.client
            .pull_blob(reference, d.digest.as_str(), &mut output)
            .await?;
        ensure!(output.matches_declared_size(), "blob identity mismatch");
        Ok(output.into_inner())
    }

    pub async fn pull_blob(&self, reference: &Reference, d: &OciDescriptor) -> Result<File> {
        crate::validate_descriptor(d, true)?;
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

    /// The native reader must keep the NAR incomplete until this returns Ok.
    /// Dropping the consumer also cancels a stalled pull, including a wait for EOF.
    pub async fn stage_blob<Wait, Waiting>(
        &self,
        reference: &Reference,
        d: &OciDescriptor,
        pipe: tokio::io::DuplexStream,
        recovery: oci_client::client::BlobRecovery,
        wait_before_retry: Wait,
    ) -> Result<()>
    where
        Wait: FnMut(oci_client::client::BlobRetry) -> Waiting,
        Waiting: std::future::Future<Output = ()>,
    {
        use futures_util::future::{Either, select};
        use tokio::io::AsyncReadExt;

        let (mut cancel, writer) = tokio::io::split(pipe);
        let pull = async {
            // Only a native Nix32 key without FileSize can carry the -1 sentinel.
            crate::validate_descriptor(d, true)?;
            let size = u64::try_from(d.size).ok();
            let mut output = streaming::ExpectedSizeWriter::new(writer, size);
            self.client
                .pull_blob_with_recovery(
                    reference,
                    &d.digest,
                    size,
                    &mut output,
                    recovery,
                    wait_before_retry,
                )
                .await?;
            ensure!(output.matches_declared_size(), "blob identity mismatch");
            Ok(())
        };
        // Only the producer writes. EOF in the reverse direction means the sink quit.
        let mut byte = [0];
        match select(std::pin::pin!(pull), std::pin::pin!(cancel.read(&mut byte))).await {
            Either::Left((result, _)) => result,
            Either::Right(_) => anyhow::bail!("staged consumer closed"),
        }
    }

    pub async fn upload_blob(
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

    pub async fn blob_exists(&self, reference: &Reference, digest: &str) -> Result<bool> {
        Ok(self.client.blob_exists(reference, digest).await?)
    }

    pub async fn push_blob(
        &self,
        reference: &Reference,
        config: Vec<u8>,
        digest: &str,
    ) -> Result<()> {
        self.client.push_blob(reference, config, digest).await?;
        Ok(())
    }

    pub async fn push_manifest_raw(&self, reference: &Reference, bytes: Vec<u8>) -> Result<()> {
        self.client
            .push_manifest_raw(reference, bytes, MANIFEST.parse()?)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_binding_matches_the_complete_credential_without_replacing_it() {
        let reference: Reference = "registry.example/cache:latest".parse().unwrap();
        let transport = Transport::new(ClientConfig::default()).unwrap();
        let auth = RegistryAuth::Basic("fixture".into(), "first".into());
        let reader = transport.try_clone_for_read(&reference, &auth).unwrap();
        for other in [
            RegistryAuth::Basic("fixture".into(), "second".into()),
            RegistryAuth::Basic("other".into(), "first".into()),
            RegistryAuth::Anonymous,
            RegistryAuth::Bearer("first".into()),
        ] {
            assert!(reader.try_clone_for_read(&reference, &other).is_none());
        }
        assert!(transport.try_clone_for_read(&reference, &auth).is_some());
    }
}
