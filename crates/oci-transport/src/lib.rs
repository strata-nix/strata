//! Ordinary OCI Distribution manifest/blob transfers with file-backed streaming.
//! Registry authentication and TLS are delegated to the existing OCI client;
//! callers supply their own reference, credentials and client configuration.
mod http_transport;
mod identity;
mod streaming;
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
pub use http_transport::{PoolPolicy, ReadPool, RequestOptions, read_attempt};
use identity::descriptor_digest;
pub use identity::{
    FileIdentity, IdentityWriter, config_descriptor, copy_identity, digest, file_identity,
    inspect_identity, reader_identity, spool, validate_descriptor, verify_manifest_digest,
};
use oci_client::client::{Client, ExpectedDigest, Sha256Digest, Sha256Manifest};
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
    sync::Arc,
};
use tokio_util::io::ReaderStream;

pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

/// An image manifest whose config and layer descriptors have known sizes and
/// canonical SHA-256 digests. Taking the manifest back consumes this guarantee.
#[derive(Debug)]
pub struct ManifestDescriptors(Sha256Manifest);

impl ManifestDescriptors {
    pub fn new(manifest: OciImageManifest) -> Result<Self> {
        Sha256Manifest::new(manifest)
            .map(Self)
            .context("unsupported OCI blob descriptor")
    }

    pub fn config_blob(&self, limit: u64) -> Result<BoundedBlob<'_>> {
        BoundedBlob::from_validated(self.0.config(), limit)
    }

    pub fn layer_blob(&self, index: usize, limit: u64) -> Result<BoundedBlob<'_>> {
        let layer = self.0.layer(index).context("missing OCI layer")?;
        BoundedBlob::from_validated(layer, limit)
    }

    /// Borrow an admitted layer for a file or streaming transfer.
    pub fn layer_transfer(&self, index: usize) -> Result<CheckedBlob<'_>> {
        let (digest, size) = self.0.layer(index).context("missing OCI layer")?;
        Ok(CheckedBlob {
            digest,
            size: Some(size),
        })
    }

    pub fn into_inner(self) -> OciImageManifest {
        self.0.into_inner()
    }
}

impl std::ops::Deref for ManifestDescriptors {
    type Target = OciImageManifest;

    fn deref(&self) -> &Self::Target {
        self.0.manifest()
    }
}

/// A descriptor admitted for an in-memory read, including retries.
pub struct BoundedBlob<'a> {
    digest: ExpectedDigest<'a>,
    size: u64,
}

impl<'a> BoundedBlob<'a> {
    pub fn new(d: &'a OciDescriptor, limit: u64) -> Result<Self> {
        let digest = descriptor_digest(d, false)?;
        Self::from_validated((digest, d.size as u64), limit)
    }

    fn from_validated((digest, size): (ExpectedDigest<'a>, u64), limit: u64) -> Result<Self> {
        ensure!(size <= limit, "blob exceeds memory limit");
        Ok(Self { digest, size })
    }

    pub async fn pull(&self, transport: &Transport, reference: &Reference) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        transport
            .pull_once(reference, self.digest, Some(self.size), &mut output)
            .await?;
        Ok(output)
    }
}

/// An immutable transfer identity, reusable across attempts.
#[derive(Clone, Copy)]
pub struct CheckedBlob<'a> {
    digest: ExpectedDigest<'a>,
    size: Option<u64>,
}

impl<'a> CheckedBlob<'a> {
    /// Admit a raw descriptor, allowing only -1 for an unknown size.
    pub fn new(d: &'a OciDescriptor) -> Result<Self> {
        Ok(Self {
            digest: descriptor_digest(d, true)?,
            size: u64::try_from(d.size).ok(),
        })
    }

    /// Bind an admitted SHA-256 key to its optional encoded byte count.
    pub fn from_sha256(digest: &'a Sha256Digest, size: Option<u64>) -> Self {
        Self {
            digest: digest.expected(),
            size,
        }
    }

    pub async fn pull_file(self, transport: &Transport, reference: &Reference) -> Result<File> {
        let mut output = tokio::fs::File::from_std(tempfile::tempfile()?);
        transport
            .pull_once(reference, self.digest, self.size, &mut output)
            .await?;
        let mut file = output.into_std().await;
        file.seek(SeekFrom::Start(0))?;
        Ok(file)
    }

    /// Return the byte count only after verifying the descriptor and any response digest.
    pub async fn pull_verified<W: tokio::io::AsyncWrite + Unpin, Wait, Waiting>(
        self,
        transport: &Transport,
        reference: &Reference,
        writer: W,
        recovery: oci_client::client::BlobRecovery,
        wait_before_retry: Wait,
    ) -> Result<u64>
    where
        Wait: FnMut(oci_client::client::BlobRetry) -> Waiting,
        Waiting: std::future::Future<Output = ()>,
    {
        Ok(transport
            .client
            .pull_blob_with_recovery_and_digest(
                reference,
                self.digest,
                self.size,
                writer,
                recovery,
                wait_before_retry,
            )
            .await?)
    }

    /// The native reader must keep the NAR incomplete until this returns Ok.
    /// Dropping the consumer also cancels a stalled pull, including a wait for EOF.
    pub async fn stage<Wait, Waiting>(
        self,
        transport: &Transport,
        reference: &Reference,
        pipe: tokio::io::DuplexStream,
        recovery: oci_client::client::BlobRecovery,
        wait_before_retry: Wait,
    ) -> Result<u64>
    where
        Wait: FnMut(oci_client::client::BlobRetry) -> Waiting,
        Waiting: std::future::Future<Output = ()>,
    {
        use futures_util::future::{Either, select};
        use tokio::io::AsyncReadExt;

        let (mut cancel, writer) = tokio::io::split(pipe);
        let pull = self.pull_verified(transport, reference, writer, recovery, wait_before_retry);
        // Only the producer writes. EOF in the reverse direction means the sink quit.
        let mut byte = [0];
        match select(std::pin::pin!(pull), std::pin::pin!(cancel.read(&mut byte))).await {
            Either::Left((result, _)) => result,
            Either::Right(_) => anyhow::bail!("staged consumer closed"),
        }
    }
}

#[derive(Clone)]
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

    /// Bind a fresh private client before it is shared.
    pub fn bind(&self, reference: &Reference, auth: &RegistryAuth) -> Result<()> {
        ensure!(
            self.client
                .try_bind_auth(reference.resolve_registry(), auth),
            "cannot bind OCI client"
        );
        Ok(())
    }

    /// Install a snapshot or check an existing binding without replacing it.
    /// A mismatch or lock contention returns false.
    pub fn try_bind_shared(&self, reference: &Reference, auth: Arc<RegistryAuth>) -> bool {
        self.client
            .try_bind_shared_auth(reference.resolve_registry(), auth)
    }

    /// Read a manifest for a Strata descriptor, which requires a verified SHA-256 digest.
    pub async fn pull_bound_manifest(
        &self,
        reference: &Reference,
        accepted: &[&str],
    ) -> Result<(impl AsRef<[u8]>, String)> {
        Ok(self
            .client
            .pull_manifest_raw_requiring_sha256(reference, accepted)
            .await?)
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
        BoundedBlob::new(d, limit)?.pull(self, reference).await
    }

    /// Verify a complete known-size blob without retaining its payload.
    /// Success still requires the pinned client's digest check at transfer EOF.
    pub async fn pull_blob_discard(&self, reference: &Reference, d: &OciDescriptor) -> Result<()> {
        let digest = descriptor_digest(d, false)?;
        self.pull_once(reference, digest, Some(d.size as u64), tokio::io::sink())
            .await
    }

    pub async fn pull_blob(&self, reference: &Reference, d: &OciDescriptor) -> Result<File> {
        CheckedBlob::new(d)?.pull_file(self, reference).await
    }

    /// Return the byte count only after verifying the descriptor and any response digest.
    pub async fn pull_verified<W: tokio::io::AsyncWrite + Unpin, Wait, Waiting>(
        &self,
        reference: &Reference,
        d: &OciDescriptor,
        writer: W,
        recovery: oci_client::client::BlobRecovery,
        wait_before_retry: Wait,
    ) -> Result<u64>
    where
        Wait: FnMut(oci_client::client::BlobRetry) -> Waiting,
        Waiting: std::future::Future<Output = ()>,
    {
        CheckedBlob::new(d)?
            .pull_verified(self, reference, writer, recovery, wait_before_retry)
            .await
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
    ) -> Result<u64>
    where
        Wait: FnMut(oci_client::client::BlobRetry) -> Waiting,
        Waiting: std::future::Future<Output = ()>,
    {
        CheckedBlob::new(d)?
            .stage(self, reference, pipe, recovery, wait_before_retry)
            .await
    }

    pub async fn upload_blob(
        &self,
        reference: &Reference,
        file: File,
        descriptor: &OciDescriptor,
    ) -> Result<()> {
        if self.descriptor_exists(reference, descriptor).await? {
            return Ok(());
        }
        self.push_blob_file(reference, file, descriptor).await
    }

    /// The caller already decided to upload, including explicit repair.
    pub async fn push_blob_file(
        &self,
        reference: &Reference,
        mut file: File,
        descriptor: &OciDescriptor,
    ) -> Result<()> {
        file.seek(SeekFrom::Start(0))?;
        self.push_positioned_blob_file(reference, file, descriptor)
            .await
    }

    /// Upload from a newly opened or rewound file after the caller's availability check.
    pub async fn push_positioned_blob_file(
        &self,
        reference: &Reference,
        file: File,
        descriptor: &OciDescriptor,
    ) -> Result<()> {
        self.push_positioned_blob_by_digest(reference, file, &descriptor.digest, descriptor.size)
            .await
    }

    /// Upload an already positioned blob without constructing a manifest layer.
    pub async fn push_positioned_blob_by_digest(
        &self,
        reference: &Reference,
        file: File,
        digest: &str,
        size: i64,
    ) -> Result<()> {
        let stream = ReaderStream::new(tokio::fs::File::from_std(file))
            .map_err(oci_client::errors::OciDistributionError::IoError);
        self.client
            .push_blob_stream(reference, stream, digest, Some(size.try_into()?))
            .await?;
        Ok(())
    }

    pub async fn descriptor_exists(
        &self,
        reference: &Reference,
        d: &OciDescriptor,
    ) -> Result<bool> {
        self.blob_exists_with_size(reference, &d.digest, d.size.try_into().ok())
            .await
    }

    pub async fn blob_exists_with_size(
        &self,
        reference: &Reference,
        digest: &str,
        size: Option<u64>,
    ) -> Result<bool> {
        Ok(self
            .client
            .blob_exists_with_size(reference, digest, size)
            .await?)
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

    pub async fn push_manifest_raw(&self, reference: &Reference, bytes: Vec<u8>) -> Result<String> {
        let response = self
            .client
            .push_manifest_raw(reference, bytes, MANIFEST.parse()?)
            .await?;
        Ok(response.digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_manifest_rejects_non_sha256_claims_before_reading() {
        use oci_client::errors::{DigestError, OciDistributionError};
        use oci_client::transport::Body;
        use sha2::{Digest, Sha384, Sha512};
        use std::convert::Infallible;

        let service = tower::service_fn(|_| {
            let stream = futures_util::stream::poll_fn::<Result<&str, Infallible>, _>(|_| {
                panic!("manifest body polled without a usable digest")
            });
            let response = http::Response::builder()
                .header(
                    "Docker-Content-Digest",
                    format!("sha384:{:x}", Sha384::digest(b"{}")),
                )
                .header(
                    "Docker-Content-Digest",
                    format!("sha512:{:x}", Sha512::digest(b"{}")),
                )
                .body(Body::wrap(reqwest::Body::wrap_stream(stream)))
                .unwrap();
            std::future::ready(Ok::<_, Infallible>(response))
        });
        let transport = Transport {
            client: Client::new_with_transport(Default::default(), service),
        };
        let reference = "registry.example/cache:latest".parse().unwrap();
        let result = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(transport.pull_bound_manifest(&reference, &[MANIFEST]));
        assert!(matches!(
            result.err().as_ref().and_then(anyhow::Error::downcast_ref),
            Some(OciDistributionError::DigestError(
                DigestError::MissingSha256
            ))
        ));
    }

    #[test]
    fn discarded_blobs_require_complete_size_and_digest_verification() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (body, declared_size, valid_digest, succeeds) in [
            (b"".as_slice(), 0, true, true),
            (b"verified bytes".as_slice(), 14, true, true),
            (b"abc".as_slice(), 4, true, false),
            (b"abc".as_slice(), 2, true, false),
            (b"abc".as_slice(), 3, false, false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let reference: Reference = format!("{}/cache:fixture", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let mut descriptor = config_descriptor("text/plain", body).unwrap();
            descriptor.size = declared_size;
            if !valid_digest {
                descriptor.digest = digest(b"different bytes");
            }
            let path = format!("/v2/cache/blobs/{}", descriptor.digest);
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&stream).lines().map(|line| line.unwrap());
                assert_eq!(lines.next().unwrap(), format!("GET {path} HTTP/1.1"));
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                }
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(body).unwrap();
            });
            runtime.block_on(async {
                let transport = Transport::new(ClientConfig {
                    protocol: oci_client::client::ClientProtocol::Http,
                    ..Default::default()
                })
                .unwrap();
                transport
                    .store_auth_if_needed(&reference, &RegistryAuth::Anonymous)
                    .await;
                assert_eq!(
                    transport
                        .pull_blob_discard(&reference, &descriptor)
                        .await
                        .is_ok(),
                    succeeds,
                );
            });
            server.join().unwrap();
        }
    }

    #[test]
    fn bounded_blobs_require_a_known_size_and_canonical_digest_even_when_empty() {
        let mut d = config_descriptor("text/plain", b"").unwrap();
        assert!(BoundedBlob::new(&d, 0).is_ok());
        d.size = -1;
        assert!(BoundedBlob::new(&d, u64::MAX).is_err());
        d.size = 0;
        d.digest.make_ascii_uppercase();
        assert!(BoundedBlob::new(&d, 0).is_err());
    }

    #[test]
    fn manifest_blob_reads_keep_descriptor_and_budget_checks() {
        let mut m = OciImageManifest {
            config: config_descriptor("application/json", b"{}").unwrap(),
            layers: vec![config_descriptor("text/plain", b"").unwrap()],
            ..Default::default()
        };
        m.config.size = -1;
        assert!(ManifestDescriptors::new(m.clone()).is_err());
        m.config.size = 2;
        let checked = ManifestDescriptors::new(m).unwrap();
        assert!(checked.config_blob(1).is_err());
        assert!(checked.config_blob(2).is_ok());
        assert!(checked.layer_blob(0, 0).is_ok());
        let mut m = checked.into_inner();
        m.layers[0].digest.clear();
        assert!(ManifestDescriptors::new(m).is_err());
    }

    #[test]
    fn checked_file_selects_the_requested_layer_and_keeps_raw_admission() {
        use oci_client::transport::{Body, Request};
        use std::{convert::Infallible, io::Read};

        let layer = config_descriptor("text/plain", b"log").unwrap();
        let path = format!("/v2/cache/blobs/{}", layer.digest);
        let manifest = ManifestDescriptors::new(OciImageManifest {
            config: config_descriptor("application/json", b"{}").unwrap(),
            layers: vec![
                config_descriptor("text/plain", b"other").unwrap(),
                layer.clone(),
            ],
            ..Default::default()
        })
        .unwrap();
        let service = tower::service_fn(move |req: Request| {
            assert_eq!(req.uri().path(), path);
            std::future::ready(Ok::<_, Infallible>(http::Response::new(Body::from("log"))))
        });
        let transport = Transport {
            client: Client::new_with_transport(Default::default(), service),
        };
        let reference: Reference = "registry.example/cache:fixture".parse().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert!(manifest.layer_transfer(2).is_err());
            let checked = manifest.layer_transfer(1).unwrap();
            let mut file = checked.pull_file(&transport, &reference).await.unwrap();
            let mut text = String::new();
            file.read_to_string(&mut text).unwrap();
            assert_eq!(text, "log");

            let mut raw = layer;
            raw.size = -1;
            assert!(transport.pull_blob(&reference, &raw).await.is_ok());
            raw.size = -2;
            assert!(transport.pull_blob(&reference, &raw).await.is_err());
            raw.size = 3;
            raw.digest.make_ascii_uppercase();
            assert!(transport.pull_blob(&reference, &raw).await.is_err());
        });
    }

    #[test]
    fn shared_reader_enforces_the_limit_before_fetching_the_verified_body() {
        use std::io::{BufRead, BufReader, Write};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let reference: Reference = format!("{}/cache:item", server.local_addr().unwrap())
            .parse()
            .unwrap();
        let descriptor = config_descriptor("application/json", b"{}").unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            for line in BufReader::new(&stream).lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            )
            .unwrap();
        });
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let transport = Transport::new(ClientConfig {
                    protocol: oci_client::client::ClientProtocol::Http,
                    ..Default::default()
                })
                .unwrap();
                let reader = transport
                    .try_clone_for_read(&reference, &RegistryAuth::Anonymous)
                    .unwrap();
                assert!(
                    reader
                        .pull_blob_bytes(&reference, &descriptor, 1)
                        .await
                        .is_err()
                );
                assert_eq!(
                    reader
                        .pull_blob_bytes(&reference, &descriptor, 2)
                        .await
                        .unwrap(),
                    b"{}"
                );
                worker.join().unwrap();
            });
    }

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
