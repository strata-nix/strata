use anyhow::{Context, Result, bail, ensure};
mod artifact;
mod bridge;
mod cache_files;
mod cache_objects;
mod credential_helpers;
pub use credential_helpers::CredentialHelpers;
mod interrupt;
mod metadata;
mod recovery;
mod streaming;
mod transport;
pub use artifact::{
    CACHE, Compression, MANIFEST, NAR, NARINFO, SOURCE, SOURCE_CONFIG, SOURCE_CONFIG_V2, digest,
};
use oci_transport::{CheckedBlob, ManifestDescriptors, Transport};
pub use oci_transport::{FileIdentity, file_identity};
use streaming::NarProof;
#[cfg(test)]
use streaming::encode;
pub use transport::NarRecoverySettings;
use transport::ReadPool;

impl NarRecoverySettings {
    pub async fn read<T>(self, work: impl Future<Output = Result<T>>) -> Result<T> {
        recovery::Recovery::new(self, false).run(work).await
    }
}
mod nar;
mod narinfo_syntax;
mod netrc;
pub use netrc::{
    LoginUsername, NetrcEdit, RegistryHost, login as registry_login, logout as registry_logout,
    status as registry_status,
};
use oci_client::{Reference, manifest::OciDescriptor, secrets::RegistryAuth};
#[cfg(test)]
use oci_client::{manifest::OciImageManifest, token_cache::RegistryOperation};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::fd::IntoRawFd,
    path::Path,
    sync::{Arc, Mutex},
};

mod cache;
mod native;
mod source;
pub use cache::*;
pub use native::*;
pub use source::{
    PreparedSource, SourceRequest, source_get, source_get_checked, source_get_with_identity,
};

pub fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

fn protocol_is_plaintext(protocol: &str) -> Result<bool> {
    match protocol {
        "oci" | "https" => Ok(false),
        "oci+http" | "http" => Ok(true),
        _ => bail!("unsupported registry protocol"),
    }
}

fn shared_path(path: &str) -> Arc<str> {
    if path.is_empty() {
        Arc::default()
    } else {
        path.into()
    }
}

/// Native Nix transport settings, resolved by the plugin or CLI before a transfer.
#[derive(Clone, Debug)]
pub struct TransportSettings {
    pub netrc_file: Arc<str>,
    /// Disabled unless explicitly loaded for one user-side operation.
    pub credential_helpers: CredentialHelpers,
    pub ca_file: Arc<str>,
    /// Seconds; zero disables the connect deadline, as in Nix.
    pub connect_timeout: u64,
    /// Seconds without received data; zero disables the read deadline.
    pub stalled_download_timeout: u64,
}
impl Default for TransportSettings {
    fn default() -> Self {
        Self {
            netrc_file: Arc::default(),
            credential_helpers: CredentialHelpers::default(),
            ca_file: Arc::default(),
            connect_timeout: 15,
            stalled_download_timeout: 300,
        }
    }
}

pub struct Registry<A = RegistryAuth> {
    transport: Transport,
    pub reference: Reference,
    pub auth: A,
    pub protocol: String,
}

// Only pooled connections need a credential snapshot for publication proofs.
// A fresh unpooled client already owns its binding.
type SharedRegistry = Registry<Option<Arc<RegistryAuth>>>;

impl SharedRegistry {
    fn proof_auth(&self) -> Result<&Arc<RegistryAuth>> {
        self.auth
            .as_ref()
            .context("publication requires a pooled connection")
    }
}

#[test]
fn unpooled_connections_bind_without_retaining_a_proof_snapshot() {
    let url = "oci+http://registry.example/cache";
    let netrc = tempfile::NamedTempFile::new().unwrap();
    let settings = TransportSettings {
        netrc_file: netrc.path().to_str().unwrap().into(),
        ..Default::default()
    };
    let rt = runtime().unwrap();
    for expected in [
        RegistryAuth::Anonymous,
        RegistryAuth::Basic("reader".into(), "first".into()),
        RegistryAuth::Basic("reader".into(), "second".into()),
    ] {
        if let RegistryAuth::Basic(user, password) = &expected {
            std::fs::write(
                netrc.path(),
                format!("machine registry.example login {user} password {password}"),
            )
            .unwrap();
        }
        let owned: RegistryAuth = Registry::new(url, &settings).unwrap().auth;
        assert_eq!(owned, expected);
        let reader = rt.block_on(Registry::open(url, &settings, None)).unwrap();
        assert!(reader.auth.is_none());
        let publisher: Registry<()> =
            RegistryTarget::source_destination("oci+http://registry.example/source:tag")
                .unwrap()
                .connect_for_publication(&settings)
                .unwrap();
        let other = RegistryAuth::Bearer("other".into());
        for (transport, reference) in [
            (&reader.transport, &reader.reference),
            (&publisher.transport, &publisher.reference),
        ] {
            assert!(transport.try_clone_for_read(reference, &other).is_none());
            assert!(transport.try_clone_for_read(reference, &expected).is_some());
        }
    }
}

// Given an admitted domain, host:port or localhost, recognize a strict subset
// of oci-spec 0.10.0's reference grammar without compiling its regex. A miss
// always defers to the original parser, including Docker Hub normalization.
fn simple_cache_reference(authority: &str, host: &str, path: &str) -> Option<Reference> {
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    if matches!(host, "docker.io" | "index.docker.io") || !host.split(['.', '-']).all(word) {
        return None;
    }
    let (repository, tag) = match path.split_once(':') {
        Some((repo, hash)) => (repo, store_hash(hash).ok()?),
        None => (path, "latest"),
    };
    if repository.len() > 255 || !repository.split(['/', '.', '_', '-']).all(word) {
        return None;
    }
    Some(Reference::with_tag(
        authority.into(),
        repository.into(),
        tag.into(),
    ))
}

fn parse_explicit_reference(rest: &str, native_read: bool) -> Result<(&str, Reference)> {
    ensure!(
        !rest.contains(['?', '#', '\\']),
        "invalid registry reference"
    );
    let (authority, path) = rest
        .split_once('/')
        .context("registry reference requires host and repository")?;
    ensure!(
        !authority.contains('@') && !authority.is_empty() && !path.is_empty(),
        "invalid registry authority"
    );
    let (host, has_port) = if let Some((host, port)) = authority.split_once(':') {
        // u16 accepts a leading '+' but OCI ports are digits only.
        ensure!(!port.starts_with('+'), "invalid registry port");
        port.parse::<u16>().context("invalid registry port")?;
        (host, true)
    } else {
        (authority, false)
    };
    let suffix = host.rsplit_once('.').map(|(_, label)| label);
    let bare = !has_port && suffix.is_none() && host != "localhost";
    // A digit-leading final label can trigger URL IPv4 parsing (including
    // octal and hex). Check representability without rewriting the registry.
    if !bare
        && suffix
            .unwrap_or(host)
            .starts_with(|c: char| c.is_ascii_digit())
    {
        url::Host::parse(host).context("invalid registry authority")?;
    }
    let reference = if bare {
        // A bare DNS label in an explicitly qualified URI is a registry, not
        // a Docker Hub repository prefix. Validate the host and have the OCI
        // parser validate the complete reference with an explicit dummy port.
        ensure!(
            matches!(url::Host::parse(authority), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(authority)),
            "invalid registry authority"
        );
        let qualified = format!("{authority}:443");
        let parsed: Reference = format!("{qualified}/{path}")
            .parse()
            .context("invalid OCI reference")?;
        ensure!(parsed.registry() == qualified, "invalid registry authority");
        let registry = authority.to_owned();
        let repository = parsed.repository().to_owned();
        match (parsed.tag(), parsed.digest()) {
            (Some(tag), Some(digest)) => Reference::with_tag_and_digest(
                registry,
                repository,
                tag.to_owned(),
                digest.to_owned(),
            ),
            (None, Some(digest)) => Reference::with_digest(registry, repository, digest.to_owned()),
            (Some(tag), None) => Reference::with_tag(registry, repository, tag.to_owned()),
            (None, None) => bail!("invalid OCI reference"),
        }
    } else if native_read && let Some(reference) = simple_cache_reference(authority, host, path) {
        reference
    } else {
        rest.parse().context("invalid OCI reference")?
    };
    ensure!(
        reference.registry() == authority,
        "registry authority was normalized unexpectedly"
    );
    Ok((authority, reference))
}

#[test]
fn registry_ports_must_fit_the_transport() {
    for native_read in [false, true] {
        for port in ["0", "65535", "00065535"] {
            let value = format!("registry.example:{port}/cache");
            let (_, reference) = parse_explicit_reference(&value, native_read).unwrap();
            assert_eq!(reference.registry(), format!("registry.example:{port}"));
        }
        for port in ["", "+443", "65536", "99999999999999999999"] {
            let value = format!("registry.example:{port}/cache");
            assert!(parse_explicit_reference(&value, native_read).is_err());
        }
    }
}

/// A checked cache repository with credentials resolved only when connecting.
pub struct CacheDestination<'a>(Cow<'a, RegistryEndpoint>, &'a str);

impl<'a> CacheDestination<'a> {
    pub fn parse(value: &'a str) -> Result<Self> {
        RegistryTarget::parse(value, false)?.repository()
    }

    pub fn connect(self, settings: &TransportSettings) -> Result<Registry> {
        let endpoint = self.0.into_owned();
        Registry::connect(endpoint.plaintext, endpoint.reference, settings)
    }
}

// Only publication proofs need the original spelling of the repository.
#[derive(Clone)]
struct RegistryEndpoint {
    plaintext: bool,
    reference: Reference,
}

impl RegistryEndpoint {
    fn native_read(value: &str) -> Result<Self> {
        let destination = RegistryTarget::parse(value, true)?.repository()?;
        Ok(destination.0.into_owned())
    }

    fn tagged(&self, tag: String) -> Self {
        Self {
            plaintext: self.plaintext,
            reference: Reference::with_tag(
                self.reference.registry().into(),
                self.reference.repository().into(),
                tag,
            ),
        }
    }
}

/// A package destination supplies the repository only. Check the original
/// spelling because OCI parsers also synthesize a default "latest" tag.
pub fn validate_cache_destination(value: &str) -> Result<()> {
    CacheDestination::parse(value).map(|_| ())
}

/// A parsed registry target. Credentials are resolved only on connection.
pub struct RegistryTarget<'a> {
    value: &'a str,
    plaintext: bool,
    reference: Reference,
}

impl<'a> RegistryTarget<'a> {
    fn parse(value: &'a str, native_read: bool) -> Result<Self> {
        let (protocol, rest) = value
            .split_once("://")
            .context("registry reference requires a protocol")?;
        let plaintext = protocol_is_plaintext(protocol)?;
        let (_, reference) = parse_explicit_reference(rest, native_read)?;
        Ok(Self {
            value,
            plaintext,
            reference,
        })
    }

    pub fn source_destination(value: &'a str) -> Result<Self> {
        let target = Self::parse(value, false)?;
        ensure!(
            target.reference.tag().is_some() && target.reference.digest().is_none(),
            "source publication requires a tag destination without a digest"
        );
        Ok(target)
    }

    pub fn connect(self, settings: &TransportSettings) -> Result<Registry> {
        Registry::connect(self.plaintext, self.reference, settings)
    }

    // The CLI needs only the bound transport for source and flake publication.
    #[doc(hidden)]
    pub fn connect_for_publication(self, settings: &TransportSettings) -> Result<Registry<()>> {
        self.into_endpoint().connect_for_publication(settings)
    }

    fn repository(self) -> Result<CacheDestination<'a>> {
        let (_, rest) = self.value.split_once("://").unwrap();
        let (_, path) = rest.split_once('/').unwrap();
        ensure!(
            !path.contains([':', '@']),
            "cache access requires a repository without a tag or digest"
        );
        let scope = self.value;
        Ok(CacheDestination(Cow::Owned(self.into_endpoint()), scope))
    }

    fn into_endpoint(self) -> RegistryEndpoint {
        RegistryEndpoint {
            plaintext: self.plaintext,
            reference: self.reference,
        }
    }

    async fn open(
        self,
        settings: &TransportSettings,
        pool: Option<&ReadPool>,
    ) -> Result<SharedRegistry> {
        self.into_endpoint().open(settings, pool).await
    }
}

impl RegistryEndpoint {
    fn connect_for_publication(self, settings: &TransportSettings) -> Result<Registry<()>> {
        Registry::connect_with(self.plaintext, self.reference, settings, |_| ())
    }

    async fn open(
        self,
        settings: &TransportSettings,
        pool: Option<&ReadPool>,
    ) -> Result<SharedRegistry> {
        let Self {
            plaintext,
            reference,
        } = self;
        let Some(pool) = pool else {
            let settings = settings.clone();
            return interrupt::blocking(move || {
                SharedRegistry::connect_with(plaintext, reference, &settings, |_| None)
            })
            .await;
        };
        let (transport, auth) = pool.resolve(plaintext, settings, &reference).await?;
        Ok(Registry {
            transport,
            reference,
            auth: Some(auth),
            protocol: if plaintext { "oci+http" } else { "oci" }.into(),
        })
    }
}

impl Registry {
    /// Validate a source publication selector before resolving credentials.
    pub fn source_destination(value: &str, settings: &TransportSettings) -> Result<Self> {
        RegistryTarget::source_destination(value)?.connect(settings)
    }

    pub fn new(value: &str, settings: &TransportSettings) -> Result<Self> {
        RegistryTarget::parse(value, false)?.connect(settings)
    }

    fn connect(
        plaintext: bool,
        reference: Reference,
        settings: &TransportSettings,
    ) -> Result<Self> {
        // Public callers own the credentials and can move them out of Registry.
        Self::connect_with(plaintext, reference, settings, RegistryAuth::clone)
    }

    #[cfg(test)]
    async fn open(
        value: &str,
        settings: &TransportSettings,
        pool: Option<&ReadPool>,
    ) -> Result<SharedRegistry> {
        RegistryTarget::parse(value, pool.is_some())?
            .open(settings, pool)
            .await
    }
}

impl<A> Registry<A> {
    // Helpers already hold a shared snapshot. Netrc returns owned credentials.
    fn connect_with(
        plaintext: bool,
        reference: Reference,
        settings: &TransportSettings,
        retain: impl FnOnce(&RegistryAuth) -> A,
    ) -> Result<Self> {
        let authority = reference.registry();
        let (transport, snapshot) =
            if let Some(auth) = settings.credential_helpers.resolve(&reference, plaintext)? {
                (transport::for_helper(authority, settings)?, auth)
            } else {
                let auth = netrc::registry_auth(authority, &settings.netrc_file)?;
                (transport::new(plaintext, settings)?, Arc::new(auth))
            };
        let auth = retain(&snapshot);
        ensure!(
            transport.try_bind_shared(&reference, snapshot),
            "cannot bind OCI client"
        );
        Ok(Self {
            transport,
            reference,
            auth,
            protocol: if plaintext { "oci+http" } else { "oci" }.into(),
        })
    }

    async fn manifest_with_config(
        &self,
        kind: &str,
        configs: &[&str],
    ) -> Result<(ManifestDescriptors, String, Option<String>)> {
        self.manifest_at(&self.reference, kind, configs).await
    }

    async fn manifest_at(
        &self,
        reference: &Reference,
        kind: &str,
        configs: &[&str],
    ) -> Result<(ManifestDescriptors, String, Option<String>)> {
        self.manifest_with_layer_types(
            reference,
            kind,
            configs,
            &[
                NAR,
                "application/vnd.nix.nar+zstd",
                "application/vnd.nix.nar+xz",
            ],
        )
        .await
    }
    async fn manifest_with_layer_types(
        &self,
        reference: &Reference,
        kind: &str,
        configs: &[&str],
        layers: &[&str],
    ) -> Result<(ManifestDescriptors, String, Option<String>)> {
        let (bytes, verified) =
            recovery::read(|| self.transport.pull_bound_manifest(reference, &[MANIFEST])).await?;
        let (manifest, data) =
            artifact::decode_verified_manifest(bytes.as_ref(), kind, configs, layers)?;
        Ok((manifest, verified, data))
    }
    async fn config_bytes(
        &self,
        manifest: &ManifestDescriptors,
        data: Option<String>,
        minimum: usize,
    ) -> Result<Vec<u8>> {
        // Only consumers require a config. A resolved source may still hit
        // the native cache without decoding or fetching it.
        let d = &manifest.config;
        ensure!(
            d.size >= minimum as i64,
            "{} Strata config",
            if d.size == 0 { "empty" } else { "undersized" }
        );
        if let Some(data) = data {
            ensure_metadata_size(d)?;
            artifact::verify_embedded_config(d, &data)
        } else {
            let blob = manifest
                .config_blob(MAX_METADATA_BYTES)
                .context("Strata metadata exceeds 16 MiB limit")?;
            recovery::read(|| blob.pull(&self.transport, &self.reference)).await
        }
    }
    pub async fn blob(&self, d: &OciDescriptor) -> Result<File> {
        ensure!(d.size >= 0, "negative OCI descriptor size");
        self.checked_file(CheckedBlob::new(d)?).await
    }
    async fn checked_file(&self, blob: CheckedBlob<'_>) -> Result<File> {
        recovery::read(|| blob.pull_file(&self.transport, &self.reference)).await
    }
    async fn available(&self, descriptor: &OciDescriptor) -> Result<bool> {
        self.blob_available(&descriptor.digest, descriptor.size.try_into().ok())
            .await
    }
    async fn blob_available(&self, digest: &str, size: Option<u64>) -> Result<bool> {
        recovery::read(|| {
            self.transport
                .blob_exists_with_size(&self.reference, digest, size)
        })
        .await
        .or_else(missing_as_false)
    }
    async fn upload_blob(&self, file: File, descriptor: &OciDescriptor) -> Result<()> {
        interrupt::check()?;
        if !self.available(descriptor).await? {
            self.transport
                .push_blob_file(&self.reference, file, descriptor)
                .await?;
        }
        Ok(())
    }
    async fn publish_metadata(
        &self,
        kind: &str,
        config_type: &str,
        config: Vec<u8>,
        n: OciDescriptor,
    ) -> Result<String> {
        ensure_metadata_length(config.len() as u64)?;
        self.publish_admitted_metadata(kind, config_type, config, n)
            .await
    }
    // Rewritten narinfo is already admitted before proof lookup or staging.
    async fn publish_admitted_metadata(
        &self,
        kind: &str,
        config_type: &str,
        config: Vec<u8>,
        n: OciDescriptor,
    ) -> Result<String> {
        let (bytes, c) = artifact::encode_manifest(kind, config_type, n, &config)?;
        self.publish_manifest(config, bytes, c).await
    }
    async fn publish_manifest(
        &self,
        config: Vec<u8>,
        bytes: Vec<u8>,
        c: OciDescriptor,
    ) -> Result<String> {
        ensure_metadata_length(bytes.len() as u64)?;
        if !self.available(&c).await? {
            self.transport
                .push_blob(&self.reference, config, &c.digest)
                .await?;
        }
        interrupt::check()?;
        self.transport
            .push_manifest_raw(&self.reference, bytes)
            .await
    }

    fn immutable_uri(&self, digest: &str) -> String {
        format!(
            "{}://{}/{}@{digest}",
            self.protocol,
            self.reference.registry(),
            self.reference.repository(),
        )
    }
}

#[derive(Debug)]
struct ExistingCacheArtifact;
impl std::fmt::Display for ExistingCacheArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("existing cache artifact blob could not be read")
    }
}
impl std::error::Error for ExistingCacheArtifact {}

// The client returns false for HEAD 404 but reports 410 as an error.
fn missing_as_false(error: anyhow::Error) -> Result<bool> {
    if is_missing(&error) {
        Ok(false)
    } else {
        Err(error)
    }
}

fn is_missing(error: &anyhow::Error) -> bool {
    if error.downcast_ref::<ExistingCacheArtifact>().is_some() {
        return false;
    }
    use oci_client::errors::{OciDistributionError, OciErrorCode};
    match error.downcast_ref::<OciDistributionError>() {
        Some(
            OciDistributionError::ImageManifestNotFoundError(_)
            | OciDistributionError::ServerError {
                code: 404 | 410, ..
            },
        ) => true,
        Some(OciDistributionError::RegistryError {
            code: 404 | 410,
            envelope,
            ..
        }) => {
            !envelope.errors.is_empty()
                && envelope.errors.iter().all(|e| {
                    matches!(
                        e.code,
                        OciErrorCode::ManifestUnknown
                            | OciErrorCode::NameUnknown
                            | OciErrorCode::BlobUnknown
                            | OciErrorCode::NotFound
                    )
                })
        }
        _ => false,
    }
}

/// Owns the OCI read client and its I/O runtime for one native store.
#[derive(Default)]
pub struct CacheReadSession {
    uploads: cache::UploadProofs,
    destination: std::sync::OnceLock<(String, Result<Arc<RegistryEndpoint>>)>,
    helpers: CredentialHelpers,
    metadata: Mutex<Option<metadata::Runner>>,
    interrupt: tokio::sync::watch::Sender<()>,
    recovery: Arc<recovery::Recovery>,
    pool: Arc<ReadPool>,
    runtime: Mutex<Option<Arc<tokio::runtime::Runtime>>>,
}
impl CacheReadSession {
    fn runtime(&self) -> Result<Arc<tokio::runtime::Runtime>> {
        let mut slot = self
            .runtime
            .lock()
            .map_err(|_| anyhow::anyhow!("read session runtime unavailable"))?;
        if slot.is_none() {
            *slot = Some(Arc::new(runtime()?));
        }
        Ok(slot.as_ref().unwrap().clone())
    }
}

#[cfg(test)]
mod tests;
