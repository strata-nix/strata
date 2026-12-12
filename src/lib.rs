use anyhow::{Context, Result, bail, ensure};
mod artifact;
mod cache_files;
mod cache_objects;
mod interrupt;
mod metadata;
mod recovery;
mod streaming;
mod transport;
pub use artifact::{
    CACHE, Compression, MANIFEST, NAR, NARINFO, SOURCE, SOURCE_CONFIG, SOURCE_CONFIG_V2, digest,
};
pub use oci_transport::{FileIdentity, file_identity};
use oci_transport::{Transport, spool};
use streaming::{NarProof, decode_source, encode, package_zstd};
use transport::ReadPool;
mod nar;
mod narinfo_syntax;
mod netrc;
pub use netrc::{login as registry_login, logout as registry_logout, status as registry_status};
use oci_client::{
    Reference,
    manifest::{OciDescriptor, OciImageManifest},
    secrets::RegistryAuth,
    token_cache::RegistryOperation,
};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::fd::IntoRawFd,
    path::Path,
    sync::{Arc, Mutex, OnceLock},
};

pub fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}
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
fn protocol_is_plaintext(protocol: &str) -> Result<bool> {
    match protocol {
        "oci" | "https" => Ok(false),
        "oci+http" | "http" => Ok(true),
        _ => bail!("unsupported registry protocol"),
    }
}
/// Native Nix transport settings, resolved by the plugin or CLI before a transfer.
#[derive(Clone, Debug)]
pub struct TransportSettings {
    pub netrc_file: String,
    pub ca_file: String,
    /// Seconds; zero disables the connect deadline, as in Nix.
    pub connect_timeout: u64,
    /// Seconds without received data; zero disables the read deadline.
    pub stalled_download_timeout: u64,
}
impl Default for TransportSettings {
    fn default() -> Self {
        Self {
            netrc_file: String::new(),
            ca_file: String::new(),
            connect_timeout: 15,
            stalled_download_timeout: 300,
        }
    }
}

pub struct Registry {
    transport: Transport,
    pub reference: Reference,
    pub auth: RegistryAuth,
    pub protocol: String,
}

// Only for explicit domains, host:port or localhost. Recognize a strict subset
// of oci-spec 0.10.0's reference grammar without compiling its regex. A miss
// always defers to the original parser, including Docker Hub normalization.
fn simple_cache_reference(authority: &str, path: &str) -> Option<Reference> {
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    let host = match authority.split_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        None if authority.contains('.') || authority == "localhost" => authority,
        _ => return None,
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
    let reference = if !authority.contains(['.', ':']) && authority != "localhost" {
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
    } else if native_read && let Some(reference) = simple_cache_reference(authority, path) {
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
impl Registry {
    pub fn new(value: &str, settings: &TransportSettings) -> Result<Self> {
        Self::new_read(value, settings, None)
    }

    fn new_read(
        value: &str,
        settings: &TransportSettings,
        pool: Option<&ReadPool>,
    ) -> Result<Self> {
        let (protocol, rest) = value.split_once("://").context(
            "registry reference requires oci:// (or explicit oci+http:// for plaintext)",
        )?;
        let plaintext = protocol_is_plaintext(protocol)?;
        let (authority, reference) = parse_explicit_reference(rest, pool.is_some())?;
        let (transport, auth) = if let Some(pool) = pool {
            pool.reader(plaintext, settings, &reference)?
        } else {
            let auth = netrc::registry_auth(authority, &settings.netrc_file)?;
            (transport::new(plaintext, settings)?, auth)
        };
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
    ) -> Result<(OciImageManifest, String, Option<String>)> {
        self.manifest_with_layer_types(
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
        kind: &str,
        configs: &[&str],
        layers: &[&str],
    ) -> Result<(OciImageManifest, String, Option<String>)> {
        let (bytes, claimed) = recovery::read(|| {
            self.transport
                .pull_manifest_raw(&self.reference, &self.auth, &[MANIFEST])
        })
        .await?;
        artifact::decode_manifest(
            bytes.as_ref(),
            &claimed,
            self.reference.digest(),
            kind,
            configs,
            layers,
        )
    }
    async fn config_blob(&self, d: &OciDescriptor, data: Option<String>) -> Result<File> {
        ensure_metadata_size(d)?;
        if let Some(data) = data {
            let bytes = artifact::verify_embedded_config(d, &data)?;
            spool(&mut bytes.as_slice())
        } else {
            self.blob(d).await
        }
    }
    pub async fn blob(&self, d: &OciDescriptor) -> Result<File> {
        ensure!(d.size >= 0, "negative OCI descriptor size");
        self.blob_optional_size(d).await
    }
    async fn blob_optional_size(&self, d: &OciDescriptor) -> Result<File> {
        ensure!(
            d.digest.starts_with("sha256:") && d.size >= -1,
            "unsupported blob descriptor"
        );
        recovery::read(|| self.transport.pull_blob(&self.reference, d)).await
    }
    async fn upload_blob(&self, file: File, descriptor: &OciDescriptor) -> Result<()> {
        interrupt::check()?;
        self.transport
            .upload_blob(&self.reference, file, descriptor)
            .await
    }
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
    async fn publish_metadata(
        &self,
        kind: &str,
        config_type: &str,
        config: Vec<u8>,
        n: OciDescriptor,
    ) -> Result<String> {
        let c = artifact::config_descriptor(config_type, &config)?;
        ensure_metadata_size(&c)?;
        let (bytes, id) = artifact::encode_manifest(kind, c.clone(), n, &config)?;
        if !self
            .transport
            .blob_exists(&self.reference, &c.digest)
            .await?
        {
            self.transport
                .push_blob(&self.reference, config, &c.digest)
                .await?;
        }
        interrupt::check()?;
        self.transport
            .push_manifest_raw(&self.reference, bytes)
            .await?;
        Ok(format!(
            "{}://{}/{}@{}",
            self.protocol,
            self.reference.registry(),
            self.reference.repository(),
            id
        ))
    }
}
fn nix_base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
    (0..(bytes.len() * 8).div_ceil(5))
        .rev()
        .map(|n| {
            let bit = n * 5;
            let index = bit / 8;
            let shift = bit % 8;
            let mut value = bytes[index] as u16 >> shift;
            if index + 1 < bytes.len() {
                value |= (bytes[index + 1] as u16) << (8 - shift);
            }
            ALPHABET[(value & 31) as usize] as char
        })
        .collect()
}
fn decode_nix32(value: &str) -> Result<[u8; 32]> {
    const ALPHABET: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
    ensure!(value.len() == 52, "expected native SHA-256 Nix32 hash");
    let mut bytes = [0u8; 32];
    for (i, c) in value.bytes().rev().enumerate() {
        let v = ALPHABET
            .iter()
            .position(|x| *x == c)
            .context("invalid Nix32 character")? as u16;
        let bit = i * 5;
        let index = bit / 8;
        let shift = bit % 8;
        bytes[index] |= (v << shift) as u8;
        if index + 1 < 32 {
            bytes[index + 1] |= (v >> (8 - shift)) as u8;
        }
    }
    ensure!(nix_base32(&bytes) == value, "noncanonical Nix32 hash");
    Ok(bytes)
}
pub fn store_hash(value: &str) -> Result<&str> {
    ensure!(
        value.len() == 32
            && value
                .bytes()
                .all(|b| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&b)),
        "invalid Nix store hash"
    );
    Ok(value)
}
// Both pinned Nix SDKs require a 32-character hash and a 1..=211-byte
// native name. Validate complete basenames for checked directory imports.
fn native_store_path_hash(basename: &str) -> Result<&str> {
    let (hash, name) = basename
        .split_once('-')
        .context("invalid native store path basename")?;
    store_hash(hash)?;
    ensure!(
        !name.is_empty()
            && name.len() <= 211
            && !matches!(name.split('-').next(), Some("." | ".."))
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-._?=".contains(&b)),
        "invalid native store path name"
    );
    Ok(hash)
}
pub fn fields(text: &str) -> Result<BTreeMap<&str, &str>> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let (k, v) = line.split_once(": ").context("invalid narinfo line")?;
        if k != "Sig" {
            ensure!(fields.insert(k, v).is_none(), "duplicate narinfo field");
        }
    }
    Ok(fields)
}
fn hash_matches(value: &str, identity: &FileIdentity) -> bool {
    value == identity.sri()
        || value == identity.digest()
        || value == format!("sha256:{}", nix_base32(&identity.hash))
}
fn check_narinfo_path(f: &BTreeMap<&str, &str>, hash: &str) -> Result<()> {
    let path = f.get("StorePath").context("missing StorePath")?;
    ensure!(
        path.starts_with(&format!("/nix/store/{hash}-")) && !path[11..].contains('/'),
        "narinfo store path mismatch"
    );
    Ok(())
}
fn check_narinfo(f: &BTreeMap<&str, &str>, hash: &str) -> Result<Compression> {
    check_narinfo_path(f, hash)?;
    parse_nar_key(f.get("URL").context("missing NAR URL")?)?;
    let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
    ensure!(
        f.contains_key("NarHash") && f.contains_key("NarSize"),
        "incomplete narinfo"
    );
    ensure!(
        f.get("NarSize")
            .context("missing NarSize")?
            .parse::<u64>()?
            > 0,
        "invalid native NarSize"
    );
    Ok(compression)
}
fn validate_cache_fields(text: &str, proof: &NarProof) -> Result<()> {
    let f = fields(text)?;
    ensure!(
        Compression::parse(f.get("Compression").context("missing Compression")?)?
            == proof.compression,
        "cache compression does not match NAR layer"
    );
    ensure!(
        hash_matches(f.get("NarHash").context("missing NarHash")?, &proof.raw),
        "native NarHash does not match decoded NAR"
    );
    ensure!(
        f.get("NarSize")
            .context("missing NarSize")?
            .parse::<u64>()?
            == proof.raw.size,
        "native NarSize does not match decoded NAR"
    );
    if let Some(value) = f.get("FileHash") {
        ensure!(
            hash_matches(value, &proof.encoded),
            "native FileHash does not match encoded NAR"
        );
    }
    if let Some(value) = f.get("FileSize") {
        ensure!(
            value.parse::<u64>()? == proof.encoded.size,
            "native FileSize does not match encoded NAR"
        );
    }
    Ok(())
}
fn rewritten_metadata(text: &str, descriptor: &OciDescriptor) -> String {
    text.lines()
        .map(|line| {
            if line.starts_with("URL: ") {
                format!("URL: {}", nar_key(descriptor))
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}
fn package_metadata(text: &str, proof: &NarProof) -> Result<String> {
    let rewritten = rewritten_metadata(text, &proof.descriptor()?);
    if fields(text)?.get("Compression") == Some(&"zstd") {
        return Ok(rewritten);
    }
    Ok(rewritten
        .lines()
        .map(|line| {
            if line.starts_with("Compression: ") {
                "Compression: zstd".to_owned()
            } else if line.starts_with("FileHash: ") {
                format!("FileHash: sha256:{}", nix_base32(&proof.encoded.hash))
            } else if line.starts_with("FileSize: ") {
                format!("FileSize: {}", proof.encoded.size)
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n")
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
fn native_nar_descriptor(key: &str) -> Result<OciDescriptor> {
    let value = key.strip_prefix("nar/").context("invalid native NAR key")?;
    let (value, compression) = if let Some(v) = value.strip_suffix(".nar.zst") {
        (v, Compression::Zstd)
    } else if let Some(v) = value.strip_suffix(".nar.xz") {
        (v, Compression::Xz)
    } else if let Some(v) = value.strip_suffix(".nar") {
        (v, Compression::None)
    } else {
        bail!("unsupported native NAR suffix");
    };
    let bytes = decode_nix32(value)?;
    Ok(OciDescriptor {
        media_type: compression.media_type().into(),
        digest: format!(
            "sha256:{}",
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
        size: -1,
        ..Default::default()
    })
}
fn any_nar_descriptor(key: &str) -> Result<OciDescriptor> {
    if key
        .strip_prefix("nar/")
        .is_some_and(|s| s.get(..52).is_some() && s.as_bytes().get(52) == Some(&b'.'))
    {
        native_nar_descriptor(key)
    } else {
        parse_nar_key(key)
    }
}
fn nar_key(d: &OciDescriptor) -> String {
    format!(
        "nar/{}-{}.nar",
        d.digest.strip_prefix("sha256:").unwrap(),
        d.size
    )
}
fn parse_nar_key(key: &str) -> Result<OciDescriptor> {
    let (hex, size) = key
        .strip_prefix("nar/")
        .and_then(|s| s.strip_suffix(".nar"))
        .and_then(|s| s.split_once('-'))
        .context("invalid NAR blob key")?;
    ensure!(
        hex.len() == 64
            && hex
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "invalid NAR digest"
    );
    let size: i64 = size.parse()?;
    ensure!(size >= 0, "invalid NAR size");
    let d = OciDescriptor {
        media_type: NAR.into(),
        digest: format!("sha256:{hex}"),
        size,
        ..Default::default()
    };
    ensure!(nar_key(&d) == key, "noncanonical NAR key");
    Ok(d)
}
const MAX_PENDING_UPLOADS: usize = 1024;
static UPLOADED_NARS: OnceLock<Mutex<BTreeMap<(String, String), NarProof>>> = OnceLock::new();
fn uploaded_nars() -> &'static Mutex<BTreeMap<(String, String), NarProof>> {
    UPLOADED_NARS.get_or_init(Mutex::default)
}
fn upload_identity(r: &Registry, digest: &str) -> (String, String) {
    (
        format!(
            "{}://{}/{}",
            r.protocol,
            r.reference.registry(),
            r.reference.repository()
        ),
        digest.to_owned(),
    )
}
pub async fn cache_put(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    mut file: File,
    size_hint: usize,
) -> Result<()> {
    if size_hint != 0 {
        ensure!(
            file.metadata()?.len() == size_hint as u64,
            "native cache write size mismatch"
        );
    }
    if let Some(kind) = cache_objects::kind(key) {
        return cache_objects::put(repository, settings, key, kind, file).await;
    }
    let r = Registry::new(repository, settings)?;
    r.transport
        .auth(&r.reference, &r.auth, RegistryOperation::Push)
        .await?;
    if key.starts_with("nar/") {
        let expected = native_nar_descriptor(key)?;
        ensure!(
            Compression::from_media_type(&expected.media_type)? == Compression::Zstd,
            "package OCI writes require zstd; use native nix copy to transcode the input cache"
        );
        let proof = NarProof::inspect(
            &mut file,
            Compression::from_media_type(&expected.media_type)?,
        )?;
        ensure!(
            proof.encoded.digest() == expected.digest,
            "native NAR key does not match encoded bytes"
        );
        r.upload_blob(file, &proof.descriptor()?).await?;
        let mut pending = uploaded_nars()
            .lock()
            .map_err(|_| anyhow::anyhow!("upload state unavailable"))?;
        if pending.len() >= MAX_PENDING_UPLOADS {
            pending.pop_first();
        }
        pending.insert(upload_identity(&r, &proof.encoded.digest()), proof);
        return Ok(());
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported native cache write key")?;
    store_hash(hash)?;
    file.seek(SeekFrom::Start(0))?;
    let text = read_metadata(file)?;
    let f = fields(&text)?;
    let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
    ensure!(
        compression == Compression::Zstd,
        "package OCI writes require zstd; use native nix copy to transcode the input cache"
    );
    let mut n = any_nar_descriptor(f.get("URL").context("missing native NAR URL")?)?;
    n.media_type = compression.media_type().into();
    if let Some(size) = f.get("FileSize") {
        n.size = size.parse()?;
        ensure!(n.size >= 0, "invalid FileSize");
    }
    ensure!(
        r.transport.blob_exists(&r.reference, &n.digest).await?,
        "native NAR blob must be uploaded before narinfo"
    );
    let known = uploaded_nars()
        .lock()
        .map_err(|_| anyhow::anyhow!("upload state unavailable"))?
        .remove(&upload_identity(&r, &n.digest));
    let proof = if let Some(proof) = known {
        proof
    } else {
        NarProof::inspect(&mut r.blob_optional_size(&n).await?, compression)?
    };
    validate_cache_fields(&text, &proof)?;
    let descriptor = proof.descriptor()?;
    ensure!(
        descriptor.digest == n.digest && (n.size == -1 || descriptor.size == n.size),
        "metadata encoded descriptor mismatch"
    );
    let rewritten = rewritten_metadata(&text, &descriptor);
    ensure_metadata_length(rewritten.len() as u64)?;
    check_narinfo(&fields(&rewritten)?, hash)?;
    let tagged = Registry::new(&format!("{repository}:{hash}"), settings)?;
    tagged
        .transport
        .auth(&tagged.reference, &tagged.auth, RegistryOperation::Push)
        .await?;
    tagged
        .publish_metadata(CACHE, NARINFO, rewritten.into_bytes(), descriptor)
        .await?;
    Ok(())
}
pub async fn cache_has(repository: &str, settings: &TransportSettings, key: &str) -> Result<bool> {
    cache_has_read(repository, settings, key, None).await
}

async fn cache_has_read(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    pool: Option<&ReadPool>,
) -> Result<bool> {
    if key.starts_with("nar/") {
        let d = any_nar_descriptor(key)?;
        let r = Registry::new_read(repository, settings, pool)?;
        r.transport
            .store_auth_if_needed(&r.reference, &r.auth)
            .await;
        return recovery::read(|| r.transport.blob_exists(&r.reference, &d.digest)).await;
    }
    match cache_get_read(repository, settings, key, pool).await {
        Ok(_) => Ok(true),
        Err(error) if is_missing(&error) => Ok(false),
        Err(error) => Err(error),
    }
}
pub async fn cache_get(repository: &str, settings: &TransportSettings, key: &str) -> Result<File> {
    cache_get_read(repository, settings, key, None).await
}

async fn cache_get_read(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    pool: Option<&ReadPool>,
) -> Result<File> {
    if let Some(kind) = cache_objects::kind(key) {
        return cache_objects::get(repository, settings, key, kind, pool).await;
    }
    if key.starts_with("nar/") {
        let d = any_nar_descriptor(key)?;
        let r = Registry::new_read(repository, settings, pool)?;
        r.transport
            .store_auth_if_needed(&r.reference, &r.auth)
            .await;
        return r.blob_optional_size(&d).await;
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported cache key")?;
    let (r, m, data) = narinfo_manifest(repository, settings, hash, pool).await?;
    let mut config = r
        .config_blob(&m.config, data)
        .await
        .context(ExistingCacheArtifact)?;
    let text = read_metadata(config.try_clone()?)?;
    let f = fields(&text)?;
    let compression = check_narinfo(&f, hash)?;
    check_narinfo_layer(&f, compression, &m.layers[0])?;
    config.seek(SeekFrom::Start(0))?;
    Ok(config)
}

async fn narinfo_manifest(
    repository: &str,
    settings: &TransportSettings,
    hash: &str,
    pool: Option<&ReadPool>,
) -> Result<(Registry, OciImageManifest, Option<String>)> {
    store_hash(hash)?;
    let r = Registry::new_read(&format!("{repository}:{hash}"), settings, pool)?;
    let (m, _, data) = r.manifest_with_config(CACHE, &[NARINFO]).await?;
    ensure_metadata_size(&m.config)?;
    Ok((r, m, data))
}

fn check_narinfo_layer(
    f: &BTreeMap<&str, &str>,
    compression: Compression,
    descriptor: &OciDescriptor,
) -> Result<()> {
    ensure!(
        compression == Compression::from_media_type(&descriptor.media_type)?,
        "cache layer compression mismatch"
    );
    ensure!(
        f.get("URL") == Some(&nar_key(descriptor).as_str()),
        "NAR URL does not match OCI descriptor"
    );
    validate_cache_descriptor(f, descriptor)
}

// This is a Strata metadata budget, independent of encoded/decoded NAR sizes.
const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;
fn ensure_metadata_size(descriptor: &OciDescriptor) -> Result<()> {
    artifact::validate_descriptor(descriptor, false)?;
    ensure_metadata_length(descriptor.size as u64)
}
fn ensure_metadata_length(length: u64) -> Result<()> {
    ensure!(
        length <= MAX_METADATA_BYTES,
        "Strata metadata exceeds 16 MiB limit"
    );
    Ok(())
}
fn read_metadata(file: File) -> Result<String> {
    let mut bytes = Vec::new();
    file.take(MAX_METADATA_BYTES + 1).read_to_end(&mut bytes)?;
    ensure_metadata_length(bytes.len() as u64)?;
    Ok(String::from_utf8(bytes)?)
}
fn validate_cache_descriptor(f: &BTreeMap<&str, &str>, descriptor: &OciDescriptor) -> Result<()> {
    artifact::validate_descriptor(descriptor, false)?;
    if let Some(size) = f.get("FileSize") {
        ensure!(
            size.parse::<u64>()? == descriptor.size as u64,
            "cache FileSize descriptor mismatch"
        );
    }
    let mut hashbytes = [0; 32];
    for (i, slot) in hashbytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&descriptor.digest[7 + i * 2..9 + i * 2], 16)?;
    }
    if let Some(value) = f.get("FileHash") {
        ensure!(
            hash_matches(
                value,
                &FileIdentity {
                    hash: hashbytes,
                    size: descriptor.size as u64
                }
            ),
            "cache FileHash descriptor mismatch"
        );
    }
    Ok(())
}
pub async fn publish_cache(
    repository: &str,
    settings: &TransportSettings,
    directory: &Path,
) -> Result<Vec<String>> {
    let files = cache_files::CacheFiles::new(directory)?;
    let mut entries = BTreeMap::new();
    for e in files.entries()? {
        use std::os::unix::ffi::OsStrExt;
        let e = e?;
        let p = Path::new(std::ffi::OsStr::from_bytes(e.file_name().to_bytes()));
        if p.extension().and_then(|s| s.to_str()) != Some("narinfo") {
            continue;
        }
        let hash = p
            .file_stem()
            .and_then(|s| s.to_str())
            .context("invalid narinfo filename")?
            .to_owned();
        store_hash(&hash)?;
        let text = read_metadata(
            files.open(Path::new(p.file_name().context("invalid cache filename")?))?,
        )?;
        let f = fields(&text)?;
        let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
        let nar_path = Path::new(f.get("URL").context("missing NAR URL")?);
        ensure!(
            nar_path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "NAR URL must be a relative cache file"
        );
        let path = nar_path.to_owned();
        narinfo_syntax::validate(&text)?;
        let mut file = files.open(&path)?;
        let encoded = file_identity(&mut file)?;
        let raw = oci_transport::inspect_identity(
            &mut streaming::decoded_reader(&mut file, compression)?,
            nar::validate,
        )
        .context("invalid cache NAR")?;
        let proof = NarProof {
            encoded,
            raw,
            compression,
        };
        validate_cache_fields(&text, &proof)?;
        let basename = f
            .get("StorePath")
            .context("missing StorePath")?
            .strip_prefix("/nix/store/")
            .context("invalid native StorePath")?;
        ensure!(
            native_store_path_hash(basename)? == hash,
            "narinfo store path mismatch"
        );
        let references = f
            .get("References")
            .copied()
            .unwrap_or("")
            .split(' ')
            .filter(|r| !r.is_empty())
            .map(|r| {
                native_store_path_hash(r).context("invalid native cache reference")?;
                Ok(r.to_owned())
            })
            .collect::<Result<Vec<_>>>()?;
        let rewritten = rewritten_metadata(&text, &proof.descriptor()?);
        ensure_metadata_length(rewritten.len() as u64)?;
        check_narinfo(&fields(&rewritten)?, &hash)?;
        entries.insert(basename.to_owned(), (text, path, references, proof));
    }
    ensure!(!entries.is_empty(), "cache contains no narinfo files");
    let mut done = std::collections::BTreeSet::new();
    let mut order = vec![];
    while done.len() < entries.len() {
        let mut progressed = false;
        for (basename, (_, _, refs, _)) in &entries {
            if done.contains(basename) {
                continue;
            }
            ensure!(
                refs.iter().all(|r| entries.contains_key(r)),
                "cache closure is incomplete"
            );
            if !refs.iter().all(|r| r == basename || done.contains(r)) {
                continue;
            }
            order.push(basename.clone());
            done.insert(basename.clone());
            progressed = true;
        }
        ensure!(
            progressed,
            "cyclic cache references require explicit support"
        );
    }
    let mut published = vec![];
    for basename in order {
        let hash = native_store_path_hash(&basename)?;
        let (text, path, _, proof) = entries.remove(&basename).unwrap();
        let mut file = spool(&mut files.open(&path)?)?;
        ensure!(
            NarProof::inspect(&mut file, proof.compression)? == proof,
            "cache payload changed after closure preflight"
        );
        let (file, proof) = package_zstd(file, proof)?;
        let text = package_metadata(&text, &proof)?;
        ensure_metadata_length(text.len() as u64)?;
        check_narinfo(&fields(&text)?, hash)?;
        validate_cache_fields(&text, &proof)?;
        let r = Registry::new(&format!("{repository}:{hash}"), settings)?;
        r.transport
            .auth(&r.reference, &r.auth, RegistryOperation::Push)
            .await?;
        let descriptor = proof.descriptor()?;
        r.upload_blob(file, &descriptor).await?;
        published.push(
            r.publish_metadata(CACHE, NARINFO, text.into_bytes(), descriptor)
                .await?,
        );
    }
    Ok(published)
}

type Sink = extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
unsafe fn input<'a>(p: *const c_char) -> Result<&'a str> {
    ensure!(!p.is_null(), "null input");
    Ok(unsafe { CStr::from_ptr(p) }.to_str()?)
}
unsafe fn set_string(p: *mut *mut c_char, s: String) {
    if !p.is_null() {
        unsafe {
            *p = CString::new(s.replace('\0', " ")).unwrap().into_raw();
        }
    }
}
fn transfer(mut file: File, sink: Sink, ctx: *mut c_void) -> Result<()> {
    let mut b = [0; 65536];
    loop {
        let n = file.read(&mut b)?;
        if n == 0 {
            break;
        }
        ensure!(sink(ctx, b.as_ptr(), n) == 0, "Nix sink rejected bytes");
    }
    Ok(())
}
#[derive(Debug)]
struct ExistingCacheArtifact;
impl std::fmt::Display for ExistingCacheArtifact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("existing cache artifact blob could not be read")
    }
}
impl std::error::Error for ExistingCacheArtifact {}
fn is_missing(error: &anyhow::Error) -> bool {
    if error.downcast_ref::<ExistingCacheArtifact>().is_some() {
        return false;
    }
    use oci_client::errors::{OciDistributionError, OciErrorCode};
    match error.downcast_ref::<OciDistributionError>() {
        Some(
            OciDistributionError::ImageManifestNotFoundError(_)
            | OciDistributionError::ServerError { code: 404, .. },
        ) => true,
        Some(OciDistributionError::RegistryError {
            code: 404,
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
fn ffi(error: *mut *mut c_char, f: impl FnOnce() -> Result<()>) -> c_int {
    if !error.is_null() {
        unsafe {
            *error = std::ptr::null_mut();
        }
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            let missing = is_missing(&e);
            unsafe {
                set_string(error, format!("{e:#}"));
            }
            if missing { 1 } else { -1 }
        }
        Err(_) => {
            unsafe {
                set_string(error, "Rust transport panic".into());
            }
            -1
        }
    }
}
/// Native settings borrowed for one synchronous FFI call.
#[repr(C)]
pub struct StrataTransportSettings {
    pub netrc_file: *const c_char,
    pub ca_file: *const c_char,
    pub connect_timeout: u64,
    pub stalled_download_timeout: u64,
}
unsafe fn transport_settings(value: *const StrataTransportSettings) -> Result<TransportSettings> {
    let value = unsafe { value.as_ref() }.context("null transport settings")?;
    Ok(TransportSettings {
        netrc_file: unsafe { input(value.netrc_file)? }.into(),
        ca_file: unsafe { input(value.ca_file)? }.into(),
        connect_timeout: value.connect_timeout,
        stalled_download_timeout: value.stalled_download_timeout,
    })
}
/// Returns the owned, verified NAR file without copying its bytes.
/// # Safety
/// Pointers must be valid C strings/output pointers for the duration of this call.
/// On success the caller owns the returned descriptor and must close it exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_source_get_fd(
    reference: *const c_char,
    settings: *const StrataTransportSettings,
    fd: *mut c_int,
    resolved: *mut *mut c_char,
    error: *mut *mut c_char,
) -> c_int {
    unsafe {
        strata_session_source_get_fd(
            &CacheReadSession::default(),
            reference,
            settings,
            fd,
            resolved,
            error,
        )
    }
}

/// # Safety
/// Session and all borrowed inputs and outputs must live through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_session_source_get_fd(
    session: *const CacheReadSession,
    reference: *const c_char,
    settings: *const StrataTransportSettings,
    fd: *mut c_int,
    resolved: *mut *mut c_char,
    error: *mut *mut c_char,
) -> c_int {
    if !fd.is_null() {
        unsafe {
            *fd = -1;
        }
    }
    if !resolved.is_null() {
        unsafe {
            *resolved = std::ptr::null_mut();
        }
    }
    ffi(error, || {
        ensure!(
            !fd.is_null() && !resolved.is_null(),
            "missing source output"
        );
        let session = unsafe { session.as_ref() }.context("null source session")?;
        let (file, id) = session.run_sync(
            session
                .recovery
                .run(source_get(unsafe { input(reference)? }, &unsafe {
                    transport_settings(settings)?
                })),
        )?;
        // source_get returns the private tempfile at offset zero, only after
        // every existing transport, decoded identity and size check succeeds.
        unsafe {
            set_string(resolved, id);
            *fd = file.into_raw_fd();
        }
        Ok(())
    })
}
/// Owns the OCI read client and its I/O runtime for one native store.
#[derive(Default)]
pub struct CacheReadSession {
    metadata: Mutex<Option<metadata::Runner>>,
    interrupt: tokio::sync::watch::Sender<()>,
    interrupted: Option<extern "C" fn() -> c_int>,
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

#[unsafe(no_mangle)]
pub extern "C" fn strata_cache_read_session_new() -> *mut CacheReadSession {
    Box::into_raw(Box::new(CacheReadSession::default()))
}

/// # Safety
/// The suffix must be a valid C string for this call. The interrupt
/// function must remain callable throughout the session.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_native_session_new(
    interrupted: Option<extern "C" fn() -> c_int>,
    policy: transport::NarRecoverySettings,
    suppress: u8,
    download_kib: u32,
    agent_suffix: *const c_char,
) -> *mut CacheReadSession {
    let mut recovery = recovery::Recovery::new(policy, suppress != 0);
    recovery.options = oci_transport::RequestOptions {
        download_kib,
        agent_suffix: unsafe { CStr::from_ptr(agent_suffix) }.to_bytes().to_vec(),
    };
    Box::into_raw(Box::new(CacheReadSession {
        interrupted,
        recovery: Arc::new(recovery),
        ..Default::default()
    }))
}

/// # Safety
/// Session must remain live until return. Free a non-null result with strata_free.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_session_disabled(session: *const CacheReadSession) -> *mut c_char {
    let mut reason = std::ptr::null_mut();
    if let Some(session) = unsafe { session.as_ref() }
        && let Some(cause) = session.recovery.cause()
    {
        unsafe { set_string(&mut reason, cause) };
    }
    reason
}

/// # Safety
/// Session must be null or owned by the caller. All calls into the session must
/// have returned. Accepted metadata requests own their inputs and drain on close.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_read_session_free(session: *mut CacheReadSession) {
    if !session.is_null() {
        drop(unsafe { Box::from_raw(session) });
    }
}

/// # Safety
/// Session and other input/output pointers remain valid for the synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_read_session_get(
    session: *const CacheReadSession,
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    sink: Option<Sink>,
    ctx: *mut c_void,
    error: *mut *mut c_char,
) -> c_int {
    ffi(error, || {
        let session = unsafe { session.as_ref() }.context("null read session")?;
        let file = session.run_sync(session.recovery.run(cache_get_read(
            unsafe { input(repository)? },
            &unsafe { transport_settings(settings)? },
            unsafe { input(key)? },
            Some(&session.pool),
        )))?;
        transfer(file, sink.context("null sink")?, ctx)
    })
}

// The native writer's own cached URL encodes the digest in Nix32 but leaves
// the encoded size in FileSize. Registry URLs already bind both values.
fn stream_descriptor(key: &str, file_size: u64) -> Result<OciDescriptor> {
    let mut d = any_nar_descriptor(key)?;
    if d.size == -1 && file_size != 0 {
        d.size = file_size.try_into()?;
    }
    ensure!(
        file_size == 0 || file_size == d.size as u64,
        "NAR URL and FileSize disagree"
    );
    Ok(d)
}

// Nix sinks can suspend and unwind their caller. Return from Rust before
// invoking one, and own all producer inputs until completion or cancellation.
pub struct NarStream {
    runtime: Arc<tokio::runtime::Runtime>,
    reader: tokio::io::DuplexStream,
    producer: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl NarStream {
    fn spawn(
        session: &CacheReadSession,
        reader: tokio::io::DuplexStream,
        pull: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Result<Self> {
        session.ensure_read_driver()?;
        let runtime = session.runtime()?;
        let producer = runtime.spawn(pull);
        Ok(Self {
            runtime,
            reader,
            producer: Some(producer),
        })
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        use tokio::io::AsyncReadExt;
        // Nix calls this synchronously, including during metadata delivery
        // outside block_on. Runtime::block_on can drive the shared scheduler
        // itself when that callback is occupying the driver thread.
        ensure!(
            tokio::runtime::Handle::try_current().is_err(),
            "synchronous NAR read inside Tokio"
        );
        let count = self.runtime.block_on(self.reader.read(buf))?;
        if count == 0 {
            // Pipe EOF alone says nothing about the final digest or size.
            let producer = self
                .producer
                .take()
                .context("NAR stream already finished")?;
            self.runtime
                .block_on(producer)
                .context("NAR producer failed")??;
        }
        Ok(count)
    }
}

impl Drop for NarStream {
    fn drop(&mut self) {
        if let Some(producer) = self.producer.take() {
            // Abandonment must also stop a pull stalled before its next write.
            producer.abort();
            if tokio::runtime::Handle::try_current().is_err() {
                let _ = self.runtime.block_on(producer);
            }
        }
    }
}

/// # Safety
/// All pointers are borrowed for this call. On success the caller owns *out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_nar_open(
    session: *const CacheReadSession,
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    recovery: *const transport::NarRecoverySettings,
    key: *const c_char,
    file_size: u64,
    out: *mut *mut NarStream,
    error: *mut *mut c_char,
) -> c_int {
    ffi(error, || {
        let out = unsafe { out.as_mut() }.context("null stream output")?;
        *out = std::ptr::null_mut();
        let session = unsafe { session.as_ref() }.context("null read session")?;
        let recovery = *unsafe { recovery.as_ref() }.context("null NAR recovery settings")?;
        let mut interrupt = session.interrupt.subscribe();
        let d = stream_descriptor(unsafe { input(key)? }, file_size)?;
        let r = session.recovery.options.sync_scope(|| {
            Registry::new_read(
                unsafe { input(repository)? },
                &unsafe { transport_settings(settings)? },
                Some(&session.pool),
            )
        })?;
        // Leave four native reader chunks of room for download/restore overlap.
        let (reader, writer) = tokio::io::duplex(256 * 1024);
        let failures = session.recovery.clone();
        let stream = NarStream::spawn(session, reader, async move {
            tokio::select! {
                biased;
                Ok(()) = interrupt.changed() => bail!("NAR transfer interrupted"),
                result = failures.run(async {
                    r.transport.store_auth_if_needed(&r.reference, &r.auth).await;
                    r.transport.stage_blob(
                        &r.reference, &d, writer, recovery.policy(),
                        |retry| tokio::time::sleep(recovery.delay(retry)),
                    ).await
                }) => result,
            }
        })?;
        *out = Box::into_raw(Box::new(stream));
        Ok(())
    })
}

/// # Safety
/// The caller exclusively owns the stream and a writable buffer of capacity bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_nar_read(
    stream: *mut NarStream,
    data: *mut u8,
    capacity: usize,
    count: *mut usize,
    error: *mut *mut c_char,
) -> c_int {
    ffi(error, || {
        let stream = unsafe { stream.as_mut() }.context("null NAR stream")?;
        let count = unsafe { count.as_mut() }.context("null read count")?;
        ensure!(!data.is_null() && capacity != 0, "empty NAR buffer");
        *count = stream.read(unsafe { std::slice::from_raw_parts_mut(data, capacity) })?;
        Ok(())
    })
}

/// # Safety
/// Stream must be null or owned, with no outstanding reads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_nar_free(stream: *mut NarStream) {
    if !stream.is_null() {
        drop(unsafe { Box::from_raw(stream) });
    }
}

/// # Safety
/// Session and other input/output pointers remain valid for the synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_read_session_has(
    session: *const CacheReadSession,
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    error: *mut *mut c_char,
) -> c_int {
    let mut exists = false;
    let result = ffi(error, || {
        let session = unsafe { session.as_ref() }.context("null read session")?;
        exists = session.run_sync(session.recovery.run(cache_has_read(
            unsafe { input(repository)? },
            &unsafe { transport_settings(settings)? },
            unsafe { input(key)? },
            Some(&session.pool),
        )))?;
        Ok(())
    });
    if result == 0 && !exists { 1 } else { result }
}

/// # Safety
/// Pointers must be valid C strings/output pointers for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_get(
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    sink: Option<Sink>,
    ctx: *mut c_void,
    error: *mut *mut c_char,
) -> c_int {
    ffi(error, || {
        let file = runtime()?.block_on(cache_get(
            unsafe { input(repository)? },
            &unsafe { transport_settings(settings)? },
            unsafe { input(key)? },
        ))?;
        transfer(file, sink.context("null sink")?, ctx)
    })
}
type ReadSource = extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> c_int;
fn read_source(
    source: Option<ReadSource>,
    ctx: *mut c_void,
    size_hint: usize,
    metadata: bool,
) -> Result<File> {
    let source = source.context("null source")?;
    let limit = match (metadata, size_hint) {
        (true, 0) => Some(MAX_METADATA_BYTES),
        (true, size) => {
            ensure!(
                size as u64 <= MAX_METADATA_BYTES,
                "Strata metadata exceeds 16 MiB limit"
            );
            Some(size as u64)
        }
        (false, 0) => None,
        (false, size) => Some(size as u64),
    };
    let mut file = tempfile::tempfile()?;
    let mut total = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let mut n = 0;
        let capacity = limit.map_or(buffer.len(), |limit| {
            ((limit - total).saturating_add(1)).min(buffer.len() as u64) as usize
        });
        ensure!(
            source(ctx, buffer.as_mut_ptr(), capacity, &mut n) == 0,
            "Nix source rejected read"
        );
        ensure!(n <= capacity, "Nix source returned invalid length");
        if n == 0 {
            break;
        }
        ensure!(
            limit.is_none_or(|limit| n as u64 <= limit - total),
            "native publication exceeds expected size or metadata limit"
        );
        file.write_all(&buffer[..n])?;
        total += n as u64;
    }
    if size_hint != 0 {
        ensure!(
            total == size_hint as u64,
            "native publication size mismatch"
        );
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}
/// # Safety
/// Inputs and callback pointers must remain valid for the synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_put(
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    source: Option<ReadSource>,
    ctx: *mut c_void,
    size_hint: usize,
    error: *mut *mut c_char,
) -> c_int {
    unsafe {
        strata_session_cache_put(
            &CacheReadSession::default(),
            repository,
            settings,
            key,
            source,
            ctx,
            size_hint,
            error,
        )
    }
}

/// # Safety
/// Session and all borrowed inputs and outputs must live through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_session_cache_put(
    session: *const CacheReadSession,
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    source: Option<ReadSource>,
    ctx: *mut c_void,
    size_hint: usize,
    error: *mut *mut c_char,
) -> c_int {
    ffi(error, || {
        let key = unsafe { input(key)? };
        let metadata = if let Some(kind) = cache_objects::kind(key) {
            kind.is_metadata()
        } else if key.starts_with("nar/") {
            native_nar_descriptor(key)?;
            false
        } else {
            let hash = key
                .strip_suffix(".narinfo")
                .context("unsupported native cache write key")?;
            store_hash(hash)?;
            true
        };
        let bytes = read_source(source, ctx, size_hint, metadata)?;
        let session = unsafe { session.as_ref() }.context("null upload session")?;
        session.run_sync(session.recovery.options.scope(cache_put(
            unsafe { input(repository)? },
            &unsafe { transport_settings(settings)? },
            key,
            bytes,
            size_hint,
        )))
    })
}
/// # Safety
/// Input/output pointers must remain valid for the synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_has(
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    error: *mut *mut c_char,
) -> c_int {
    let mut exists = false;
    let result = ffi(error, || {
        exists = runtime()?.block_on(cache_has(
            unsafe { input(repository)? },
            &unsafe { transport_settings(settings)? },
            unsafe { input(key)? },
        ))?;
        Ok(())
    });
    if result == 0 && !exists { 1 } else { result }
}
/// # Safety
/// The pointer must be null or a string returned by Strata, freed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_free(p: *mut c_char) {
    if !p.is_null() {
        drop(unsafe { CString::from_raw(p) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oci_transport::reader_identity;
    use sha2::{Digest, Sha256};
    #[test]
    fn explicit_registry_references_preserve_authority() {
        let digest = format!("sha256:{}", "a".repeat(64));
        for authority in [
            "registry",
            "Registry",
            "registry-1",
            "registry:5000",
            "registry:443",
            "registry.example",
            "localhost",
        ] {
            for (suffix, tag, hash) in [
                ("".to_owned(), Some("latest"), None),
                (":release".to_owned(), Some("release"), None),
                (format!("@{digest}"), None, Some(digest.as_str())),
                (
                    format!(":release@{digest}"),
                    Some("release"),
                    Some(digest.as_str()),
                ),
            ] {
                let value = format!("{authority}/team/cache{suffix}");
                let (selected, reference) = parse_explicit_reference(&value, false).unwrap();
                assert_eq!(selected, authority);
                assert_eq!(reference.registry(), authority);
                assert_eq!(reference.repository(), "team/cache");
                assert_eq!(reference.tag(), tag);
                assert_eq!(reference.digest(), hash);
            }
        }
        for authority in [
            "",
            "registry name",
            "-registry",
            "registry-",
            "registry:port",
        ] {
            assert!(
                parse_explicit_reference(&format!("{authority}/team/cache"), false).is_err(),
                "{authority}"
            );
        }
        assert!(parse_explicit_reference("registry/Team/cache", false).is_err());
    }

    #[test]
    fn simple_cache_references_preserve_identity() {
        let hash = "yny85c6c9zy1kgyqgzyz1s08dxd9xv7i";
        for authority in ["127.0.0.1:15001", "localhost", "reg:443", "cache-1.example"] {
            for repo in ["cache", "team/a.b_c-d", "other/a.b_c-d", &"a".repeat(255)] {
                for path in [repo.to_owned(), format!("{repo}:{hash}")] {
                    let direct = simple_cache_reference(authority, &path).unwrap();
                    let value = format!("{authority}/{path}");
                    let expected = parse_explicit_reference(&value, false).unwrap();
                    assert_eq!((authority, direct), expected);
                    assert_eq!(parse_explicit_reference(&value, true).unwrap(), expected);
                }
            }
        }
    }

    #[test]
    fn native_read_reference_matches_original_parser() {
        fn check(value: &str) {
            match (
                parse_explicit_reference(value, false),
                parse_explicit_reference(value, true),
            ) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "{value:?}"),
                (Err(a), Err(b)) => {
                    use oci_spec::distribution::ParseError;
                    assert_eq!(
                        a.downcast_ref::<ParseError>(),
                        b.downcast_ref::<ParseError>()
                    );
                    assert_eq!(format!("{a:#}"), format!("{b:#}"), "{value:?}");
                }
                results => panic!("{value:?}: {results:?}"),
            }
        }
        for host in [
            "registry",
            "Registry",
            "localhost",
            "docker.io",
            "index.docker.io",
            "example.org",
            "reg:5000",
            "bad:port",
            "bad..host",
            "user@reg",
            "[::1]:443",
        ] {
            for path in [
                "cache",
                "a/b",
                "a__b",
                "a--b",
                "a//b",
                "a/../b",
                "a/B",
                "a%2fb",
                "a:tag",
                "a:héllo",
                "a@sha256:abc",
                &"a".repeat(256),
                &format!("a:tag@sha256:{}", "f".repeat(64)),
            ] {
                check(&format!("{host}/{path}"));
            }
        }
        // Change one byte at every position, including every delimiter and the hash.
        let seed = b"cache-1.example:5000/team/a_b.c-d:yny85c6c9zy1kgyqgzyz1s08dxd9xv7i";
        for i in 0..seed.len() {
            for b in 0..=127 {
                let mut bytes = *seed;
                bytes[i] = b;
                check(std::str::from_utf8(&bytes).unwrap());
            }
        }
    }

    #[test]
    fn source_fd_reports_failure_without_transferring_a_file() {
        let settings = StrataTransportSettings {
            netrc_file: c"/dev/null".as_ptr(),
            ca_file: c"".as_ptr(),
            connect_timeout: 2,
            stalled_download_timeout: 2,
        };
        let mut fd = -2;
        let mut resolved = std::ptr::null_mut();
        let mut error = std::ptr::null_mut();
        let result = unsafe {
            strata_source_get_fd(
                c"not-an-oci-reference".as_ptr(),
                &settings,
                &mut fd,
                &mut resolved,
                &mut error,
            )
        };
        assert_eq!(result, -1);
        assert_eq!(fd, -1);
        assert!(resolved.is_null());
        assert!(!error.is_null());
        unsafe { strata_free(error) };
    }

    #[test]
    fn native_read_session_retains_one_runtime_across_callers() {
        let session = CacheReadSession::default();
        let first = session.runtime().unwrap();
        std::thread::scope(|scope| {
            for i in 0..4 {
                let first = &first;
                let session = &session;
                scope.spawn(move || {
                    let runtime = session.runtime().unwrap();
                    assert!(Arc::ptr_eq(first, &runtime));
                    assert_eq!(runtime.block_on(async { i }), i);
                });
            }
        });
    }

    #[test]
    fn nar_stream_binds_encoded_size_to_the_cached_key() {
        let id = Sha256::digest(b"blob");
        let key = format!("nar/{id:x}-4.nar");
        for size in [0, 4] {
            assert_eq!(stream_descriptor(&key, size).unwrap().size, 4);
        }
        assert!(stream_descriptor(&key, 5).is_err());
        assert!(stream_descriptor(&format!("nar/{id:x}--1.nar"), 0).is_err());
        for suffix in [".nar.zst", ".nar.xz", ".nar"] {
            let key = format!("nar/{}{suffix}", nix_base32(&id));
            let descriptor = stream_descriptor(&key, 4).unwrap();
            assert_eq!(descriptor.digest, digest(b"blob"));
            assert_eq!(descriptor.size, 4);
            assert_eq!(stream_descriptor(&key, 0).unwrap().size, -1);
            assert!(stream_descriptor(&key, u64::MAX).is_err());
        }
    }

    #[test]
    fn nar_stream_requires_producer_success_before_eof() {
        use tokio::io::AsyncWriteExt;
        for fail in [false, true] {
            let session = CacheReadSession::default();
            let (reader, mut writer) = tokio::io::duplex(4);
            let mut stream = NarStream::spawn(&session, reader, async move {
                writer.write_all(b"blob").await?;
                ensure!(!fail, "late verification error");
                Ok(())
            })
            .unwrap();
            let mut buf = [0; 4];
            assert_eq!(stream.read(&mut buf).unwrap(), 4);
            assert_eq!(&buf, b"blob");
            let end = stream.read(&mut buf);
            if fail {
                assert_eq!(end.unwrap_err().to_string(), "late verification error");
            } else {
                assert_eq!(end.unwrap(), 0);
            }
            assert!(stream.producer.is_none());
        }
    }

    #[test]
    fn native_nar_stream_recovers_but_requires_the_final_digest() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        for (suffix, expected_status) in [("ob", 0), ("xx", -1)] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let repository = CString::new(format!(
                "oci+http://{}/cache",
                listener.local_addr().unwrap()
            ))
            .unwrap();
            let blob_hash = digest(b"blob");
            let key = CString::new(format!(
                "nar/{}-4.nar",
                blob_hash.strip_prefix("sha256:").unwrap()
            ))
            .unwrap();
            let server = std::thread::spawn(move || {
                for resume in [false, true] {
                    let (mut socket, _) = listener.accept().unwrap();
                    let headers = BufReader::new(&socket)
                        .lines()
                        .map(|line| line.unwrap().to_ascii_lowercase())
                        .take_while(|line| !line.is_empty())
                        .collect::<Vec<_>>();
                    assert_eq!(headers.iter().any(|line| line == "range: bytes=2-"), resume);
                    if resume {
                        write!(socket, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-3/4\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{suffix}").unwrap();
                    } else {
                        socket.write_all(b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbl").unwrap();
                    }
                }
            });
            let session = CacheReadSession::default();
            let settings = StrataTransportSettings {
                netrc_file: c"/dev/null".as_ptr(),
                ca_file: c"".as_ptr(),
                connect_timeout: 2,
                stalled_download_timeout: 2,
            };
            let recovery = transport::NarRecoverySettings {
                attempts: 2,
                delay_ms: 0,
                rate_limited_delay_ms: 0,
                max_delay_ms: 0,
                jitter: 0,
                determinate: 0,
            };
            let mut stream = std::ptr::null_mut();
            let mut error = std::ptr::null_mut();
            let status = unsafe {
                strata_nar_open(
                    &session,
                    repository.as_ptr(),
                    &settings,
                    &recovery,
                    key.as_ptr(),
                    4,
                    &mut stream,
                    &mut error,
                )
            };
            assert_eq!(status, 0);
            let mut bytes = Vec::new();
            let mut buffer = [0; 4];
            let end = loop {
                let mut count = 0;
                let status = unsafe {
                    strata_nar_read(
                        stream,
                        buffer.as_mut_ptr(),
                        buffer.len(),
                        &mut count,
                        &mut error,
                    )
                };
                if status != 0 || count == 0 {
                    break status;
                }
                bytes.extend_from_slice(&buffer[..count]);
            };
            unsafe { strata_nar_free(stream) };
            if !error.is_null() {
                let message = unsafe { std::ffi::CStr::from_ptr(error) }.to_string_lossy();
                assert!(message.contains("Digest error"), "{message}");
                unsafe { strata_free(error) };
            }
            assert_eq!(end, expected_status);
            assert_eq!(bytes, format!("bl{suffix}").as_bytes());
            server.join().unwrap();
        }
    }

    #[test]
    fn nar_stream_full_pipe_does_not_block_the_shared_driver() {
        use std::{sync::mpsc, thread, time::Duration};
        use tokio::io::AsyncWriteExt;

        let session = CacheReadSession::default();
        let (ready, rx) = mpsc::channel();
        let open = |data: &'static [u8]| {
            let (reader, mut writer) = tokio::io::duplex(1);
            let ready = ready.clone();
            NarStream::spawn(&session, reader, async move {
                writer.write_all(&data[..1]).await?;
                ready.send(thread::current().id())?;
                writer.write_all(&data[1..]).await?;
                Ok(())
            })
            .unwrap()
        };

        // Neither consumer has entered block_on. The second task must make
        // progress on the very same thread while the first pipe is full.
        let slow = open(b"ab");
        let driver = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let mut fast = open(b"x");
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), driver);
        let mut buf = [0];
        assert_eq!(fast.read(&mut buf).unwrap(), 1);
        assert_eq!(&buf, b"x");
        assert_eq!(fast.read(&mut buf).unwrap(), 0);

        let task = slow.producer.as_ref().unwrap().abort_handle();
        assert!(!task.is_finished());
        drop(slow);
        assert!(task.is_finished());
    }

    #[test]
    fn direct_nar_reads_answer_the_blob_challenge_without_discovery() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let repository = format!("oci+http://{}/cache", listener.local_addr().unwrap());
        let id = digest(b"blob");
        let key = format!("nar/{}-4.nar", id.strip_prefix("sha256:").unwrap());
        let server = std::thread::spawn(move || {
            for method in ["HEAD", "GET"] {
                for authorized in [false, true] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut lines = BufReader::new(&stream).lines().map(|line| line.unwrap());
                    assert_eq!(
                        lines.next().unwrap(),
                        format!("{method} /v2/cache/blobs/{id} HTTP/1.1")
                    );
                    let auth = lines
                        .take_while(|s| !s.is_empty())
                        .find(|s| s.to_ascii_lowercase().starts_with("authorization:"));
                    assert_eq!(
                        auth.as_deref().map(|s| s.split_once(':').unwrap().1.trim()),
                        authorized.then_some("Basic dXNlcjpwYXNz")
                    );
                    let reply = if authorized {
                        "200 OK\r\nContent-Length: 4"
                    } else {
                        "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"registry\"\r\nContent-Length: 0"
                    };
                    write!(stream, "HTTP/1.1 {reply}\r\nConnection: close\r\n\r\n").unwrap();
                    if authorized && method == "GET" {
                        stream.write_all(b"blob").unwrap();
                    }
                }
            }
        });

        let mut netrc = tempfile::NamedTempFile::new().unwrap();
        writeln!(netrc, "machine 127.0.0.1 login user password pass").unwrap();
        let settings = TransportSettings {
            netrc_file: netrc.path().to_string_lossy().into_owned(),
            ..Default::default()
        };
        let rt = runtime().unwrap();
        assert!(
            rt.block_on(cache_has(&repository, &settings, &key))
                .unwrap()
        );
        let mut blob = rt
            .block_on(cache_get(&repository, &settings, &key))
            .unwrap();
        let mut bytes = Vec::new();
        blob.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"blob");
        server.join().unwrap();
    }

    #[test]
    fn registry_missing_envelopes_are_cache_misses() {
        use oci_client::errors::OciDistributionError;
        for code in [
            "MANIFEST_UNKNOWN",
            "NAME_UNKNOWN",
            "BLOB_UNKNOWN",
            "NOT_FOUND",
        ] {
            let envelope =
                serde_json::from_value(serde_json::json!({"errors":[{"code":code}]})).unwrap();
            let error = OciDistributionError::RegistryError {
                code: 404,
                envelope,
                url: "https://registry.example/v2/test".into(),
            };
            assert_eq!(ffi(std::ptr::null_mut(), || Err(error.into())), 1);
        }
        for codes in [
            vec!["UNAUTHORIZED"],
            vec!["DENIED"],
            vec!["MANIFEST_UNKNOWN", "DENIED"],
            vec![],
        ] {
            let envelope=serde_json::from_value(serde_json::json!({"errors":codes.into_iter().map(|code|serde_json::json!({"code":code})).collect::<Vec<_>>()})).unwrap();
            let error = OciDistributionError::RegistryError {
                code: 404,
                envelope,
                url: "https://registry.example/v2/test".into(),
            };
            assert_eq!(ffi(std::ptr::null_mut(), || Err(error.into())), -1);
        }
    }
    #[test]
    fn non_404_missing_envelopes_remain_errors() {
        use oci_client::errors::OciDistributionError;
        for status in [400, 401, 403, 409, 429, 500, 503] {
            let envelope = serde_json::from_value(serde_json::json!({
                "errors": [{"code": "MANIFEST_UNKNOWN"}]
            }))
            .unwrap();
            let error = OciDistributionError::RegistryError {
                code: status,
                envelope,
                url: "https://registry.example/v2/test".into(),
            };
            assert_eq!(ffi(std::ptr::null_mut(), || Err(error.into())), -1);
        }
    }
    #[test]
    #[ignore = "requires disposable registry in STRATA_TEST_REGISTRY and STRATA_TEST_NETRC credentials"]
    fn registry_cache_miss() {
        let repository = CString::new(std::env::var("STRATA_TEST_REGISTRY").unwrap()).unwrap();
        let netrc_file = CString::new(std::env::var("STRATA_TEST_NETRC").unwrap()).unwrap();
        let ca_file = CString::new("").unwrap();
        let settings = StrataTransportSettings {
            netrc_file: netrc_file.as_ptr(),
            ca_file: ca_file.as_ptr(),
            connect_timeout: 15,
            stalled_download_timeout: 300,
        };
        let key = CString::new("00000000000000000000000000000000.narinfo").unwrap();
        let mut error = std::ptr::null_mut();
        let result = unsafe {
            strata_cache_get(
                repository.as_ptr(),
                &settings,
                key.as_ptr(),
                None,
                std::ptr::null_mut(),
                &mut error,
            )
        };
        let message = if error.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .into_owned()
        };
        unsafe {
            strata_free(error);
        }
        assert_eq!(result, 1, "{message}");
    }
    extern "C" fn cursor_source(
        ctx: *mut c_void,
        buffer: *mut u8,
        capacity: usize,
        count: *mut usize,
    ) -> c_int {
        let cursor = unsafe { &mut *ctx.cast::<std::io::Cursor<Vec<u8>>>() };
        let bytes = unsafe { std::slice::from_raw_parts_mut(buffer, capacity) };
        match cursor.read(bytes) {
            Ok(n) => {
                unsafe {
                    *count = n;
                }
                0
            }
            Err(_) => -1,
        }
    }
    #[test]
    fn native_callback_reader() {
        let bytes = vec![42u8; 100_000];
        let mut cursor = std::io::Cursor::new(bytes.clone());
        let result = read_source(
            Some(cursor_source),
            (&mut cursor as *mut std::io::Cursor<Vec<u8>>).cast(),
            bytes.len(),
            false,
        )
        .unwrap();
        let mut result = result;
        assert_eq!(
            file_identity(&mut result).unwrap(),
            reader_identity(&mut std::io::Cursor::new(bytes)).unwrap()
        );
    }
    #[test]
    fn native_callback_metadata_honors_small_declared_size() {
        let mut cursor = std::io::Cursor::new(b"ordinary metadata".to_vec());
        assert!(
            read_source(
                Some(cursor_source),
                (&mut cursor as *mut std::io::Cursor<Vec<u8>>).cast(),
                3,
                true
            )
            .is_err()
        );
        assert_eq!(cursor.position(), 4);
        let mut cursor = std::io::Cursor::new(b"ordinary metadata".to_vec());
        assert!(
            read_source(
                Some(cursor_source),
                (&mut cursor as *mut std::io::Cursor<Vec<u8>>).cast(),
                MAX_METADATA_BYTES as usize + 1,
                true
            )
            .is_err()
        );
        assert_eq!(cursor.position(), 0);
    }
    #[test]
    fn streaming_codec_roundtrips_and_compressed_identities() {
        for compression in [Compression::None, Compression::Zstd, Compression::Xz] {
            let mut raw = tempfile::tempfile().unwrap();
            let chunk = [42u8; 65536];
            for _ in 0..64 {
                raw.write_all(&chunk).unwrap();
            }
            let expected = file_identity(&mut raw).unwrap();
            let mut encoded = encode(raw, compression).unwrap();
            let proof = NarProof::inspect(&mut encoded, compression).unwrap();
            assert_eq!(proof.raw, expected);
            if compression != Compression::None {
                assert!(proof.encoded.size < proof.raw.size);
            }
            let key = format!(
                "nar/{}.nar{}",
                nix_base32(&proof.encoded.hash),
                match compression {
                    Compression::None => "",
                    Compression::Zstd => ".zst",
                    Compression::Xz => ".xz",
                }
            );
            assert_eq!(
                native_nar_descriptor(&key).unwrap().digest,
                proof.encoded.digest()
            );
        }
    }
    #[test]
    fn canonical_oci_protocols() {
        assert!(!protocol_is_plaintext("oci").unwrap());
        assert!(protocol_is_plaintext("oci+http").unwrap());
        assert!(!protocol_is_plaintext("https").unwrap());
        assert!(protocol_is_plaintext("http").unwrap());
        for bytes in [[0u8; 32], [255u8; 32], Sha256::digest(b"native NAR").into()] {
            assert_eq!(decode_nix32(&nix_base32(&bytes)).unwrap(), bytes);
        }
    }
    #[test]
    #[ignore = "requires STRATA_TEST_REGISTRY and STRATA_TEST_CACHE pointing at disposable registry and native cache"]
    fn registry_native_cache_write() {
        let repository = std::env::var("STRATA_TEST_REGISTRY").unwrap();
        let netrc_file = TransportSettings {
            netrc_file: std::env::var("STRATA_TEST_NETRC").unwrap(),
            ..Default::default()
        };
        let directory = std::path::PathBuf::from(std::env::var("STRATA_TEST_CACHE").unwrap());
        let metadata = std::fs::read_dir(&directory)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|x| x == "narinfo"))
            .unwrap();
        let key = metadata.file_name().unwrap().to_str().unwrap();
        let text = std::fs::read_to_string(&metadata).unwrap();
        let f = fields(&text).unwrap();
        let url = f["URL"];
        let nar = std::fs::read(directory.join(url)).unwrap();
        let rt = runtime().unwrap();
        rt.block_on(cache_put(
            &repository,
            &netrc_file,
            url,
            spool(&mut std::io::Cursor::new(&nar)).unwrap(),
            nar.len(),
        ))
        .unwrap();
        rt.block_on(cache_put(
            &repository,
            &netrc_file,
            key,
            spool(&mut std::io::Cursor::new(text.as_bytes())).unwrap(),
            text.len(),
        ))
        .unwrap();
        assert!(
            rt.block_on(cache_has(&repository, &netrc_file, url))
                .unwrap()
        );
        assert!(
            rt.block_on(cache_has(&repository, &netrc_file, key))
                .unwrap()
        );
        let mut read = Vec::new();
        rt.block_on(cache_get(&repository, &netrc_file, url))
            .unwrap()
            .read_to_end(&mut read)
            .unwrap();
        assert_eq!(read, nar);
        let mut stored = String::new();
        rt.block_on(cache_get(&repository, &netrc_file, key))
            .unwrap()
            .read_to_string(&mut stored)
            .unwrap();
        let sf = fields(&stored).unwrap();
        assert!(sf["URL"].starts_with("nar/"));
        assert!(
            rt.block_on(cache_has(&repository, &netrc_file, sf["URL"]))
                .unwrap()
        );
        assert_eq!(
            text.lines()
                .filter(|l| !l.starts_with("URL: "))
                .collect::<Vec<_>>(),
            stored
                .lines()
                .filter(|l| !l.starts_with("URL: "))
                .collect::<Vec<_>>()
        );
    }
    #[test]
    #[ignore = "requires STRATA_TEST_REGISTRY, STRATA_TEST_NETRC and STRATA_TEST_NAR for disposable source codec publication"]
    fn registry_source_codec_roundtrips_and_legacy_raw() {
        let repository = std::env::var("STRATA_TEST_REGISTRY").unwrap();
        let netrc = TransportSettings {
            netrc_file: std::env::var("STRATA_TEST_NETRC").unwrap(),
            ..Default::default()
        };
        let path = std::env::var("STRATA_TEST_NAR").unwrap();
        let expected = file_identity(&mut File::open(&path).unwrap()).unwrap();
        let rt = runtime().unwrap();
        for (name, compression) in [
            ("none", Compression::None),
            ("zstd", Compression::Zstd),
            ("xz", Compression::Xz),
        ] {
            let registry = Registry::new(&format!("{repository}:source-{name}"), &netrc).unwrap();
            let source = PreparedSource::new(File::open(&path).unwrap(), compression).unwrap();
            assert_eq!(source.nar_hash(), expected.sri());
            let reference = rt.block_on(registry.publish_source(source)).unwrap();
            let (mut received, _) = rt.block_on(source_get(&reference, &netrc)).unwrap();
            assert_eq!(file_identity(&mut received).unwrap(), expected);
        }
        let registry = Registry::new(&format!("{repository}:source-legacy"), &netrc).unwrap();
        rt.block_on(registry.transport.auth(
            &registry.reference,
            &registry.auth,
            RegistryOperation::Push,
        ))
        .unwrap();
        let descriptor = expected.descriptor(Compression::None.media_type()).unwrap();
        rt.block_on(registry.upload_blob(File::open(path).unwrap(), &descriptor))
            .unwrap();
        let reference = rt
            .block_on(registry.publish_metadata(
                SOURCE,
                SOURCE_CONFIG,
                br#"{"version":1}"#.to_vec(),
                descriptor,
            ))
            .unwrap();
        let (mut received, _) = rt.block_on(source_get(&reference, &netrc)).unwrap();
        assert_eq!(file_identity(&mut received).unwrap(), expected);
    }
    #[test]
    fn source_destinations_exclude_digests_before_authentication() {
        for tag in ["", ":release"] {
            let url = format!(
                "oci://registry.example/source{tag}@sha256:{}",
                "a".repeat(64)
            );
            let registry = Registry::new(&url, &TransportSettings::default()).unwrap();
            assert!(registry.reference.digest().is_some());
            let file = spool(&mut nar::regular_file().as_slice()).unwrap();
            let source = PreparedSource::new(file, Compression::None).unwrap();
            let error = runtime()
                .unwrap()
                .block_on(registry.publish_source(source))
                .unwrap_err();
            assert!(error.to_string().contains("tag destination"));
        }
    }

    #[test]
    fn explicit_reference() {
        let r: Reference = "example.com/team/source:latest".parse().unwrap();
        assert_eq!(r.repository(), "team/source");
        assert!(Registry::new("example.com/source:tag", &TransportSettings::default()).is_err());
    }
    #[test]
    fn package_transcoding_preserves_native_identity_and_optional_metadata() {
        let h = "00000000000000000000000000000000";
        for compression in [Compression::None, Compression::Xz, Compression::Zstd] {
            for (with_file_hash, with_file_size) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let raw = spool(&mut nar::regular_file().as_slice()).unwrap();
                let mut input = encode(raw, compression).unwrap();
                let original = NarProof::inspect(&mut input, compression).unwrap();
                let mut text = format!(
                    "StorePath: /nix/store/{h}-hello\nURL: nar/local.nar\nCompression: {}\nNarHash: {}\nNarSize: {}\nReferences: \nSig: first:b25l\nSig: second:dHdv\nCA: fixed:r:sha256:{}\n",
                    match compression {
                        Compression::None => "none",
                        Compression::Xz => "xz",
                        Compression::Zstd => "zstd",
                    },
                    original.raw.sri(),
                    original.raw.size,
                    nix_base32(&original.raw.hash),
                );
                if with_file_hash {
                    text.push_str(&format!("FileHash: {}\n", original.encoded.sri()));
                }
                if with_file_size {
                    text.push_str(&format!("FileSize: {}\n", original.encoded.size));
                }
                narinfo_syntax::validate(&text).unwrap();
                assert_eq!(
                    oci_transport::inspect_identity(
                        &mut streaming::decoded_reader(&mut input, compression).unwrap(),
                        nar::validate
                    )
                    .unwrap(),
                    original.raw
                );
                validate_cache_fields(&text, &original).unwrap();
                let (mut output, proof) = package_zstd(input, original.clone()).unwrap();
                assert_eq!(proof.raw, original.raw);
                assert_eq!(proof.compression, Compression::Zstd);
                assert_eq!(
                    NarProof::inspect(&mut output, Compression::Zstd).unwrap(),
                    proof
                );
                if compression == Compression::Zstd {
                    assert_eq!(proof.encoded, original.encoded);
                }
                let normalized = package_metadata(&text, &proof).unwrap();
                check_narinfo(&fields(&normalized).unwrap(), h).unwrap();
                validate_cache_fields(&normalized, &proof).unwrap();
                let fields = fields(&normalized).unwrap();
                assert_eq!(fields["Compression"], "zstd");
                assert_eq!(fields.contains_key("FileHash"), with_file_hash);
                assert_eq!(fields.contains_key("FileSize"), with_file_size);
                if with_file_hash && compression != Compression::Zstd {
                    assert_eq!(
                        fields["FileHash"],
                        format!("sha256:{}", nix_base32(&proof.encoded.hash))
                    );
                }
                let native_fields = |value: &str| {
                    value
                        .lines()
                        .filter(|line| {
                            !["URL: ", "Compression: ", "FileHash: ", "FileSize: "]
                                .iter()
                                .any(|prefix| line.starts_with(prefix))
                        })
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                };
                assert_eq!(native_fields(&text), native_fields(&normalized));
            }
        }
    }
    #[test]
    fn optional_native_fields_preserve_metadata_and_derive_oci_identity() {
        let h = "00000000000000000000000000000000";
        let mut file = spool(&mut nar::regular_file().as_slice()).unwrap();
        let proof = NarProof::inspect(&mut file, Compression::None).unwrap();
        let text = format!(
            "StorePath: /nix/store/{h}-hello\nURL: nar/local.nar\nCompression: none\nNarHash: {}\nNarSize: {}\nSig: first:b25l\nSig: second:dHdv\nCA: fixed:r:sha256:{}\n",
            proof.raw.sri(),
            proof.raw.size,
            nix_base32(&proof.raw.hash)
        );
        for optional in [
            String::new(),
            format!(
                "FileHash: {}\nFileSize: {}\nReferences: \n",
                proof.encoded.sri(),
                proof.encoded.size
            ),
        ] {
            let original = format!("{text}{optional}");
            narinfo_syntax::validate(&original).unwrap();
            validate_cache_fields(&original, &proof).unwrap();
            let descriptor = proof.descriptor().unwrap();
            let rewritten = rewritten_metadata(&original, &descriptor);
            check_narinfo(&fields(&rewritten).unwrap(), h).unwrap();
            validate_cache_descriptor(&fields(&rewritten).unwrap(), &descriptor).unwrap();
            assert_eq!(
                original
                    .lines()
                    .filter(|l| !l.starts_with("URL: "))
                    .collect::<Vec<_>>(),
                rewritten
                    .lines()
                    .filter(|l| !l.starts_with("URL: "))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                fields(&rewritten).unwrap().contains_key("FileSize"),
                !optional.is_empty()
            );
        }
        assert!(validate_cache_fields(&format!("{text}FileSize: 1\n"), &proof).is_err());
        assert!(
            validate_cache_descriptor(
                &fields("FileSize: 1\n").unwrap(),
                &proof.descriptor().unwrap()
            )
            .is_err()
        );
    }
    #[test]
    fn config_missing_after_manifest_is_not_a_cache_miss() {
        let missing = anyhow::Error::new(
            oci_client::errors::OciDistributionError::ImageManifestNotFoundError(
                "ordinary absent tag".into(),
            ),
        );
        assert!(is_missing(&missing));
        let existing = missing.context(ExistingCacheArtifact);
        assert!(!is_missing(&existing));
    }
    #[test]
    fn metadata_budget_is_independent_of_nar_descriptors() {
        let mut d = artifact::config_descriptor(NARINFO, b"metadata").unwrap();
        d.size = MAX_METADATA_BYTES as i64;
        ensure_metadata_size(&d).unwrap();
        d.size += 1;
        assert!(ensure_metadata_size(&d).is_err());
        d.media_type = NAR.into();
        artifact::validate_descriptor(&d, false).unwrap();
        let file = tempfile::tempfile().unwrap();
        file.set_len(MAX_METADATA_BYTES + 1).unwrap();
        assert!(read_metadata(file).is_err());
    }
    #[test]
    fn native_cache_path_basename() {
        let h = "00000000000000000000000000000000";
        let basename = format!("{h}-hello-tools+1.0");
        assert_eq!(native_store_path_hash(&basename).unwrap(), h);
        assert!(native_store_path_hash("incomplete-store-path").is_err());
    }
    #[test]
    fn native_metadata() {
        let h = "00000000000000000000000000000000";
        let text = format!(
            "StorePath: /nix/store/{h}-hello\nURL: nar/0000000000000000000000000000000000000000000000000000000000000000-10.nar\nCompression: none\nNarHash: sha256:abc\nNarSize: 10\nReferences: \nSig: key:one\nSig: key:two\n"
        );
        check_narinfo(&fields(&text).unwrap(), h).unwrap();
        assert_eq!(store_hash(h).unwrap(), h);
    }
    #[test]
    fn native_nix_base32() {
        assert_eq!(
            nix_base32(&Sha256::digest(b"hello")),
            "094qif9n4cq4fdg459qzbhg1c6wywawwaaivx0k0x8xhbyx4vwic"
        );
    }
    #[test]
    fn content_identity() {
        assert_eq!(
            digest(b"hello"),
            "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }
}
