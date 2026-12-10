use anyhow::{Context, Result, bail, ensure};
mod netrc;
pub use netrc::{login as registry_login, logout as registry_logout, status as registry_status};
use oci_client::{
    Reference,
    client::{Client, ClientConfig, ClientProtocol},
    manifest::{OciDescriptor, OciImageManifest},
    secrets::RegistryAuth,
    token_cache::RegistryOperation,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Mutex, OnceLock},
};

pub const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub const SOURCE: &str = "application/vnd.strata.source.v1";
pub const SOURCE_CONFIG: &str = "application/vnd.strata.source.config.v1+json";
pub const CACHE: &str = "application/vnd.strata.cache.v1";
pub const NARINFO: &str = "application/vnd.strata.narinfo.v1";
pub const NAR: &str = "application/vnd.nix.nar";

pub fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn protocol_is_plaintext(protocol: &str) -> Result<bool> {
    match protocol {
        "oci" | "https" => Ok(false),
        "oci+http" | "http" => Ok(true),
        _ => bail!("unsupported registry protocol"),
    }
}
pub struct Registry {
    pub client: Client,
    pub reference: Reference,
    pub auth: RegistryAuth,
    pub protocol: String,
}
impl Registry {
    pub fn new(value: &str, netrc_file: &str) -> Result<Self> {
        let (protocol, rest) = value.split_once("://").context(
            "registry reference requires oci:// (or explicit oci+http:// for plaintext)",
        )?;
        let plaintext = protocol_is_plaintext(protocol)?;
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
        let reference: Reference = rest.parse().context("invalid OCI reference")?;
        ensure!(
            reference.registry() == authority,
            "registry authority was normalized unexpectedly"
        );
        let auth = netrc::registry_auth(authority, netrc_file)?;
        let client = Client::new(ClientConfig {
            protocol: if plaintext {
                ClientProtocol::Http
            } else {
                ClientProtocol::Https
            },
            platform_resolver: None,
            ..Default::default()
        });
        Ok(Self {
            client,
            reference,
            auth,
            protocol: if plaintext { "oci+http" } else { "oci" }.into(),
        })
    }
    pub async fn manifest(&self, kind: &str, config: &str) -> Result<(OciImageManifest, String)> {
        let (bytes, claimed) = self
            .client
            .pull_manifest_raw(&self.reference, &self.auth, &[MANIFEST])
            .await?;
        let actual = digest(&bytes);
        ensure!(
            actual == claimed,
            "manifest digest does not match received bytes"
        );
        if let Some(pin) = self.reference.digest() {
            ensure!(pin == actual, "manifest does not match pinned digest");
        }
        let m: OciImageManifest = serde_json::from_slice(&bytes)?;
        ensure!(
            m.schema_version == 2 && m.media_type.as_deref() == Some(MANIFEST),
            "unsupported OCI manifest"
        );
        ensure!(
            m.artifact_type.as_deref() == Some(kind) && m.config.media_type == config,
            "unexpected Strata artifact type"
        );
        ensure!(
            m.layers.len() == 1 && m.layers[0].media_type == NAR,
            "expected one native NAR layer"
        );
        Ok((m, actual))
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
        let file = tempfile::tempfile()?;
        let mut output = tokio::fs::File::from_std(file);
        self.client
            .pull_blob(&self.reference, d, &mut output)
            .await?;
        let mut file = output.into_std().await;
        file.seek(SeekFrom::Start(0))?;
        let mut h = Sha256::new();
        let size = std::io::copy(&mut file, &mut HashWriter(&mut h))?;
        ensure!(
            (d.size == -1 || size == d.size as u64)
                && format!("sha256:{:x}", h.finalize()) == d.digest,
            "blob identity mismatch"
        );
        file.seek(SeekFrom::Start(0))?;
        Ok(file)
    }
    pub async fn publish(
        &self,
        kind: &str,
        config_type: &str,
        config: Vec<u8>,
        nar: Vec<u8>,
    ) -> Result<String> {
        if kind == CACHE {
            let text = std::str::from_utf8(&config)?;
            let f = fields(text)?;
            let n = descriptor(NAR, &nar);
            ensure!(
                f.get("URL") == Some(&nar_key(&n).as_str()),
                "NAR URL changed before upload"
            );
            let bytes = Sha256::digest(&nar);
            let matches = |expected: &str| {
                expected == format!("sha256:{}", nix_base32(&bytes))
                    || expected == format!("sha256:{:x}", bytes)
            };
            ensure!(
                matches(f.get("NarHash").context("missing NarHash")?),
                "NAR hash changed before upload"
            );
            ensure!(
                f.get("NarSize")
                    .context("missing NarSize")?
                    .parse::<usize>()?
                    == nar.len(),
                "NAR size changed before upload"
            );
            if let Some(h) = f.get("FileHash") {
                ensure!(matches(h), "file hash changed before upload");
            }
            if let Some(n) = f.get("FileSize") {
                ensure!(
                    n.parse::<usize>()? == nar.len(),
                    "file size changed before upload"
                );
            }
        }
        self.client
            .auth(&self.reference, &self.auth, RegistryOperation::Push)
            .await?;
        let n = descriptor(NAR, &nar);
        if !self.client.blob_exists(&self.reference, &n.digest).await? {
            self.client
                .push_blob(&self.reference, nar, &n.digest)
                .await?;
        }
        self.publish_metadata(kind, config_type, config, n).await
    }
    async fn publish_metadata(
        &self,
        kind: &str,
        config_type: &str,
        config: Vec<u8>,
        n: OciDescriptor,
    ) -> Result<String> {
        let c = descriptor(config_type, &config);
        if !self.client.blob_exists(&self.reference, &c.digest).await? {
            self.client
                .push_blob(&self.reference, config, &c.digest)
                .await?;
        }
        let m = OciImageManifest {
            schema_version: 2,
            media_type: Some(MANIFEST.into()),
            artifact_type: Some(kind.into()),
            config: c,
            layers: vec![n],
            ..Default::default()
        };
        let bytes = serde_json::to_vec(&m)?;
        let id = digest(&bytes);
        self.client
            .push_manifest_raw(&self.reference, bytes, MANIFEST.parse()?)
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
struct HashWriter<'a>(&'a mut Sha256);
impl Write for HashWriter<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn descriptor(media: &str, b: &[u8]) -> OciDescriptor {
    OciDescriptor {
        media_type: media.into(),
        digest: digest(b),
        size: b.len() as i64,
        ..Default::default()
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
fn check_narinfo(text: &str, hash: &str) -> Result<()> {
    let f = fields(text)?;
    let path = f.get("StorePath").context("missing StorePath")?;
    ensure!(
        path.starts_with(&format!("/nix/store/{hash}-")) && !path[11..].contains('/'),
        "narinfo store path mismatch"
    );
    parse_nar_key(f.get("URL").context("missing NAR URL")?)?;
    ensure!(
        f.get("Compression") == Some(&"none"),
        "cache NAR must be uncompressed"
    );
    ensure!(
        f.contains_key("NarHash") && f.contains_key("NarSize") && f.contains_key("References"),
        "incomplete narinfo"
    );
    Ok(())
}
pub async fn source_get(reference: &str, netrc_file: &str) -> Result<(File, String)> {
    let r = Registry::new(reference, netrc_file)?;
    let (m, id) = r.manifest(SOURCE, SOURCE_CONFIG).await?;
    let config: serde_json::Value = serde_json::from_reader(r.blob(&m.config).await?)?;
    ensure!(
        config == serde_json::json!({"version":1}),
        "unsupported source config"
    );
    Ok((r.blob(&m.layers[0]).await?, id))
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
fn native_nar_descriptor(key: &str) -> Result<OciDescriptor> {
    let value = key
        .strip_prefix("nar/")
        .and_then(|s| s.strip_suffix(".nar"))
        .context("invalid native NAR key")?;
    let bytes = decode_nix32(value)?;
    let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok(OciDescriptor {
        media_type: NAR.into(),
        digest: format!("sha256:{hex}"),
        size: -1,
        ..Default::default()
    })
}
fn any_nar_descriptor(key: &str) -> Result<OciDescriptor> {
    if key
        .strip_prefix("nar/")
        .and_then(|s| s.strip_suffix(".nar"))
        .is_some_and(|s| s.len() == 52)
    {
        native_nar_descriptor(key)
    } else {
        parse_nar_key(key)
    }
}
fn native_hash_matches(value: &str, d: &OciDescriptor) -> Result<bool> {
    let hex = d
        .digest
        .strip_prefix("sha256:")
        .context("unsupported NAR digest")?;
    if value == format!("sha256:{hex}") {
        return Ok(true);
    }
    if let Some(v) = value.strip_prefix("sha256:") {
        let bytes = decode_nix32(v)?;
        return Ok(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>() == hex);
    }
    Ok(false)
}
// This is an optimization for the NAR->narinfo write pair, not persistent state.
// Consume entries on metadata writes and cap abandoned pairs in long-lived daemons.
const MAX_PENDING_UPLOADS: usize = 1024;
static UPLOADED_SIZES: OnceLock<Mutex<BTreeMap<(String, String), u64>>> = OnceLock::new();
fn uploaded_sizes() -> &'static Mutex<BTreeMap<(String, String), u64>> {
    UPLOADED_SIZES.get_or_init(Mutex::default)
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
    netrc_file: &str,
    key: &str,
    bytes: Vec<u8>,
    size_hint: usize,
) -> Result<()> {
    if size_hint != 0 {
        ensure!(bytes.len() == size_hint, "native cache write size mismatch");
    }
    let r = Registry::new(repository, netrc_file)?;
    r.client
        .auth(&r.reference, &r.auth, RegistryOperation::Push)
        .await?;
    if key.starts_with("nar/") {
        let n = descriptor(NAR, &bytes);
        let expected = any_nar_descriptor(key)?;
        ensure!(
            n.digest == expected.digest && (expected.size == -1 || n.size == expected.size),
            "native NAR key does not match bytes"
        );
        if !r.client.blob_exists(&r.reference, &n.digest).await? {
            r.client.push_blob(&r.reference, bytes, &n.digest).await?;
        }
        let mut pending = uploaded_sizes()
            .lock()
            .map_err(|_| anyhow::anyhow!("upload state unavailable"))?;
        if pending.len() >= MAX_PENDING_UPLOADS {
            pending.pop_first();
        }
        pending.insert(upload_identity(&r, &n.digest), n.size as u64);
        return Ok(());
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported native cache write key")?;
    store_hash(hash)?;
    let text = std::str::from_utf8(&bytes)?;
    let fields = fields(text)?;
    ensure!(
        fields.get("Compression") == Some(&"none"),
        "native OCI writes require compression=none"
    );
    let mut n = any_nar_descriptor(fields.get("URL").context("missing native NAR URL")?)?;
    n.size = fields.get("NarSize").context("missing NarSize")?.parse()?;
    ensure!(n.size >= 0, "invalid NarSize");
    ensure!(
        native_hash_matches(fields.get("NarHash").context("missing NarHash")?, &n)?,
        "native NarHash does not match NAR blob"
    );
    if let Some(v) = fields.get("FileHash") {
        ensure!(
            native_hash_matches(v, &n)?,
            "native FileHash does not match NAR blob"
        );
    }
    if let Some(v) = fields.get("FileSize") {
        ensure!(v.parse::<i64>()? == n.size, "native FileSize mismatch");
    }
    ensure!(
        r.client.blob_exists(&r.reference, &n.digest).await?,
        "native NAR blob must be uploaded before narinfo"
    );
    let known = uploaded_sizes()
        .lock()
        .map_err(|_| anyhow::anyhow!("upload state unavailable"))?
        .remove(&upload_identity(&r, &n.digest));
    if let Some(size) = known {
        ensure!(
            size == n.size as u64,
            "native NarSize does not match uploaded NAR"
        );
    } else {
        r.blob(&n).await?;
    }
    let rewritten = text
        .lines()
        .map(|line| {
            if line.starts_with("URL: ") {
                format!("URL: {}", nar_key(&n))
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    check_narinfo(&rewritten, hash)?;
    let tagged = Registry::new(&format!("{repository}:{hash}"), netrc_file)?;
    tagged
        .client
        .auth(&tagged.reference, &tagged.auth, RegistryOperation::Push)
        .await?;
    tagged
        .publish_metadata(CACHE, NARINFO, rewritten.into_bytes(), n)
        .await?;
    Ok(())
}
pub async fn cache_has(repository: &str, netrc_file: &str, key: &str) -> Result<bool> {
    if key.starts_with("nar/") {
        let d = any_nar_descriptor(key)?;
        let r = Registry::new(repository, netrc_file)?;
        r.client
            .auth(&r.reference, &r.auth, RegistryOperation::Pull)
            .await?;
        return Ok(r.client.blob_exists(&r.reference, &d.digest).await?);
    }
    match cache_get(repository, netrc_file, key).await {
        Ok(_) => Ok(true),
        Err(error) if is_missing(&error) => Ok(false),
        Err(error) => Err(error),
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
pub async fn cache_get(repository: &str, netrc_file: &str, key: &str) -> Result<File> {
    if key.starts_with("nar/") {
        let d = any_nar_descriptor(key)?;
        let r = Registry::new(repository, netrc_file)?;
        r.client
            .auth(&r.reference, &r.auth, RegistryOperation::Pull)
            .await?;
        return r.blob_optional_size(&d).await;
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported cache key")?;
    store_hash(hash)?;
    let r = Registry::new(&format!("{repository}:{hash}"), netrc_file)?;
    let (m, _) = r.manifest(CACHE, NARINFO).await?;
    let mut config = r.blob(&m.config).await?;
    let mut text = String::new();
    config.read_to_string(&mut text)?;
    check_narinfo(&text, hash)?;
    let f = fields(&text)?;
    ensure!(
        f.get("URL") == Some(&nar_key(&m.layers[0]).as_str()),
        "NAR URL does not match OCI descriptor"
    );
    ensure!(
        f.get("NarSize")
            .context("missing NarSize")?
            .parse::<i64>()?
            == m.layers[0].size,
        "narinfo NAR size does not match OCI descriptor"
    );
    config.seek(SeekFrom::Start(0))?;
    Ok(config)
}

pub async fn publish_cache(
    repository: &str,
    netrc_file: &str,
    directory: &Path,
) -> Result<Vec<String>> {
    let mut entries = BTreeMap::new();
    for e in std::fs::read_dir(directory)? {
        let p = e?.path();
        if p.extension().and_then(|s| s.to_str()) != Some("narinfo") {
            continue;
        }
        let hash = p
            .file_stem()
            .and_then(|s| s.to_str())
            .context("invalid narinfo filename")?
            .to_owned();
        store_hash(&hash)?;
        let text = std::fs::read_to_string(p)?;
        let f = fields(&text)?;
        ensure!(
            f.get("Compression") == Some(&"none"),
            "publish-cache requires compression=none"
        );
        let url = f.get("URL").context("missing NAR URL")?;
        let nar_path = Path::new(url);
        ensure!(
            nar_path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "NAR URL must be a relative cache file"
        );
        let nar = directory.join(nar_path);
        let mut file = File::open(&nar)?;
        let mut hasher = Sha256::new();
        let size = std::io::copy(&mut file, &mut HashWriter(&mut hasher))?;
        let bytes = hasher.finalize();
        ensure!(
            f.get("NarSize")
                .context("missing NarSize")?
                .parse::<u64>()?
                == size,
            "NAR size mismatch"
        );
        let matches = |expected: &str| {
            expected == format!("sha256:{}", nix_base32(&bytes))
                || expected == format!("sha256:{:x}", bytes)
        };
        ensure!(
            matches(f.get("NarHash").context("missing NarHash")?),
            "NAR hash mismatch"
        );
        if let Some(value) = f.get("FileHash") {
            ensure!(matches(value), "file hash mismatch");
        }
        if let Some(value) = f.get("FileSize") {
            ensure!(value.parse::<u64>()? == size, "file size mismatch");
        }
        let references = f
            .get("References")
            .context("missing References")?
            .split_whitespace()
            .map(|r| {
                r.split_once('-')
                    .context("invalid reference")
                    .map(|(h, _)| h.to_owned())
            })
            .collect::<Result<Vec<_>>>()?;
        let rewritten = text
            .lines()
            .map(|line| {
                if line.starts_with("URL: ") {
                    format!("URL: nar/{:x}-{size}.nar", bytes)
                } else {
                    line.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        check_narinfo(&rewritten, &hash)?;
        entries.insert(hash, (rewritten, nar, references));
    }
    ensure!(!entries.is_empty(), "cache contains no narinfo files");
    let mut done = std::collections::BTreeSet::new();
    let mut order = vec![];
    while done.len() < entries.len() {
        let mut progressed = false;
        for (hash, (_, _, refs)) in &entries {
            if done.contains(hash) {
                continue;
            }
            ensure!(
                refs.iter().all(|r| r == hash || entries.contains_key(r)),
                "cache closure is incomplete"
            );
            if !refs.iter().all(|r| r == hash || done.contains(r)) {
                continue;
            }
            order.push(hash.clone());
            done.insert(hash.clone());
            progressed = true;
        }
        ensure!(
            progressed,
            "cyclic cache references require explicit support"
        );
    }
    let mut published = vec![];
    for hash in order {
        let (text, path, _) = entries.remove(&hash).unwrap();
        let r = Registry::new(&format!("{repository}:{hash}"), netrc_file)?;
        published.push(
            r.publish(CACHE, NARINFO, text.into_bytes(), std::fs::read(path)?)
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
fn is_missing(error: &anyhow::Error) -> bool {
    use oci_client::errors::{OciDistributionError, OciErrorCode};
    match error.downcast_ref::<OciDistributionError>() {
        Some(
            OciDistributionError::ImageManifestNotFoundError(_)
            | OciDistributionError::ServerError { code: 404, .. },
        ) => true,
        Some(OciDistributionError::RegistryError { envelope, .. }) => {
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
/// # Safety
/// Pointers must be valid C strings/output pointers for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_source_get(
    reference: *const c_char,
    netrc_file: *const c_char,
    sink: Option<Sink>,
    ctx: *mut c_void,
    resolved: *mut *mut c_char,
    error: *mut *mut c_char,
) -> c_int {
    if !resolved.is_null() {
        unsafe {
            *resolved = std::ptr::null_mut();
        }
    }
    ffi(error, || {
        let (file, id) = runtime()?.block_on(source_get(unsafe { input(reference)? }, unsafe {
            input(netrc_file)?
        }))?;
        transfer(file, sink.context("null sink")?, ctx)?;
        unsafe {
            set_string(resolved, id);
        }
        Ok(())
    })
}
/// # Safety
/// Pointers must be valid C strings/output pointers for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_get(
    repository: *const c_char,
    netrc_file: *const c_char,
    key: *const c_char,
    sink: Option<Sink>,
    ctx: *mut c_void,
    error: *mut *mut c_char,
) -> c_int {
    ffi(error, || {
        let file = runtime()?.block_on(cache_get(
            unsafe { input(repository)? },
            unsafe { input(netrc_file)? },
            unsafe { input(key)? },
        ))?;
        transfer(file, sink.context("null sink")?, ctx)
    })
}
type ReadSource = extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> c_int;
fn read_source(source: Option<ReadSource>, ctx: *mut c_void, size_hint: usize) -> Result<Vec<u8>> {
    let source = source.context("null source")?;
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 65536];
    loop {
        let mut n = 0;
        ensure!(
            source(ctx, buffer.as_mut_ptr(), buffer.len(), &mut n) == 0,
            "Nix source rejected read"
        );
        ensure!(n <= buffer.len(), "Nix source returned invalid length");
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..n]);
    }
    if size_hint != 0 {
        ensure!(bytes.len() == size_hint, "native publication size mismatch");
    }
    Ok(bytes)
}
/// # Safety
/// Inputs and callback pointers must remain valid for the synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_put(
    repository: *const c_char,
    netrc_file: *const c_char,
    key: *const c_char,
    source: Option<ReadSource>,
    ctx: *mut c_void,
    size_hint: usize,
    error: *mut *mut c_char,
) -> c_int {
    ffi(error, || {
        let bytes = read_source(source, ctx, size_hint)?;
        runtime()?.block_on(cache_put(
            unsafe { input(repository)? },
            unsafe { input(netrc_file)? },
            unsafe { input(key)? },
            bytes,
            size_hint,
        ))
    })
}
/// # Safety
/// Input/output pointers must remain valid for the synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_has(
    repository: *const c_char,
    netrc_file: *const c_char,
    key: *const c_char,
    error: *mut *mut c_char,
) -> c_int {
    let mut exists = false;
    let result = ffi(error, || {
        exists = runtime()?.block_on(cache_has(
            unsafe { input(repository)? },
            unsafe { input(netrc_file)? },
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
        let key = CString::new("00000000000000000000000000000000.narinfo").unwrap();
        let mut error = std::ptr::null_mut();
        let result = unsafe {
            strata_cache_get(
                repository.as_ptr(),
                netrc_file.as_ptr(),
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
        )
        .unwrap();
        assert_eq!(result, bytes);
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
    #[ignore = "requires STRATA_TEST_REGISTRY and STRATA_TEST_CACHE pointing at disposable registry and native uncompressed cache"]
    fn registry_native_cache_write() {
        let repository = std::env::var("STRATA_TEST_REGISTRY").unwrap();
        let netrc_file = std::env::var("STRATA_TEST_NETRC").unwrap();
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
            nar.clone(),
            nar.len(),
        ))
        .unwrap();
        rt.block_on(cache_put(
            &repository,
            &netrc_file,
            key,
            text.as_bytes().to_vec(),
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
    fn explicit_reference() {
        let r: Reference = "example.com/team/source:latest".parse().unwrap();
        assert_eq!(r.repository(), "team/source");
        assert!(Registry::new("example.com/source:tag", "").is_err());
    }
    #[test]
    fn native_metadata() {
        let h = "00000000000000000000000000000000";
        let text = format!(
            "StorePath: /nix/store/{h}-hello\nURL: nar/0000000000000000000000000000000000000000000000000000000000000000-10.nar\nCompression: none\nNarHash: sha256:abc\nNarSize: 10\nReferences: \nSig: key:one\nSig: key:two\n"
        );
        check_narinfo(&text, h).unwrap();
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
