use anyhow::{Context, Result, bail, ensure};
use docker_credential::{CredentialRetrievalError, DockerCredential};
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

fn registry_auth(credential: DockerCredential) -> Result<RegistryAuth> {
    match credential {
        DockerCredential::UsernamePassword(username, password) => {
            Ok(RegistryAuth::Basic(username, password))
        }
        DockerCredential::IdentityToken(_) => bail!(
            "Docker identity/refresh token exchange is unsupported; configure a registry username and password or PAT in Docker credentials"
        ),
    }
}

pub struct Registry {
    pub client: Client,
    pub reference: Reference,
    pub auth: RegistryAuth,
    pub protocol: String,
}
impl Registry {
    pub fn new(value: &str) -> Result<Self> {
        let (protocol, rest) = value.split_once("://").context(
            "registry reference requires explicit https:// (or http:// for a disposable registry)",
        )?;
        ensure!(
            matches!(protocol, "https" | "http"),
            "unsupported registry protocol"
        );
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
        let auth = match docker_credential::get_credential(authority) {
            Ok(credential) => registry_auth(credential)?,
            Err(
                CredentialRetrievalError::ConfigNotFound
                | CredentialRetrievalError::NoCredentialConfigured,
            ) => RegistryAuth::Anonymous,
            Err(_) => bail!("unable to read configured registry credentials"),
        };
        let client = Client::new(ClientConfig {
            protocol: if protocol == "http" {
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
            protocol: protocol.to_owned(),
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
        ensure!(
            d.digest.starts_with("sha256:") && d.size >= 0,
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
            size == d.size as u64 && format!("sha256:{:x}", h.finalize()) == d.digest,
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
        let c = descriptor(config_type, &config);
        let n = descriptor(NAR, &nar);
        if !self.client.blob_exists(&self.reference, &c.digest).await? {
            self.client
                .push_blob(&self.reference, config, &c.digest)
                .await?;
        }
        if !self.client.blob_exists(&self.reference, &n.digest).await? {
            self.client
                .push_blob(&self.reference, nar, &n.digest)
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
pub async fn source_get(reference: &str) -> Result<(File, String)> {
    let r = Registry::new(reference)?;
    let (m, id) = r.manifest(SOURCE, SOURCE_CONFIG).await?;
    let config: serde_json::Value = serde_json::from_reader(r.blob(&m.config).await?)?;
    ensure!(
        config == serde_json::json!({"version":1}),
        "unsupported source config"
    );
    Ok((r.blob(&m.layers[0]).await?, id))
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
pub async fn cache_get(repository: &str, key: &str) -> Result<File> {
    if key.starts_with("nar/") {
        let d = parse_nar_key(key)?;
        let r = Registry::new(repository)?;
        r.client
            .auth(&r.reference, &r.auth, RegistryOperation::Pull)
            .await?;
        return r.blob(&d).await;
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported cache key")?;
    store_hash(hash)?;
    let r = Registry::new(&format!("{repository}:{hash}"))?;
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

pub async fn publish_cache(repository: &str, directory: &Path) -> Result<Vec<String>> {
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
        let r = Registry::new(&format!("{repository}:{hash}"))?;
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
        let (file, id) = runtime()?.block_on(source_get(unsafe { input(reference)? }))?;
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
    key: *const c_char,
    sink: Option<Sink>,
    ctx: *mut c_void,
    error: *mut *mut c_char,
) -> c_int {
    ffi(error, || {
        let file = runtime()?.block_on(cache_get(unsafe { input(repository)? }, unsafe {
            input(key)?
        }))?;
        transfer(file, sink.context("null sink")?, ctx)
    })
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
    fn docker_credentials_preserve_basic_and_reject_identity_tokens() {
        let auth = registry_auth(DockerCredential::UsernamePassword(
            "user".into(),
            "pat".into(),
        ))
        .unwrap();
        assert_eq!(auth, RegistryAuth::Basic("user".into(), "pat".into()));
        let error = registry_auth(DockerCredential::IdentityToken("fixture-secret".into()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("identity/refresh token exchange is unsupported"));
        assert!(error.contains("username and password or PAT"));
        assert!(!error.contains("fixture-secret"));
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
    #[ignore = "requires disposable registry in STRATA_TEST_REGISTRY and isolated Docker credentials"]
    fn registry_cache_miss() {
        let repository = CString::new(std::env::var("STRATA_TEST_REGISTRY").unwrap()).unwrap();
        let key = CString::new("00000000000000000000000000000000.narinfo").unwrap();
        let mut error = std::ptr::null_mut();
        let result = unsafe {
            strata_cache_get(
                repository.as_ptr(),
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
    #[test]
    fn explicit_reference() {
        let r: Reference = "example.com/team/source:latest".parse().unwrap();
        assert_eq!(r.repository(), "team/source");
        assert!(Registry::new("example.com/source:tag").is_err());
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
