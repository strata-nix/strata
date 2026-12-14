use super::*;

pub(super) fn nix_base32(bytes: &[u8]) -> String {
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
pub(super) fn decode_nix32(value: &str) -> Result<[u8; 32]> {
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
    ensure!(value.as_bytes()[0] <= b'1', "noncanonical Nix32 hash");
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
pub(super) fn native_store_path_hash(basename: &str) -> Result<&str> {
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
fn sha256(value: &str) -> Result<[u8; 32]> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    if let Some(sri) = value.strip_prefix("sha256-") {
        let mut hash = [0; 32];
        ensure!(
            STANDARD.decode_slice(sri, &mut hash)? == 32,
            "invalid SHA-256 SRI"
        );
        return Ok(hash);
    }
    let value = value.strip_prefix("sha256:").context("expected SHA-256")?;
    if value.len() == 52 {
        return decode_nix32(value);
    }
    ensure!(
        value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid SHA-256"
    );
    let mut hash = [0; 32];
    for (i, slot) in hash.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&value[2 * i..2 * i + 2], 16)?;
    }
    Ok(hash)
}
pub(super) fn hash_matches(value: &str, identity: &FileIdentity) -> bool {
    sha256(value).is_ok_and(|hash| hash == identity.hash)
}
pub(super) fn check_narinfo_path(f: &BTreeMap<&str, &str>, hash: &str) -> Result<()> {
    let path = f.get("StorePath").context("missing StorePath")?;
    ensure!(
        path.starts_with(&format!("/nix/store/{hash}-")) && !path[11..].contains('/'),
        "narinfo store path mismatch"
    );
    Ok(())
}
pub(super) fn check_narinfo(
    f: &BTreeMap<&str, &str>,
    hash: &str,
    native: bool,
) -> Result<Compression> {
    check_narinfo_path(f, hash)?;
    let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
    // Native NarInfo parses these scalar fields itself on both SDKs.
    // The layer comparison below checks the canonical URL for every caller.
    if native {
        return Ok(compression);
    }
    ensure!(f.contains_key("NarHash"), "incomplete narinfo");
    ensure!(
        f.get("NarSize")
            .context("missing NarSize")?
            .parse::<u64>()?
            > 0,
        "invalid native NarSize"
    );
    Ok(compression)
}
#[cfg(test)]
pub(super) fn validate_cache_fields(text: &str, proof: &NarProof) -> Result<()> {
    let f = fields(text)?;
    validate_cache_fields_map(&f, proof)
}

pub(super) fn validate_cache_fields_map(f: &BTreeMap<&str, &str>, proof: &NarProof) -> Result<()> {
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
pub(super) fn rewritten_metadata(
    text: &str,
    descriptor: &OciDescriptor,
    transcoded: Option<&FileIdentity>,
) -> String {
    let mut output = String::with_capacity(text.len() + 64);
    for line in text.lines() {
        match (line.split_once(": ").map(|(key, _)| key), transcoded) {
            (Some("URL"), _) => {
                output.push_str("URL: ");
                output.push_str(&nar_key(descriptor));
            }
            (Some("Compression"), Some(_)) => output.push_str("Compression: zstd"),
            (Some("FileHash"), Some(file)) => {
                output.push_str("FileHash: sha256:");
                output.push_str(&nix_base32(&file.hash));
            }
            (Some("FileSize"), Some(file)) => {
                output.push_str("FileSize: ");
                output.push_str(&file.size.to_string());
            }
            _ => output.push_str(line),
        }
        output.push('\n');
    }
    output
}

pub(super) fn native_nar_descriptor(key: &str) -> Result<OciDescriptor> {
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
pub(super) fn any_nar_descriptor(key: &str) -> Result<OciDescriptor> {
    if key
        .strip_prefix("nar/")
        .is_some_and(|s| s.get(..52).is_some() && s.as_bytes().get(52) == Some(&b'.'))
    {
        native_nar_descriptor(key)
    } else {
        parse_nar_key(key)
    }
}
pub(super) fn nar_key(d: &OciDescriptor) -> String {
    format!(
        "nar/{}-{}.nar",
        d.digest.strip_prefix("sha256:").unwrap(),
        d.size
    )
}
pub(super) fn parse_nar_key(key: &str) -> Result<OciDescriptor> {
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
// Content proofs are separate from availability. A store retains one
// credential scope and a bounded number of completed or in-flight proofs.
const MAX_UPLOAD_PROOFS: usize = 256;
type ProofSlot = Arc<tokio::sync::OnceCell<NarProof>>;

#[derive(Default)]
struct ProofState {
    scope: Option<(
        String,
        RegistryAuth,
        rustix::process::Uid,
        rustix::process::Uid,
    )>,
    entries: std::collections::VecDeque<(String, Compression, ProofSlot)>,
}

#[derive(Default)]
pub(super) struct UploadProofs {
    pool: ReadPool,
    state: Mutex<ProofState>,
}

impl UploadProofs {
    fn slot(
        &self,
        repository: &str,
        auth: &RegistryAuth,
        digest: &str,
        codec: Compression,
    ) -> Result<ProofSlot> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("upload state unavailable"))?;
        let (uid, euid) = (rustix::process::getuid(), rustix::process::geteuid());
        if !state
            .scope
            .as_ref()
            .is_some_and(|(repo, credential, u, e)| {
                repo == repository && credential == auth && *u == uid && *e == euid
            })
        {
            state.entries.clear();
            state.scope = Some((repository.into(), auth.clone(), uid, euid));
        }
        let entries = &mut state.entries;
        if let Some(i) = entries
            .iter()
            .position(|(d, c, _)| d == digest && *c == codec)
        {
            let entry = entries.remove(i).unwrap();
            let slot = entry.2.clone();
            entries.push_back(entry);
            return Ok(slot);
        }
        let slot = ProofSlot::default();
        if entries.len() == MAX_UPLOAD_PROOFS {
            // Pinned flights stay available to concurrent waiters. At
            // saturation fall back to an uncached verification.
            let Some(i) = entries
                .iter()
                .position(|(_, _, v)| Arc::strong_count(v) == 1)
            else {
                return Ok(slot);
            };
            entries.remove(i);
        }
        entries.push_back((digest.into(), codec, slot.clone()));
        Ok(slot)
    }
}

async fn writer(
    repository: &str,
    settings: &TransportSettings,
    uploads: Option<&UploadProofs>,
) -> Result<Registry> {
    let r = Registry::open(repository, settings, uploads.map(|u| &u.pool)).await?;
    if uploads.is_none() {
        r.transport
            .store_auth_if_needed(&r.reference, &r.auth)
            .await;
    }
    Ok(r)
}

pub async fn cache_put(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    file: File,
    size_hint: usize,
) -> Result<()> {
    cache_put_with_identity(repository, settings, key, file, size_hint, None).await
}

pub(crate) async fn cache_put_bytes(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    bytes: Vec<u8>,
    uploads: Option<&UploadProofs>,
) -> Result<()> {
    ensure_metadata_length(bytes.len() as u64)?;
    if let Some(kind) = cache_objects::kind(key) {
        ensure!(kind.is_metadata(), "build logs require streaming upload");
        return cache_objects::put_bytes(repository, settings, key, kind, bytes).await;
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported native cache write key")?;
    store_hash(hash)?;
    put_narinfo_text(
        repository,
        settings,
        hash,
        String::from_utf8(bytes)?,
        uploads,
    )
    .await
}

pub(crate) async fn cache_put_with_identity(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    mut file: File,
    size_hint: usize,
    encoded: Option<FileIdentity>,
) -> Result<()> {
    if size_hint != 0 {
        ensure!(
            file.metadata()?.len() == size_hint as u64,
            "native cache write size mismatch"
        );
    }
    if let Some(kind) = cache_objects::kind(key) {
        return cache_objects::put(repository, settings, key, kind, file, encoded).await;
    }
    if key.starts_with("nar/") {
        return put_nar(repository, settings, key, file, encoded, None).await;
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported native cache write key")?;
    store_hash(hash)?;
    file.seek(SeekFrom::Start(0))?;
    let text = read_metadata(file)?;
    put_narinfo_text(repository, settings, hash, text, None).await
}

pub(super) async fn put_nar(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    mut file: File,
    encoded: Option<FileIdentity>,
    uploads: Option<&UploadProofs>,
) -> Result<()> {
    let expected = native_nar_descriptor(key)?;
    ensure!(
        Compression::from_media_type(&expected.media_type)? == Compression::Zstd,
        "package OCI writes require zstd; use native nix copy to transcode the input cache"
    );
    let r = writer(repository, settings, uploads).await?;
    let proof = match encoded {
        Some(encoded) => NarProof::inspect_with_encoded(&mut file, Compression::Zstd, encoded)?,
        None => NarProof::inspect(&mut file, Compression::Zstd)?,
    };
    ensure!(
        proof.encoded.digest() == expected.digest,
        "native NAR key does not match encoded bytes"
    );
    let descriptor = proof.descriptor()?;
    interrupt::check()?;
    if let Some(uploads) = uploads {
        r.transport
            .push_blob_file(&r.reference, file, &descriptor)
            .await?;
        let slot = uploads.slot(repository, &r.auth, &descriptor.digest, proof.compression)?;
        let _ = slot.set(proof);
    } else {
        r.upload_blob(file, &descriptor).await?;
    }
    Ok(())
}

fn equivalent_field(key: &str, left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    match key {
        "NarHash" | "FileHash" => sha256(left).is_ok_and(|h| sha256(right).ok() == Some(h)),
        "NarSize" | "FileSize" => left
            .parse::<u64>()
            .is_ok_and(|n| right.parse::<u64>().ok() == Some(n)),
        "References" => reference_set(left) == reference_set(right),
        "CA" => narinfo_syntax::same_content_address(left, right),
        "Provenance" => serde_json::from_str::<serde_json::Value>(left)
            .is_ok_and(|v| serde_json::from_str(right).ok() == Some(v)),
        _ => false,
    }
}

fn signatures(text: &str) -> std::collections::BTreeSet<&str> {
    text.lines()
        .filter(|line| line.starts_with("Sig: "))
        .collect()
}

fn signature_update<'a>(
    previous: &str,
    candidate: &str,
    mut old: BTreeMap<&'a str, &'a str>,
    mut new: BTreeMap<&'a str, &'a str>,
) -> Result<String> {
    for map in [&mut old, &mut new] {
        if map.get("Deriver") == Some(&"unknown-deriver") {
            map.remove("Deriver");
        }
        if map.get("CA") == Some(&"") {
            map.remove("CA");
        }
        map.entry("References").or_insert("");
    }
    let existing = signatures(previous);
    let proposed = signatures(candidate);
    ensure!(
        old.len() == new.len()
            && old.iter().all(|(k, v)| new
                .get(k)
                .is_some_and(|other| equivalent_field(k, v, other)))
            && !proposed.is_empty()
            && existing.is_subset(&proposed),
        "signing conflict: current narinfo fields or signatures differ"
    );
    ensure!(previous.ends_with('\n'), "invalid signing target framing");
    let mut result = previous.to_owned();
    for line in proposed.difference(&existing) {
        result.push_str(line);
        result.push('\n');
    }
    ensure_metadata_length(result.len() as u64)?;
    Ok(result)
}

pub(super) async fn update_signatures(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    bytes: Vec<u8>,
) -> Result<()> {
    let hash = store_hash(
        key.strip_suffix(".narinfo")
            .context("expected narinfo key")?,
    )?;
    let text = String::from_utf8(bytes)?;
    let f = fields(&text)?;
    ensure!(
        f.get("Compression") == Some(&"zstd"),
        "package OCI writes require zstd"
    );
    let named = any_nar_descriptor(f.get("URL").context("missing NAR URL")?)?;
    // Re-read and verify the current typed artifact, including the config
    // bytes and its exact binding to this layer. No arbitrary put uses this.
    let (r, mut manifest, data) = narinfo_manifest(repository, settings, hash, None)
        .await
        .context("cannot read current signing target")?;
    let previous = String::from_utf8(r.config_bytes(&manifest.config, data).await?)?;
    let old = fields(&previous)?;
    let compression = check_narinfo(&old, hash, false)?;
    let layer = &manifest.layers[0];
    check_narinfo_layer(&old, compression, layer)?;
    // Nix may cache the producer's Nix32 URL. Only normalize the URL
    // after comparing its digest, codec and any declared size.
    ensure!(
        named.digest == layer.digest
            && if named.size == -1 {
                named.media_type == layer.media_type
            } else {
                named.size == layer.size
            },
        "signing conflict: current NAR layer differs"
    );
    let mut candidate = f;
    candidate.insert("URL", old["URL"]);
    let rewritten = signature_update(&previous, &text, old, candidate)?.into_bytes();
    ensure!(
        manifest.config.urls.is_none(),
        "signing cannot update external config URLs"
    );
    ensure!(
        r.transport.blob_exists(&r.reference, &layer.digest).await?,
        "native NAR blob must be uploaded before narinfo"
    );
    // Keep the verified subject, annotations, and layer descriptors.
    manifest.config.digest = digest(&rewritten);
    manifest.config.size = rewritten.len().try_into()?;
    let (bytes, config) = artifact::serialize_manifest(manifest, &rewritten)?;
    r.publish_manifest(rewritten, bytes, config).await?;
    Ok(())
}

async fn put_narinfo_text(
    repository: &str,
    settings: &TransportSettings,
    hash: &str,
    text: String,
    uploads: Option<&UploadProofs>,
) -> Result<()> {
    let f = fields(&text)?;
    check_narinfo_path(&f, hash)?;
    let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
    ensure!(
        compression == Compression::Zstd,
        "package OCI writes require zstd; use native nix copy to transcode the input cache"
    );
    let mut r = writer(repository, settings, uploads).await?;
    let mut n = any_nar_descriptor(f.get("URL").context("missing native NAR URL")?)?;
    if n.size == -1 {
        ensure!(
            n.media_type == compression.media_type(),
            "native NAR key codec mismatch"
        );
    } else {
        n.media_type = compression.media_type().into();
    }
    if let Some(size) = f.get("FileSize") {
        let size = size.parse::<i64>()?;
        ensure!(
            size >= 0 && (n.size == -1 || n.size == size),
            "invalid FileSize"
        );
        n.size = size;
    }
    let proof = publication_proof(&r, repository, &n, compression, uploads).await?;
    validate_cache_fields_map(&f, &proof)?;
    let descriptor = proof.descriptor()?;
    ensure!(
        descriptor.digest == n.digest && (n.size == -1 || descriptor.size == n.size),
        "metadata encoded descriptor mismatch"
    );
    let rewritten = rewritten_metadata(&text, &descriptor, None);
    ensure_metadata_length(rewritten.len() as u64)?;
    ensure!(proof.raw.size > 0, "invalid native NarSize");
    r.reference = Reference::with_tag(
        r.reference.registry().to_owned(),
        r.reference.repository().to_owned(),
        hash.to_owned(),
    );
    r.publish_metadata(CACHE, NARINFO, rewritten.into_bytes(), descriptor)
        .await?;
    Ok(())
}

async fn publication_proof(
    r: &Registry,
    repository: &str,
    n: &OciDescriptor,
    compression: Compression,
    uploads: Option<&UploadProofs>,
) -> Result<NarProof> {
    let slot = match uploads {
        Some(uploads) => uploads.slot(repository, &r.auth, &n.digest, compression)?,
        None => ProofSlot::default(),
    };
    let mut fetched = false;
    let proof = slot
        .get_or_try_init(|| {
            fetched = true;
            inspect_remote_proof(r, n, compression)
        })
        .await?;
    if !fetched {
        ensure!(
            r.transport.blob_exists(&r.reference, &n.digest).await?,
            "native NAR blob must be uploaded before narinfo"
        );
    }
    Ok(proof.clone())
}

// A narinfo update can refer to a previously uploaded NAR. Its decoded
// identity must still be checked, but no caller consumes the encoded bytes.
// The bounded pipe replaces the complete proof-only download file.
async fn inspect_remote_proof(
    r: &Registry,
    descriptor: &OciDescriptor,
    compression: Compression,
) -> Result<NarProof> {
    let (reader, writer) = tokio::io::duplex(256 * 1024);
    let mut reader = source::SourceReader::new(reader);
    let checked = tokio::task::spawn_blocking(move || {
        let raw =
            oci_transport::reader_identity(&mut streaming::decoder(&mut reader, compression)?)?;
        std::io::copy(&mut reader, &mut std::io::sink())?;
        Ok::<_, anyhow::Error>(raw)
    });
    let policy = recovery::policy();
    let staged =
        r.transport
            .stage_blob(&r.reference, descriptor, writer, policy.policy(), |retry| {
                tokio::time::sleep(policy.delay(retry))
            });
    let (staged, checked) = tokio::join!(staged, checked);
    Ok(NarProof {
        encoded: verified_identity(descriptor, staged?)?,
        raw: checked.context("proof decoder worker failed")??,
        compression,
    })
}

// Only use after the client has authenticated the entire encoded stream.
pub(super) fn verified_identity(descriptor: &OciDescriptor, size: u64) -> Result<FileIdentity> {
    artifact::validate_descriptor(descriptor, true)?;
    ensure!(
        descriptor.size == -1 || descriptor.size as u64 == size,
        "encoded size mismatch"
    );
    Ok(FileIdentity {
        hash: sha256(&descriptor.digest)?,
        size,
    })
}

pub async fn cache_has(repository: &str, settings: &TransportSettings, key: &str) -> Result<bool> {
    cache_has_read(repository, settings, key, None).await
}

pub(super) async fn cache_has_read(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    pool: Option<&ReadPool>,
) -> Result<bool> {
    if key.starts_with("nar/") {
        let d = any_nar_descriptor(key)?;
        let r = Registry::open(repository, settings, pool).await?;
        r.transport
            .store_auth_if_needed(&r.reference, &r.auth)
            .await;
        return match recovery::read(|| r.transport.blob_exists(&r.reference, &d.digest)).await {
            Err(error) if is_missing(&error) => Ok(false),
            result => result,
        };
    }
    if let Some(kind) = cache_objects::kind(key) {
        return match cache_objects::exists_verified(repository, settings, key, kind, pool).await {
            Ok(_) => Ok(true),
            Err(error) if is_missing(&error) => Ok(false),
            Err(error) => Err(error),
        };
    }
    if let Some(hash) = key.strip_suffix(".narinfo") {
        return match narinfo_text(repository, settings, hash, pool).await {
            Ok(_) => Ok(true),
            Err(error) if is_missing(&error) => Ok(false),
            Err(error) => Err(error),
        };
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

pub fn bounded_cache_key(key: &str) -> bool {
    match cache_objects::kind(key) {
        Some(kind) => kind.is_metadata(),
        None => key.ends_with(".narinfo"),
    }
}

pub async fn cache_get_bytes(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
) -> Result<Vec<u8>> {
    cache_get_bytes_read(repository, settings, key, None).await
}

pub(super) async fn cache_get_bytes_read(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    pool: Option<&ReadPool>,
) -> Result<Vec<u8>> {
    if let Some(kind) = cache_objects::kind(key) {
        ensure!(
            kind.is_metadata(),
            "unbounded cache payload requires a file"
        );
        return cache_objects::get_bytes(repository, settings, key, kind, pool).await;
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported cache key")?;
    Ok(narinfo_text(repository, settings, hash, pool)
        .await?
        .into_bytes())
}

pub(super) async fn cache_get_read(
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
        let r = Registry::open(repository, settings, pool).await?;
        r.transport
            .store_auth_if_needed(&r.reference, &r.auth)
            .await;
        return r.blob_optional_size(&d).await;
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported cache key")?;
    let text = narinfo_text(repository, settings, hash, pool).await?;
    let mut config = tempfile::tempfile()?;
    config.write_all(text.as_bytes())?;
    config.seek(SeekFrom::Start(0))?;
    Ok(config)
}

pub(super) async fn narinfo_text(
    repository: &str,
    settings: &TransportSettings,
    hash: &str,
    pool: Option<&ReadPool>,
) -> Result<String> {
    let (r, m, data) = narinfo_manifest(repository, settings, hash, pool).await?;
    checked_narinfo(&r, &m, data, hash, pool.is_some()).await
}

async fn checked_narinfo(
    r: &Registry,
    m: &OciImageManifest,
    data: Option<String>,
    hash: &str,
    native: bool,
) -> Result<String> {
    let bytes = r
        .config_bytes(&m.config, data)
        .await
        .context(ExistingCacheArtifact)?;
    let text = String::from_utf8(bytes)?;
    let f = fields(&text)?;
    let compression = check_narinfo(&f, hash, native)?;
    check_narinfo_layer(&f, compression, &m.layers[0])?;
    Ok(text)
}

pub(super) async fn narinfo_manifest(
    repository: &str,
    settings: &TransportSettings,
    hash: &str,
    pool: Option<&ReadPool>,
) -> Result<(Registry, OciImageManifest, Option<String>)> {
    store_hash(hash)?;
    let r = Registry::open(&format!("{repository}:{hash}"), settings, pool).await?;
    let (m, _, data) = r.manifest_with_config(CACHE, &[NARINFO]).await?;
    Ok((r, m, data))
}

pub(super) fn check_narinfo_layer(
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
pub(super) const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;
pub(super) fn ensure_metadata_size(descriptor: &OciDescriptor) -> Result<()> {
    // Typed manifest decoding has already validated the descriptor.
    ensure_metadata_length(descriptor.size as u64)
}
pub(super) fn ensure_metadata_length(length: u64) -> Result<()> {
    ensure!(
        length <= MAX_METADATA_BYTES,
        "Strata metadata exceeds 16 MiB limit"
    );
    Ok(())
}
pub(super) fn read_metadata(file: File) -> Result<String> {
    let mut bytes = Vec::new();
    file.take(MAX_METADATA_BYTES + 1).read_to_end(&mut bytes)?;
    ensure_metadata_length(bytes.len() as u64)?;
    Ok(String::from_utf8(bytes)?)
}
pub(super) fn validate_cache_descriptor(
    f: &BTreeMap<&str, &str>,
    descriptor: &OciDescriptor,
) -> Result<()> {
    // The typed manifest has already validated both descriptor shapes.
    if let Some(size) = f.get("FileSize") {
        ensure!(
            size.parse::<u64>()? == descriptor.size as u64,
            "cache FileSize descriptor mismatch"
        );
    }
    if let Some(value) = f.get("FileHash") {
        ensure!(
            sha256(value)? == sha256(&descriptor.digest)?,
            "cache FileHash descriptor mismatch"
        );
    }
    Ok(())
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativePath {
    #[serde(deserialize_with = "native_sha256")]
    nar_hash: [u8; 32],
    nar_size: u64,
    references: std::collections::BTreeSet<String>,
    ca: Option<String>,
}

fn native_sha256<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<[u8; 32], D::Error> {
    use serde::Deserialize;
    sha256(&String::deserialize(input)?).map_err(serde::de::Error::custom)
}

fn store_basename(path: &str) -> Result<&str> {
    let name = path
        .strip_prefix("/nix/store/")
        .context("invalid native store path")?;
    native_store_path_hash(name)?;
    Ok(name)
}

/// Native path-info JSON format 1, captured before starting the copy.
pub struct NativeClosure(BTreeMap<String, NativePath>);

impl NativeClosure {
    pub fn parse(json: &[u8], roots: &[String]) -> Result<Self> {
        let paths: BTreeMap<String, NativePath> = serde_json::from_slice(json)?;
        ensure!(
            !roots.is_empty() && roots.iter().all(|root| paths.contains_key(root)),
            "missing native closure root"
        );
        for (path, info) in &paths {
            store_basename(path)?;
            ensure!(
                info.nar_size > 0 && info.references.iter().all(|r| paths.contains_key(r)),
                "incomplete native closure"
            );
        }
        Ok(Self(paths))
    }
}

fn reference_set(value: &str) -> std::collections::BTreeSet<&str> {
    value.split(' ').filter(|s| !s.is_empty()).collect()
}

impl NativePath {
    fn check(&self, path: &str, f: &BTreeMap<&str, &str>) -> Result<()> {
        let refs = reference_set(f.get("References").copied().unwrap_or(""));
        ensure!(
            f.get("StorePath") == Some(&path)
                && sha256(f.get("NarHash").context("missing NarHash")?)? == self.nar_hash
                && f.get("NarSize")
                    .context("missing NarSize")?
                    .parse::<u64>()?
                    == self.nar_size
                && narinfo_syntax::same_content_address(
                    f.get("CA").copied().unwrap_or(""),
                    self.ca.as_deref().unwrap_or("")
                )
                && refs.len() == self.references.len()
                && self
                    .references
                    .iter()
                    .all(|r| refs.contains(&r["/nix/store/".len()..])),
            "published NAR identity, references or content address differ for {path}"
        );
        Ok(())
    }
}

impl Registry {
    async fn cache_reference(&self, path: String, expected: NativePath) -> Result<String> {
        // NativeClosure validated every store basename before copying.
        let hash = &path["/nix/store/".len().."/nix/store/".len() + 32];
        let r = Registry {
            reference: Reference::with_tag(
                self.reference.registry().into(),
                self.reference.repository().into(),
                hash.into(),
            ),
            transport: self
                .transport
                .try_clone_for_read(&self.reference, &self.auth)
                .context("bind receipt client")?,
            auth: self.auth.clone(),
            protocol: self.protocol.clone(),
        };
        let (manifest, digest, data) = r.manifest_with_config(CACHE, &[NARINFO]).await?;
        let text = String::from_utf8(r.config_bytes(&manifest.config, data).await?)?;
        let f = fields(&text)?;
        expected.check(&path, &f)?;
        let codec = Compression::parse(f.get("Compression").context("missing Compression")?)?;
        let layer = &manifest.layers[0];
        check_narinfo_layer(&f, codec, layer)?;
        ensure!(
            recovery::read(|| r.transport.blob_exists(&r.reference, &layer.digest)).await?,
            "published NAR unavailable for {path}"
        );
        Ok(format!(
            "{}://{}/{}@{digest}",
            self.protocol,
            self.reference.registry(),
            self.reference.repository()
        ))
    }

    /// Keep native retry settings in scope and emit nothing until every path passes.
    pub async fn cache_references(&self, closure: NativeClosure) -> Result<Vec<String>> {
        let mut refs = Vec::with_capacity(closure.0.len());
        let mut paths = closure.0.into_iter();
        let resolve = |item: Option<(String, NativePath)>| async move {
            match item {
                Some((path, info)) => self.cache_reference(path, info).await.map(Some),
                None => Ok(None),
            }
        };
        while paths.len() > 0 {
            let (a, b, c, d) = tokio::try_join!(
                resolve(paths.next()),
                resolve(paths.next()),
                resolve(paths.next()),
                resolve(paths.next())
            )?;
            refs.extend([a, b, c, d].into_iter().flatten());
        }
        Ok(refs)
    }
}

struct ImportEntry {
    metadata: std::ops::Range<u64>,
    metadata_stamp: FileStamp,
    path: std::path::PathBuf,
    stamp: FileStamp,
    snapshot: Arc<Snapshot>,
    references: Vec<String>,
}

struct Snapshot {
    path: tempfile::TempPath,
    original: NarProof,
    normalized: NarProof,
    descriptor: OciDescriptor,
}

// Account actual normalized bytes as they are written, including transcodes
// of unknown output size. Leave headroom for unrelated users of TMPDIR.
struct StagingBudget {
    used: u64,
    limit: u64,
    reserve: u64,
    next_check: u64,
}

fn available(file: &File) -> std::io::Result<u64> {
    let stat = rustix::fs::fstatvfs(file)?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

impl StagingBudget {
    fn new(file: &File) -> Result<Self> {
        let free = available(file)?;
        let reserve = (free / 10).min(1024 * 1024 * 1024);
        Ok(Self {
            used: 0,
            limit: free - reserve,
            reserve,
            next_check: 0,
        })
    }
}

struct StagingWriter<'a> {
    file: &'a mut File,
    budget: &'a mut StagingBudget,
}
impl Write for StagingWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let budget = &mut self.budget;
        if budget.used >= budget.next_check {
            let free = available(self.file)?.saturating_sub(budget.reserve);
            budget.limit = budget.limit.min(budget.used.saturating_add(free));
            budget.next_check = budget.used.saturating_add(16 * 1024 * 1024);
        }
        if bytes.len() as u64 > budget.limit.saturating_sub(budget.used) {
            return Err(std::io::Error::other(format!(
                "insufficient TMPDIR space after staging {} bytes (budget {} bytes)",
                budget.used, budget.limit
            )));
        }
        let n = self.file.write(bytes)?;
        budget.used += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

fn stage_payload(
    staging: &Path,
    input: &mut File,
    compression: Compression,
    budget: &mut StagingBudget,
) -> Result<Snapshot> {
    let mut snapshot = tempfile::NamedTempFile::new_in(staging)?;
    let output = StagingWriter {
        file: snapshot.as_file_mut(),
        budget,
    };
    let (original, normalized) =
        snapshot_import_bounded(input, compression, output).with_context(|| {
            format!(
                "invalid cache NAR or staging failure after {} bytes in TMPDIR",
                budget.used
            )
        })?;
    let descriptor = normalized.descriptor()?;
    Ok(Snapshot {
        path: snapshot.into_temp_path(),
        original,
        normalized,
        descriptor,
    })
}

fn stage_entries(
    files: &cache_files::CacheFiles,
    staging: &Path,
    metadata: &mut File,
    budget: &mut StagingBudget,
) -> Result<BTreeMap<String, ImportEntry>> {
    let mut snapshots = BTreeMap::new();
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
        let record = files.open(p)?;
        let metadata_stamp = file_stamp(&record)?;
        let text = read_metadata(record)?;
        let f = narinfo_syntax::validate(&text)?;
        let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
        let path = Path::new(f.get("URL").context("missing NAR URL")?).to_owned();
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
        let mut input = files.open(&path)?;
        let stamp = file_stamp(&input)?;
        let snapshot = match snapshots.entry((stamp, compression)) {
            std::collections::btree_map::Entry::Vacant(slot) => slot.insert(Arc::new(
                stage_payload(staging, &mut input, compression, budget)?,
            )),
            std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
        };
        ensure!(
            file_stamp(&input)? == stamp,
            "cache payload changed during preflight"
        );
        validate_cache_fields_map(&f, &snapshot.original)?;
        let rewritten = rewritten_metadata(
            &text,
            &snapshot.descriptor,
            (compression != Compression::Zstd).then_some(&snapshot.normalized.encoded),
        );
        ensure_metadata_length(rewritten.len() as u64)?;
        let start = metadata.stream_position()?;
        StagingWriter {
            file: metadata,
            budget,
        }
        .write_all(rewritten.as_bytes())
        .context("cannot stage cache metadata in TMPDIR")?;
        entries.insert(
            basename.to_owned(),
            ImportEntry {
                metadata: start..start + rewritten.len() as u64,
                metadata_stamp,
                path,
                stamp,
                snapshot: snapshot.clone(),
                references,
            },
        );
    }
    // Each file now lives only until its last dependent publication.
    drop(snapshots);
    ensure!(!entries.is_empty(), "cache contains no narinfo files");
    Ok(entries)
}

impl ImportEntry {
    fn check_current(&self, files: &cache_files::CacheFiles, hash: &str) -> Result<()> {
        ensure!(
            file_stamp(&files.open(&self.path)?)? == self.stamp,
            "cache payload changed after closure preflight"
        );
        ensure!(
            file_stamp(&files.open(Path::new(&format!("{hash}.narinfo")))?)? == self.metadata_stamp,
            "cache metadata changed after closure preflight"
        );
        Ok(())
    }
}

pub async fn publish_cache(
    repository: &str,
    settings: &TransportSettings,
    directory: &Path,
) -> Result<Vec<String>> {
    validate_cache_destination(repository)?;
    let files = cache_files::CacheFiles::new(directory)?;
    // Close completed snapshots during preflight. Large closures must not
    // require an open file descriptor per path.
    let staging = tempfile::tempdir()?;
    let mut metadata = tempfile::tempfile_in(staging.path())?;
    let mut budget = StagingBudget::new(&metadata)?;
    let mut entries = stage_entries(&files, staging.path(), &mut metadata, &mut budget)?;
    let mut remaining = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (basename, entry) in &entries {
        let mut count = 0usize;
        for reference in &entry.references {
            ensure!(
                entries.contains_key(reference),
                "cache closure is incomplete"
            );
            if reference != basename {
                count += 1;
                dependents
                    .entry(reference.as_str())
                    .or_default()
                    .push(basename.as_str());
            }
        }
        remaining.insert(basename.as_str(), count);
    }
    let mut ready: std::collections::BTreeSet<&str> = remaining
        .iter()
        .filter_map(|(name, count)| (*count == 0).then_some(*name))
        .collect();
    let mut order = Vec::with_capacity(entries.len());
    while let Some(name) = ready.pop_first() {
        order.push(name.to_owned());
        for dependent in dependents.get(name).into_iter().flatten() {
            let count = remaining.get_mut(dependent).unwrap();
            *count -= 1;
            if *count == 0 {
                ready.insert(*dependent);
            }
        }
    }
    ensure!(
        order.len() == entries.len(),
        "cyclic cache references require explicit support"
    );
    drop(dependents);
    drop(remaining);
    let mut published = vec![];
    let mut r = Registry::open(repository, settings, None).await?;
    r.transport
        .store_auth_if_needed(&r.reference, &r.auth)
        .await;
    for basename in order {
        let hash = native_store_path_hash(&basename)?;
        let entry = entries.remove(&basename).unwrap();
        // Recheck each binding, but upload only from the private snapshot.
        entry.check_current(&files, hash)?;
        let ImportEntry {
            metadata: range,
            snapshot,
            ..
        } = entry;
        let mut text = vec![0; (range.end - range.start) as usize];
        metadata.seek(SeekFrom::Start(range.start))?;
        metadata.read_exact(&mut text)?;
        let file = File::open(&snapshot.path)?;
        let descriptor = &snapshot.descriptor;
        r.reference = Reference::with_tag(
            r.reference.registry().into(),
            r.reference.repository().into(),
            hash.into(),
        );
        r.upload_blob(file, descriptor).await?;
        published.push(
            r.publish_metadata(CACHE, NARINFO, text, descriptor.clone())
                .await?,
        );
    }
    Ok(published)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FileStamp {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn file_stamp(input: &File) -> Result<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let m = input.metadata()?;
    Ok(FileStamp {
        device: m.dev(),
        inode: m.ino(),
        size: m.len(),
        modified: (m.mtime(), m.mtime_nsec()),
        changed: (m.ctime(), m.ctime_nsec()),
    })
}

/// Read the confined input once. Verify its original metadata against the
/// first proof and use the second proof for the private upload snapshot.
#[cfg(test)]
pub(super) fn snapshot_import(
    input: &mut File,
    compression: Compression,
    output: &mut File,
) -> Result<(NarProof, NarProof)> {
    let mut budget = StagingBudget::new(output)?;
    snapshot_import_bounded(
        input,
        compression,
        StagingWriter {
            file: output,
            budget: &mut budget,
        },
    )
}

fn snapshot_import_bounded(
    input: &mut File,
    compression: Compression,
    output: StagingWriter<'_>,
) -> Result<(NarProof, NarProof)> {
    input.rewind()?;
    let mut writer = oci_transport::IdentityWriter::new(output);
    if compression == Compression::Zstd {
        let mut encoded = nar::Tee(input, &mut writer);
        let raw = oci_transport::inspect_identity(
            &mut streaming::decoder(&mut encoded, compression)?,
            nar::validate,
        )?;
        std::io::copy(&mut encoded, &mut std::io::sink())?;
        let proof = NarProof {
            encoded: writer.finish().1,
            raw,
            compression,
        };
        return Ok((proof.clone(), proof));
    }

    let mut encoder = zstd::stream::write::Encoder::new(writer, 3)?;
    let mut transcode = |reader: &mut dyn Read| {
        oci_transport::inspect_identity(&mut nar::Tee(reader, &mut encoder), nar::validate)
    };
    let (encoded, raw) = if compression == Compression::None {
        let raw = transcode(input)?;
        (raw.clone(), raw)
    } else {
        let mut checked = oci_transport::IdentityWriter::new(std::io::sink());
        let mut encoded = nar::Tee(input, &mut checked);
        let raw = transcode(&mut streaming::decoder(&mut encoded, compression)?)?;
        std::io::copy(&mut encoded, &mut std::io::sink())?;
        (checked.finish().1, raw)
    };
    let original = NarProof {
        encoded,
        raw,
        compression,
    };
    let (file, encoded) = encoder.finish()?.finish();
    let normalized = NarProof::inspect_with_encoded(file.file, Compression::Zstd, encoded)?;
    ensure!(
        normalized.raw == original.raw,
        "transcoded package NAR identity mismatch"
    );
    Ok((original, normalized))
}

#[cfg(test)]
mod tempfile_followup_tests {
    use super::*;

    #[test]
    fn upload_proofs_are_reusable_and_local_to_the_repository_and_store() {
        let uploads = UploadProofs::default();
        let raw = oci_transport::reader_identity(&mut b"nar".as_slice()).unwrap();
        let digest = raw.digest();
        let proof = NarProof {
            encoded: raw.clone(),
            raw,
            compression: Compression::None,
        };
        let auth = RegistryAuth::Anonymous;
        let slot = |repo: &str, digest: &str| {
            uploads
                .slot(repo, &auth, digest, Compression::None)
                .unwrap()
        };
        let shared = slot("one", &digest);
        shared.set(proof.clone()).unwrap();
        assert_eq!(slot("one", &digest).get(), Some(&proof));
        assert!(slot("one", "other").get().is_none());
        assert!(
            uploads
                .slot("one", &auth, &digest, Compression::Zstd)
                .unwrap()
                .get()
                .is_none()
        );
        assert!(
            UploadProofs::default()
                .slot("one", &auth, &digest, Compression::None)
                .unwrap()
                .get()
                .is_none()
        );
        for n in 0..MAX_UPLOAD_PROOFS + 3 {
            drop(
                uploads
                    .slot("one", &auth, &n.to_string(), Compression::None)
                    .unwrap(),
            );
        }
        assert_eq!(
            uploads.state.lock().unwrap().entries.len(),
            MAX_UPLOAD_PROOFS
        );
        assert_eq!(slot("one", &digest).get(), Some(&proof));
        assert!(slot("two", &digest).get().is_none());
        slot("two", &digest).set(proof).unwrap();
        assert!(
            uploads
                .slot(
                    "two",
                    &RegistryAuth::Basic("fixture".into(), "changed".into()),
                    &digest,
                    Compression::None
                )
                .unwrap()
                .get()
                .is_none()
        );
    }

    #[test]
    fn concurrent_publication_misses_share_one_verified_read_but_require_availability() {
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let codec = Compression::Zstd;
        let descriptor = artifact::config_descriptor(codec.media_type(), &encoded).unwrap();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, encoded),
            ("HEAD", 200, vec![]),
            ("HEAD", 404, vec![]),
        ]);
        let uploads = UploadProofs::default();
        runtime().unwrap().block_on(async {
            let r = writer(&repo, &Default::default(), Some(&uploads))
                .await
                .unwrap();
            let read = || publication_proof(&r, &repo, &descriptor, codec, Some(&uploads));
            let (a, b) = tokio::try_join!(read(), read()).unwrap();
            assert_eq!(a, b);
            assert_eq!(a.raw.digest(), digest(&raw));
            assert!(
                read()
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("must be uploaded")
            );
        });
        server.join().unwrap();
    }

    #[test]
    fn missing_signing_target_stops_after_the_manifest_read() {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let repository = format!("oci+http://{}/cache", listener.local_addr().unwrap());
        let hash = "00000000000000000000000000000000";
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(&socket).lines();
            assert_eq!(
                lines.next().unwrap().unwrap(),
                format!("GET /v2/cache/manifests/{hash} HTTP/1.1")
            );
            for line in lines {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            write!(
                socket,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
        });
        let layer =
            artifact::config_descriptor("application/vnd.nix.nar+zstd", b"fixture").unwrap();
        let text = format!(
            "StorePath: /nix/store/{hash}-item\nURL: {}\nCompression: zstd\nSig: fixture:c2ln\n",
            nar_key(&layer)
        );
        let error = runtime()
            .unwrap()
            .block_on(update_signatures(
                &repository,
                &Default::default(),
                &format!("{hash}.narinfo"),
                text.into_bytes(),
            ))
            .unwrap_err();
        assert_eq!(error.to_string(), "cannot read current signing target");
        server.join().unwrap();
    }

    #[test]
    fn signature_only_requires_exact_fields_and_retains_existing_signatures() {
        fn signature_only(a: &str, b: &str) -> Result<bool> {
            Ok(signature_update(a, b, fields(a)?, fields(b)?).is_ok())
        }
        let original = "StorePath: /nix/store/example\nURL: nar/a\nNarHash: raw\nNarSize: 12\nFileHash: encoded\nFileSize: 8\nCompression: zstd\nReferences: ref\nExtension: value\nSig: original\n";
        let signed = format!("{original}Sig: new\n");
        assert!(signature_only(original, &signed).unwrap());
        assert!(!signature_only(&format!("{original}Sig: concurrent\n"), &signed).unwrap());
        assert!(!signature_only(&format!("{original}Provenance: vendor\n"), &signed).unwrap());
        for field in original.lines() {
            assert!(
                !signature_only(original, &signed.replace(field, &format!("{field}changed")))
                    .unwrap()
            );
        }
        assert!(signature_only(original, &format!("{signed}NarHash: duplicate\n")).is_err());
    }

    #[test]
    fn proof_only_reader_keeps_both_identities_without_a_file() {
        let raw = b"decoded proof payload";
        for compression in [Compression::None, Compression::Zstd, Compression::Xz] {
            let encoded = match compression {
                Compression::None => raw.to_vec(),
                Compression::Zstd => zstd::stream::encode_all(raw.as_slice(), 3).unwrap(),
                Compression::Xz => {
                    let mut output = Vec::new();
                    let mut encoder = xz2::write::XzEncoder::new(&mut output, 6);
                    encoder.write_all(raw).unwrap();
                    encoder.finish().unwrap();
                    output
                }
            };
            let mut input = encoded.as_slice();
            let decoded = oci_transport::reader_identity(
                &mut streaming::decoder(&mut input, compression).unwrap(),
            )
            .unwrap();
            assert_eq!(decoded.digest(), artifact::digest(raw));
            assert_eq!(decoded.size, raw.len() as u64);
            let mut descriptor =
                artifact::config_descriptor(compression.media_type(), &encoded).unwrap();
            let size = encoded.len() as u64;
            assert!(verified_identity(&descriptor, size + 1).is_err());
            descriptor.size = -1;
            let identity = verified_identity(&descriptor, size).unwrap();
            assert_eq!(identity.digest(), artifact::digest(&encoded));
            assert_eq!(identity.size, size);
        }
        assert!(
            oci_transport::reader_identity(
                &mut streaming::decoder(&mut &b"bad xz"[..], Compression::Xz).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn normalized_import_checks_mutation_before_upload() {
        for compression in [Compression::None, Compression::Xz, Compression::Zstd] {
            let raw = oci_transport::spool(&mut nar::regular_file().as_slice()).unwrap();
            let mut input = encode(raw, compression).unwrap();
            let expected = NarProof::inspect(&mut input, compression).unwrap();
            let stamp = file_stamp(&input).unwrap();
            let mut output = tempfile::tempfile().unwrap();
            let (original, proof) = snapshot_import(&mut input, compression, &mut output).unwrap();
            assert_eq!(original, expected);
            assert_eq!(proof.raw, expected.raw);
            assert_eq!(proof.compression, Compression::Zstd);
            input.set_len(0).unwrap();
            input.rewind().unwrap();
            input.write_all(b"changed").unwrap();
            input.flush().unwrap();
            assert_ne!(stamp, file_stamp(&input).unwrap());
            assert_eq!(proof.encoded, file_identity(&mut output).unwrap());
            assert!(
                snapshot_import(&mut input, compression, &mut tempfile::tempfile().unwrap())
                    .is_err()
            );
        }
    }
}

#[cfg(test)]
mod publication_tests {
    use super::*;

    #[test]
    fn cache_destination_is_repository_only() {
        for scheme in ["oci", "oci+http", "https", "http"] {
            let repo = format!("{scheme}://localhost:5000/team/cache");
            validate_cache_destination(&repo).unwrap();
            let digest = format!("@sha256:{}", "a".repeat(64));
            for selector in [":release", ":latest", &digest, &format!(":release{digest}")] {
                assert!(validate_cache_destination(&format!("{repo}{selector}")).is_err());
            }
        }
    }

    #[test]
    fn native_receipts_bind_the_closure_before_copy() {
        let name = "00000000000000000000000000000000-example";
        let path = format!("/nix/store/{name}");
        let raw = FileIdentity {
            hash: [42; 32],
            size: 7,
        };
        let ca = format!("fixed:r:sha256:{}", nix_base32(&raw.hash));
        let json = serde_json::json!({&path: {"narHash":raw.sri(), "narSize":7, "references":[path], "ca":ca}});
        let bytes = serde_json::to_vec(&json).unwrap();
        assert!(NativeClosure::parse(&bytes, &["missing".into()]).is_err());
        let snapshot = NativeClosure::parse(&bytes, std::slice::from_ref(&path)).unwrap();
        let info = &snapshot.0[&path];
        let text = format!(
            "StorePath: {path}\nNarSize: 7\nNarHash: {}\nReferences: {name}\nCA: {ca}\n",
            raw.digest()
        );
        info.check(&path, &fields(&text).unwrap()).unwrap();
        for (key, value) in [
            ("StorePath", "other"),
            ("NarHash", &digest(b"another")),
            ("NarSize", "8"),
            ("References", ""),
            ("CA", ""),
        ] {
            let mut f = fields(&text).unwrap();
            f.insert(key, value);
            assert!(info.check(&path, &f).is_err(), "{key}");
        }
    }
}

#[cfg(test)]
mod staging_tests {
    use super::*;

    #[test]
    fn shared_input_is_staged_once_and_each_binding_is_rechecked() {
        let cache = tempfile::tempdir().unwrap();
        let stage = tempfile::tempdir().unwrap();
        let raw = nar::regular_file();
        let payload = cache.path().join("a");
        std::fs::write(&payload, &raw).unwrap();
        std::fs::hard_link(&payload, cache.path().join("b")).unwrap();
        for name in ["a", "b"] {
            let hash = name.repeat(32);
            let text = format!(
                "StorePath: /nix/store/{hash}-item\nURL: {name}\nCompression: none\nNarHash: {}\nNarSize: {}\n",
                digest(&raw),
                raw.len()
            );
            std::fs::write(cache.path().join(format!("{hash}.narinfo")), text).unwrap();
        }
        let files = cache_files::CacheFiles::new(cache.path()).unwrap();
        let mut metadata = tempfile::tempfile().unwrap();
        let mut budget = StagingBudget::new(&metadata).unwrap();
        let mut entries = stage_entries(&files, stage.path(), &mut metadata, &mut budget).unwrap();
        let first = entries.pop_first().unwrap().1;
        let last = entries.pop_first().unwrap().1;
        assert!(Arc::ptr_eq(&first.snapshot, &last.snapshot));
        let path = first.snapshot.path.to_path_buf();
        assert_eq!(
            budget.used,
            metadata.metadata().unwrap().len() + path.metadata().unwrap().len()
        );
        first.check_current(&files, &"a".repeat(32)).unwrap();
        std::fs::write(
            cache.path().join(format!("{}.narinfo", "a".repeat(32))),
            "updated",
        )
        .unwrap();
        assert!(first.check_current(&files, &"a".repeat(32)).is_err());
        drop(first);
        assert!(path.exists());
        last.check_current(&files, &"b".repeat(32)).unwrap();
        std::fs::write(payload, "changed").unwrap();
        assert!(last.check_current(&files, &"b".repeat(32)).is_err());
        drop(last);
        assert!(!path.exists());
    }

    #[test]
    fn staging_budget_applies_across_files_before_writing() {
        let mut budget = StagingBudget {
            used: 0,
            limit: 5,
            reserve: 0,
            next_check: 0,
        };
        let mut a = tempfile::tempfile().unwrap();
        let mut b = tempfile::tempfile().unwrap();
        StagingWriter {
            file: &mut a,
            budget: &mut budget,
        }
        .write_all(b"123")
        .unwrap();
        let error = StagingWriter {
            file: &mut b,
            budget: &mut budget,
        }
        .write_all(b"456")
        .unwrap_err();
        assert!(error.to_string().contains("after staging 3 bytes"));
        assert_eq!(b.metadata().unwrap().len(), 0);
    }

    #[test]
    fn signing_retains_equivalent_imported_values() {
        let raw = FileIdentity {
            hash: [42; 32],
            size: 7,
        };
        let original = format!(
            "NarHash: {}\nNarSize: 007\nFileHash: {}\nDeriver: unknown-deriver\nCA: fixed:r:{}\nSig: old\n",
            raw.sri(),
            raw.digest(),
            raw.digest()
        );
        let canonical = format!("sha256:{}", nix_base32(&raw.hash));
        let candidate = format!(
            "NarHash: {canonical}\nNarSize: 7\nReferences: \nFileHash: {canonical}\nCA: fixed:r:{canonical}\nSig: new\nSig: old\n"
        );
        let updated = signature_update(
            &original,
            &candidate,
            fields(&original).unwrap(),
            fields(&candidate).unwrap(),
        )
        .unwrap();
        assert_eq!(updated, format!("{original}Sig: new\n"));
        assert!(equivalent_field("References", "b a", "a b"));
        assert!(!equivalent_field("References", "b a", "a"));
    }
}
