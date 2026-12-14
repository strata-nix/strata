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
pub(super) fn hash_matches(value: &str, identity: &FileIdentity) -> bool {
    value == identity.sri()
        || value == identity.digest()
        || value == format!("sha256:{}", nix_base32(&identity.hash))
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
pub(super) fn rewritten_metadata(text: &str, descriptor: &OciDescriptor) -> String {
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
pub(super) fn package_metadata(
    text: &str,
    compression: Compression,
    proof: &NarProof,
) -> Result<String> {
    let rewritten = rewritten_metadata(text, &proof.descriptor()?);
    if compression == Compression::Zstd {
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
// One native store owns proofs for the duration of its copy. A proof
// authenticates content, never continued availability or registry access.
#[derive(Default)]
pub(super) struct UploadProofs(Mutex<BTreeMap<(String, String), NarProof>>);

impl UploadProofs {
    fn remember(&self, repository: &str, proof: NarProof) -> Result<()> {
        self.0
            .lock()
            .map_err(|_| anyhow::anyhow!("upload state unavailable"))?
            .insert((repository.into(), proof.encoded.digest()), proof);
        Ok(())
    }

    fn lookup(&self, repository: &str, digest: &str) -> Result<Option<NarProof>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("upload state unavailable"))?
            .get(&(repository.into(), digest.into()))
            .cloned())
    }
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
    let r = Registry::open(repository, settings, None).await?;
    r.transport
        .store_auth_if_needed(&r.reference, &r.auth)
        .await;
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
        uploads.remember(repository, proof)?;
    } else {
        r.upload_blob(file, &descriptor).await?;
    }
    Ok(())
}

fn signature_only(previous: &str, candidate: &str) -> Result<bool> {
    // Include every field, even extensions. A stale SDK cache must never
    // authorize a different descriptor, decoded identity, or reference set.
    if fields(previous)? != fields(candidate)? {
        return Ok(false);
    }
    let signatures = candidate
        .lines()
        .filter(|line| line.starts_with("Sig: "))
        .collect::<std::collections::BTreeSet<_>>();
    Ok(!signatures.is_empty()
        && previous
            .lines()
            .filter(|line| line.starts_with("Sig: "))
            .all(|line| signatures.contains(line)))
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
    let (r, manifest, data) = narinfo_manifest(repository, settings, hash, None)
        .await
        .context("cannot read current signing target")?;
    let previous = checked_narinfo(&r, &manifest, data, hash, false).await?;
    let layer = manifest
        .layers
        .into_iter()
        .next()
        .context("missing NAR layer")?;
    // Nix may cache the producer's Nix32 URL. Compare the digest and any
    // encoded size before normalizing it to the verified OCI spelling.
    let rewritten = rewritten_metadata(&text, &layer);
    if named.digest != layer.digest
        || (named.size == -1 && named.media_type != layer.media_type)
        || (named.size >= 0 && named.size != layer.size)
        || !signature_only(&previous, &rewritten)?
    {
        bail!("signing conflict: current narinfo fields or signatures differ");
    }
    ensure_metadata_length(rewritten.len() as u64)?;
    ensure!(
        r.transport.blob_exists(&r.reference, &layer.digest).await?,
        "native NAR blob must be uploaded before narinfo"
    );
    r.publish_metadata(CACHE, NARINFO, rewritten.into_bytes(), layer)
        .await?;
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
    let mut r = Registry::open(repository, settings, None).await?;
    r.transport
        .store_auth_if_needed(&r.reference, &r.auth)
        .await;
    let mut n = any_nar_descriptor(f.get("URL").context("missing native NAR URL")?)?;
    n.media_type = compression.media_type().into();
    if let Some(size) = f.get("FileSize") {
        n.size = size.parse()?;
        ensure!(n.size >= 0, "invalid FileSize");
    }
    let known = uploads
        .map(|p| p.lookup(repository, &n.digest))
        .transpose()?
        .flatten();
    let proof = if let Some(proof) = known {
        ensure!(
            r.transport.blob_exists(&r.reference, &n.digest).await?,
            "native NAR blob must be uploaded before narinfo"
        );
        proof
    } else {
        let proof = inspect_remote_proof(&r, &n, compression).await?;
        if let Some(uploads) = uploads {
            uploads.remember(repository, proof.clone())?;
        }
        proof
    };
    validate_cache_fields_map(&f, &proof)?;
    let descriptor = proof.descriptor()?;
    ensure!(
        descriptor.digest == n.digest && (n.size == -1 || descriptor.size == n.size),
        "metadata encoded descriptor mismatch"
    );
    let rewritten = rewritten_metadata(&text, &descriptor);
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
    let mut hash = [0; 32];
    for (i, slot) in hash.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&descriptor.digest[7 + i * 2..9 + i * 2], 16)?;
    }
    Ok(FileIdentity { hash, size })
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
    artifact::validate_descriptor(descriptor, false)?;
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
            hash_matches(
                value,
                &verified_identity(descriptor, descriptor.size as u64)?
            ),
            "cache FileHash descriptor mismatch"
        );
    }
    Ok(())
}
impl Registry {
    /// Nix copy does not report manifest digests. Resolve the resulting
    /// closure tags using one client, without downloading their NARs.
    pub async fn cache_references(&mut self, paths: &str) -> Result<Vec<String>> {
        let mut refs = Vec::new();
        for path in paths.lines() {
            let basename = path
                .strip_prefix("/nix/store/")
                .context("invalid native store path")?;
            let hash = native_store_path_hash(basename)?;
            self.reference = Reference::with_tag(
                self.reference.registry().into(),
                self.reference.repository().into(),
                hash.into(),
            );
            let (manifest, digest, data) = self.manifest_with_config(CACHE, &[NARINFO]).await?;
            let text = checked_narinfo(self, &manifest, data, hash, false).await?;
            ensure!(
                text.lines()
                    .any(|line| line.strip_prefix("StorePath: ") == Some(path)),
                "published path mismatch"
            );
            refs.push(format!(
                "{}://{}/{}@{digest}",
                self.protocol,
                self.reference.registry(),
                self.reference.repository()
            ));
        }
        ensure!(!refs.is_empty(), "empty native closure");
        Ok(refs)
    }
}

struct ImportEntry {
    text: String,
    path: std::path::PathBuf,
    stamp: FileStamp,
    snapshot: tempfile::TempPath,
    references: Vec<String>,
    descriptor: OciDescriptor,
}

pub async fn publish_cache(
    repository: &str,
    settings: &TransportSettings,
    directory: &Path,
) -> Result<Vec<String>> {
    validate_registry_reference(repository)?;
    let files = cache_files::CacheFiles::new(directory)?;
    // Close completed snapshots during preflight. Large closures must not
    // require an open file descriptor per path.
    let staging = tempfile::tempdir()?;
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
        let mut snapshot = tempfile::NamedTempFile::new_in(staging.path())?;
        let (original, normalized) =
            snapshot_import(&mut input, compression, snapshot.as_file_mut())
                .context("invalid cache NAR")?;
        ensure!(
            file_stamp(&input)? == stamp,
            "cache payload changed during preflight"
        );
        validate_cache_fields_map(&f, &original)?;
        let rewritten = package_metadata(&text, compression, &normalized)?;
        ensure_metadata_length(rewritten.len() as u64)?;
        entries.insert(
            basename.to_owned(),
            ImportEntry {
                text: rewritten,
                path,
                stamp,
                snapshot: snapshot.into_temp_path(),
                references,
                descriptor: normalized.descriptor()?,
            },
        );
    }
    ensure!(!entries.is_empty(), "cache contains no narinfo files");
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
    let mut published = vec![];
    let mut r = Registry::open(repository, settings, None).await?;
    r.transport
        .store_auth_if_needed(&r.reference, &r.auth)
        .await;
    for basename in order {
        let hash = native_store_path_hash(&basename)?;
        let ImportEntry {
            text,
            path,
            stamp,
            snapshot,
            descriptor,
            ..
        } = entries.remove(&basename).unwrap();
        // Check for replacement or edits, but never upload from the mutable tree.
        ensure!(
            file_stamp(&files.open(&path)?)? == stamp,
            "cache payload changed after closure preflight"
        );
        let file = File::open(&snapshot)?;
        r.reference = Reference::with_tag(
            r.reference.registry().into(),
            r.reference.repository().into(),
            hash.into(),
        );
        r.upload_blob(file, &descriptor).await?;
        published.push(
            r.publish_metadata(CACHE, NARINFO, text.into_bytes(), descriptor)
                .await?,
        );
    }
    Ok(published)
}

#[derive(Debug, PartialEq, Eq)]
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
pub(super) fn snapshot_import(
    input: &mut File,
    compression: Compression,
    output: &mut File,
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
    let normalized = NarProof::inspect_with_encoded(file, Compression::Zstd, encoded)?;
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
        uploads.remember("one", proof.clone()).unwrap();
        for _ in 0..2 {
            assert_eq!(
                uploads.lookup("one", &digest).unwrap().as_ref(),
                Some(&proof)
            );
        }
        assert!(uploads.lookup("two", &digest).unwrap().is_none());
        assert!(uploads.lookup("one", "other").unwrap().is_none());
        assert!(
            UploadProofs::default()
                .lookup("one", &digest)
                .unwrap()
                .is_none()
        );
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
