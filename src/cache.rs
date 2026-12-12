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
pub(super) fn check_narinfo(f: &BTreeMap<&str, &str>, hash: &str) -> Result<Compression> {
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
pub(super) fn validate_cache_fields(text: &str, proof: &NarProof) -> Result<()> {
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
pub(super) fn package_metadata(text: &str, proof: &NarProof) -> Result<String> {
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

pub(super) async fn cache_has_read(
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

pub(super) async fn narinfo_manifest(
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
