use super::*;
use artifact::Decoder;
use oci_client::client::Sha256Digest;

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
// native name.
pub(super) fn native_store_path_hash(basename: &str) -> Result<&str> {
    let (hash, name) = basename
        .split_once('-')
        .context("invalid native store path basename")?;
    store_hash(hash)?;
    check_store_name(name)?;
    Ok(hash)
}

fn check_store_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 211
            && !matches!(name.split('-').next(), Some("." | ".."))
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-._?=".contains(&b)),
        "invalid native store path name"
    );
    Ok(())
}
// Both SDKs find the first colon and start the value two bytes later.
fn field(line: &str) -> Result<(&str, &str)> {
    let (name, rest) = line.split_once(':').context("invalid narinfo line")?;
    Ok((
        name,
        rest.strip_prefix(' ')
            .context("invalid narinfo separator")?,
    ))
}

pub fn fields(text: &str) -> Result<BTreeMap<&str, &str>> {
    fields_with_signatures(text, |_, _| Ok(()))
}

pub(super) fn fields_with_signatures<'a>(
    text: &'a str,
    mut signature: impl FnMut(&'a str, &'a str) -> Result<()>,
) -> Result<BTreeMap<&'a str, &'a str>> {
    let mut fields = BTreeMap::new();
    for line in narinfo_syntax::framed_lines(text)? {
        let (k, v) = field(line)?;
        if k == "Sig" {
            signature(line, v)?;
        } else {
            ensure!(fields.insert(k, v).is_none(), "duplicate narinfo field");
        }
    }
    Ok(fields)
}

#[cfg(test)]
thread_local! {
    pub(super) static HASH_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn sha256(value: &str) -> Result<[u8; 32]> {
    #[cfg(test)]
    HASH_DECODES.set(HASH_DECODES.get() + 1);
    let decode = |text: &str| -> Result<[u8; 32]> {
        narinfo_syntax::native_base64(text)?
            .try_into()
            .ok()
            .context("invalid SHA-256 length")
    };
    // Both native parseAnyHelper implementations try ':' before SRI.
    let Some((algorithm, value)) = value.split_once(':') else {
        return decode(value.strip_prefix("sha256-").context("expected SHA-256")?);
    };
    ensure!(algorithm == "sha256", "expected SHA-256");
    if value.len() == 44 {
        return decode(value);
    }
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
fn check_path(path: Option<&str>, hash: &str, standalone: bool) -> Result<()> {
    // The key already supplied a validated store hash. Nix parses the name
    // on plugin routes, while standalone callers need the complete basename.
    let name = path
        .context("missing StorePath")?
        .strip_prefix("/nix/store/")
        .and_then(|s| s.strip_prefix(hash))
        .and_then(|s| s.strip_prefix('-'))
        .context("narinfo store path mismatch")?;
    if standalone {
        return check_store_name(name);
    }
    ensure!(!name.contains('/'), "narinfo store path mismatch");
    Ok(())
}
pub(super) fn check_narinfo(f: &BTreeMap<&str, &str>, hash: &str) -> Result<(Compression, u64)> {
    check_path(f.get("StorePath").copied(), hash, false)?;
    let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
    ensure!(f.contains_key("NarHash"), "incomplete narinfo");
    let size = nar_size(f)?;
    ensure!(nar::possible_size(size), "invalid native NarSize");
    Ok((compression, size))
}

fn nar_size(f: &BTreeMap<&str, &str>) -> Result<u64> {
    let size = f
        .get("NarSize")
        .context("missing NarSize")?
        .parse::<u64>()?;
    ensure!(size > 0, "invalid native NarSize");
    Ok(size)
}

fn declared_nar(f: &BTreeMap<&str, &str>) -> Result<FileIdentity> {
    Ok(FileIdentity {
        hash: sha256(f.get("NarHash").context("missing NarHash")?)
            .context("invalid native NarHash")?,
        size: nar_size(f)?,
    })
}

fn check_file_hash(declared: Option<[u8; 32]>, hash: [u8; 32]) -> Result<()> {
    ensure!(
        declared.is_none_or(|h| h == hash),
        "native FileHash does not match encoded NAR"
    );
    Ok(())
}

#[cfg(test)]
pub(super) fn validate_cache_fields(text: &str, proof: &NarProof) -> Result<()> {
    let f = fields(text)?;
    let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
    ImportFields::parse(text, &f, compression)?.validate(compression, proof)
}

struct ImportFields {
    raw: FileIdentity,
    file_hash: Option<[u8; 32]>,
    file_size: Option<u64>,
    rewrite: ImportRewriteLength,
}

impl ImportFields {
    fn parse(text: &str, f: &BTreeMap<&str, &str>, compression: Compression) -> Result<Self> {
        let raw = declared_nar(f)?;
        let file_hash = match f.get("FileHash") {
            Some(value) if compression == Compression::None && Some(value) == f.get("NarHash") => {
                Some(raw.hash)
            }
            Some(value) => Some(sha256(value).context("invalid native FileHash")?),
            None => None,
        };
        let declared = Self {
            raw,
            file_hash,
            file_size: f.get("FileSize").map(|v| v.parse()).transpose()?,
            rewrite: ImportRewriteLength::new(text, f, compression),
        };
        if compression == Compression::None {
            check_file_hash(declared.file_hash, declared.raw.hash)?;
            declared.check_size(declared.raw.size)?;
        } else if let Some(size) = declared.file_size {
            compression.check_package_size(size, Decoder::Auto)?;
        }
        Ok(declared)
    }

    fn check_size(&self, size: u64) -> Result<()> {
        ensure!(
            size > 0 && self.file_size.is_none_or(|n| n == size),
            "native FileSize does not match encoded NAR"
        );
        Ok(())
    }

    fn validate(&self, compression: Compression, proof: &NarProof) -> Result<()> {
        self.check_size(proof.encoded.size)?;
        check_file_hash(self.file_hash, proof.encoded.hash)?;
        validate_proof_fields(&self.raw, compression, proof)
    }
}

fn validate_proof_fields(
    raw: &FileIdentity,
    compression: Compression,
    proof: &NarProof,
) -> Result<()> {
    ensure!(
        compression == proof.compression,
        "cache compression does not match NAR layer"
    );
    ensure!(
        raw.hash == proof.raw.hash,
        "native NarHash does not match decoded NAR"
    );
    ensure!(
        raw.size == proof.raw.size,
        "native NarSize does not match decoded NAR"
    );
    Ok(())
}

// Import preflight has validated framing, separators and unique fields.
pub(super) fn rewritten_metadata(
    text: String,
    descriptor: &OciDescriptor,
    transcoded: Option<&FileIdentity>,
) -> Result<Vec<u8>> {
    #[derive(Default)]
    struct Edit {
        value: Cow<'static, str>,
        following: std::ops::Range<usize>,
        destination: usize,
    }

    // Each edit owns the unchanged bytes up to the next edited value.
    let mut edits: [Edit; 4] = Default::default();
    let mut count: usize = 0;
    let mut len = text.len();
    for line in text.lines() {
        let (key, old) = field(line)?;
        let value = match (key, transcoded) {
            ("URL", _) => Cow::Owned(nar_key(descriptor)),
            ("Compression", Some(_)) => Cow::Borrowed("zstd"),
            ("FileHash", Some(file)) => Cow::Owned(format!("sha256:{}", nix_base32(&file.hash))),
            ("FileSize", Some(file)) => Cow::Owned(file.size.to_string()),
            _ => continue,
        };
        let start = old.as_ptr().addr() - text.as_ptr().addr();
        let end = start + old.len();
        if count > 0 {
            edits[count - 1].following.end = start;
        }
        // The suffix after this value still has its original length.
        len = len - old.len() + value.len();
        edits[count] = Edit {
            value,
            following: end..text.len(),
            destination: len - (text.len() - end),
        };
        count += 1;
        if transcoded.is_none() || count == edits.len() {
            break;
        }
    }
    ensure_metadata_length(len as u64)?;
    let mut bytes = text.into_bytes();
    bytes.resize(len.max(bytes.len()), 0);
    let edits = &edits[..count];
    // Move left shifts front to back and right shifts back to front so no
    // move overwrites unread bytes, even when field widths grow and shrink.
    for edit in edits {
        if edit.destination < edit.following.start {
            bytes.copy_within(edit.following.clone(), edit.destination);
        }
    }
    for edit in edits.iter().rev() {
        if edit.destination > edit.following.start {
            bytes.copy_within(edit.following.clone(), edit.destination);
        }
        bytes[edit.destination - edit.value.len()..edit.destination]
            .copy_from_slice(edit.value.as_bytes());
    }
    bytes.truncate(len);
    Ok(bytes)
}

fn native_nar_name(value: &str) -> Result<([u8; 32], Compression)> {
    let (value, compression) = if let Some(v) = value.strip_suffix(".nar.zst") {
        (v, Compression::Zstd)
    } else if let Some(v) = value.strip_suffix(".nar.xz") {
        (v, Compression::Xz)
    } else if let Some(v) = value.strip_suffix(".nar") {
        (v, Compression::None)
    } else {
        bail!("unsupported native NAR suffix");
    };
    Ok((decode_nix32(value)?, compression))
}
// Keep the admitted spelling owned across deferred reads and native tasks.
// Only a Nix32 key without a FileSize can have an unknown encoded size.
pub(super) struct NarDescriptor {
    pub(super) digest: Sha256Digest,
    pub(super) size: i64,
    compression: Compression,
}

impl NarDescriptor {
    pub(super) fn transfer(&self) -> CheckedBlob<'_> {
        CheckedBlob::from_sha256(&self.digest, self.size.try_into().ok())
    }

    fn into_descriptor(self) -> OciDescriptor {
        OciDescriptor {
            media_type: self.compression.media_type().into(),
            digest: self.digest.into_string(),
            size: self.size,
            ..Default::default()
        }
    }
}

#[cfg(test)]
pub(super) fn any_nar_descriptor(key: &str) -> Result<OciDescriptor> {
    Ok(parse_any_nar_key(key)?.0.into_descriptor())
}
// Native URLs already supply the binary proof key. OCI URLs need only
// their canonical text unless a publication proof is requested.
pub(super) fn parse_any_nar_key(key: &str) -> Result<(NarDescriptor, Option<[u8; 32]>)> {
    parse_nar_name(key.strip_prefix("nar/").context("invalid NAR blob key")?)
}

fn parse_nar_name(name: &str) -> Result<(NarDescriptor, Option<[u8; 32]>)> {
    if name.as_bytes().get(52) == Some(&b'.') {
        let (hash, compression) = native_nar_name(name)?;
        let descriptor = NarDescriptor {
            compression,
            digest: Sha256Digest::from_hash(&hash),
            size: -1,
        };
        Ok((descriptor, Some(hash)))
    } else {
        Ok((parse_oci_nar_name(name)?, None))
    }
}
fn nar_key_len(size: u64) -> usize {
    "nar/-.nar".len() + 64 + size.max(1).ilog10() as usize + 1
}

pub(super) fn nar_key(d: &OciDescriptor) -> String {
    format!(
        "nar/{}-{}.nar",
        d.digest.strip_prefix("sha256:").unwrap(),
        d.size
    )
}
fn parse_oci_nar_name(name: &str) -> Result<NarDescriptor> {
    let (hex, size_text) = name
        .strip_suffix(".nar")
        .and_then(|s| s.split_once('-'))
        .context("invalid NAR blob key")?;
    let digest = Sha256Digest::from_hex(hex).context("invalid NAR digest")?;
    let size: i64 = size_text.parse()?;
    ensure!(size >= 0, "invalid NAR size");
    ensure!(size.to_string() == size_text, "noncanonical NAR key");
    Ok(NarDescriptor {
        compression: Compression::None,
        digest,
        size,
    })
}
// Content proofs are separate from availability. A store retains one
// credential scope and a bounded number of completed or in-flight proofs.
const MAX_UPLOAD_PROOFS: usize = 256;
type ProofSlot = Arc<tokio::sync::OnceCell<NarProof>>;

enum ProofLookup {
    Shared(ProofSlot),
    Pending(NarProof),
    Private,
}

#[derive(Default)]
struct ProofState {
    scope: Option<(
        String,
        Arc<RegistryAuth>,
        rustix::process::Uid,
        rustix::process::Uid,
    )>,
    entries: std::collections::VecDeque<([u8; 32], Compression, ProofSlot)>,
    publications: usize,
    // Only zstd is writable. Store the encoded hash once as the key.
    pending: BTreeMap<[u8; 32], (u64, FileIdentity)>,
}

// A fixed number of 80-byte identities (5 MiB plus map overhead), shared
// across overlapping SDK calls. Overflow uses the reusable slots first.
const MAX_PENDING_PROOFS: usize = 65_536;

#[derive(Default)]
pub(super) struct UploadProofs {
    pub(super) pool: ReadPool,
    state: Arc<Mutex<ProofState>>,
}

// SDK graph workers can run on different threads, and a skipped metadata
// node has no callback. The last native operation releases all its proofs,
// including on interruption or exception. No filesystem state is involved.
pub(crate) struct Publication(Arc<Mutex<ProofState>>);

impl Drop for Publication {
    fn drop(&mut self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.publications -= 1;
        if state.publications == 0 {
            let pending = std::mem::take(&mut state.pending);
            drop(state);
            drop(pending);
        }
    }
}

impl ProofState {
    fn retain_proof(&mut self, proof: &NarProof) {
        if self.publications != 0
            && proof.compression == Compression::Zstd
            && self.pending.len() < MAX_PENDING_PROOFS
        {
            self.pending
                .entry(proof.encoded.hash)
                .or_insert_with(|| (proof.encoded.size, proof.raw.clone()));
        }
    }
}

impl UploadProofs {
    pub(super) fn begin(&self) -> Publication {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .publications += 1;
        Publication(self.state.clone())
    }

    fn remember(&self, repository: &str, auth: &Arc<RegistryAuth>, proof: &NarProof) -> Result<()> {
        let mut state = self.scoped(repository, auth)?;
        if state.publications != 0
            && state.pending.len() == MAX_PENDING_PROOFS
            && !state.pending.contains_key(&proof.encoded.hash)
        {
            // Keep the fresh upload available for its metadata callback.
            // Never replace a pinned verification or exceed either bound.
            Self::slot_locked(
                &mut state,
                proof.encoded.hash,
                proof.compression,
                Some(proof),
            );
        } else {
            state.retain_proof(proof);
        }
        Ok(())
    }

    fn scoped(
        &self,
        repository: &str,
        auth: &Arc<RegistryAuth>,
    ) -> Result<std::sync::MutexGuard<'_, ProofState>> {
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
            state.pending.clear();
            state.scope = Some((repository.into(), auth.clone(), uid, euid));
        }
        Ok(state)
    }

    fn slot(
        &self,
        repository: &str,
        auth: &Arc<RegistryAuth>,
        hash: [u8; 32],
        codec: Compression,
    ) -> Result<ProofLookup> {
        let mut state = self.scoped(repository, auth)?;
        Ok(Self::slot_locked(&mut state, hash, codec, None))
    }

    fn slot_locked(
        state: &mut ProofState,
        hash: [u8; 32],
        codec: Compression,
        fresh: Option<&NarProof>,
    ) -> ProofLookup {
        let existing = state
            .entries
            .iter()
            .position(|(d, c, _)| *d == hash && *c == codec)
            .map(|i| state.entries.remove(i).unwrap());
        if let Some(entry) = &existing
            && let Some(proof) = entry.2.get()
        {
            // A reusable proof may predate this operation.
            state.retain_proof(proof);
        }
        let pending = if let Some(proof) = fresh {
            Some(proof.clone())
        } else if codec == Compression::Zstd
            && !state.pending.is_empty()
            && existing
                .as_ref()
                .is_none_or(|entry| entry.2.get().is_none())
        {
            state.pending.get(&hash).map(|(size, raw)| NarProof {
                encoded: FileIdentity { hash, size: *size },
                raw: raw.clone(),
                compression: codec,
            })
        } else {
            None
        };
        let entries = &mut state.entries;
        if let Some(entry) = existing {
            if let Some(proof) = pending {
                let _ = entry.2.set(proof);
            }
            let slot = entry.2.clone();
            entries.push_back(entry);
            return ProofLookup::Shared(slot);
        }
        if entries.len() == MAX_UPLOAD_PROOFS {
            // Pinned flights stay available to concurrent waiters. At
            // saturation fall back to an uncached verification.
            let Some(i) = entries
                .iter()
                .position(|(_, _, v)| Arc::strong_count(v) == 1)
            else {
                return pending.map_or(ProofLookup::Private, ProofLookup::Pending);
            };
            entries.remove(i);
        }
        let slot = Arc::new(tokio::sync::OnceCell::new_with(pending));
        entries.push_back((hash, codec, slot.clone()));
        ProofLookup::Shared(slot)
    }
}

pub(super) enum WriteKey<'a> {
    Nar([u8; 32]),
    NarInfo(&'a str),
    Auxiliary(&'a str, cache_objects::Kind),
}

impl<'a> WriteKey<'a> {
    pub(super) fn parse(key: &'a str) -> Result<Self> {
        if let Some(name) = key.strip_prefix("nar/") {
            let (hash, compression) = native_nar_name(name)?;
            ensure!(
                compression == Compression::Zstd,
                "package OCI writes require zstd; use native nix copy to transcode the input cache"
            );
            return Ok(Self::Nar(hash));
        }
        if let Some(kind) = cache_objects::kind(key) {
            return Ok(Self::Auxiliary(key, kind));
        }
        let hash = store_hash(
            key.strip_suffix(".narinfo")
                .context("unsupported native cache write key")?,
        )?;
        Ok(Self::NarInfo(hash))
    }
    pub(super) fn metadata(&self) -> bool {
        match self {
            Self::Nar(_) => false,
            Self::NarInfo(_) => true,
            Self::Auxiliary(_, kind) => kind.is_metadata(),
        }
    }
}

/// Write to a repository without a tag or digest. Archive writes require
/// one complete zstd-compressed NAR from a native dump or checked input.
/// Byte identity checks here do not parse NAR framing.
pub async fn cache_put(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    file: File,
    size_hint: usize,
) -> Result<()> {
    let repository = CacheDestination::parse(repository)?;
    let key = WriteKey::parse(key)?;
    if size_hint != 0 {
        if key.metadata() {
            ensure_metadata_length(size_hint as u64)?;
        }
        ensure!(
            file.metadata()?.len() == size_hint as u64,
            "native cache write size mismatch"
        );
    }
    cache_put_file(repository, settings, key, file, None, None).await
}

pub(super) async fn cache_put_bytes(
    repository: CacheDestination<'_>,
    settings: &TransportSettings,
    key: WriteKey<'_>,
    bytes: Vec<u8>,
    uploads: Option<&UploadProofs>,
) -> Result<()> {
    match key {
        WriteKey::Auxiliary(key, kind) => {
            cache_objects::put_bytes(
                repository,
                settings,
                key,
                kind,
                bytes,
                uploads.map(|u| &u.pool),
            )
            .await
        }
        WriteKey::NarInfo(hash) => {
            put_narinfo_text(
                repository,
                settings,
                hash,
                String::from_utf8(bytes)?,
                uploads,
            )
            .await
        }
        WriteKey::Nar(_) => bail!("NAR requires a streaming upload"),
    }
}

pub(super) async fn cache_put_file(
    repository: CacheDestination<'_>,
    settings: &TransportSettings,
    key: WriteKey<'_>,
    mut file: File,
    encoded: Option<FileIdentity>,
    uploads: Option<&UploadProofs>,
) -> Result<()> {
    let expected = match key {
        WriteKey::Auxiliary(key, kind) => {
            return cache_objects::put(
                repository,
                settings,
                key,
                kind,
                file,
                encoded,
                uploads.map(|u| &u.pool),
            )
            .await;
        }
        WriteKey::NarInfo(hash) => {
            file.rewind()?;
            return put_narinfo_text(repository, settings, hash, read_metadata(file)?, uploads)
                .await;
        }
        WriteKey::Nar(expected) => expected,
    };
    let check_key = |id: &FileIdentity| -> Result<()> {
        ensure!(
            id.hash == expected,
            "native NAR key does not match encoded bytes"
        );
        Ok(())
    };
    if let Some(id) = &encoded {
        check_key(id)?;
    }
    let CacheDestination(repository, scope) = repository;
    let r = repository
        .into_owned()
        .open(settings, uploads.map(|u| &u.pool))
        .await?;
    let proof = if let Some(encoded) = encoded {
        NarProof::inspect_with_encoded(&mut file, Compression::Zstd, encoded)?
    } else {
        // Only the native adapter supplies an uninspected session file.
        // It checked that the anonymous spool is positioned at zero.
        let proof = if uploads.is_some() {
            NarProof::inspect_compressed(&mut file, Compression::Zstd)?
        } else {
            NarProof::inspect(&mut file, Compression::Zstd)?
        };
        check_key(&proof.encoded)?;
        proof
    };
    // The narinfo writer builds the layer. Enforce its size range before any upload.
    let digest = proof.encoded.digest();
    let size = i64::try_from(proof.encoded.size)?;
    interrupt::check()?;
    let pending = match uploads {
        Some(uploads) => Some((uploads, r.proof_auth()?)),
        None if r.blob_available(&digest, Some(proof.encoded.size)).await? => return Ok(()),
        None => None,
    };
    file.rewind()?;
    r.transport
        .push_positioned_blob_by_digest(&r.reference, file, &digest, size)
        .await?;
    if let Some((uploads, auth)) = pending {
        uploads.remember(scope, auth, &proof)?;
    }
    Ok(())
}

fn equivalent_field(
    key: &str,
    left: &str,
    right: &str,
    raw_size: u64,
    encoded: Option<&[u8; 32]>,
) -> bool {
    if left == right {
        return true;
    }
    match key {
        "FileHash" if encoded.is_some() => sha256(right).ok().as_ref() == encoded,
        "NarHash" | "FileHash" => sha256(left).is_ok_and(|h| sha256(right).ok() == Some(h)),
        "NarSize" => left.parse::<u64>().ok() == Some(raw_size),
        "References" => reference_set(left) == reference_set(right),
        "CA" => narinfo_syntax::same_content_address(left, right),
        "Provenance" => serde_json::from_str::<serde_json::Value>(left)
            .is_ok_and(|v| serde_json::from_str(right).ok() == Some(v)),
        _ => false,
    }
}

type SignatureLines<'a> = BTreeMap<(&'a str, Vec<u8>), &'a str>;

type SigningFields<'a, 's> = (BTreeMap<&'a str, &'a str>, SignatureLines<'s>);

fn signing_fields(text: &str) -> Result<SigningFields<'_, '_>> {
    let mut lines = BTreeMap::new();
    let fields = fields_with_signatures(text, |line, sig| {
        let (name, value) = sig.split_once(':').context("invalid native signature")?;
        lines.insert((name, narinfo_syntax::native_base64(value)?), line);
        Ok(())
    })?;
    Ok((fields, lines))
}

fn signature_additions<'a, 's>(
    (mut old, existing): SigningFields<'a, '_>,
    (mut new, mut proposed): SigningFields<'a, 's>,
    raw_size: u64,
    encoded: Option<&[u8; 32]>,
) -> Result<SignatureLines<'s>> {
    for map in [&mut old, &mut new] {
        if map.get("Deriver") == Some(&"unknown-deriver") {
            map.remove("Deriver");
        }
        if map.get("CA") == Some(&"") {
            map.remove("CA");
        }
        map.entry("References").or_insert("");
    }
    ensure!(
        old.len() == new.len()
            && old.iter().all(|(k, v)| new
                .get(k)
                .is_some_and(|other| equivalent_field(k, v, other, raw_size, encoded)))
            && !proposed.is_empty()
            && existing.keys().all(|sig| proposed.contains_key(sig)),
        "signing conflict: current narinfo fields or signatures differ"
    );
    proposed.retain(|sig, _| !existing.contains_key(sig));
    Ok(proposed)
}

fn append_signatures(mut previous: String, additions: SignatureLines<'_>) -> Result<String> {
    let extra = additions.values().map(|line| line.len() + 1).sum();
    ensure_metadata_length((previous.len() + extra) as u64)?;
    previous.reserve_exact(extra);
    for line in additions.into_values() {
        previous.push_str(line);
        previous.push('\n');
    }
    Ok(previous)
}

pub(super) async fn update_signatures(
    repository: CacheDestination<'_>,
    settings: &TransportSettings,
    hash: &str,
    bytes: Vec<u8>,
    pool: Option<&ReadPool>,
) -> Result<()> {
    let text = String::from_utf8(bytes)?;
    let (f, proposed) = signing_fields(&text)?;
    let (compression, raw_size) = check_narinfo(&f, hash)?;
    ensure!(
        compression == Compression::Zstd,
        "package OCI writes require zstd"
    );
    let url = *f.get("URL").context("missing NAR URL")?;
    let (named, decoded) = parse_any_nar_key(url)?;
    let size = publication_size(named.size, f.get("FileSize").copied())?;
    // Re-read and verify the current typed artifact, including the config
    // bytes and its exact binding to this layer. No arbitrary put uses this.
    let (r, manifest, data) = narinfo_manifest(repository.0.tagged(hash.into()), settings, pool)
        .await
        .context("cannot read current signing target")?;
    let layer = &manifest.layers[0];
    let minimum = narinfo_minimum(
        layer,
        NarinfoUse::Signing {
            fields: &f,
            size: raw_size,
        },
    )?;
    // Nix may cache the producer's Nix32 URL. Only normalize the URL
    // after comparing its digest, codec and any declared size.
    ensure!(
        named.digest.as_str() == layer.digest
            && layer.media_type == Compression::Zstd.media_type()
            && (named.size != -1 || named.compression == compression)
            && (size == -1 || size == layer.size),
        "signing conflict: current NAR layer differs"
    );
    ensure!(
        manifest.config.urls.is_none(),
        "signing cannot update external config URLs"
    );
    let previous = String::from_utf8(r.config_bytes(&manifest, data, minimum).await?)?;
    let (old, existing) = signing_fields(&previous)?;
    // The native stem is now bound to this layer. Reuse its bytes even
    // when a different stored spelling needs an independent decode.
    let matches_native = |value: &str| {
        decoded.is_some() && value.strip_prefix("sha256:") == Some(&url["nar/".len()..][..52])
    };
    let stored_hash = old.get("FileHash").copied();
    let known = decoded.map(|digest| {
        let spelling = stored_hash.filter(|v| matches_native(v));
        (spelling.unwrap_or(&layer.digest), digest)
    });
    let checked = check_narinfo_layer(&old, compression, layer, known)?;
    let mut candidate = f;
    candidate.insert("URL", old["URL"]);
    // Keep canonical stored hashes on the ordinary field comparison path
    // unless the native URL already proves the proposal's exact spelling.
    if let Some(stored) = stored_hash
        && let Some(proposal) = candidate.get_mut("FileHash")
        && *proposal != stored
    {
        if matches_native(proposal) {
            *proposal = stored;
        } else if let Some(digest) = checked {
            ensure!(
                *proposal == layer.digest || sha256(proposal).ok() == Some(digest),
                "signing conflict: current FileHash differs"
            );
            *proposal = stored;
        }
    }
    // Both declared sizes have independently matched this layer. Reuse the
    // stored spelling only when both records actually include FileSize.
    if let Some(&stored) = old.get("FileSize")
        && let Some(proposal) = candidate.get_mut("FileSize")
    {
        *proposal = stored;
    }
    let additions = signature_additions(
        (old, existing),
        (candidate, proposed),
        raw_size,
        decoded.as_ref(),
    )?;
    let rewritten = append_signatures(previous, additions)?.into_bytes();
    ensure!(
        r.available(layer).await?,
        "native NAR blob must be uploaded before narinfo"
    );
    // Keep the verified subject, annotations, and layer descriptors.
    let mut manifest = manifest.into_inner();
    manifest.config.digest = digest(&rewritten);
    manifest.config.size = rewritten.len().try_into()?;
    let (bytes, config) = artifact::serialize_manifest(manifest, &rewritten)?;
    r.publish_manifest(rewritten, bytes, config).await?;
    Ok(())
}

fn publication_size(url_size: i64, file_size: Option<&str>) -> Result<i64> {
    let size = if let Some(value) = file_size {
        let size = i64::try_from(value.parse::<u64>()?)?;
        ensure!(url_size == -1 || url_size == size, "invalid FileSize");
        size
    } else {
        url_size
    };
    // Only a native URL without FileSize lacks a known encoded length.
    if size != -1 {
        ensure!(size != 0, "empty zstd NAR");
        Compression::Zstd.check_package_size(size.try_into()?, Decoder::Auto)?;
    }
    Ok(size)
}

async fn put_narinfo_text(
    repository: CacheDestination<'_>,
    settings: &TransportSettings,
    hash: &str,
    text: String,
    uploads: Option<&UploadProofs>,
) -> Result<()> {
    let f = fields(&text)?;
    check_path(f.get("StorePath").copied(), hash, uploads.is_none())?;
    let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
    ensure!(
        compression == Compression::Zstd,
        "package OCI writes require zstd; use native nix copy to transcode the input cache"
    );
    let url = *f.get("URL").context("missing native NAR URL")?;
    let (mut n, decoded) = parse_any_nar_key(url)?;
    if n.size == -1 {
        ensure!(
            n.compression == compression,
            "native NAR key codec mismatch"
        );
    } else {
        n.compression = compression;
    }
    n.size = publication_size(n.size, f.get("FileSize").copied())?;
    let encoded_hash = decoded.map_or_else(|| sha256(n.digest.as_str()), Ok)?;
    // Only native URLs carry a validated Nix32 stem immediately after "nar/".
    let native_hash = decoded.map(|_| &url["nar/".len()..][..52]);
    if let Some(file_hash) = f.get("FileHash")
        && *file_hash != n.digest.as_str()
        && !native_hash.is_some_and(|hash| file_hash.strip_prefix("sha256:") == Some(hash))
    {
        check_file_hash(
            Some(sha256(file_hash).context("invalid native FileHash")?),
            encoded_hash,
        )?;
    }
    let raw = declared_nar(&f)?;
    ensure!(nar::possible_size(raw.size), "invalid native NarSize");
    let fixed = text.len() - url.len();
    // With no FileSize, admit the shortest possible URL first. Finish
    // admission when the proof supplies the actual decimal width.
    let size = u64::try_from(n.size).unwrap_or(artifact::ZSTD_WIRE_FLOOR);
    ensure_metadata_length((fixed + nar_key_len(size)) as u64)?;
    let deferred = (n.size < 0).then_some(fixed);
    let CacheDestination(repository, scope) = repository;
    // The proof uses the original repository scope and digest-addressed blobs.
    let r = repository
        .tagged(hash.into())
        .open(settings, uploads.map(|u| &u.pool))
        .await?;
    let descriptor = publication_proof(&r, scope, n, encoded_hash, &raw, deferred, uploads).await?;
    // The field map borrows the URL directly from this record.
    let span = native_hash.map(|_| {
        let start = url.as_ptr().addr() - text.as_ptr().addr();
        start..start + url.len()
    });
    let mut rewritten = text;
    if let Some(span) = span {
        let key = nar_key(&descriptor);
        rewritten.reserve_exact(key.len().saturating_sub(span.len()));
        rewritten.replace_range(span, &key);
    }
    r.publish_admitted_metadata(CACHE, NARINFO, rewritten.into_bytes(), descriptor)
        .await?;
    Ok(())
}

async fn publication_proof(
    r: &SharedRegistry,
    repository: &str,
    mut descriptor: NarDescriptor,
    hash: [u8; 32],
    raw: &FileIdentity,
    deferred: Option<usize>,
    uploads: Option<&UploadProofs>,
) -> Result<OciDescriptor> {
    let compression = Compression::Zstd;
    let inspect = |size| inspect_remote_proof(r, descriptor.transfer(), hash, compression, size);
    let lookup = match uploads {
        Some(uploads) => uploads.slot(repository, r.proof_auth()?, hash, compression)?,
        None => ProofLookup::Private,
    };
    let mut fetched = false;
    let single;
    let proof = match &lookup {
        // A shared proof must be independent of any one caller's NarSize.
        ProofLookup::Shared(slot) => {
            slot.get_or_try_init(|| {
                fetched = true;
                inspect(None)
            })
            .await?
        }
        ProofLookup::Pending(proof) => proof,
        ProofLookup::Private => {
            fetched = true;
            single = inspect(Some(raw.size)).await?;
            &single
        }
    };
    // Keep the canonical registry digest and bind the proof in binary.
    let size = i64::try_from(proof.encoded.size)?;
    ensure!(
        proof.encoded.hash == hash && (descriptor.size == -1 || descriptor.size == size),
        "metadata encoded descriptor mismatch"
    );
    validate_proof_fields(raw, compression, proof)?;
    if let Some(fixed) = deferred {
        compression.check_package_size(proof.encoded.size, Decoder::Auto)?;
        ensure_metadata_length((fixed + nar_key_len(proof.encoded.size)) as u64)?;
    }
    descriptor.size = size;
    if !fetched {
        ensure!(
            r.blob_available(descriptor.digest.as_str(), Some(proof.encoded.size))
                .await?,
            "native NAR blob must be uploaded before narinfo"
        );
    } else if let Some(uploads) = uploads {
        // A warm blob may have no upload callback for any of its paths.
        uploads
            .scoped(repository, r.proof_auth()?)?
            .retain_proof(proof);
    }
    Ok(descriptor.into_descriptor())
}

fn proof_identity(decoded: &mut dyn Read, declared_size: Option<u64>) -> Result<FileIdentity> {
    let Some(size) = declared_size else {
        return oci_transport::reader_identity(decoded);
    };
    let mut input = decoded.take(size.saturating_add(1));
    let raw = oci_transport::reader_identity(&mut input)?;
    ensure!(
        input.limit() > 0,
        "native NarSize does not match decoded NAR"
    );
    Ok(raw)
}

// A narinfo update can refer to a previously uploaded NAR. Its decoded
// identity must still be checked, but no caller consumes the encoded bytes.
// The bounded pipe replaces the complete proof-only download file.
async fn inspect_remote_proof(
    r: &SharedRegistry,
    blob: CheckedBlob<'_>,
    hash: [u8; 32],
    compression: Compression,
    declared_size: Option<u64>,
) -> Result<NarProof> {
    let (raw, size) = source::consume_blob(r, blob, move |reader| {
        let raw = proof_identity(&mut streaming::decoder(reader, compression)?, declared_size)?;
        std::io::copy(reader, &mut std::io::sink())?;
        Ok(raw)
    })
    .await?;
    Ok(NarProof {
        encoded: FileIdentity { hash, size },
        raw,
        compression,
    })
}

// This binds a size to the descriptor. It does not authenticate a transfer.
fn check_encoded_size(descriptor: &OciDescriptor, size: u64) -> Result<()> {
    ensure!(
        descriptor.size == -1 || descriptor.size as u64 == size,
        "encoded size mismatch"
    );
    Ok(())
}
pub(super) fn descriptor_identity(
    descriptor: &OciDescriptor,
    size: Option<u64>,
) -> Result<FileIdentity> {
    let size = match size {
        Some(size) => {
            check_encoded_size(descriptor, size)?;
            size
        }
        None => descriptor.size.try_into()?,
    };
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
    CacheRead::parse_native(repository, key, pool.is_some())?
        .exists(settings, pool)
        .await
}

/// Bounded metadata stays in memory. NARs and build logs stay file-backed.
pub enum CacheContent {
    Metadata(Vec<u8>),
    File(File),
}

/// A locally parsed cache read. Configuration and credentials are needed only
/// when the admitted request is executed.
pub struct CacheRead<'a> {
    repository: Cow<'a, RegistryEndpoint>,
    key: ReadKey<'a>,
}
enum ReadKey<'a> {
    Nar(NarDescriptor),
    SideFile(&'a str, cache_objects::Kind),
    Narinfo(&'a str),
}
impl<'a> CacheRead<'a> {
    pub fn parse(repository: &'a str, key: &'a str) -> Result<Self> {
        Self::parse_native(repository, key, false)
    }

    pub(super) fn parse_native(repository: &'a str, key: &'a str, native: bool) -> Result<Self> {
        Self::with_endpoint(key, || {
            Ok(RegistryTarget::parse(repository, native)?.repository()?.0)
        })
    }

    pub(super) fn with_endpoint(
        key: &'a str,
        endpoint: impl FnOnce() -> Result<Cow<'a, RegistryEndpoint>>,
    ) -> Result<Self> {
        let object = if let Some(name) = key.strip_prefix("nar/") {
            ReadKey::Nar(parse_nar_name(name)?.0)
        } else if let Some(kind) = cache_objects::kind(key) {
            ReadKey::SideFile(key, kind)
        } else {
            ReadKey::Narinfo(store_hash(
                key.strip_suffix(".narinfo")
                    .context("unsupported cache key")?,
            )?)
        };
        Ok(Self {
            repository: endpoint()?,
            key: object,
        })
    }

    pub async fn read(self, settings: &TransportSettings) -> Result<CacheContent> {
        self.read_with_pool(settings, None).await
    }

    pub(super) async fn exists(
        self,
        settings: &TransportSettings,
        pool: Option<&ReadPool>,
    ) -> Result<bool> {
        match self.key {
            ReadKey::Nar(descriptor) => {
                let r = self.repository.into_owned().open(settings, pool).await?;
                return r
                    .blob_available(descriptor.digest.as_str(), descriptor.size.try_into().ok())
                    .await;
            }
            ReadKey::SideFile(key, kind) => {
                cache_objects::exists_verified(&self.repository, settings, key, kind, pool)
                    .await
                    .map(|()| true)
            }
            ReadKey::Narinfo(hash) => read_narinfo(&self.repository, settings, hash, pool)
                .await
                .map(|_| true),
        }
        .or_else(missing_as_false)
    }

    pub(super) async fn read_with_pool(
        self,
        settings: &TransportSettings,
        pool: Option<&ReadPool>,
    ) -> Result<CacheContent> {
        match self.key {
            ReadKey::Nar(descriptor) => {
                let r = self.repository.into_owned().open(settings, pool).await?;
                Ok(CacheContent::File(
                    r.checked_file(descriptor.transfer()).await?,
                ))
            }
            ReadKey::SideFile(key, cache_objects::Kind::BuildLog) => Ok(CacheContent::File(
                cache_objects::get_build_log(&self.repository, settings, key, pool).await?,
            )),
            ReadKey::SideFile(key, kind) => Ok(CacheContent::Metadata(
                cache_objects::get_bytes(&self.repository, settings, key, kind, pool).await?,
            )),
            ReadKey::Narinfo(hash) => Ok(CacheContent::Metadata(
                read_narinfo(&self.repository, settings, hash, pool)
                    .await?
                    .into_bytes(),
            )),
        }
    }
}

#[test]
fn synchronous_metadata_reads_borrow_the_admitted_endpoint() {
    let session = CacheReadSession::default();
    let repo = b"oci://example.invalid/cache";
    let admitted = session.metadata_endpoint(repo).unwrap();
    for key in [
        "00000000000000000000000000000000.narinfo",
        "00000000000000000000000000000000.ls",
        "build-trace-v2/00000000000000000000000000000000-test.drv/out.doi",
        "log/00000000000000000000000000000000-test",
    ] {
        let read = CacheRead::with_endpoint(key, || Ok(session.destination(repo)?.0)).unwrap();
        assert!(std::ptr::eq(read.repository.as_ref(), admitted.as_ref()));
    }
}

pub async fn cache_read(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
) -> Result<CacheContent> {
    cache_get_read(repository, settings, key, None).await
}

pub async fn cache_get(repository: &str, settings: &TransportSettings, key: &str) -> Result<File> {
    match cache_read(repository, settings, key).await? {
        CacheContent::File(file) => Ok(file),
        CacheContent::Metadata(bytes) => {
            let mut file = tempfile::tempfile()?;
            file.write_all(&bytes)?;
            file.rewind()?;
            Ok(file)
        }
    }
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
    let kind = cache_objects::kind(key);
    ensure!(
        kind != Some(cache_objects::Kind::BuildLog),
        "unbounded cache payload requires a file"
    );
    if let Some(kind) = kind {
        return cache_objects::get_bytes(
            &CacheDestination::parse(repository)?.0,
            settings,
            key,
            kind,
            None,
        )
        .await;
    }
    let hash = key
        .strip_suffix(".narinfo")
        .context("unsupported cache key")?;
    let hash = store_hash(hash)?;
    let repository = CacheDestination::parse(repository)?;
    Ok(read_narinfo(&repository.0, settings, hash, None)
        .await?
        .into_bytes())
}

pub(super) async fn cache_get_read(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    pool: Option<&ReadPool>,
) -> Result<CacheContent> {
    CacheRead::parse_native(repository, key, pool.is_some())?
        .read_with_pool(settings, pool)
        .await
}

pub(super) async fn read_narinfo(
    repository: &RegistryEndpoint,
    settings: &TransportSettings,
    hash: &str,
    pool: Option<&ReadPool>,
) -> Result<String> {
    let (r, m, data) = narinfo_manifest(repository.tagged(hash.into()), settings, pool).await?;
    let usage = if pool.is_some() {
        NarinfoUse::Native
    } else {
        NarinfoUse::Standalone
    };
    let minimum = narinfo_minimum(&m.layers[0], usage)?;
    let bytes = r
        .config_bytes(&m, data, minimum)
        .await
        .context(ExistingCacheArtifact)?;
    let text = String::from_utf8(bytes)?;
    check_transport_fields(&text, hash, &m.layers[0], pool.is_none())?;
    Ok(text)
}

// Both read paths need the same layer binding. Leave signatures, references
// and content-address interpretation to Nix and preserve the original bytes.
fn check_transport_fields(
    text: &str,
    hash: &str,
    layer: &OciDescriptor,
    standalone: bool,
) -> Result<()> {
    let (mut path, mut compression, mut url, mut file_size, mut file_hash) =
        (None, None, None, None, None);
    let (mut nar_size, mut nar_hash) = (None, None);
    let mut others = std::collections::BTreeSet::new();
    for line in narinfo_syntax::framed_lines(text)? {
        let (key, value) = field(line)?;
        let slot = match key {
            "StorePath" => &mut path,
            "Compression" => &mut compression,
            "URL" => &mut url,
            "FileSize" => &mut file_size,
            "FileHash" => &mut file_hash,
            "NarSize" => &mut nar_size,
            "NarHash" => &mut nar_hash,
            "Sig" => continue,
            _ => {
                ensure!(others.insert(key), "duplicate narinfo field");
                continue;
            }
        };
        ensure!(slot.replace(value).is_none(), "duplicate narinfo field");
    }
    check_path(path, hash, standalone)?;
    let codec = Compression::parse(compression.context("missing Compression")?)?;
    let size = nar_size.context("missing NarSize")?.parse::<u64>()?;
    let hash = nar_hash.context("missing NarHash")?;
    let plain = if codec == Compression::None {
        // The plain layer already has a feasible NAR length. Its bytes are
        // also the decoded NAR, even when FileSize and FileHash are omitted.
        ensure!(size == layer.size as u64, "plain NAR size mismatch");
        if hash == layer.digest {
            None
        } else {
            let digest = sha256(&layer.digest)?;
            ensure!(sha256(hash)? == digest, "plain NAR hash mismatch");
            Some((hash, digest))
        }
    } else {
        if standalone {
            ensure!(narinfo_syntax::has_hash_data(hash), "empty NarHash");
        }
        ensure!(nar::possible_size(size), "invalid native NarSize");
        None
    };
    check_layer(codec, url, file_size, file_hash, layer, plain)?;
    Ok(())
}

// Only count bytes that must be present for this consumer. The native
// transport hands names and compressed hashes through to Nix unchanged.
enum NarinfoUse<'a> {
    Native,
    Standalone,
    Receipt {
        path: &'a str,
        expected: &'a NativePath,
    },
    Signing {
        fields: &'a BTreeMap<&'a str, &'a str>,
        size: u64,
    },
}

fn narinfo_minimum(layer: &OciDescriptor, usage: NarinfoUse<'_>) -> Result<usize> {
    const PATH_PREFIX: usize = "/nix/store/-".len() + 32;
    // The shortest spelling accepted by sha256() is unpadded SRI.
    const SHA256: usize = "sha256-".len() + (32_usize * 8).div_ceil(6);

    ensure!(layer.size > 0, "empty cache NAR layer");
    let encoded = layer.size as u64;
    let codec = Compression::from_media_type(&layer.media_type)?;
    let decoder = match usage {
        NarinfoUse::Standalone => Decoder::Auto,
        _ => Decoder::Native,
    };
    codec.check_package_size(encoded, decoder)?;
    let (name, decoded, bound_hash) = match codec {
        Compression::None => ("none", encoded, SHA256),
        Compression::Zstd => ("zstd", 96, 0),
        Compression::Xz => ("xz", 96, 0),
    };
    // Equal opaque spellings pass signing unchanged. Different CA encodings
    // must both parse, with text:md5: and padded base64 the shortest form.
    let ca_minimum = |ca: &str| {
        if ca.is_empty() {
            0
        } else {
            "CA: \n".len() + ca.len().min("text:md5:".len() + 24)
        }
    };
    let mut extra = 0;
    let (path, hash, size) = match usage {
        NarinfoUse::Native => (PATH_PREFIX, bound_hash, decoded),
        NarinfoUse::Standalone => (PATH_PREFIX + 1, bound_hash.max(2), decoded),
        NarinfoUse::Receipt { path, expected } => {
            // NativeClosure already checked each distinct hash-name basename.
            let count = expected.references.len();
            if count != 0 {
                extra += "References: \n".len() + count * (32 + "-x ".len()) - 1;
            }
            extra += ca_minimum(expected.ca.as_deref().unwrap_or(""));
            (path.len(), SHA256, expected.nar_size)
        }
        // An identical spelling needs no hash parse. A different spelling
        // must bind the same SHA-256 through equivalent_field.
        NarinfoUse::Signing { fields, size } => {
            // Presence must match, but stored spellings can be shorter.
            if fields.contains_key("FileSize") {
                extra += "FileSize: \n".len() + encoded.ilog10() as usize + 1;
            }
            if fields.contains_key("FileHash") {
                extra += "FileHash: \n".len() + SHA256;
            }
            // Native references start with a basename. Don't scan the set
            // or count duplicates, padding or an all-space spelling.
            if fields
                .get("References")
                .is_some_and(|s| !s.is_empty() && !s.starts_with(' '))
            {
                extra += "References: \n".len() + 1;
            }
            if let Some(&deriver) = fields.get("Deriver")
                && deriver != "unknown-deriver"
            {
                extra += "Deriver: \n".len() + deriver.len();
            }
            if let Some(ca) = fields.get("CA") {
                extra += ca_minimum(ca);
            }
            if let Some(value) = fields.get("Provenance") {
                extra += "Provenance: \n".len() + usize::from(!value.is_empty());
            }
            (
                fields["StorePath"].len(),
                fields["NarHash"].len().min(SHA256),
                size,
            )
        }
    };
    Ok(
        b"StorePath: \nURL: \nCompression: \nNarHash: \nNarSize: \n".len()
            + path
            + nar_key_len(encoded)
            + name.len()
            + hash
            + size.ilog10() as usize
            + 1
            + extra,
    )
}

async fn narinfo_manifest(
    target: RegistryEndpoint,
    settings: &TransportSettings,
    pool: Option<&ReadPool>,
) -> Result<(SharedRegistry, ManifestDescriptors, Option<String>)> {
    let r = target.open(settings, pool).await?;
    let (m, _, data) = r.manifest_with_config(CACHE, &[NARINFO]).await?;
    Ok((r, m, data))
}

fn check_narinfo_layer(
    f: &BTreeMap<&str, &str>,
    compression: Compression,
    descriptor: &OciDescriptor,
    known: Option<(&str, [u8; 32])>,
) -> Result<Option<[u8; 32]>> {
    check_layer(
        compression,
        f.get("URL").copied(),
        f.get("FileSize").copied(),
        f.get("FileHash").copied(),
        descriptor,
        known,
    )
}
fn check_layer(
    compression: Compression,
    url: Option<&str>,
    size: Option<&str>,
    hash: Option<&str>,
    descriptor: &OciDescriptor,
    known: Option<(&str, [u8; 32])>,
) -> Result<Option<[u8; 32]>> {
    ensure!(
        compression.media_type() == descriptor.media_type,
        "cache layer compression mismatch"
    );
    ensure!(
        url == Some(nar_key(descriptor).as_str()),
        "NAR URL does not match OCI descriptor"
    );
    check_file_fields(size, hash, descriptor, known)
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
#[cfg(test)]
pub(super) fn validate_cache_descriptor(
    f: &BTreeMap<&str, &str>,
    descriptor: &OciDescriptor,
) -> Result<()> {
    check_file_fields(
        f.get("FileSize").copied(),
        f.get("FileHash").copied(),
        descriptor,
        None,
    )?;
    Ok(())
}
// Return the verified bytes for noncanonical FileHash spellings.
// Plain NAR or native URL binding may already have verified this spelling.
fn check_file_fields(
    size: Option<&str>,
    hash: Option<&str>,
    descriptor: &OciDescriptor,
    known: Option<(&str, [u8; 32])>,
) -> Result<Option<[u8; 32]>> {
    if let Some(size) = size {
        ensure!(
            size.parse::<u64>()? == descriptor.size as u64,
            "cache FileSize descriptor mismatch"
        );
    }
    let Some(value) = hash else {
        return Ok(None);
    };
    if value == descriptor.digest {
        return Ok(None);
    }
    let decoded = match known {
        Some((spelling, digest)) if value == spelling => return Ok(Some(digest)),
        Some((_, digest)) => digest,
        None => sha256(&descriptor.digest)?,
    };
    ensure!(
        sha256(value)? == decoded,
        "cache FileHash descriptor mismatch"
    );
    Ok(Some(decoded))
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
    /// These are validated opaque store paths, never derivation selectors.
    pub fn write_paths(&self, to: impl Write) -> Result<()> {
        let mut out = std::io::BufWriter::new(to);
        for path in self.0.keys() {
            writeln!(out, "{path}")?;
        }
        out.flush()?;
        Ok(())
    }

    pub fn parse(json: &[u8], roots: &[String]) -> Result<Self> {
        ensure!(!roots.is_empty(), "missing native closure root");
        let paths: BTreeMap<String, NativePath> = serde_json::from_slice(json)?;
        ensure!(
            roots.iter().all(|root| paths.contains_key(root)),
            "missing native closure root"
        );
        for (path, info) in &paths {
            store_basename(path)?;
            ensure!(
                nar::possible_size(info.nar_size)
                    && info.references.iter().all(|r| paths.contains_key(r)),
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
    fn check<'a>(
        &self,
        path: &str,
        receipt: &narinfo_syntax::Receipt<'a>,
        verified_plain: Option<&str>,
    ) -> Result<&'a str> {
        let f = &receipt.fields;
        let nar_hash = *f.get("NarHash").context("missing NarHash")?;
        let refs = reference_set(f.get("References").copied().unwrap_or(""));
        ensure!(
            f.get("StorePath") == Some(&path)
                && (verified_plain == Some(nar_hash) || sha256(nar_hash)? == self.nar_hash)
                && f.get("NarSize")
                    .context("missing NarSize")?
                    .parse::<u64>()?
                    == self.nar_size
                && receipt.matches_ca(self.ca.as_deref().unwrap_or(""))
                && refs.len() == self.references.len()
                && self
                    .references
                    .iter()
                    .all(|r| refs.contains(&r["/nix/store/".len()..])),
            "published NAR identity, references or content address differ for {path}"
        );
        Ok(nar_hash)
    }
}

impl Registry<()> {
    async fn cache_reference(&self, path: String, expected: NativePath) -> Result<String> {
        // NativeClosure validated every store basename before copying.
        let hash = &path["/nix/store/".len().."/nix/store/".len() + 32];
        let reference = Reference::with_tag(
            self.reference.registry().into(),
            self.reference.repository().into(),
            hash.into(),
        );
        let (manifest, digest, data) = self.manifest_at(&reference, CACHE, &[NARINFO]).await?;
        let layer = &manifest.layers[0];
        let minimum = narinfo_minimum(
            layer,
            NarinfoUse::Receipt {
                path: &path,
                expected: &expected,
            },
        )?;
        let decoded = if layer.media_type == NAR {
            let decoded = sha256(&layer.digest)?;
            ensure!(
                layer.size as u64 == expected.nar_size && decoded == expected.nar_hash,
                "plain NAR descriptor differs from native identity for {path}"
            );
            Some(decoded)
        } else {
            None
        };
        let text = String::from_utf8(self.config_bytes(&manifest, data, minimum).await?)?;
        let receipt = narinfo_syntax::receipt(&text)?;
        let nar_hash = expected.check(&path, &receipt, decoded.map(|_| layer.digest.as_str()))?;
        let f = &receipt.fields;
        let codec = Compression::parse(f.get("Compression").context("missing Compression")?)?;
        check_narinfo_layer(f, codec, layer, decoded.map(|digest| (nar_hash, digest)))?;
        ensure!(
            self.available(layer).await?,
            "published NAR unavailable for {path}"
        );
        Ok(self.immutable_uri(&digest))
    }
}

impl CacheDestination<'_> {
    /// Keep native retry settings in scope and emit nothing until every path passes.
    pub async fn cache_references(
        self,
        settings: &TransportSettings,
        closure: NativeClosure,
    ) -> Result<Vec<String>> {
        let registry = self.0.into_owned().connect_for_publication(settings)?;
        let mut refs = vec![String::new(); closure.0.len()];
        // Each worker takes the next path immediately. Disjoint output
        // slots preserve closure order even when reads finish out of order.
        let queue = Mutex::new(closure.0.into_iter().zip(refs.iter_mut()));
        let worker = || async {
            loop {
                let next = queue.lock().unwrap().next();
                let Some(((path, info), out)) = next else {
                    return Ok::<_, anyhow::Error>(());
                };
                *out = registry.cache_reference(path, info).await?;
            }
        };
        tokio::try_join!(worker(), worker(), worker(), worker())?;
        Ok(refs)
    }
}

struct ImportEntry {
    metadata: std::ops::Range<u64>,
    metadata_stamp: FileStamp,
    path: std::path::PathBuf,
    stamp: FileStamp,
    snapshot: Arc<Snapshot>,
    transcoded: bool,
}

struct ImportMetadata {
    metadata: std::ops::Range<u64>,
    metadata_stamp: FileStamp,
    path: std::path::PathBuf,
    compression: Compression,
    declared: ImportFields,
    references: Vec<String>,
}

struct Snapshot {
    path: Option<tempfile::TempPath>,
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
    declared: &ImportFields,
    budget: &mut StagingBudget,
) -> Result<Snapshot> {
    let mut snapshot = tempfile::NamedTempFile::new_in(staging)?;
    let output = StagingWriter {
        file: snapshot.as_file_mut(),
        budget,
    };
    let (original, normalized) =
        snapshot_import_bounded(input, compression, output, Some(declared)).with_context(|| {
            format!(
                "invalid cache NAR or staging failure after {} bytes in TMPDIR",
                budget.used
            )
        })?;
    let descriptor = normalized.descriptor()?;
    Ok(Snapshot {
        path: Some(snapshot.into_temp_path()),
        original,
        normalized,
        descriptor,
    })
}

fn stage_entries(
    files: &cache_files::CacheFiles,
    staging: Option<&Path>,
    metadata: &mut File,
    budget: &mut StagingBudget,
) -> Result<(BTreeMap<String, ImportEntry>, Vec<String>)> {
    // Keep admitted records file-backed while checking the complete graph.
    let mut offset = 0u64;
    let mut records = BTreeMap::new();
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
            .context("invalid narinfo filename")?;
        store_hash(hash).context("narinfo store path mismatch")?;
        let (record, stat) = files.open(p)?;
        let metadata_stamp = stamp_of(&stat);
        ensure_metadata_length(stat.len())?;
        let text = read_metadata(record)?;
        let f = if staging.is_some() {
            narinfo_syntax::import_fields(&text)?
        } else {
            narinfo_syntax::receipt_fields(&text)?
        };
        let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
        let path = cache_files::payload_path(f.get("URL").context("missing NAR URL")?)?;
        let basename = f
            .get("StorePath")
            .context("missing StorePath")?
            .strip_prefix("/nix/store/")
            .context("invalid native StorePath")?;
        let name = basename
            .strip_prefix(hash)
            .and_then(|suffix| suffix.strip_prefix('-'))
            .context("narinfo store path mismatch")?;
        check_store_name(name)?;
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
        let declared = ImportFields::parse(&text, &f, compression)?;
        if staging.is_some() {
            ensure!(
                nar::possible_size(declared.raw.size),
                "invalid standalone NarSize"
            );
        }
        // A zstd input keeps its declared size. Otherwise apply the
        // minimum possible width before writing to the metadata spool.
        let known = declared
            .file_size
            .filter(|_| compression == Compression::Zstd);
        if let Some(size) = known {
            i64::try_from(size).context("zstd FileSize exceeds OCI descriptor range")?;
        }
        declared
            .rewrite
            .check(known.unwrap_or(artifact::ZSTD_WIRE_FLOOR))?;
        let end = offset
            .checked_add(text.len() as u64)
            .context("metadata staging offset overflow")?;
        StagingWriter {
            file: metadata,
            budget,
        }
        .write_all(text.as_bytes())
        .context("cannot stage cache metadata in TMPDIR")?;
        records.insert(
            basename.to_owned(),
            ImportMetadata {
                metadata: offset..end,
                metadata_stamp,
                path: path.to_owned(),
                compression,
                declared,
                references,
            },
        );
        offset = end;
    }
    ensure!(!records.is_empty(), "cache contains no narinfo files");
    let order = import_order(&records)?;
    let mut snapshots = BTreeMap::new();
    let mut entries = BTreeMap::new();
    for (basename, record) in records {
        let ImportMetadata {
            metadata: range,
            metadata_stamp,
            path,
            compression,
            declared,
            ..
        } = record;
        let (mut input, stat) = files.open(&path)?;
        let stamp = stamp_of(&stat);
        // Reject a conflicting length before staging. The proof still binds
        // the bytes actually read, independently of this filesystem snapshot.
        if compression == Compression::None {
            ensure!(
                stamp.size == declared.raw.size,
                "native NarSize does not match plain NAR"
            );
        } else if declared.file_size.is_some() {
            declared.check_size(stamp.size)?;
        } else {
            // Without FileSize, this is the first known encoded length.
            compression.check_package_size(stamp.size, Decoder::Auto)?;
            if compression == Compression::Zstd {
                declared.rewrite.check(stamp.size)?;
            }
        }
        let snapshot = match snapshots.entry((stamp, compression)) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(Arc::new(if let Some(staging) = staging {
                    stage_payload(staging, &mut input, compression, &declared, budget)?
                } else {
                    ensure!(
                        compression == Compression::Zstd,
                        "native export must be zstd"
                    );
                    // Only the completed SDK export in our own directory
                    // has already parsed this NAR. Keep both byte identities.
                    use std::os::unix::fs::MetadataExt;
                    ensure!(stat.nlink() == 1, "native export has shared backing");
                    let proof = NarProof::inspect_compressed(&mut input, compression)?;
                    declared.validate(compression, &proof)?;
                    Snapshot {
                        path: None,
                        descriptor: proof.descriptor()?,
                        original: proof.clone(),
                        normalized: proof,
                    }
                }))
            }
            std::collections::btree_map::Entry::Occupied(slot) => {
                let snapshot = slot.into_mut();
                declared.validate(compression, &snapshot.original)?;
                if compression != Compression::Zstd {
                    declared.rewrite.check(snapshot.normalized.encoded.size)?;
                }
                snapshot
            }
        };
        ensure!(
            file_stamp(&input)? == stamp && snapshot.original.encoded.size == stamp.size,
            "cache payload changed during preflight"
        );
        entries.insert(
            basename,
            ImportEntry {
                metadata: range,
                metadata_stamp,
                path,
                stamp,
                snapshot: snapshot.clone(),
                transcoded: compression != Compression::Zstd,
            },
        );
    }
    // Each file now lives only until its last dependent publication.
    drop(snapshots);
    Ok((entries, order))
}

// Save replacement widths while the admitted fields are already parsed.
struct ImportRewriteLength {
    fixed: usize,
    file_size: bool,
}

impl ImportRewriteLength {
    fn new(text: &str, fields: &BTreeMap<&str, &str>, compression: Compression) -> Self {
        let mut fixed = text.len() - fields["URL"].len();
        let mut file_size = false;
        if compression != Compression::Zstd {
            fixed = fixed - fields["Compression"].len() + "zstd".len();
            if let Some(hash) = fields.get("FileHash") {
                fixed = fixed - hash.len() + "sha256:".len() + 52;
            }
            if let Some(size) = fields.get("FileSize") {
                fixed -= size.len();
                file_size = true;
            }
        }
        Self { fixed, file_size }
    }

    fn check(&self, size: u64) -> Result<()> {
        ensure_metadata_length(self.length(size) as u64)
    }

    fn length(&self, size: u64) -> usize {
        let digits = if self.file_size {
            size.max(1).ilog10() as usize + 1
        } else {
            0
        };
        self.fixed + nar_key_len(size) + digits
    }
}

enum UploadInput<'a> {
    Snapshot(&'a Path),
    NativeExport(File),
}

impl ImportEntry {
    fn check_current(
        &self,
        files: &cache_files::CacheFiles,
        hash: &str,
    ) -> Result<UploadInput<'_>> {
        let (input, stat) = files.open(&self.path)?;
        ensure!(
            stamp_of(&stat) == self.stamp,
            "cache payload changed after closure preflight"
        );
        let upload = match &self.snapshot.path {
            Some(path) => {
                drop(input);
                UploadInput::Snapshot(path)
            }
            None => UploadInput::NativeExport(input),
        };
        ensure!(
            stamp_of(&files.open(Path::new(&format!("{hash}.narinfo")))?.1) == self.metadata_stamp,
            "cache metadata changed after closure preflight"
        );
        Ok(upload)
    }
}

fn private_directory() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
}

fn file_cache_url(path: &Path) -> Result<url::Url> {
    let mut url = url::Url::from_file_path(std::path::absolute(path)?)
        .map_err(|_| anyhow::anyhow!("invalid native file-cache path"))?;
    url.query_pairs_mut().append_pair("compression", "zstd");
    Ok(url)
}
pub async fn publish_native_export(
    repository: &str,
    settings: &TransportSettings,
    paths: &[String],
) -> Result<Vec<String>> {
    CacheDestination::parse(repository)?
        .publish_native_export(settings, paths)
        .await
}

pub async fn publish_cache(
    repository: &str,
    settings: &TransportSettings,
    directory: &Path,
) -> Result<Vec<String>> {
    CacheDestination::parse(repository)?
        .import(settings, directory)
        .await
}

impl CacheDestination<'_> {
    /// Only this function can designate an export as private. A caller-supplied
    /// directory always goes through the independent snapshot path.
    pub async fn publish_native_export(
        self,
        settings: &TransportSettings,
        paths: &[String],
    ) -> Result<Vec<String>> {
        ensure!(!paths.is_empty(), "missing native closure root");
        let repository = self.0.into_owned();
        let directory = private_directory()?;
        let files = cache_files::CacheFiles::new(directory.path())?;
        let url = file_cache_url(directory.path())?;
        let status = std::process::Command::new("nix")
            .args([
                "--extra-experimental-features",
                "nix-command",
                "copy",
                "--to",
                url.as_str(),
                "--",
            ])
            .args(paths)
            .status()?;
        ensure!(status.success(), "native closure copy failed");
        publish_directory(repository, settings, files, true).await
    }

    pub async fn import(
        self,
        settings: &TransportSettings,
        directory: &Path,
    ) -> Result<Vec<String>> {
        let repository = self.0.into_owned();
        publish_directory(
            repository,
            settings,
            cache_files::CacheFiles::new(directory)?,
            false,
        )
        .await
    }
}

fn import_order(entries: &BTreeMap<String, ImportMetadata>) -> Result<Vec<String>> {
    let mut remaining = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (basename, entry) in entries {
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
    Ok(order)
}

async fn publish_directory(
    repository: RegistryEndpoint,
    settings: &TransportSettings,
    files: cache_files::CacheFiles,
    private_export: bool,
) -> Result<Vec<String>> {
    // Close completed snapshots during preflight. Large closures must not
    // require an open file descriptor per path.
    let staging = private_directory()?;
    let mut metadata = tempfile::tempfile_in(staging.path())?;
    let mut budget = StagingBudget::new(&metadata)?;
    let (mut entries, order) = stage_entries(
        &files,
        (!private_export).then_some(staging.path()),
        &mut metadata,
        &mut budget,
    )?;
    let mut published = vec![];
    let mut r = repository.open(settings, None).await?;
    for basename in order {
        let hash = &basename[..32]; // validated during preflight
        let entry = entries.remove(&basename).unwrap();
        // Recheck each binding before publishing from the verified input.
        let input = entry.check_current(&files, hash)?;
        let ImportEntry {
            metadata: range,
            snapshot,
            transcoded,
            ..
        } = &entry;
        let descriptor = &snapshot.descriptor;
        let len = (range.end - range.start) as usize;
        // Bound final growth before reading the record into its output buffer.
        let mut growth =
            nar_key_len(descriptor.size as u64).saturating_sub(entry.path.as_os_str().len());
        if *transcoded {
            growth += "zstd".len() + "sha256:".len() + 52 + 20;
        }
        let mut bytes = Vec::with_capacity(len + growth);
        bytes.resize(len, 0);
        metadata.seek(SeekFrom::Start(range.start))?;
        metadata.read_exact(&mut bytes)?;
        let text = rewritten_metadata(
            String::from_utf8(bytes)?,
            descriptor,
            transcoded.then_some(&snapshot.normalized.encoded),
        )?;
        r.reference = Reference::with_tag(
            r.reference.registry().into(),
            r.reference.repository().into(),
            hash.into(),
        );
        interrupt::check()?;
        if !r.available(descriptor).await? {
            let file = match input {
                UploadInput::Snapshot(path) => File::open(path)?,
                UploadInput::NativeExport(file) => file,
            };
            r.transport
                .push_positioned_blob_file(&r.reference, file, descriptor)
                .await?;
        }
        let digest = r
            .publish_admitted_metadata(CACHE, NARINFO, text, descriptor.clone())
            .await?;
        published.push(r.immutable_uri(&digest));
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
    Ok(stamp_of(&input.metadata()?))
}

fn stamp_of(m: &std::fs::Metadata) -> FileStamp {
    use std::os::unix::fs::MetadataExt;
    FileStamp {
        device: m.dev(),
        inode: m.ino(),
        size: m.len(),
        modified: (m.mtime(), m.mtime_nsec()),
        changed: (m.ctime(), m.ctime_nsec()),
    }
}

/// Read the confined input once. Verify its original metadata against the
/// first proof and use the second proof for the private upload snapshot.
#[cfg(test)]
pub(super) fn snapshot_import(
    input: &mut File,
    compression: Compression,
    output: &mut File,
) -> Result<(NarProof, NarProof)> {
    input.rewind()?;
    let mut budget = StagingBudget::new(output)?;
    snapshot_import_bounded(
        input,
        compression,
        StagingWriter {
            file: output,
            budget: &mut budget,
        },
        None,
    )
}

// validate consumes through decoded EOF, including its own read-ahead.
// Hash exactly that stream without a second decoder EOF probe.
fn validated_identity(input: &mut dyn Read, limit: u64) -> Result<FileIdentity> {
    let mut input = input.take(limit);
    let mut writer = oci_transport::IdentityWriter::new(std::io::sink());
    let result = nar::validate(&mut nar::Tee(&mut input, &mut writer));
    ensure!(
        input.limit() > 0,
        "native NarSize does not match decoded NAR"
    );
    result?;
    Ok(writer.finish().1)
}

fn verify_zstd(input: &mut File, output: impl Write, limit: u64) -> Result<NarProof> {
    let mut writer = oci_transport::IdentityWriter::new(output);
    let mut encoded = nar::Tee(input, &mut writer);
    let raw = validated_identity(
        &mut streaming::decoder(&mut encoded, Compression::Zstd)?,
        limit,
    )?;
    std::io::copy(&mut encoded, &mut std::io::sink())?;
    Ok(NarProof {
        encoded: writer.finish().1,
        raw,
        compression: Compression::Zstd,
    })
}

fn snapshot_import_bounded(
    input: &mut File,
    compression: Compression,
    output: StagingWriter<'_>,
    declared: Option<&ImportFields>,
) -> Result<(NarProof, NarProof)> {
    // One byte of lookahead distinguishes true decoder EOF from an overrun.
    let limit = declared.map_or(u64::MAX, |d| d.raw.size.saturating_add(1));
    if compression == Compression::Zstd {
        let proof = verify_zstd(input, output, limit)?;
        if let Some(declared) = declared {
            declared.validate(compression, &proof)?;
        }
        return Ok((proof.clone(), proof));
    }
    let writer = oci_transport::IdentityWriter::new(output);
    let mut encoder = zstd::stream::write::Encoder::new(writer, 3)?;
    let mut transcode =
        |reader: &mut dyn Read| validated_identity(&mut nar::Tee(reader, &mut encoder), limit);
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
    if let Some(declared) = declared {
        declared.validate(compression, &original)?;
    }
    let (file, encoded) = encoder.finish()?.finish();
    if let Some(declared) = declared {
        declared.rewrite.check(encoded.size)?;
    }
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

    fn proof_request(d: &OciDescriptor) -> NarDescriptor {
        NarDescriptor {
            compression: Compression::Zstd,
            digest: Sha256Digest::from_hex(d.digest.strip_prefix("sha256:").unwrap()).unwrap(),
            size: d.size,
        }
    }

    impl ProofLookup {
        fn shared(self) -> ProofSlot {
            let Self::Shared(slot) = self else {
                panic!("expected reusable proof slot")
            };
            slot
        }
    }

    #[test]
    fn distinct_pending_uploads_survive_reusable_cache_pressure() {
        let uploads = UploadProofs::default();
        let auth = Arc::new(RegistryAuth::Anonymous);
        let proof = |n: usize| {
            let id = oci_transport::reader_identity(&mut n.to_le_bytes().as_slice()).unwrap();
            NarProof {
                encoded: id,
                raw: FileIdentity {
                    hash: [42; 32],
                    size: n as u64,
                },
                compression: Compression::Zstd,
            }
        };
        let first = uploads.begin();
        let second = uploads.begin();
        std::thread::scope(|threads| {
            for lane in 0..4 {
                let uploads = &uploads;
                let auth = &auth;
                threads.spawn(move || {
                    for n in (lane..MAX_UPLOAD_PROOFS * 2).step_by(4) {
                        let proof = proof(n);
                        uploads.remember("one", auth, &proof).unwrap();
                    }
                });
            }
        });
        assert_eq!(
            uploads.state.lock().unwrap().pending.len(),
            MAX_UPLOAD_PROOFS * 2
        );
        drop(first);
        // The first shared payload is needed again after reusable eviction.
        for n in (0..MAX_UPLOAD_PROOFS * 2).chain([0]) {
            let expected = proof(n);
            let key = format!("nar/{}.nar.zst", nix_base32(&expected.encoded.hash));
            let (descriptor, decoded) = parse_any_nar_key(&key).unwrap();
            assert_eq!(descriptor.digest.as_str(), expected.encoded.digest());
            assert_eq!(decoded, Some(expected.encoded.hash));
            let slot = uploads
                .slot("one", &auth, decoded.unwrap(), Compression::Zstd)
                .unwrap()
                .shared();
            assert_eq!(slot.get(), Some(&expected));
        }
        drop(second);
        assert!(uploads.state.lock().unwrap().pending.is_empty());
        let abandoned = uploads.begin();
        let last = proof(999);
        uploads.remember("one", &auth, &last).unwrap();
        drop(abandoned);
        assert!(
            uploads
                .slot("one", &auth, last.encoded.hash, Compression::Zstd)
                .unwrap()
                .shared()
                .get()
                .is_none()
        );
    }

    #[test]
    fn capped_proofs_reuse_fresh_upload_then_verify_after_eviction() {
        let uploads = UploadProofs::default();
        let operation = uploads.begin();
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let descriptor =
            artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
        let fresh = NarProof {
            raw: oci_transport::reader_identity(&mut raw.as_slice()).unwrap(),
            encoded: oci_transport::reader_identity(&mut encoded.as_slice()).unwrap(),
            compression: Compression::Zstd,
        };
        let (repo, server) = crate::tests::registry_responses(vec![
            ("HEAD", 200, encoded.clone()),
            ("GET", 200, encoded.clone()),
            ("HEAD", 200, encoded),
        ]);
        let mut id = oci_transport::reader_identity(&mut b"nar".as_slice()).unwrap();
        let auth = Arc::new(RegistryAuth::Anonymous);
        for n in 0..MAX_PENDING_PROOFS {
            id.hash[..8].copy_from_slice(&(n as u64).to_le_bytes());
            uploads
                .remember(
                    &repo,
                    &auth,
                    &NarProof {
                        raw: id.clone(),
                        encoded: id.clone(),
                        compression: Compression::Zstd,
                    },
                )
                .unwrap();
        }
        assert_eq!(
            uploads.state.lock().unwrap().pending.len(),
            MAX_PENDING_PROOFS
        );
        runtime().unwrap().block_on(async {
            let r = Registry::open(&repo, &Default::default(), Some(&uploads.pool))
                .await
                .unwrap();
            uploads
                .remember(&repo, r.proof_auth().unwrap(), &fresh)
                .unwrap();
            // No availability request for a reusable proof that already
            // contradicts the record. The first accepted reuse still needs HEAD.
            let mut wrong = fresh.raw.clone();
            wrong.hash[0] ^= 1;
            let mut longer = fresh.raw.clone();
            longer.size += 1;
            let excess = MAX_METADATA_BYTES as usize + 1 - nar_key_len(fresh.encoded.size);
            for (raw, deferred, diagnostic) in [
                (&wrong, None, "NarHash"),
                (&longer, None, "NarSize"),
                (&fresh.raw, Some(excess), "metadata exceeds"),
            ] {
                let mut unknown = proof_request(&descriptor);
                unknown.size = -1;
                let error = publication_proof(
                    &r,
                    &repo,
                    unknown,
                    fresh.encoded.hash,
                    raw,
                    deferred,
                    Some(&uploads),
                )
                .await
                .unwrap_err();
                assert!(error.to_string().contains(diagnostic), "{error:#}");
            }
            let read = || {
                publication_proof(
                    &r,
                    &repo,
                    proof_request(&descriptor),
                    fresh.encoded.hash,
                    &fresh.raw,
                    None,
                    Some(&uploads),
                )
            };
            assert_eq!(nar_key(&read().await.unwrap()), nar_key(&descriptor));
            for n in 0..MAX_UPLOAD_PROOFS {
                id.hash[..8].copy_from_slice(&(n as u64).to_le_bytes());
                uploads
                    .slot(&repo, r.proof_auth().unwrap(), id.hash, Compression::Zstd)
                    .unwrap()
                    .shared();
            }
            for _ in 0..2 {
                assert_eq!(nar_key(&read().await.unwrap()), nar_key(&descriptor));
            }
        });
        server.join().unwrap();
        drop(operation);
        assert!(uploads.state.lock().unwrap().pending.is_empty());
    }

    #[test]
    fn interruption_drops_the_native_operation_and_its_pending_proofs() {
        let session = CacheReadSession::default();
        let result: Result<()> = session.run_sync(None, async {
            let _operation = session.uploads.begin();
            let raw = oci_transport::reader_identity(&mut b"fixture".as_slice())?;
            session.uploads.remember(
                "repo",
                &Arc::new(RegistryAuth::Anonymous),
                &NarProof {
                    encoded: raw.clone(),
                    raw,
                    compression: Compression::Zstd,
                },
            )?;
            crate::bridge::interrupt(&session);
            std::future::pending().await
        });
        assert!(result.unwrap_err().to_string().contains("interrupted"));
        let state = session.uploads.state.lock().unwrap();
        assert_eq!(state.publications, 0);
        assert!(state.pending.is_empty());
    }

    #[test]
    fn upload_proofs_are_reusable_and_local_to_the_repository_and_store() {
        let uploads = UploadProofs::default();
        let raw = oci_transport::reader_identity(&mut b"nar".as_slice()).unwrap();
        let hash = raw.hash;
        let proof = NarProof {
            encoded: raw.clone(),
            raw,
            compression: Compression::None,
        };
        let auth = Arc::new(RegistryAuth::Anonymous);
        let slot = |repo: &str, hash: [u8; 32]| {
            uploads
                .slot(repo, &auth, hash, Compression::None)
                .unwrap()
                .shared()
        };
        let shared = slot("one", hash);
        shared.set(proof.clone()).unwrap();
        {
            let state = uploads.state.lock().unwrap();
            assert!(Arc::ptr_eq(&state.scope.as_ref().unwrap().1, &auth));
        }
        // Fresh resolutions with equal credentials still share content evidence.
        let resolved = Arc::new(RegistryAuth::Anonymous);
        let same = uploads
            .slot("one", &resolved, hash, Compression::None)
            .unwrap()
            .shared();
        assert!(Arc::ptr_eq(&shared, &same));
        assert_eq!(slot("one", hash).get(), Some(&proof));
        assert!(slot("one", [0; 32]).get().is_none());
        assert!(
            uploads
                .slot("one", &auth, hash, Compression::Zstd)
                .unwrap()
                .shared()
                .get()
                .is_none()
        );
        assert!(
            UploadProofs::default()
                .slot("one", &auth, hash, Compression::None)
                .unwrap()
                .shared()
                .get()
                .is_none()
        );
        for n in 0..MAX_UPLOAD_PROOFS + 3 {
            let mut other = [0; 32];
            other[..8].copy_from_slice(&(n as u64).to_le_bytes());
            drop(slot("one", other));
        }
        assert_eq!(
            uploads.state.lock().unwrap().entries.len(),
            MAX_UPLOAD_PROOFS
        );
        assert_eq!(slot("one", hash).get(), Some(&proof));
        assert!(slot("two", hash).get().is_none());
        slot("two", hash).set(proof).unwrap();
        assert!(
            uploads
                .slot(
                    "two",
                    &Arc::new(RegistryAuth::Basic("fixture".into(), "changed".into())),
                    hash,
                    Compression::None
                )
                .unwrap()
                .shared()
                .get()
                .is_none()
        );
    }

    #[test]
    fn only_unshared_publication_proofs_use_the_callers_size_limit() {
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let descriptor =
            artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
        let hash = sha256(&descriptor.digest).unwrap();
        let expected = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
        let short = FileIdentity {
            size: 96,
            hash: [0; 32],
        };
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, encoded.clone()),
            ("GET", 200, encoded.clone()),
            ("GET", 200, encoded.clone()),
            ("HEAD", 200, encoded),
        ]);
        runtime().unwrap().block_on(async {
            let uploads = UploadProofs::default();
            // Only an unshared read stops before comparing the complete hash.
            for (pool, error) in [(None, "NarSize"), (Some(&uploads), "NarHash")] {
                let r = Registry::open(&repo, &Default::default(), pool.map(|u| &u.pool))
                    .await
                    .unwrap();
                let read = |raw| {
                    publication_proof(&r, &repo, proof_request(&descriptor), hash, raw, None, pool)
                };
                let failure = read(&short).await.unwrap_err();
                assert!(failure.to_string().contains(error), "{failure:#}");
                // Only the shared read can supply a complete proof for the next caller.
                assert_eq!(
                    nar_key(&read(&expected).await.unwrap()),
                    nar_key(&descriptor)
                );
            }
        });
        server.join().unwrap();
    }

    #[test]
    fn saturated_proofs_bound_private_reads_and_reuse_pending_uploads() {
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let descriptor =
            artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
        let hash = sha256(&descriptor.digest).unwrap();
        let expected = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, encoded.clone()),
            ("GET", 200, encoded.clone()),
            ("HEAD", 200, encoded),
        ]);
        runtime().unwrap().block_on(async {
            let uploads = UploadProofs::default();
            let _operation = uploads.begin();
            let r = Registry::open(&repo, &Default::default(), Some(&uploads.pool))
                .await
                .unwrap();
            let pinned: Vec<_> = (0..MAX_UPLOAD_PROOFS)
                .map(|i| {
                    let mut other = [0; 32];
                    other[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    uploads
                        .slot(&repo, r.proof_auth().unwrap(), other, Compression::Zstd)
                        .unwrap()
                        .shared()
                })
                .collect();
            let read = |raw| {
                publication_proof(
                    &r,
                    &repo,
                    proof_request(&descriptor),
                    hash,
                    raw,
                    None,
                    Some(&uploads),
                )
            };
            let short = FileIdentity {
                size: 96,
                hash: [0; 32],
            };
            let failure = read(&short).await.unwrap_err();
            assert!(failure.to_string().contains("NarSize"), "{failure:#}");
            // The successful private GET supplies a pending proof, even
            // though every reusable slot remains pinned on the next call.
            for _ in 0..2 {
                assert_eq!(
                    nar_key(&read(&expected).await.unwrap()),
                    nar_key(&descriptor)
                );
            }
            let state = uploads.state.lock().unwrap();
            assert_eq!(state.entries.len(), pinned.len());
            assert!(state.entries.iter().all(|(key, _, _)| *key != hash));
        });
        server.join().unwrap();
    }

    #[test]
    fn publication_cold_get_and_warm_head_use_native_read_recovery() {
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let descriptor =
            artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 503, vec![b'x'; 9000]),
            ("GET", 200, encoded.clone()),
            ("HEAD", 503, vec![]),
            ("HEAD", 200, encoded),
        ]);
        let recovery = recovery::Recovery::new(
            NarRecoverySettings {
                attempts: 2,
                ..Default::default()
            },
            true,
        );
        runtime().unwrap().block_on(recovery.scope(async {
            let uploads = UploadProofs::default();
            let r = Registry::open(&repo, &Default::default(), Some(&uploads.pool))
                .await
                .unwrap();
            let hash = sha256(&descriptor.digest).unwrap();
            let expected = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
            for _ in 0..2 {
                let admitted = publication_proof(
                    &r,
                    &repo,
                    proof_request(&descriptor),
                    hash,
                    &expected,
                    None,
                    Some(&uploads),
                )
                .await
                .unwrap();
                assert_eq!(nar_key(&admitted), nar_key(&descriptor));
            }
        }));
        server.join().unwrap();
    }

    #[test]
    fn concurrent_publication_misses_share_one_verified_read_but_require_availability() {
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let codec = Compression::Zstd;
        let descriptor = artifact::config_descriptor(codec.media_type(), &encoded).unwrap();
        let (repo, server) = crate::tests::registry_responses(vec![
            ("GET", 200, encoded.clone()),
            ("HEAD", 200, encoded),
            ("HEAD", 404, vec![]),
            ("HEAD", 410, vec![]),
        ]);
        let uploads = UploadProofs::default();
        runtime().unwrap().block_on(async {
            let r = Registry::open(&repo, &Default::default(), Some(&uploads.pool))
                .await
                .unwrap();
            let hash = sha256(&descriptor.digest).unwrap();
            let expected = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
            let read = || {
                publication_proof(
                    &r,
                    &repo,
                    proof_request(&descriptor),
                    hash,
                    &expected,
                    None,
                    Some(&uploads),
                )
            };
            let (a, b) = tokio::try_join!(read(), read()).unwrap();
            assert_eq!(nar_key(&a), nar_key(&descriptor));
            assert_eq!(nar_key(&b), nar_key(&descriptor));
            for _ in 0..2 {
                assert!(
                    read()
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("must be uploaded")
                );
            }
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
        let encoded = zstd::stream::encode_all(nar::regular_file().as_slice(), 3).unwrap();
        let layer = artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
        let text = format!(
            "StorePath: /nix/store/{hash}-item\nURL: {}\nCompression: zstd\nNarHash: {}\nNarSize: 96\nSig: fixture:c2ln\n",
            nar_key(&layer),
            digest(b"nar")
        );
        let error = runtime()
            .unwrap()
            .block_on(update_signatures(
                CacheDestination::parse(&repository).unwrap(),
                &Default::default(),
                hash,
                text.into_bytes(),
                None,
            ))
            .unwrap_err();
        assert_eq!(error.to_string(), "cannot read current signing target");
        server.join().unwrap();
    }

    #[test]
    fn impossible_signing_sizes_precede_manifest_lookup() {
        let hash = "0".repeat(32);
        for (raw, encoded, reason) in [
            (97, 42, "invalid native NarSize"),
            (96, 5, "invalid cache NAR layer size"),
            (96, 10, "invalid cache NAR layer size"),
            (96, 11, "invalid cache NAR layer size"),
            (96, 27, "invalid cache NAR layer size"),
            (96, 30, "invalid cache NAR layer size"),
        ] {
            let text = format!(
                "StorePath: /nix/store/{hash}-item\nURL: nar/{}.nar.zst\nCompression: zstd\nNarHash: {}\nNarSize: {raw}\nFileSize: {encoded}\nSig: new:bmV3\n",
                "0".repeat(52),
                digest(b"nar")
            );
            let error = runtime()
                .unwrap()
                .block_on(update_signatures(
                    CacheDestination::parse("oci+http://127.0.0.1:1/cache").unwrap(),
                    &Default::default(),
                    &hash,
                    text.into_bytes(),
                    None,
                ))
                .unwrap_err();
            assert_eq!(error.to_string(), reason);
        }
    }

    #[test]
    fn signing_manifest_rejections_skip_external_config_reads() {
        let hash = "00000000000000000000000000000000";
        for case in [
            "empty-config",
            "short-config",
            "short-layer",
            "bad-nar-size",
            "digest",
            "size",
            "urls",
            "native-size",
            "native-unknown",
            "native-suffix",
            "raw",
            "xz",
            "native",
            "sized",
        ] {
            let (codec, compression) = match case {
                "raw" => (Compression::None, "none"),
                "xz" => (Compression::Xz, "xz"),
                _ => (Compression::Zstd, "zstd"),
            };
            let raw = nar::regular_file();
            let mut encoded = Vec::new();
            encode(oci_transport::spool(&mut raw.as_slice()).unwrap(), codec)
                .unwrap()
                .read_to_end(&mut encoded)
                .unwrap();
            if case == "short-layer" {
                encoded.truncate(11);
            }
            let layer = artifact::config_descriptor(codec.media_type(), &encoded).unwrap();
            let size = if case == "bad-nar-size" {
                97
            } else {
                raw.len()
            };
            let previous = format!(
                "StorePath: /nix/store/{hash}-item\nURL: {}\nCompression: {}\nNarHash: {}\nNarSize: {size}\nSig: old:b2xk\n",
                nar_key(&layer),
                compression,
                digest(&raw)
            );
            let previous = if matches!(case, "native" | "native-size") {
                format!("{previous}FileSize: {}\n", layer.size)
            } else {
                previous
            };
            let rewritten = format!("{previous}Sig: new:bmV3\n");
            let accepted = matches!(case, "native" | "native-unknown" | "sized");
            let mut config = artifact::config_descriptor(NARINFO, previous.as_bytes()).unwrap();
            if case == "empty-config" {
                config = artifact::config_descriptor(NARINFO, b"").unwrap();
            } else if case == "short-config" {
                // This would fit a two-digit NarSize, but the admitted
                // proposal requires the three digits of the actual NAR.
                let short = format!(
                    "StorePath: /nix/store/{hash}-\nURL: {}\nCompression: zstd\nNarHash: \nNarSize: 96\n",
                    nar_key(&layer)
                );
                config = artifact::config_descriptor(NARINFO, short.as_bytes()).unwrap();
            }
            if case == "urls" {
                config.urls = Some(vec!["https://fixture.invalid/config".into()]);
            }
            // Serialize without embedded data so an attempted config read is visible.
            let manifest = serde_json::to_vec(&OciImageManifest {
                schema_version: 2,
                media_type: Some(MANIFEST.into()),
                artifact_type: Some(CACHE.into()),
                config,
                layers: vec![layer.clone()],
                ..Default::default()
            })
            .unwrap();
            let mut named = layer.clone();
            if case == "digest" {
                named.digest = digest(b"other");
            }
            if case == "size" {
                named.size += 1;
            }
            if case == "short-layer" {
                named.size = 42;
            }
            let url = if case.starts_with("native") {
                let suffix = if case == "native-suffix" { "xz" } else { "zst" };
                format!(
                    "nar/{}.nar.{suffix}",
                    nix_base32(&sha256(&named.digest).unwrap())
                )
            } else {
                nar_key(&named)
            };
            let mut proposed = rewritten.replace(&nar_key(&layer), &url).replace(
                &format!("Compression: {}", compression),
                "Compression: zstd",
            );
            if case == "native-size" {
                proposed = proposed.replace(
                    &format!("FileSize: {}", layer.size),
                    &format!("FileSize: {}", layer.size + 1),
                );
            }
            if case == "bad-nar-size" {
                proposed = proposed.replace("NarSize: 97", &format!("NarSize: {}", raw.len()));
            }
            let mut replies = vec![("GET", 200, manifest)];
            if accepted || case == "bad-nar-size" {
                replies.push(("GET", 200, previous.as_bytes().to_vec()));
            }
            if accepted {
                replies.extend([
                    ("HEAD", 200, encoded),
                    ("HEAD", 200, rewritten.as_bytes().to_vec()),
                    ("PUT", 201, vec![]),
                ]);
            }
            let (repo, server) = crate::tests::registry_responses(replies);
            let result = runtime().unwrap().block_on(update_signatures(
                CacheDestination::parse(&repo).unwrap(),
                &Default::default(),
                hash,
                proposed.into_bytes(),
                None,
            ));
            if !accepted {
                let error = result.unwrap_err();
                let expected = match case {
                    "urls" => "external config URLs",
                    "empty-config" => "empty Strata config",
                    "short-config" => "undersized Strata config",
                    "short-layer" => "invalid cache NAR layer size",
                    "bad-nar-size" => "signing conflict",
                    _ => "current NAR layer differs",
                };
                assert!(format!("{error:#}").contains(expected), "{case}: {error:#}");
            } else {
                result.unwrap();
            }
            // Only accepted signing reaches availability checks and manifest PUT.
            server.join().unwrap();
        }
    }

    #[test]
    fn signature_only_requires_exact_fields_and_retains_existing_signatures() {
        fn signature_only(a: &str, b: &str) -> Result<bool> {
            let old = signing_fields(a)?;
            let proposed = signing_fields(b)?;
            let Ok(size) = nar_size(&proposed.0) else {
                return Ok(false);
            };
            Ok(signature_additions(old, proposed, size, None).is_ok())
        }
        let original = "StorePath: /nix/store/example\nURL: nar/a\nNarHash: raw\nNarSize: 12\nFileHash: encoded\nFileSize: 8\nCompression: zstd\nReferences: ref\nExtension: value\nSig: original:b25l\n";
        let signed = format!("{original}Sig: new:bmV3\n");
        assert!(signature_only(original, &signed).unwrap());
        assert!(!signature_only(&format!("{original}Sig: concurrent:b25l\n"), &signed).unwrap());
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
        let mut short = raw.as_slice();
        assert!(proof_identity(&mut short, Some(5)).is_err());
        assert_eq!(short, &raw[6..]);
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
            let decoded = proof_identity(
                &mut streaming::decoder(&mut input, compression).unwrap(),
                Some(raw.len() as u64),
            )
            .unwrap();
            assert_eq!(decoded.digest(), artifact::digest(raw));
            assert_eq!(decoded.size, raw.len() as u64);
            let mut descriptor =
                artifact::config_descriptor(compression.media_type(), &encoded).unwrap();
            let size = encoded.len() as u64;
            assert_eq!(descriptor_identity(&descriptor, None).unwrap().size, size);
            assert!(descriptor_identity(&descriptor, Some(size + 1)).is_err());
            descriptor.size = -1;
            assert!(descriptor_identity(&descriptor, None).is_err());
            let identity = descriptor_identity(&descriptor, Some(size)).unwrap();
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
    fn direct_nar_reads_reject_repository_selectors_before_credentials() {
        let credentials = tempfile::tempdir().unwrap();
        let settings = TransportSettings {
            netrc_file: credentials.path().to_string_lossy().into_owned(),
            ..Default::default()
        };
        let key = nar_key(&artifact::config_descriptor(NAR, b"ordinary").unwrap());
        let runtime = runtime().unwrap();
        let pool = ReadPool::default();
        for pool in [None, Some(&pool)] {
            for suffix in [
                ":release".to_owned(),
                ":latest".to_owned(),
                format!("@sha256:{}", "a".repeat(64)),
            ] {
                let repository = format!("oci+http://localhost:5000/cache{suffix}");
                let has = runtime.block_on(cache_has_read(&repository, &settings, &key, pool));
                let get = runtime.block_on(cache_get_read(&repository, &settings, &key, pool));
                for result in [has.map(drop), get.map(drop)] {
                    let error = result.unwrap_err();
                    assert!(
                        error.to_string().contains("without a tag or digest"),
                        "{error:#}"
                    );
                }
            }
        }
    }

    #[test]
    fn native_hash_separator_precedes_sri_decoding() {
        let file = FileIdentity {
            hash: [42; 32],
            size: 7,
        };
        let sri = file.sri();
        assert_eq!(sha256(&sri).unwrap(), file.hash);
        assert_eq!(sha256(&sri.replace('-', ":")).unwrap(), file.hash);
        assert_eq!(sha256(&file.digest()).unwrap(), file.hash);
        assert!(sha256(&format!("{sri}:")).is_err());
        // Signature decoding has no hash algorithm prefix.
        assert_eq!(narinfo_syntax::native_base64("YQ==").unwrap(), b"a");
    }

    #[test]
    fn publication_binds_optional_file_size_to_the_nar_key() {
        assert_eq!(publication_size(-1, None).unwrap(), -1);
        assert_eq!(publication_size(42, None).unwrap(), 42);
        assert_eq!(publication_size(-1, Some("0042")).unwrap(), 42);
        assert_eq!(publication_size(42, Some("42")).unwrap(), 42);
        assert!(publication_size(42, Some("43")).is_err());
        assert!(publication_size(10, None).is_err());
        assert!(publication_size(11, None).is_err());
        assert!(publication_size(-1, Some("5")).is_err());
        assert!(publication_size(-1, Some("-1")).is_err());
        assert!(publication_size(-1, Some("9223372036854775808")).is_err());
    }

    #[test]
    fn native_url_without_file_size_checks_observed_proof_length() {
        let repo = "oci+http://127.0.0.1:1/cache";
        let uploads = UploadProofs::default();
        let _publication = uploads.begin();
        let hash = "a".repeat(32);
        let proof = NarProof {
            encoded: FileIdentity {
                hash: [0; 32],
                size: artifact::ZSTD_WIRE_FLOOR - 1,
            },
            raw: oci_transport::reader_identity(&mut nar::regular_file().as_slice()).unwrap(),
            compression: Compression::Zstd,
        };
        uploads
            .remember(repo, &Arc::new(RegistryAuth::Anonymous), &proof)
            .unwrap();
        let text = format!(
            "StorePath: /nix/store/{hash}-item\nURL: nar/{}.nar.zst\nCompression: zstd\nNarHash: {}\nNarSize: {}\n",
            nix_base32(&proof.encoded.hash),
            proof.raw.digest(),
            proof.raw.size
        );
        let error = runtime()
            .unwrap()
            .block_on(put_narinfo_text(
                CacheDestination::parse(repo).unwrap(),
                &Default::default(),
                &hash,
                text,
                Some(&uploads),
            ))
            .unwrap_err();
        assert_eq!(error.to_string(), "invalid cache NAR layer size");
    }

    #[test]
    fn compressed_transport_only_requires_a_digest_payload_for_standalone_reads() {
        let hash = "0".repeat(32);
        let raw = nar::regular_file();
        let id = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let layer = artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
        let check = |value: &str, standalone| {
            let text = format!(
                "StorePath: /nix/store/{hash}-item\nURL: {}\nCompression: zstd\nNarHash: {value}\nNarSize: {}\n",
                nar_key(&layer),
                id.size
            );
            check_transport_fields(&text, &hash, &layer, standalone)
        };
        for value in [
            "",
            "sha256:",
            "sha256-",
            "sha1:  ",
            "sha256-=",
            "sha256:==",
            "sha256-A=",
            "sha1-=AAAA",
        ] {
            assert!(
                check(value, true)
                    .unwrap_err()
                    .to_string()
                    .contains("NarHash")
            );
            check(value, false).unwrap();
        }
        for value in [
            id.digest(),
            format!("sha256:{}", nix_base32(&id.hash)),
            id.sri(),
            id.sri().replace("sha256-", "sha256:"),
            id.sri().trim_end_matches('=').to_owned(),
            format!("{}ignored", id.sri()),
            format!("sha1:{}", "0".repeat(40)),
        ] {
            check(&value, true).unwrap();
        }
    }

    #[test]
    fn import_reuses_only_identical_plain_hashes() {
        let id = FileIdentity {
            hash: [42; 32],
            size: 96,
        };
        let native = format!("sha256:{}", nix_base32(&id.hash));
        for (name, file_hash, count) in [
            ("none", native.clone(), 1),
            ("none", id.sri(), 2),
            ("zstd", native.clone(), 2),
        ] {
            let text = format!(
                "URL: nar\nCompression: {name}\nNarHash: {native}\nNarSize: 96\nFileHash: {file_hash}\n"
            );
            let codec = Compression::parse(name).unwrap();
            HASH_DECODES.set(0);
            let declared = ImportFields::parse(&text, &fields(&text).unwrap(), codec).unwrap();
            assert_eq!(declared.file_hash, Some(id.hash));
            assert_eq!(HASH_DECODES.get(), count);
        }
    }

    #[test]
    fn publication_reuses_the_url_digest_before_checking_the_raw_nar() {
        let id = FileIdentity {
            hash: [42; 32],
            size: 96,
        };
        let hash = "0".repeat(32);
        let rt = runtime().unwrap();
        let canonical = nar_key(&id.descriptor(Compression::Zstd.media_type()).unwrap());
        let native = format!("nar/{}.nar.zst", nix_base32(&id.hash));
        for (url, file_hash, count) in [
            (&canonical, id.digest(), 1),
            (&canonical, id.sri(), 2),
            (&native, id.digest(), 0),
            (&native, format!("sha256:{}", nix_base32(&id.hash)), 0),
        ] {
            let text = format!(
                "StorePath: /nix/store/{hash}-item\nURL: {url}\nCompression: zstd\nFileHash: {file_hash}\n"
            );
            HASH_DECODES.set(0);
            let error = rt
                .block_on(put_narinfo_text(
                    CacheDestination::parse("oci://example.invalid/cache").unwrap(),
                    &Default::default(),
                    &hash,
                    text,
                    None,
                ))
                .unwrap_err();
            assert_eq!(error.to_string(), "missing NarHash");
            assert_eq!(HASH_DECODES.get(), count);
        }
    }

    #[test]
    fn native_binding_keeps_duplicate_checks_and_multiple_signatures() {
        let hash = "a".repeat(32);
        let layer = artifact::config_descriptor(NAR, &nar::regular_file()).unwrap();
        let text = format!(
            "StorePath: /nix/store/{hash}-fixture\nURL: {}\nCompression: none\nFileSize: {size}\nFileHash: {digest}\nNarSize: {size}\nNarHash: {digest}\nExtra: one\nSig: a:b25l\nSig: b:dHdv\n",
            nar_key(&layer),
            size = layer.size,
            digest = layer.digest
        );
        let check = |record: &str| check_transport_fields(record, &hash, &layer, false);
        check(&text).unwrap();
        let native = format!("sha256:{}", nix_base32(&sha256(&layer.digest).unwrap()));
        let aliases = text.replace(&layer.digest, &native);
        check(&aliases).unwrap();
        let sri = FileIdentity {
            hash: sha256(&layer.digest).unwrap(),
            size: layer.size as u64,
        }
        .sri();
        check(&aliases.replacen(&native, &sri, 1)).unwrap();
        let wrong = aliases.replacen(&native, &digest(b"other"), 1);
        assert!(check(&wrong).is_err());
        signing_fields(&text).unwrap();
        for invalid in [
            text.replace("\n", "\r\n"),
            text.trim_end().to_owned(),
            format!("{text}Extra2: \0\n"),
        ] {
            assert!(fields(&invalid).is_err());
            assert!(check(&invalid).is_err());
            assert!(signing_fields(&invalid).is_err());
            assert!(narinfo_syntax::receipt_fields(&invalid).is_err());
            assert!(narinfo_syntax::import_fields(&invalid).is_err());
        }
        for line in text.lines().filter(|line| !line.starts_with("Sig: ")) {
            assert!(check(&format!("{text}{line}\n")).is_err());
        }
    }

    #[test]
    fn native_receipts_bind_the_closure_before_copy() {
        let name = "00000000000000000000000000000000-example";
        let path = format!("/nix/store/{name}");
        let raw = FileIdentity {
            hash: [42; 32],
            size: 96,
        };
        let ca = format!("fixed:r:sha256:{}", nix_base32(&raw.hash));
        let json = serde_json::json!({&path: {"narHash":raw.sri(), "narSize":raw.size, "references":[path], "ca":ca}});
        let bytes = serde_json::to_vec(&json).unwrap();
        assert_eq!(
            NativeClosure::parse(b"", &[]).err().unwrap().to_string(),
            "missing native closure root"
        );
        assert!(NativeClosure::parse(&bytes, &["missing".into()]).is_err());
        let snapshot = NativeClosure::parse(&bytes, std::slice::from_ref(&path)).unwrap();
        let mut impossible = json;
        impossible[&path]["narSize"] = 97.into();
        assert!(
            NativeClosure::parse(
                &serde_json::to_vec(&impossible).unwrap(),
                std::slice::from_ref(&path)
            )
            .is_err()
        );
        let mut input = Vec::new();
        snapshot.write_paths(&mut input).unwrap();
        assert_eq!(input, format!("{path}\n").as_bytes());
        let info = &snapshot.0[&path];
        let layer = artifact::config_descriptor(NAR, &[0; 96]).unwrap();
        let minimum = narinfo_minimum(
            &layer,
            NarinfoUse::Receipt {
                path: &path,
                expected: info,
            },
        )
        .unwrap();
        let shortest = format!(
            "StorePath: {path}\nURL: {}\nCompression: none\nNarSize: 96\nNarHash: {}\n",
            nar_key(&layer),
            raw.sri().trim_end_matches('=')
        );
        assert!(minimum >= shortest.len() + "References: \n".len() + 34 + "CA: x\n".len());
        let text = format!(
            "StorePath: {path}\nNarSize: 96\nNarHash: {}\nReferences: {name}\nCA: {ca}\n",
            raw.digest()
        );
        for alias in [
            ca.clone(),
            format!("fixed:r:{}", raw.digest()),
            format!("fixed:r:{}", raw.sri().replace("sha256-", "sha256:")),
        ] {
            let record = text.replace(&ca, &alias);
            let receipt = narinfo_syntax::receipt(&record).unwrap();
            info.check(&path, &receipt, None).unwrap();
            assert!(minimum <= shortest.len() + format!("References: {name}\nCA: {alias}\n").len());
        }
        for (key, value) in [
            ("StorePath", "other"),
            ("NarHash", &digest(b"another")),
            ("NarSize", "112"),
            ("References", ""),
            ("CA", ""),
            ("CA", &ca.replace("fixed:r:", "fixed:")),
            ("CA", &format!("fixed:r:{}", digest(b"other"))),
        ] {
            let old = fields(&text).unwrap()[key];
            let record = text.replace(&format!("{key}: {old}"), &format!("{key}: {value}"));
            let receipt = narinfo_syntax::receipt(&record).unwrap();
            assert!(info.check(&path, &receipt, None).is_err(), "{key}");
        }
    }
}

#[cfg(test)]
mod staging_tests {
    use super::*;

    #[test]
    fn file_cache_url_encodes_path_separately_from_query() {
        let path = Path::new("/tmp/ordinary?#%/cache");
        let url = file_cache_url(path).unwrap();
        assert_eq!(
            url.as_str(),
            "file:///tmp/ordinary%3F%23%25/cache?compression=zstd"
        );
        assert_eq!(url.to_file_path().unwrap(), path);
        assert_eq!(url.query(), Some("compression=zstd"));
    }

    #[test]
    fn invalid_import_filename_precedes_metadata_parsing() {
        for stem in ["short", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(format!("{stem}.narinfo")), "incomplete").unwrap();
            let files = cache_files::CacheFiles::new(dir.path()).unwrap();
            let mut metadata = tempfile::tempfile().unwrap();
            let mut budget = StagingBudget::new(&metadata).unwrap();
            for staging in [None, Some(dir.path())] {
                let error = stage_entries(&files, staging, &mut metadata, &mut budget)
                    .err()
                    .unwrap();
                assert_eq!(error.to_string(), "narinfo store path mismatch");
                assert_eq!(budget.used, 0);
            }
        }
    }

    #[test]
    fn invalid_import_urls_precede_earlier_payload_opens() {
        let relative = "cache path must be relative without traversal";
        for (url, expected) in [
            ("", "missing NAR URL"),
            ("/nar/data", relative),
            ("nar/../data", relative),
            ("./data", relative),
            ("nar/data/", relative),
            ("nar/data/.", relative),
            ("nar/data//", relative),
            ("nar/data/./", relative),
        ] {
            let dir = tempfile::tempdir().unwrap();
            for (hash, url) in [("a".repeat(32), "absent.nar.zst"), ("b".repeat(32), url)] {
                let text = format!(
                    "StorePath: /nix/store/{hash}-item\nURL: {url}\nCompression: zstd\nNarHash: {}\nNarSize: 96\nReferences: \n",
                    digest(b"a")
                );
                std::fs::write(dir.path().join(format!("{hash}.narinfo")), text).unwrap();
            }
            let files = cache_files::CacheFiles::new(dir.path()).unwrap();
            for staging in [None, Some(dir.path())] {
                let mut metadata = tempfile::tempfile().unwrap();
                let mut budget = StagingBudget::new(&metadata).unwrap();
                let error = stage_entries(&files, staging, &mut metadata, &mut budget)
                    .err()
                    .unwrap();
                assert_eq!(error.to_string(), expected, "{url:?}");
            }
        }
    }

    #[test]
    fn standalone_import_checks_lengths_before_staging_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let files = cache_files::CacheFiles::new(dir.path()).unwrap();
        let hash = "a".repeat(32);
        let record = dir.path().join(format!("{hash}.narinfo"));
        let payload = dir.path().join("nar");
        let invalid = "invalid standalone NarSize";
        let mismatch = "native FileSize does not match encoded NAR";
        let oversized = i64::MAX as u64 + 1;
        for (codec, size, file_size, expected) in [
            ("none", 88, None, invalid),
            ("zstd", 97, None, invalid),
            ("xz", 104, None, invalid),
            (
                "zstd",
                96,
                Some(oversized),
                "zstd FileSize exceeds OCI descriptor range",
            ),
            ("zstd", 96, Some(i64::MAX as u64), mismatch),
            ("xz", 96, Some(oversized), mismatch),
            ("zstd", 96, None, "invalid cache NAR layer size"),
            ("xz", 96, None, "invalid cache NAR layer size"),
        ] {
            let mut text = format!(
                "StorePath: /nix/store/{hash}-item\nURL: nar\nCompression: {codec}\nNarHash: {}\nNarSize: {size}\n",
                digest(b"nar")
            );
            if let Some(n) = file_size {
                text.push_str(&format!("FileSize: {n}\n"));
            }
            std::fs::write(&record, &text).unwrap();
            // Only admitted records should reach the empty file.
            let admitted = expected == mismatch || expected == "invalid cache NAR layer size";
            if admitted {
                File::create(&payload).unwrap();
            }
            let mut metadata = tempfile::tempfile().unwrap();
            let mut budget = StagingBudget::new(&metadata).unwrap();
            let error = stage_entries(&files, Some(dir.path()), &mut metadata, &mut budget)
                .err()
                .unwrap();
            assert_eq!(error.to_string(), expected);
            assert_eq!(budget.used, if admitted { text.len() as u64 } else { 0 });
        }
    }

    #[test]
    fn compressed_import_rejects_impossible_lengths_at_first_known_size() {
        let dir = tempfile::tempdir().unwrap();
        let files = cache_files::CacheFiles::new(dir.path()).unwrap();
        let hash = "a".repeat(32);
        let record = dir.path().join(format!("{hash}.narinfo"));
        let missing_stage = dir.path().join("absent");
        for (codec, size) in [
            ("zstd", 10),
            ("zstd", 11),
            ("zstd", 27),
            ("zstd", 30),
            ("xz", 44),
            ("xz", 48),
            ("xz", 53),
        ] {
            std::fs::write(dir.path().join("nar"), vec![0; size]).unwrap();
            for declared in [true, false] {
                let mut text = format!(
                    "StorePath: /nix/store/{hash}-item\nURL: nar\nCompression: {codec}\nNarHash: {}\nNarSize: 96\n",
                    digest(b"nar")
                );
                if declared {
                    text.push_str(&format!("FileSize: {size}\n"));
                }
                std::fs::write(&record, &text).unwrap();
                let mut metadata = tempfile::tempfile().unwrap();
                let mut budget = StagingBudget::new(&metadata).unwrap();
                let error = stage_entries(&files, Some(&missing_stage), &mut metadata, &mut budget)
                    .err()
                    .unwrap();
                assert_eq!(error.to_string(), "invalid cache NAR layer size");
                assert_eq!(budget.used, if declared { 0 } else { text.len() as u64 });
            }
        }
    }

    #[test]
    fn compressed_import_accepts_concatenated_frames_with_or_without_file_size() {
        let dir = tempfile::tempdir().unwrap();
        let files = cache_files::CacheFiles::new(dir.path()).unwrap();
        let raw = nar::regular_file();
        let hash = "a".repeat(32);
        for (codec, name) in [(Compression::Zstd, "zstd"), (Compression::Xz, "xz")] {
            let mut encoded = Vec::new();
            for mut part in raw.chunks(raw.len() / 2) {
                encode(oci_transport::spool(&mut part).unwrap(), codec)
                    .unwrap()
                    .read_to_end(&mut encoded)
                    .unwrap();
            }
            std::fs::write(dir.path().join("nar"), &encoded).unwrap();
            for optional in [String::new(), format!("FileSize: {}\n", encoded.len())] {
                let text = format!(
                    "StorePath: /nix/store/{hash}-item\nURL: nar\nCompression: {name}\nNarHash: {}\nNarSize: {}\n{optional}",
                    digest(&raw),
                    raw.len()
                );
                std::fs::write(dir.path().join(format!("{hash}.narinfo")), text).unwrap();
                let mut metadata = tempfile::tempfile().unwrap();
                let mut budget = StagingBudget::new(&metadata).unwrap();
                let (entries, _) =
                    stage_entries(&files, Some(dir.path()), &mut metadata, &mut budget).unwrap();
                let snapshot = &entries.values().next().unwrap().snapshot;
                assert_eq!(snapshot.original.encoded.digest(), digest(&encoded));
                assert_eq!(snapshot.normalized.raw.digest(), digest(&raw));
            }
        }
    }

    #[test]
    fn checked_decoders_stop_at_one_byte_of_lookahead() {
        let raw = nar::regular_file();
        for codec in [Compression::Zstd, Compression::Xz] {
            let mut input =
                encode(oci_transport::spool(&mut raw.as_slice()).unwrap(), codec).unwrap();
            let proof = NarProof::inspect(&mut input, codec).unwrap();
            for size in [96, proof.raw.size] {
                input.rewind().unwrap();
                let mut decoded = streaming::decoder(&mut input, codec).unwrap();
                let result = validated_identity(&mut decoded, size + 1);
                if size == proof.raw.size {
                    assert_eq!(result.unwrap(), proof.raw);
                } else {
                    assert_eq!(
                        result.unwrap_err().to_string(),
                        "native NarSize does not match decoded NAR"
                    );
                    let mut remaining = Vec::new();
                    decoded.read_to_end(&mut remaining).unwrap();
                    assert_eq!(remaining, &raw[size as usize + 1..]);
                }
            }
        }
    }

    #[test]
    fn invalid_import_fields_fail_before_payload_inspection() {
        let dir = tempfile::tempdir().unwrap();
        let files = cache_files::CacheFiles::new(dir.path()).unwrap();
        let mut metadata = tempfile::tempfile().unwrap();
        let mut budget = StagingBudget::new(&metadata).unwrap();
        let hash = "a".repeat(32);
        let path = dir.path().join(format!("{hash}.narinfo"));
        let base = format!(
            "StorePath: /nix/store/{hash}-item\nURL: nar.zst\nCompression: zstd\nNarSize: 1\n"
        );
        std::fs::write(&path, format!("{base}NarHash: invalid\n")).unwrap();
        let error = stage_entries(&files, None, &mut metadata, &mut budget)
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "invalid native NarHash");
        for codec in ["zstd", "xz"] {
            let record = base.replace("Compression: zstd", &format!("Compression: {codec}"));
            std::fs::write(
                &path,
                format!("{record}NarHash: {}\nFileSize: 0\n", digest(b"a")),
            )
            .unwrap();
            for staging in [None, Some(dir.path())] {
                let error = stage_entries(&files, staging, &mut metadata, &mut budget)
                    .err()
                    .unwrap();
                assert_eq!(error.to_string(), "invalid cache NAR layer size");
                assert_eq!(budget.used, 0);
            }
        }
        std::fs::write(dir.path().join("nar.zst"), b"short").unwrap();
        std::fs::write(
            path,
            format!("{base}NarHash: {}\nFileSize: 60\n", digest(b"a")),
        )
        .unwrap();
        let error = stage_entries(&files, None, &mut metadata, &mut budget)
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "native FileSize does not match encoded NAR"
        );
        let before = budget.used;
        let mut large = format!("{base}NarHash: {}\nExtra: ", digest(b"a"));
        large.push_str(&"x".repeat(MAX_METADATA_BYTES as usize - large.len() - 1));
        large.push('\n');
        std::fs::write(dir.path().join(format!("{hash}.narinfo")), large).unwrap();
        let error = stage_entries(&files, None, &mut metadata, &mut budget)
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "Strata metadata exceeds 16 MiB limit");
        assert_eq!(budget.used, before);
    }

    #[test]
    fn plain_declarations_must_agree_before_staging() {
        let dir = tempfile::tempdir().unwrap();
        let files = cache_files::CacheFiles::new(dir.path()).unwrap();
        let mut metadata = tempfile::tempfile().unwrap();
        let mut budget = StagingBudget::new(&metadata).unwrap();
        let hash = "a".repeat(32);
        let record = format!(
            "StorePath: /nix/store/{hash}-item\nURL: absent.nar\nCompression: none\nNarHash: {}\nNarSize: 1\nReferences: \n",
            digest(b"a")
        );
        for (field, value) in [("FileHash", digest(b"b")), ("FileSize", "2".into())] {
            std::fs::write(
                dir.path().join(format!("{hash}.narinfo")),
                format!("{record}{field}: {value}\n"),
            )
            .unwrap();
            let error = stage_entries(&files, Some(dir.path()), &mut metadata, &mut budget)
                .err()
                .unwrap();
            assert!(error.to_string().contains(field), "{error:#}");
            assert_eq!(budget.used, 0);
        }
    }

    #[test]
    fn oversized_directory_record_rejects_before_reading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{}.narinfo", "a".repeat(32)));
        let file = File::create(path).unwrap();
        file.set_len(MAX_METADATA_BYTES + 1).unwrap();
        let files = cache_files::CacheFiles::new(dir.path()).unwrap();
        let mut metadata = tempfile::tempfile().unwrap();
        let mut budget = StagingBudget::new(&metadata).unwrap();
        let error = stage_entries(&files, None, &mut metadata, &mut budget)
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "Strata metadata exceeds 16 MiB limit");
        assert_eq!(budget.used, 0);
    }

    #[test]
    fn closure_rejection_precedes_payload_opens() {
        let a = format!("{}-a", "a".repeat(32));
        let b = format!("{}-b", "b".repeat(32));
        for (references, second, expected) in [
            (b.clone(), None, "cache closure is incomplete"),
            (
                format!("{}-other", "b".repeat(32)),
                Some("".to_owned()),
                "cache closure is incomplete",
            ),
            (
                b.clone(),
                Some(a.clone()),
                "cyclic cache references require explicit support",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            for (name, refs) in
                std::iter::once((&a, references)).chain(second.map(|refs| (&b, refs)))
            {
                let text = format!(
                    "StorePath: /nix/store/{name}\nURL: absent.nar.zst\nCompression: zstd\nNarHash: {}\nNarSize: 1\nReferences: {refs}\n",
                    digest(b"a")
                );
                std::fs::write(dir.path().join(format!("{}.narinfo", &name[..32])), text).unwrap();
            }
            let files = cache_files::CacheFiles::new(dir.path()).unwrap();
            let mut metadata = tempfile::tempfile().unwrap();
            let mut budget = StagingBudget::new(&metadata).unwrap();
            let error = stage_entries(&files, None, &mut metadata, &mut budget)
                .err()
                .unwrap();
            assert_eq!(error.to_string(), expected);
            assert_eq!(budget.used, metadata.metadata().unwrap().len());
        }
    }

    #[test]
    fn unknown_zstd_width_rejects_before_metadata_staging() {
        let dir = tempfile::tempdir().unwrap();
        let files = cache_files::CacheFiles::new(dir.path()).unwrap();
        let hash = "a".repeat(32);
        let record = dir.path().join(format!("{hash}.narinfo"));
        for (codec, optional) in [("zstd", ""), ("none", ""), ("xz", "FileSize: 128\n")] {
            let mut text = format!(
                "StorePath: /nix/store/{hash}-item\nURL: absent\nCompression: {codec}\nNarHash: {}\nNarSize: 96\n{optional}Extra: \n",
                digest(b"nar")
            );
            // Leave room for all but one digit of the shortest rewritten record.
            let fields = fields(&text).unwrap();
            let rewrite =
                ImportRewriteLength::new(&text, &fields, Compression::parse(codec).unwrap());
            let padding = MAX_METADATA_BYTES as usize + 1 - rewrite.length(10);
            text.pop();
            text.push_str(&"x".repeat(padding));
            text.push('\n');
            std::fs::write(&record, text).unwrap();
            let mut metadata = tempfile::tempfile().unwrap();
            let mut budget = StagingBudget::new(&metadata).unwrap();
            let error = stage_entries(&files, Some(dir.path()), &mut metadata, &mut budget)
                .err()
                .unwrap();
            assert_eq!(error.to_string(), "Strata metadata exceeds 16 MiB limit");
            assert_eq!(budget.used, 0);
        }
    }

    #[test]
    fn original_identity_and_final_width_rejections_precede_normalized_reads() {
        // Two digits fit at intake. The real zstd output needs at least three.
        let contents = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let raw = oci_transport::spool(&mut nar::regular_file_with_contents(contents).as_slice())
            .unwrap();
        let mut input = encode(raw, Compression::Xz).unwrap();
        let proof = NarProof::inspect(&mut input, Compression::Xz).unwrap();
        let mut declared = ImportFields {
            raw: FileIdentity {
                hash: [0; 32],
                size: proof.raw.size,
            },
            file_hash: Some(proof.encoded.hash),
            file_size: Some(proof.encoded.size),
            rewrite: ImportRewriteLength {
                fixed: MAX_METADATA_BYTES as usize - nar_key_len(10),
                file_size: false,
            },
        };
        // A write-only output makes any premature normalized read fail
        // independently of the declared identity mismatch.
        let dir = tempfile::tempdir().unwrap();
        let mut output = File::create(dir.path().join("normalized.zst")).unwrap();
        let mut budget = StagingBudget::new(&output).unwrap();
        declared.rewrite.check(10).unwrap();
        for expected in [
            "native NarHash does not match decoded NAR",
            "Strata metadata exceeds 16 MiB limit",
        ] {
            input.rewind().unwrap();
            let error = snapshot_import_bounded(
                &mut input,
                Compression::Xz,
                StagingWriter {
                    file: &mut output,
                    budget: &mut budget,
                },
                Some(&declared),
            )
            .unwrap_err();
            assert_eq!(error.to_string(), expected);
            declared.raw = proof.raw.clone();
        }
    }

    #[test]
    fn xz_rewrite_preserves_spans_with_only_final_growth_reserved() {
        let file = FileIdentity {
            hash: [1; 32],
            size: 1000,
        };
        let descriptor = file.descriptor(Compression::Zstd.media_type()).unwrap();
        let url = nar_key(&descriptor);
        let hash = nix_base32(&file.hash);
        let old = nix_base32(&[2; 32]);
        let prefix = format!("StorePath: /nix/store/{}-item\n", "a".repeat(32));
        let tail = format!(
            "NarHash: sha256:{old}\nNarSize: 00096\nReferences: \nSig: a:YQ==\nExtra: λ URL: old\nSig: b:Yg==\n"
        );
        let gap = "Extension: 日本語 FileSize: 123\n";
        for (original, expected) in [
            (
                format!(
                    "URL: nar/{old}.nar.xz\nCompression: xz\nFileHash: sha256:{old}\nFileSize: 996\n"
                ),
                format!("URL: {url}\nCompression: zstd\nFileHash: sha256:{hash}\nFileSize: 1000\n"),
            ),
            (
                format!(
                    "Compression: xz\n{gap}FileSize: {:030}\nURL: n\nFileHash: sha256:{old}\n",
                    996
                ),
                format!(
                    "Compression: zstd\n{gap}FileSize: 1000\nURL: {url}\nFileHash: sha256:{hash}\n"
                ),
            ),
            (
                format!(
                    "URL: nar/{old}.nar.xz\n{gap}FileSize: {:030}\nCompression: xz\n",
                    996
                ),
                format!("URL: {url}\n{gap}FileSize: 1000\nCompression: zstd\n"),
            ),
        ] {
            let mut text = String::with_capacity(
                prefix.len() + original.len().max(expected.len()) + tail.len(),
            );
            text.push_str(&prefix);
            text.push_str(&original);
            text.push_str(&tail);
            narinfo_syntax::import_fields(&text).unwrap();
            let buffer = text.as_ptr();
            let capacity = text.capacity();
            let rewritten = rewritten_metadata(text, &descriptor, Some(&file)).unwrap();
            assert_eq!(rewritten.as_ptr(), buffer);
            assert_eq!(rewritten.capacity(), capacity);
            assert_eq!(rewritten, format!("{prefix}{expected}{tail}").as_bytes());
        }
    }

    #[test]
    fn import_length_matches_each_rewrite() {
        let descriptor =
            artifact::config_descriptor(Compression::Zstd.media_type(), b"payload").unwrap();
        for (name, codec) in [
            ("none", Compression::None),
            ("xz", Compression::Xz),
            ("zstd", Compression::Zstd),
        ] {
            for optional in [
                "",
                "FileHash: sha256:old\n",
                "FileSize: 0007\n",
                "FileHash: sha256:old\nFileSize: 0007\n",
            ] {
                let mut text = format!(
                    "{optional}Extra: retained λ\nCompression: {name}\nURL: old.nar\nSig: a:YQ\n"
                );
                let parsed = fields(&text).unwrap();
                let predicted =
                    ImportRewriteLength::new(&text, &parsed, codec).length(descriptor.size as u64);
                let encoded = FileIdentity {
                    hash: [1; 32],
                    size: descriptor.size as u64,
                };
                text.reserve(predicted - text.len());
                let buffer = text.as_ptr();
                let rewritten = rewritten_metadata(
                    text,
                    &descriptor,
                    (codec != Compression::Zstd).then_some(&encoded),
                )
                .unwrap();
                assert_eq!(rewritten.as_ptr(), buffer);
                assert_eq!(predicted, rewritten.len());
                let rewritten = String::from_utf8(rewritten).unwrap();
                assert!(rewritten.contains("Extra: retained λ\nCompression: zstd\n"));
                assert!(
                    rewritten.ends_with(&format!("URL: {}\nSig: a:YQ\n", nar_key(&descriptor)))
                );
            }
        }
    }

    #[test]
    fn private_zstd_export_stages_metadata_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_directory().unwrap();
        assert_eq!(
            dir.path().metadata().unwrap().permissions().mode() & 0o077,
            0
        );
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        std::fs::write(dir.path().join("nar.zst"), &encoded).unwrap();
        let hash = "a".repeat(32);
        let text = format!(
            "StorePath: /nix/store/{hash}-item\nURL: nar.zst\nCompression: zstd\nNarHash: {}\nNarSize: {}\nFileHash: {}\nFileSize: {}\n",
            digest(&raw),
            raw.len(),
            digest(&encoded),
            encoded.len()
        );
        std::fs::write(dir.path().join(format!("{hash}.narinfo")), text).unwrap();
        let files = cache_files::CacheFiles::new(dir.path()).unwrap();
        let mut metadata = tempfile::tempfile().unwrap();
        let mut budget = StagingBudget::new(&metadata).unwrap();
        let entry = stage_entries(&files, None, &mut metadata, &mut budget)
            .unwrap()
            .0
            .pop_first()
            .unwrap()
            .1;
        let UploadInput::NativeExport(mut input) = entry.check_current(&files, &hash).unwrap()
        else {
            panic!("expected original export file");
        };
        assert_eq!(
            file_identity(&mut input).unwrap().digest(),
            digest(&encoded)
        );
        assert!(entry.snapshot.path.is_none());
        assert_eq!(entry.snapshot.original.raw.digest(), digest(&raw));
        assert_eq!(entry.snapshot.descriptor.digest, digest(&encoded));
        assert_eq!(budget.used, metadata.metadata().unwrap().len());
    }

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
        let mut entries = stage_entries(&files, Some(stage.path()), &mut metadata, &mut budget)
            .unwrap()
            .0;
        for (name, entry) in entries.iter().rev() {
            let range = &entry.metadata;
            let mut bytes = vec![0; (range.end - range.start) as usize];
            metadata.seek(SeekFrom::Start(range.start)).unwrap();
            metadata.read_exact(&mut bytes).unwrap();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert_eq!(
                fields(text).unwrap()["StorePath"],
                format!("/nix/store/{name}")
            );
        }
        let first = entries.pop_first().unwrap().1;
        let last = entries.pop_first().unwrap().1;
        assert!(Arc::ptr_eq(&first.snapshot, &last.snapshot));
        let path = first.snapshot.path.as_ref().unwrap().to_path_buf();
        assert_eq!(
            budget.used,
            metadata.metadata().unwrap().len() + path.metadata().unwrap().len()
        );
        assert!(matches!(
            first.check_current(&files, &"a".repeat(32)).unwrap(),
            UploadInput::Snapshot(p) if p == path
        ));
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
    fn signing_binds_imported_file_hash_once_and_checks_the_proposal() {
        let hash = "0".repeat(32);
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let file = oci_transport::reader_identity(&mut encoded.as_slice()).unwrap();
        let layer = file.descriptor(Compression::Zstd.media_type()).unwrap();
        let base = format!(
            "StorePath: /nix/store/{hash}-item\nURL: {}\nCompression: zstd\nNarHash: {}\nNarSize: {}\n",
            nar_key(&layer),
            digest(&raw),
            raw.len(),
        );
        let stem = nix_base32(&file.hash);
        let native = format!("sha256:{stem}");
        let sri = file.sri();
        let hex = file.digest();
        let other = digest(&raw);
        let canonical = nar_key(&layer);
        let cached = format!("nar/{stem}.nar.zst");
        for (url, stored, proposal, accepted, decodes) in [
            (&canonical, &sri, &sri, true, 2),
            (&canonical, &sri, &native, true, 3),
            (&canonical, &sri, &hex, true, 2),
            (&canonical, &sri, &other, false, 3),
            (&cached, &native, &native, true, 0),
            (&cached, &native, &hex, true, 0),
            (&cached, &hex, &native, true, 0),
            (&cached, &hex, &sri, true, 1),
            (&cached, &hex, &other, false, 1),
            (&cached, &sri, &native, true, 1),
            (&cached, &native, &sri, true, 1),
            (&cached, &native, &other, false, 1),
            (&cached, &other, &native, false, 1),
        ] {
            let current = format!("{base}FileHash: {stored}\n");
            let (manifest, _) =
                artifact::encode_manifest(CACHE, NARINFO, layer.clone(), current.as_bytes())
                    .unwrap();
            let signed = format!("{current}Sig: new:bmV3\n");
            let proposed = format!(
                "{}FileHash: {proposal}\nSig: new:bmV3\n",
                base.replace(&canonical, url)
            );
            let mut replies = vec![("GET", 200, manifest)];
            if accepted {
                replies.extend([
                    ("HEAD", 200, encoded.clone()),
                    ("HEAD", 200, signed.into_bytes()),
                    ("PUT", 201, vec![]),
                ]);
            }
            let (repo, server) = crate::tests::registry_responses(replies);
            HASH_DECODES.set(0);
            let result = runtime().unwrap().block_on(update_signatures(
                CacheDestination::parse(&repo).unwrap(),
                &Default::default(),
                &hash,
                proposed.into_bytes(),
                None,
            ));
            if accepted {
                result.unwrap();
            } else {
                let expected = if stored == &other {
                    "cache FileHash descriptor mismatch"
                } else if stored == &hex {
                    "signing conflict: current narinfo fields or signatures differ"
                } else {
                    "signing conflict: current FileHash differs"
                };
                assert_eq!(result.unwrap_err().to_string(), expected);
            }
            assert_eq!(HASH_DECODES.get(), decodes, "{proposal}");
            server.join().unwrap();
        }
    }

    #[test]
    fn signing_requires_only_proposed_file_fields_before_config_consumption() {
        let hash = "0".repeat(32);
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let file = oci_transport::reader_identity(&mut encoded.as_slice()).unwrap();
        let layer = file.descriptor(Compression::Zstd.media_type()).unwrap();
        let base = format!(
            "StorePath: /nix/store/{hash}-item\nURL: {}\nCompression: zstd\nNarHash: {}\nNarSize: {}\n",
            nar_key(&layer),
            oci_transport::reader_identity(&mut raw.as_slice())
                .unwrap()
                .sri()
                .trim_end_matches('='),
            raw.len()
        );
        let size = format!("FileSize: {}\n", layer.size);
        let digest = format!("FileHash: {}\n", file.sri().trim_end_matches('='));
        let rt = runtime().unwrap();
        for fields in [
            size.clone(),
            digest.clone(),
            format!("{size}{digest}"),
            format!("Deriver: {hash}-item.drv\nReferences: a\nProvenance: 0\n"),
            "CA: x\nProvenance: \n".into(),
            String::new(),
        ] {
            let current = format!("{base}{fields}");
            let (manifest, _) =
                artifact::encode_manifest(CACHE, NARINFO, layer.clone(), current.as_bytes())
                    .unwrap();
            let signed = format!("{current}Sig: new:bmV3\n");
            let mut proposal = signed
                .replace("References: a\n", "References: a a\n")
                .replace("Provenance: 0\n", "Provenance:  0 \n")
                .replace("FileSize: ", "FileSize: 00")
                .replace(file.sri().trim_end_matches('='), &file.digest());
            if fields.is_empty() {
                proposal.push_str("References:    \nDeriver: unknown-deriver\nCA: \n");
            }
            let success = vec![
                ("GET", 200, manifest.clone()),
                ("HEAD", 200, encoded.clone()),
                ("HEAD", 200, signed.into_bytes()),
                ("PUT", 201, vec![]),
            ];
            for (valid, replies) in crate::tests::short_configs(&manifest)
                .into_iter()
                .map(|bytes| (false, vec![("GET", 200, bytes)]))
                .chain([(true, success)])
            {
                let (repo, server) = crate::tests::registry_responses(replies);
                let result = rt.block_on(update_signatures(
                    CacheDestination::parse(&repo).unwrap(),
                    &Default::default(),
                    &hash,
                    proposal.as_bytes().to_vec(),
                    None,
                ));
                if valid {
                    result.unwrap();
                } else {
                    assert_eq!(
                        result.unwrap_err().root_cause().to_string(),
                        "undersized Strata config"
                    );
                }
                server.join().unwrap();
            }
        }
    }

    #[test]
    fn signing_preserves_imported_sizes_and_requires_matching_presence() {
        let hash = "0".repeat(32);
        let raw = nar::regular_file();
        let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
        let layer = artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
        let original = format!(
            "StorePath: /nix/store/{hash}-item\nURL: {}\nCompression: zstd\nNarHash: {}\nNarSize: 00{}\n",
            nar_key(&layer),
            digest(&raw),
            raw.len(),
        );
        let canonical = original.replace("NarSize: 00", "NarSize: ");
        for (stored_size, proposed_size, accepted) in [
            (true, true, true),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let mut current = original.clone();
            let mut proposal = canonical.clone();
            if stored_size {
                current.push_str(&format!("FileSize: 00{}\n", layer.size));
            }
            if proposed_size {
                proposal.push_str(&format!("FileSize: {}\n", layer.size));
            }
            let signature = "Sig: new:bmV3\n";
            proposal.push_str(signature);
            let (manifest, _) =
                artifact::encode_manifest(CACHE, NARINFO, layer.clone(), current.as_bytes())
                    .unwrap();
            let mut replies = vec![("GET", 200, manifest)];
            if accepted {
                replies.extend([
                    ("HEAD", 200, encoded.clone()),
                    ("HEAD", 200, format!("{current}{signature}").into_bytes()),
                    ("PUT", 201, vec![]),
                ]);
            }
            let (repo, server) = crate::tests::registry_responses(replies);
            let result = runtime().unwrap().block_on(update_signatures(
                CacheDestination::parse(&repo).unwrap(),
                &Default::default(),
                &hash,
                proposal.into_bytes(),
                None,
            ));
            if accepted {
                result.unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "signing conflict: current narinfo fields or signatures differ"
                );
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn signing_retains_equivalent_imported_values() {
        let raw = FileIdentity {
            hash: [42; 32],
            size: 7,
        };
        let original = format!(
            "NarHash: {}\nNarSize: 007\nFileHash: {}\nDeriver: unknown-deriver\nCA: fixed:r:{}\nSig: old:b2xkIQ\n",
            raw.sri().trim_end_matches('='),
            raw.sri().replace("sha256-", "sha256:"),
            raw.digest()
        );
        let canonical = format!("sha256:{}", nix_base32(&raw.hash));
        let candidate = format!(
            "NarHash: {canonical}\nNarSize: 7\nReferences: \nFileHash: {canonical}\nCA: fixed:r:{canonical}\nSig: new:bmV3\nSig: old:b2xkIQ==\nSig: another:YQ\n"
        );
        let additions = signature_additions(
            signing_fields(&original).unwrap(),
            signing_fields(&candidate).unwrap(),
            raw.size,
            None,
        )
        .unwrap();
        let expected = format!("{original}Sig: another:YQ\nSig: new:bmV3\n");
        let mut original = original;
        original.reserve(expected.len() - original.len());
        let buffer = original.as_ptr();
        let updated = append_signatures(original, additions).unwrap();
        assert_eq!(updated.as_ptr(), buffer);
        assert_eq!(updated, expected);
        assert!(equivalent_field("References", "b a", "a b", raw.size, None));
        assert!(!equivalent_field("References", "b a", "a", raw.size, None));
    }
}
