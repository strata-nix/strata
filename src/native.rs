use super::*;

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
pub(super) fn transfer(mut file: File, mut sink: impl FnMut(&[u8]) -> i32) -> Result<()> {
    let mut b = [0; 65536];
    loop {
        let n = file.read(&mut b)?;
        if n == 0 {
            break;
        }
        ensure!(sink(&b[..n]) == 0, "Nix sink rejected bytes");
    }
    Ok(())
}

pub(super) fn ffi(error: *mut *mut c_char, f: impl FnOnce() -> Result<()>) -> c_int {
    if !error.is_null() {
        unsafe {
            *error = std::ptr::null_mut();
        }
    }
    let status = bridge::call(f);
    if status.code != 0 {
        unsafe { set_string(error, status.message) };
    }
    status.code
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
        credential_helpers: Default::default(),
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
        let session = CacheReadSession::default();
        let (file, id) = session.run_sync(
            None,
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

// The native writer's own cached URL encodes the digest in Nix32 but leaves
// the encoded size in FileSize. Registry URLs already bind both values.
pub(super) fn stream_descriptor(key: &str, file_size: u64) -> Result<OciDescriptor> {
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
    pub(super) producer: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl NarStream {
    pub(super) fn spawn(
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

    pub(super) fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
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
        let sink = sink.context("null sink")?;
        let key = unsafe { input(key)? };
        if cache::bounded_cache_key(key) {
            let bytes = runtime()?.block_on(cache::cache_get_bytes_read(
                unsafe { input(repository)? },
                &unsafe { transport_settings(settings)? },
                key,
                None,
            ))?;
            for chunk in bytes.chunks(65536) {
                ensure!(
                    sink(ctx, chunk.as_ptr(), chunk.len()) == 0,
                    "Nix sink rejected bytes"
                );
            }
            return Ok(());
        }
        let file = runtime()?.block_on(cache_get(
            unsafe { input(repository)? },
            &unsafe { transport_settings(settings)? },
            key,
        ))?;
        transfer(file, |data| sink(ctx, data.as_ptr(), data.len()))
    })
}
type ReadSource = extern "C" fn(*mut c_void, *mut u8, usize, *mut usize) -> c_int;
#[cfg(test)]
pub(super) fn read_source(
    source: Option<ReadSource>,
    ctx: *mut c_void,
    size_hint: usize,
    metadata: bool,
) -> Result<(File, FileIdentity)> {
    let source = source.context("null source")?;
    read_upload(
        |data, count| source(ctx, data.as_mut_ptr(), data.len(), count),
        size_hint,
        metadata,
    )
}

pub(super) fn read_upload(
    mut source: impl FnMut(&mut [u8], &mut usize) -> i32,
    size_hint: usize,
    metadata: bool,
) -> Result<(File, FileIdentity)> {
    let (mut file, identity) =
        read_upload_to(&mut source, size_hint, metadata, tempfile::tempfile()?)?;
    file.seek(SeekFrom::Start(0))?;
    Ok((file, identity))
}

pub(super) fn read_metadata_upload(
    mut source: impl FnMut(&mut [u8], &mut usize) -> i32,
    size_hint: usize,
) -> Result<(Vec<u8>, FileIdentity)> {
    read_upload_to(&mut source, size_hint, true, Vec::new())
}

fn read_upload_to<W: Write>(
    source: &mut impl FnMut(&mut [u8], &mut usize) -> i32,
    size_hint: usize,
    metadata: bool,
    destination: W,
) -> Result<(W, FileIdentity)> {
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
    let mut writer = oci_transport::IdentityWriter::new(destination);
    let mut total = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let mut n = 0;
        let capacity = limit.map_or(buffer.len(), |limit| {
            ((limit - total).saturating_add(1)).min(buffer.len() as u64) as usize
        });
        ensure!(
            source(&mut buffer[..capacity], &mut n) == 0,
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
        writer.write_all(&buffer[..n])?;
        total += n as u64;
    }
    if size_hint != 0 {
        ensure!(
            total == size_hint as u64,
            "native publication size mismatch"
        );
    }
    Ok(writer.finish())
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
    ffi(error, || {
        let key = unsafe { input(key)? };
        let metadata = is_metadata(key)?;
        let repository = unsafe { input(repository)? };
        validate_registry_reference(repository)?;
        let source = source.context("null source")?;
        if metadata {
            let (bytes, identity) = read_metadata_upload(
                |data, count| source(ctx, data.as_mut_ptr(), data.len(), count),
                size_hint,
            )?;
            let session = CacheReadSession::default();
            return session.run_sync(
                None,
                session
                    .recovery
                    .options
                    .scope(cache::cache_put_bytes_with_identity(
                        repository,
                        &unsafe { transport_settings(settings)? },
                        key,
                        bytes,
                        identity,
                    )),
            );
        }
        let (bytes, encoded) = read_upload(
            |data, count| source(ctx, data.as_mut_ptr(), data.len(), count),
            size_hint,
            false,
        )?;
        let session = CacheReadSession::default();
        session.run_sync(
            None,
            session.recovery.options.scope(cache_put_with_identity(
                repository,
                &unsafe { transport_settings(settings)? },
                key,
                bytes,
                size_hint,
                Some(encoded),
            )),
        )
    })
}

pub(super) fn is_metadata(key: &str) -> Result<bool> {
    let metadata = if let Some(kind) = cache_objects::kind(key) {
        kind.is_metadata()
    } else if key.starts_with("nar/") {
        let descriptor = native_nar_descriptor(key)?;
        ensure!(
            Compression::from_media_type(&descriptor.media_type)? == Compression::Zstd,
            "package OCI writes require zstd; use native nix copy to transcode the input cache"
        );
        false
    } else {
        let hash = key
            .strip_suffix(".narinfo")
            .context("unsupported native cache write key")?;
        store_hash(hash)?;
        true
    };
    Ok(metadata)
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
mod upload_regression {
    use super::*;

    #[test]
    fn upload_copy_reports_exact_identity_across_partial_reads() {
        let payload = b"encoded NAR fixture with deliberately short reads";
        let mut offset = 0;
        let (mut file, identity) = read_upload(
            |buffer, count| {
                let len = buffer.len().min(3).min(payload.len() - offset);
                buffer[..len].copy_from_slice(&payload[offset..offset + len]);
                offset += len;
                *count = len;
                0
            },
            payload.len(),
            false,
        )
        .unwrap();
        assert_eq!(identity, file_identity(&mut file).unwrap());
        assert_eq!(identity.size, payload.len() as u64);
        assert_eq!(file.stream_position().unwrap(), 0);
    }

    #[test]
    fn bounded_metadata_upload_keeps_bytes_and_checks_limits() {
        let payload = b"small realisation payload";
        let mut offset = 0;
        let (bytes, identity) = read_metadata_upload(
            |buffer, count| {
                let n = buffer.len().min(2).min(payload.len() - offset);
                buffer[..n].copy_from_slice(&payload[offset..offset + n]);
                offset += n;
                *count = n;
                0
            },
            payload.len(),
        )
        .unwrap();
        assert_eq!(bytes, payload);
        assert_eq!(identity.digest(), artifact::digest(payload));
        assert_eq!(identity.size, payload.len() as u64);

        let mut calls = 0;
        assert!(
            read_metadata_upload(
                |_, _| {
                    calls += 1;
                    0
                },
                MAX_METADATA_BYTES as usize + 1,
            )
            .is_err()
        );
        assert_eq!(calls, 0);
        assert!(
            read_metadata_upload(
                |_, count| {
                    *count = 0;
                    0
                },
                1,
            )
            .is_err()
        );
    }
}
