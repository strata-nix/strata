use super::*;

type Sink = extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
pub(super) unsafe fn input<'a>(p: *const c_char) -> Result<&'a str> {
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

pub(super) fn ffi(error: *mut *mut c_char, f: impl FnOnce() -> Result<()>) -> c_int {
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
pub(super) unsafe fn transport_settings(
    value: *const StrataTransportSettings,
) -> Result<TransportSettings> {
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
pub(super) fn read_source(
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
