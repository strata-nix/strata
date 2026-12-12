//! One live driver for a native read session's current-thread Tokio runtime.
use super::*;
use std::{collections::HashMap, ptr, thread};
use tokio::{sync::mpsc, task::JoinSet};

type Done = extern "C" fn(*mut c_void, c_int, *const c_char, usize, *const c_char);

struct Completion {
    done: Option<Done>,
    context: *mut c_void,
}

// SAFETY: The caller transfers exclusive ownership, including permission to
// complete on another thread. Rust never dereferences the opaque context.
unsafe impl Send for Completion {}

impl Completion {
    fn finish(mut self, result: Result<String>) {
        let error;
        let (status, data, message) = match result {
            Ok(text) => (0, text, ptr::null()),
            Err(e) if is_missing(&e) => (1, String::new(), ptr::null()),
            Err(e) => {
                error = CString::new(format!("{e:#}").replace('\0', " ")).unwrap();
                (-1, String::new(), error.as_ptr())
            }
        };
        self.done.take().unwrap()(
            self.context,
            status,
            data.as_ptr().cast(),
            data.len(),
            message,
        );
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        // Includes unwind during submission and abandonment of queued jobs.
        if let Some(done) = self.done.take() {
            done(
                self.context,
                -1,
                ptr::null(),
                0,
                c"metadata read cancelled".as_ptr(),
            );
        }
    }
}

struct Request {
    repository: String,
    settings: TransportSettings,
    key: String,
    interrupt: tokio::sync::watch::Receiver<()>,
    limit: usize,
    recovery: Arc<recovery::Recovery>,
}

impl Request {
    async fn read(mut self, pool: Arc<ReadPool>) -> Result<String> {
        tokio::select! {
            biased;
            // A signal also reaches requests still queued at the time.
            // Closing the sender without a signal drains normally.
            Ok(()) = self.interrupt.changed() => bail!("metadata read interrupted"),
            result = self.recovery.run(callback_text(&self.repository, &self.settings, &self.key, &pool)) => result,
        }
    }
}

async fn callback_text(
    repository: &str,
    settings: &TransportSettings,
    key: &str,
    pool: &ReadPool,
) -> Result<String> {
    let Some(hash) = key.strip_suffix(".narinfo") else {
        // Realisations are separate cache-file artifacts.
        return read_metadata(cache_get_read(repository, settings, key, Some(pool)).await?);
    };
    let (r, m, data) = narinfo_manifest(repository, settings, hash, Some(pool)).await?;
    let bytes = match data {
        Some(data) => artifact::verify_embedded_config(&m.config, &data),
        None => {
            recovery::read(|| {
                r.transport
                    .pull_blob_bytes(&r.reference, &m.config, MAX_METADATA_BYTES)
            })
            .await
        }
    }
    .context(ExistingCacheArtifact)?;
    let text = String::from_utf8(bytes)?;

    // Bind the OCI layer to this key. Nix's NarInfo parses the native hash,
    // size, references, signatures and content address from the original text.
    let f = fields(&text)?;
    check_narinfo_path(&f, hash)?;
    let compression = Compression::parse(f.get("Compression").context("missing Compression")?)?;
    check_narinfo_layer(&f, compression, &m.layers[0])?;
    Ok(text)
}

type Job = (Request, Completion);

pub(super) struct Runner {
    sender: Option<mpsc::UnboundedSender<Job>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for Runner {
    fn drop(&mut self) {
        self.sender.take();
        // A Nix callback can release the last store reference. In that case
        // the driver owns the runtime and pool until it leaves its loop.
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

impl CacheReadSession {
    // Cached narinfo can make a body the first asynchronous read. Keep the
    // runtime moving even while all native consumers are inside their sinks.
    pub(super) fn ensure_read_driver(&self) -> Result<()> {
        self.metadata_sender().map(drop)
    }

    fn metadata_sender(&self) -> Result<mpsc::UnboundedSender<Job>> {
        let mut slot = self
            .metadata
            .lock()
            .map_err(|_| anyhow::anyhow!("metadata driver unavailable"))?;
        if let Some(driver) = slot.as_ref() {
            return Ok(driver.sender.as_ref().unwrap().clone());
        }
        let runtime = self.runtime()?;
        let pool = self.pool.clone();
        let (sender, receiver) = mpsc::unbounded_channel();
        let thread = thread::Builder::new()
            .name("strata-read".into())
            .spawn(move || run(runtime, pool, receiver))?;
        *slot = Some(Runner {
            sender: Some(sender.clone()),
            thread: Some(thread),
        });
        Ok(sender)
    }
}

fn run(
    runtime: Arc<tokio::runtime::Runtime>,
    pool: Arc<ReadPool>,
    mut receiver: mpsc::UnboundedReceiver<Job>,
) {
    // Keep C++ ownership out of the tasks. Even panic/abort is delivered
    // outside block_on, where a callback may safely do synchronous Nix I/O.
    // Only the first metadata submission knows the store's connection limit.
    let mut limit = None;
    let mut tasks = JoinSet::new();
    let mut pending = HashMap::new();
    while let Some((completion, result)) = runtime.block_on(async {
        loop {
            tokio::select! {
                biased;
                Some(done) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                    let (id, result) = done.unwrap_or_else(|e| {
                        (e.id(), Err(anyhow::anyhow!("metadata task failed")))
                    });
                    break Some((pending.remove(&id).unwrap(), result));
                }
                Some((request, completion)) = receiver.recv(), if tasks.len() < limit.unwrap_or(1) => {
                    limit.get_or_insert(request.limit);
                    let task = tasks.spawn(request.read(pool.clone()));
                    pending.insert(task.id(), completion);
                }
                else => break None,
            }
        }
    }) {
        completion.finish(result);
    }
}

/// # Safety
/// Session must remain valid through the call from the Nix signal thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_read_session_interrupt(session: *const CacheReadSession) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(session) = unsafe { session.as_ref() } {
            session.interrupt.send_replace(());
        }
    }));
}

/// # Safety
/// Inputs are borrowed through submission. The non-throwing callback takes
/// ownership of context exactly once, possibly inline or on another thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_read_session_narinfo(
    session: *const CacheReadSession,
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    connections: usize,
    done: Done,
    context: *mut c_void,
) {
    unsafe {
        submit(
            session,
            repository,
            settings,
            key,
            connections,
            Completion {
                done: Some(done),
                context,
            },
            |key| {
                store_hash(
                    key.strip_suffix(".narinfo")
                        .context("expected narinfo key")?,
                )?;
                Ok(())
            },
        );
    }
}

/// # Safety
/// Inputs are borrowed through submission. The non-throwing callback takes
/// ownership of context exactly once, possibly inline or on another thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strata_cache_read_session_realisation(
    session: *const CacheReadSession,
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    connections: usize,
    done: Done,
    context: *mut c_void,
) {
    unsafe {
        submit(
            session,
            repository,
            settings,
            key,
            connections,
            Completion {
                done: Some(done),
                context,
            },
            |key| {
                ensure!(
                    cache_objects::kind(key) == Some(cache_objects::Kind::Realisation),
                    "expected native realisation key"
                );
                Ok(())
            },
        );
    }
}

unsafe fn submit(
    session: *const CacheReadSession,
    repository: *const c_char,
    settings: *const StrataTransportSettings,
    key: *const c_char,
    connections: usize,
    completion: Completion,
    validate_key: impl FnOnce(&str) -> Result<()>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let prepare = || -> Result<_> {
            let session = unsafe { session.as_ref() }.context("null read session")?;
            let key = unsafe { input(key)? };
            validate_key(key)?;
            let request = Request {
                repository: unsafe { input(repository)? }.to_owned(),
                settings: unsafe { transport_settings(settings)? },
                key: key.to_owned(),
                interrupt: session.interrupt.subscribe(),
                recovery: session.recovery.clone(),
                // Zero is unlimited. This bounds jobs in this runner only;
                // it is not the native curl worker's global TCP socket cap.
                limit: if connections == 0 {
                    usize::MAX
                } else {
                    connections
                },
            };
            Ok((session.metadata_sender()?, request))
        };
        match prepare() {
            Err(e) => completion.finish(Err(e)),
            Ok((sender, request)) => {
                if let Err(mpsc::error::SendError((_, completion))) =
                    sender.send((request, completion))
                {
                    completion.finish(Err(anyhow::anyhow!("metadata driver closed")));
                }
            }
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc as sync;

    type Reply = (c_int, String);

    extern "C" fn record(
        ctx: *mut c_void,
        status: c_int,
        _: *const c_char,
        _: usize,
        message: *const c_char,
    ) {
        // Each test keeps the sender alive until after the driver drains.
        let sender = unsafe { &*ctx.cast::<sync::Sender<Reply>>() };
        let text = if message.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(message) }
                .to_string_lossy()
                .into_owned()
        };
        let _ = sender.send((status, text));
    }

    #[test]
    fn callback_preserves_verified_narinfo_inline_and_as_a_blob() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let hash = "0123456789abcdfghijklmnpqrsvwxyz";
        let layer = artifact::config_descriptor(NAR, b"payload").unwrap();
        let text = format!(
            "StorePath: /nix/store/{hash}-example\nURL: {}\nCompression: none\nFileSize: 7\nNarHash: {}\nNarSize: 7\nReferences: \n",
            nar_key(&layer),
            layer.digest
        );
        let text = format!("{text}Comment: {}\n", "x".repeat(1200));
        let config = artifact::config_descriptor(NARINFO, text.as_bytes()).unwrap();
        let (inline, _) =
            artifact::encode_manifest(CACHE, config.clone(), layer, text.as_bytes()).unwrap();
        let mut manifest: serde_json::Value = serde_json::from_slice(&inline).unwrap();
        manifest["config"].as_object_mut().unwrap().remove("data");
        let legacy = serde_json::to_vec(&manifest).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let repo = format!("oci+http://{}/cache", listener.local_addr().unwrap());
        let blob = text.clone().into_bytes();
        let server = thread::spawn(move || {
            let tag = format!("/v2/cache/manifests/{hash}");
            for (path, body) in [
                (tag.clone(), Vec::new()),
                (tag.clone(), inline),
                (tag, legacy),
                (format!("/v2/cache/blobs/{}", config.digest), blob),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&stream).lines().map(|line| line.unwrap());
                assert_eq!(lines.next().unwrap(), format!("GET {path} HTTP/1.1"));
                let headers = lines
                    .take_while(|line| !line.is_empty())
                    .collect::<Vec<_>>();
                assert!(
                    headers
                        .iter()
                        .any(|line| line.to_ascii_lowercase().starts_with("user-agent: ")
                            && line.ends_with(" strata-test"))
                );
                if body.is_empty() {
                    stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                    continue;
                }
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nDocker-Content-Digest: {}\r\nConnection: close\r\n\r\n", body.len(), digest(&body)).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let runtime = runtime().unwrap();
        let pool = ReadPool::default();
        let mut recovery = recovery::Recovery::new(
            transport::NarRecoverySettings {
                attempts: 2,
                ..Default::default()
            },
            true,
        );
        recovery.options.agent_suffix = b"strata-test".to_vec();
        // The intentional per-frame delay exceeds the network read timeout.
        recovery.options.download_kib = 1;
        for _ in 0..2 {
            let result = runtime
                .block_on(recovery.run(callback_text(
                    &repo,
                    &TransportSettings {
                        stalled_download_timeout: 1,
                        ..Default::default()
                    },
                    &format!("{hash}.narinfo"),
                    &pool,
                )))
                .unwrap();
            assert!(recovery.cause().is_none());
            assert_eq!(result, text);
        }
        server.join().unwrap();
    }

    #[test]
    fn rejection_and_unwind_each_complete_once() {
        let (tx, rx) = sync::channel::<Reply>();
        let context = ptr::from_ref(&tx).cast_mut().cast();
        let session = CacheReadSession::default();
        let (sender, receiver) = mpsc::unbounded_channel();
        drop(receiver);
        *session.metadata.lock().unwrap() = Some(Runner {
            sender: Some(sender),
            thread: None,
        });
        let settings = StrataTransportSettings {
            netrc_file: c"".as_ptr(),
            ca_file: c"".as_ptr(),
            connect_timeout: 1,
            stalled_download_timeout: 1,
        };
        for target in [ptr::null(), &session] {
            unsafe {
                strata_cache_read_session_narinfo(
                    target,
                    c"oci://example.invalid/cache".as_ptr(),
                    &settings,
                    c"00000000000000000000000000000000.narinfo".as_ptr(),
                    1,
                    record,
                    context,
                );
            }
        }
        let panic = std::panic::catch_unwind(|| {
            let _guard = Completion {
                done: Some(record),
                context,
            };
            panic!("submission interrupted");
        });
        assert!(panic.is_err());
        drop(session);
        let replies = rx.try_iter().collect::<Vec<_>>();
        assert_eq!(
            replies,
            [
                (-1, "null read session".into()),
                (-1, "metadata driver closed".into()),
                (-1, "metadata read cancelled".into()),
            ]
        );
    }

    #[test]
    fn realisation_submission_only_accepts_native_build_trace_keys() {
        let (tx, rx) = sync::channel::<Reply>();
        let context = ptr::from_ref(&tx).cast_mut().cast();
        let session = CacheReadSession::default();
        let settings = StrataTransportSettings {
            netrc_file: c"".as_ptr(),
            ca_file: c"".as_ptr(),
            connect_timeout: 1,
            stalled_download_timeout: 1,
        };
        let rejected = [
            c"00000000000000000000000000000000.narinfo",
            c"00000000000000000000000000000000.ls",
            c"build-trace-v2/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-test.drv/out.doi",
            c"build-trace-v2/00000000000000000000000000000000-test/out.doi",
            c"build-trace-v2/00000000000000000000000000000000-test.drv/out/more.doi",
            c"build-trace-v2/00000000000000000000000000000000-test.drv/...doi",
        ];
        let accepted = c"build-trace-v2/00000000000000000000000000000000-test.drv/out.doi";
        let submit = |key: &CStr| unsafe {
            strata_cache_read_session_realisation(
                &session,
                c"oci://example.invalid/cache".as_ptr(),
                &settings,
                key.as_ptr(),
                1,
                record,
                context,
            );
        };
        for key in rejected {
            submit(key);
        }
        assert!(session.metadata.lock().unwrap().is_none());

        let (sender, mut receiver) = mpsc::unbounded_channel();
        *session.metadata.lock().unwrap() = Some(Runner {
            sender: Some(sender),
            thread: None,
        });
        submit(accepted);
        let (request, completion) = receiver.try_recv().unwrap();
        assert_eq!(request.key.as_bytes(), accepted.to_bytes());
        assert!(receiver.try_recv().is_err());
        completion.finish(Ok(String::new()));

        let replies = rx.try_iter().collect::<Vec<_>>();
        assert_eq!(replies.len(), rejected.len() + 1);
        assert!(
            replies[..rejected.len()]
                .iter()
                .all(|(status, text)| *status == -1 && text == "expected native realisation key")
        );
        assert_eq!(replies[rejected.len()], (0, String::new()));
    }

    #[test]
    fn cancellation_reaches_queued_reads_without_poisoning_the_session() {
        let (tx, rx) = sync::channel::<Reply>();
        let session = CacheReadSession::default();
        let (sender, receiver) = mpsc::unbounded_channel();
        for i in 0..3 {
            if i == 2 {
                unsafe { strata_cache_read_session_interrupt(&session) };
            }
            let request = Request {
                repository: String::new(),
                settings: TransportSettings::default(),
                key: "invalid".into(),
                interrupt: session.interrupt.subscribe(),
                recovery: session.recovery.clone(),
                limit: 1,
            };
            let completion = Completion {
                done: Some(record),
                context: ptr::from_ref(&tx).cast_mut().cast(),
            };
            sender.send((request, completion)).unwrap();
        }
        drop(sender);
        run(session.runtime().unwrap(), session.pool.clone(), receiver);
        let replies = rx.try_iter().collect::<Vec<_>>();
        assert_eq!(
            replies,
            [
                (-1, "metadata read interrupted".into()),
                (-1, "metadata read interrupted".into()),
                (-1, "unsupported cache key".into()),
            ]
        );
    }
}
