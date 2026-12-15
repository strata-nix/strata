//! One live driver for a native read session's current-thread Tokio runtime.
use super::*;
use std::{collections::HashMap, thread};
use tokio::{sync::mpsc, task::JoinSet};

enum Recipient {
    Native(cxx::UniquePtr<bridge::ffi::Completion>),
    #[cfg(test)]
    Test(std::sync::mpsc::Sender<(i32, String)>),
}

pub(super) struct Completion(Option<Recipient>);

impl Completion {
    pub(super) fn new(done: cxx::UniquePtr<bridge::ffi::Completion>) -> Self {
        Self(Some(Recipient::Native(done)))
    }

    fn deliver(&mut self, status: i32, data: &[u8], error: &[u8]) {
        match self.0.take() {
            Some(Recipient::Native(mut done)) => {
                if let Some(callback) = done.as_mut() {
                    callback.complete(status, data, error);
                }
            }
            #[cfg(test)]
            Some(Recipient::Test(tx)) => {
                let _ = tx.send((status, String::from_utf8_lossy(error).into_owned()));
            }
            None => {}
        }
    }

    fn finish(mut self, result: Result<String>) {
        match result {
            Ok(text) => self.deliver(0, text.as_bytes(), &[]),
            Err(e) if is_missing(&e) => self.deliver(1, &[], &[]),
            Err(e) => self.deliver(-1, &[], format!("{e:#}").replace('\0', " ").as_bytes()),
        }
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        // Includes unwind during submission and abandonment of queued jobs.
        self.deliver(-1, &[], b"metadata read cancelled");
    }
}

pub(super) enum Key {
    NarInfo(String),
    Realisation(String),
}

struct Request {
    repository: Arc<RegistryEndpoint>,
    settings: TransportSettings,
    key: Key,
    interrupt: tokio::sync::watch::Receiver<()>,
    limit: usize,
    recovery: Arc<recovery::Recovery>,
}

impl Request {
    async fn read(mut self, pool: Arc<ReadPool>) -> Result<String> {
        interrupt::scoped(self.interrupt.clone(), async { tokio::select! {
            biased;
            // A signal also reaches requests still queued at the time.
            // Closing the sender without a signal drains normally.
            Ok(()) = self.interrupt.changed() => bail!("metadata read interrupted"),
            result = self.recovery.run(callback_text(&self.repository, &self.settings, &self.key, &pool)) => result,
        }}).await
    }
}

async fn callback_text(
    repository: &RegistryEndpoint,
    settings: &TransportSettings,
    key: &Key,
    pool: &ReadPool,
) -> Result<String> {
    match key {
        Key::NarInfo(hash) => read_narinfo(repository, settings, hash, Some(pool)).await,
        Key::Realisation(key) => Ok(String::from_utf8(
            cache_objects::get_bytes(
                repository,
                settings,
                key,
                cache_objects::Kind::Realisation,
                Some(pool),
            )
            .await?,
        )?),
    }
}

type Job = (Request, Completion);
const MAX_QUEUED: usize = 256;
const MAX_ACTIVE: usize = 64;

fn active_limit(connections: usize) -> usize {
    if connections == 0 {
        MAX_ACTIVE
    } else {
        connections.min(MAX_ACTIVE)
    }
}

pub(super) struct Runner {
    sender: Option<mpsc::Sender<Job>>,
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
        self.with_read_driver(|_| ())
    }

    fn metadata_sender(&self) -> Result<(mpsc::Sender<Job>, bool)> {
        self.with_read_driver(|driver| {
            let reentrant = driver
                .thread
                .as_ref()
                .is_some_and(|t| t.thread().id() == thread::current().id());
            (driver.sender.as_ref().unwrap().clone(), reentrant)
        })
    }

    fn with_read_driver<T>(&self, f: impl FnOnce(&Runner) -> T) -> Result<T> {
        let mut slot = self
            .metadata
            .lock()
            .map_err(|_| anyhow::anyhow!("metadata driver unavailable"))?;
        if let Some(driver) = slot.as_ref() {
            return Ok(f(driver));
        }
        let runtime = self.runtime()?;
        let pool = self.pool.clone();
        let (sender, receiver) = mpsc::channel(MAX_QUEUED);
        let thread = thread::Builder::new()
            .name("strata-read".into())
            .spawn(move || run(runtime, pool, receiver))?;
        let driver = slot.insert(Runner {
            sender: Some(sender),
            thread: Some(thread),
        });
        Ok(f(driver))
    }
}

fn run(
    runtime: Arc<tokio::runtime::Runtime>,
    pool: Arc<ReadPool>,
    mut receiver: mpsc::Receiver<Job>,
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

pub(super) fn narinfo_key(key: &str) -> Result<Key> {
    let hash = store_hash(
        key.strip_suffix(".narinfo")
            .context("expected narinfo key")?,
    )?;
    Ok(Key::NarInfo(hash.to_owned()))
}

pub(super) fn realisation_key(key: &str) -> Result<Key> {
    ensure!(
        cache_objects::kind(key) == Some(cache_objects::Kind::Realisation),
        "expected native realisation key"
    );
    Ok(Key::Realisation(key.to_owned()))
}

pub(super) fn submit(
    session: &CacheReadSession,
    repository: &[u8],
    settings: &bridge::ffi::Settings<'_>,
    key: &[u8],
    connections: usize,
    completion: Completion,
    validate_key: impl FnOnce(&str) -> Result<Key>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let prepare = || -> Result<_> {
            let key = bridge::text(key)?;
            let key = validate_key(key)?;
            let request = Request {
                repository: session.metadata_endpoint(repository)?,
                settings: settings.owned(session)?,
                key,
                interrupt: session.interrupt.subscribe(),
                recovery: session.recovery.clone(),
                limit: active_limit(connections),
            };
            Ok((session.metadata_sender()?, request))
        };
        match prepare() {
            Err(e) => completion.finish(Err(e)),
            Ok(((sender, reentrant), request)) => {
                // The C++ callback uses the synchronous fallback on re-entry.
                // Never wait on the driver itself, even for direct callers.
                if reentrant || tokio::runtime::Handle::try_current().is_ok() {
                    if let Err(error) = sender.try_send((request, completion)) {
                        error
                            .into_inner()
                            .1
                            .finish(Err(anyhow::anyhow!("metadata driver unavailable")));
                    }
                    return;
                }
                if let Err(mpsc::error::SendError((_, completion))) =
                    sender.blocking_send((request, completion))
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

    fn record(tx: &sync::Sender<Reply>) -> Completion {
        Completion(Some(Recipient::Test(tx.clone())))
    }

    #[test]
    fn callback_preserves_verified_narinfo_inline_and_as_a_blob() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;

        let hash = "0123456789abcdfghijklmnpqrsvwxyz";
        let layer = artifact::config_descriptor(NAR, &nar::regular_file()).unwrap();
        let text = format!(
            "StorePath: /nix/store/{hash}-example\nURL: {}\nCompression: none\nFileSize: {size}\nNarHash: {}\nNarSize: {size}\nReferences: \n",
            nar_key(&layer),
            layer.digest,
            size = layer.size
        );
        let text = format!("{text}Comment: {}\n", "x".repeat(1200));
        let (inline, config) =
            artifact::encode_manifest(CACHE, NARINFO, layer, text.as_bytes()).unwrap();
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
        recovery.options.agent_suffix = Some(b"strata-test".as_slice().into());
        // The intentional per-frame delay exceeds the network read timeout.
        recovery.options.download_kib = 1;
        for _ in 0..2 {
            let result = runtime
                .block_on(recovery.run(callback_text(
                    &RegistryEndpoint::native_read(&repo).unwrap(),
                    &TransportSettings {
                        stalled_download_timeout: 1,
                        ..Default::default()
                    },
                    &Key::NarInfo(hash.into()),
                    &pool,
                )))
                .unwrap();
            assert!(recovery.cause().is_none());
            assert_eq!(result, text);
        }
        server.join().unwrap();
    }

    #[test]
    fn metadata_uses_the_producer_endpoint_only_for_its_exact_scope() {
        let session = CacheReadSession::default();
        let scope = "oci://example.invalid/cache";
        session.destination(scope.as_bytes()).unwrap();
        let (_, endpoint) = session.destination.get().unwrap();
        let admitted = endpoint.as_ref().unwrap();
        let (sender, mut receiver) = mpsc::channel(1);
        *session.metadata.lock().unwrap() = Some(Runner {
            sender: Some(sender),
            thread: None,
        });
        let (tx, rx) = sync::channel();
        let enqueue = |repo: &str, key: &[u8]| {
            submit(
                &session,
                repo.as_bytes(),
                &bridge::ffi::Settings::default(),
                key,
                1,
                record(&tx),
                narinfo_key,
            );
        };
        enqueue(scope, b"invalid");
        assert_eq!(rx.try_recv().unwrap().1, "expected narinfo key");
        for (repo, reused) in [(scope, true), ("oci://example.invalid/other", false)] {
            enqueue(repo, b"00000000000000000000000000000000.narinfo");
            let (request, completion) = receiver.try_recv().unwrap();
            assert_eq!(Arc::ptr_eq(&request.repository, admitted), reused);
            completion.finish(Ok(String::new()));
            assert_eq!(rx.try_recv().unwrap().0, 0);
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn rejected_repositories_complete_once_without_a_driver() {
        let (tx, rx) = sync::channel();
        let session = CacheReadSession::default();
        for (key, validate) in [
            (
                "00000000000000000000000000000000.narinfo",
                narinfo_key as fn(&str) -> Result<Key>,
            ),
            (
                "build-trace-v2/00000000000000000000000000000000-test.drv/out.doi",
                realisation_key,
            ),
        ] {
            submit(
                &session,
                b"oci://example.invalid/cache:tag",
                &bridge::ffi::Settings::default(),
                key.as_bytes(),
                1,
                record(&tx),
                validate,
            );
            let (code, error) = rx.try_recv().unwrap();
            assert_eq!(code, -1);
            assert!(error.contains("without a tag or digest"));
            assert!(rx.try_recv().is_err());
        }
        assert!(session.metadata.lock().unwrap().is_none());
        assert!(session.runtime.lock().unwrap().is_none());
    }

    #[test]
    fn bounded_admission_never_waits_inside_the_runtime() {
        assert_eq!(active_limit(0), MAX_ACTIVE);
        assert_eq!(active_limit(usize::MAX), MAX_ACTIVE);
        assert_eq!(active_limit(1), 1);
        let (tx, rx) = sync::channel();
        let session = CacheReadSession::default();
        let (sender, mut receiver) = mpsc::channel(1);
        *session.metadata.lock().unwrap() = Some(Runner {
            sender: Some(sender),
            thread: None,
        });
        let settings = bridge::ffi::Settings {
            netrc_file: b"",
            ca_file: b"",
            connect_timeout: 1,
            stalled_download_timeout: 1,
        };
        runtime().unwrap().block_on(async {
            for _ in 0..2 {
                submit(
                    &session,
                    b"oci://example.invalid/cache",
                    &settings,
                    b"00000000000000000000000000000000.narinfo",
                    0,
                    record(&tx),
                    narinfo_key,
                );
            }
        });
        assert_eq!(rx.try_recv().unwrap().0, -1);
        let (request, completion) = receiver.try_recv().unwrap();
        assert_eq!(request.limit, MAX_ACTIVE);
        completion.finish(Ok(String::new()));
        assert_eq!(rx.try_recv().unwrap().0, 0);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn rejection_and_unwind_each_complete_once() {
        let (tx, rx) = sync::channel::<Reply>();
        let session = CacheReadSession::default();
        let (sender, receiver) = mpsc::channel(MAX_QUEUED);
        drop(receiver);
        *session.metadata.lock().unwrap() = Some(Runner {
            sender: Some(sender),
            thread: None,
        });
        let settings = bridge::ffi::Settings {
            netrc_file: b"",
            ca_file: b"",
            connect_timeout: 1,
            stalled_download_timeout: 1,
        };
        for key in [
            b"invalid".as_slice(),
            b"00000000000000000000000000000000.narinfo",
        ] {
            submit(
                &session,
                b"oci://example.invalid/cache",
                &settings,
                key,
                1,
                record(&tx),
                narinfo_key,
            );
        }
        let panic = std::panic::catch_unwind(|| {
            let _guard = record(&tx);
            panic!("submission interrupted");
        });
        assert!(panic.is_err());
        drop(session);
        let replies = rx.try_iter().collect::<Vec<_>>();
        assert_eq!(
            replies,
            [
                (-1, "expected narinfo key".into()),
                (-1, "metadata driver closed".into()),
                (-1, "metadata read cancelled".into()),
            ]
        );
    }

    #[test]
    fn realisation_submission_only_accepts_native_build_trace_keys() {
        let (tx, rx) = sync::channel::<Reply>();
        let session = CacheReadSession::default();
        let settings = bridge::ffi::Settings {
            netrc_file: b"",
            ca_file: b"",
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
        let submit = |key: &[u8]| {
            submit(
                &session,
                b"oci://example.invalid/cache",
                &settings,
                key,
                1,
                record(&tx),
                realisation_key,
            );
        };
        submit(b"build-trace-v2/00000000000000000000000000000000-test.drv/out\0put.doi");
        assert_eq!(
            rx.try_recv().unwrap(),
            (-1, "unexpected NUL in native input".into())
        );
        for key in rejected {
            submit(key.to_bytes());
        }
        assert!(session.metadata.lock().unwrap().is_none());

        let (sender, mut receiver) = mpsc::channel(MAX_QUEUED);
        *session.metadata.lock().unwrap() = Some(Runner {
            sender: Some(sender),
            thread: None,
        });
        submit(accepted.to_bytes());
        let (request, completion) = receiver.try_recv().unwrap();
        assert!(
            matches!(&request.key,Key::Realisation(key) if key.as_bytes()==accepted.to_bytes())
        );
        let (_, endpoint) = session.destination.get().unwrap();
        assert!(Arc::ptr_eq(&request.repository, endpoint.as_ref().unwrap()));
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
        let (sender, receiver) = mpsc::channel(MAX_QUEUED);
        for i in 0..3 {
            if i == 2 {
                bridge::interrupt(&session);
            }
            let request = Request {
                repository: session
                    .metadata_endpoint(b"oci://example.invalid/cache")
                    .unwrap(),
                settings: TransportSettings {
                    netrc_file: ".".into(),
                    ..Default::default()
                },
                key: narinfo_key("00000000000000000000000000000000.narinfo").unwrap(),
                interrupt: session.interrupt.subscribe(),
                recovery: session.recovery.clone(),
                limit: 1,
            };
            let completion = record(&tx);
            sender.blocking_send((request, completion)).unwrap();
        }
        drop(sender);
        run(session.runtime().unwrap(), session.pool.clone(), receiver);
        let replies = rx.try_iter().collect::<Vec<_>>();
        assert_eq!(
            replies,
            [
                (-1, "metadata read interrupted".into()),
                (-1, "metadata read interrupted".into()),
                (-1, "unable to read configured Nix netrc file".into()),
            ]
        );
    }
}
