//! Synchronous CXX entry points. The existing session drives asynchronous work.
use crate::cache::Publication;
use crate::{
    CacheRead, CacheReadSession, NarStream, RegistryEndpoint, TransportSettings, is_missing,
    metadata, native, recovery, stream_descriptor,
};
use anyhow::{Context, Result, bail, ensure};
use ffi::{Input, Interrupt, NarRecoverySettings, Output, Settings, SourceResult, Status};
use std::{borrow::Cow, os::fd::IntoRawFd, pin::Pin, sync::Arc};

#[cxx::bridge(namespace = "strata")]
pub(crate) mod ffi {
    #[derive(Default)]
    struct Settings<'a> {
        netrc_file: &'a [u8],
        ca_file: &'a [u8],
        connect_timeout: u64,
        stalled_download_timeout: u64,
    }

    #[derive(Clone, Copy, Default)]
    struct NarRecoverySettings {
        attempts: u32,
        delay_ms: u32,
        rate_limited_delay_ms: u32,
        max_delay_ms: u32,
        jitter: u8,
        determinate: u8,
    }

    #[derive(Default)]
    struct Status {
        code: i32,
        message: String,
    }

    struct SourceResult {
        status: Status,
        source: Box<SourceSlot>,
        digest: String,
    }

    // SAFETY: these methods are noexcept. Buffers and the probe are borrowed
    // only for the call. Only Completion is passed by ownership.
    unsafe extern "C++" {
        include!("strata/include/callbacks.hh");

        type Interrupt;
        fn interrupted(self: &Interrupt) -> bool;
        type Output;
        fn write(self: Pin<&mut Output>, data: &[u8]) -> i32;
        type Input;
        fn read(self: Pin<&mut Input>, data: &mut [u8], count: &mut usize) -> i32;
        type Completion;
        fn complete(self: Pin<&mut Completion>, status: i32, data: &[u8], error: &[u8]);
    }

    extern "Rust" {
        type CacheReadSession;
        type NarSlot;
        type Publication;
        fn admit_destination(session: &CacheReadSession, repository: &[u8]) -> Status;
        fn begin_publication(session: &CacheReadSession) -> Box<Publication>;
        fn native_session(
            policy: NarRecoverySettings,
            suppress: bool,
            download_kib: u32,
            suffix: &[u8],
        ) -> Box<CacheReadSession>;
        fn configure_helpers(self: &mut CacheReadSession, mappings: &[u8]) -> Result<()>;
        fn interrupt(session: &CacheReadSession);
        fn disabled(session: &CacheReadSession, cause: &mut String) -> bool;
        type SourceSlot;
        fn resolve_source(
            session: &CacheReadSession,
            probe: &Interrupt,
            reference: &[u8],
            settings: &Settings<'_>,
        ) -> SourceResult;
        fn fetch_source(
            session: &CacheReadSession,
            probe: &Interrupt,
            source: Box<SourceSlot>,
            expected: &[u8],
            mismatch: &mut String,
            fd: &mut i32,
        ) -> Status;
        fn cache_has(
            session: &CacheReadSession,
            probe: &Interrupt,
            repository: &[u8],
            settings: &Settings<'_>,
            key: &[u8],
        ) -> Status;
        fn cache_get(
            session: &CacheReadSession,
            probe: &Interrupt,
            repository: &[u8],
            settings: &Settings<'_>,
            key: &[u8],
            sink: Pin<&mut Output>,
        ) -> Status;
        unsafe fn cache_put_nar(
            session: &CacheReadSession,
            probe: &Interrupt,
            repository: &[u8],
            settings: &Settings<'_>,
            key: &[u8],
            fd: i32,
        ) -> Status;
        #[allow(clippy::too_many_arguments)]
        fn cache_put(
            session: &CacheReadSession,
            probe: &Interrupt,
            repository: &[u8],
            settings: &Settings<'_>,
            key: &[u8],
            source: Pin<&mut Input>,
            size_hint: usize,
            signing: bool,
        ) -> Status;
        fn submit_narinfo(
            session: &CacheReadSession,
            repository: &[u8],
            settings: &Settings<'_>,
            key: &[u8],
            connections: usize,
            done: UniquePtr<Completion>,
        );
        fn submit_realisation(
            session: &CacheReadSession,
            repository: &[u8],
            settings: &Settings<'_>,
            key: &[u8],
            connections: usize,
            done: UniquePtr<Completion>,
        );
        fn nar_open(
            session: &CacheReadSession,
            repository: &[u8],
            settings: &Settings<'_>,
            policy: NarRecoverySettings,
            key: &[u8],
            file_size: u64,
            status: &mut Status,
        ) -> Box<NarSlot>;
        fn nar_read(stream: &mut NarSlot, data: &mut [u8], count: &mut usize) -> Status;
    }
}

// SAFETY: the sole owner transfers a Nix callback and a strong Store reference.
// The submission or delivery thread invokes it once and destroys it locally.
// It is never shared, and neither synchronous adapter leaves its caller.
unsafe impl Send for ffi::Completion {}

impl CacheReadSession {
    // A native store has one immutable repository. The first read or producer
    // admits it lazily. Settings and credentials still belong to each operation.
    fn admitted(&self, value: &str) -> &(String, Result<Arc<RegistryEndpoint>>) {
        self.destination.get_or_init(|| {
            (
                value.to_owned(),
                RegistryEndpoint::native_read(value).map(Arc::new),
            )
        })
    }

    // Reuse the validated bytes only for the session's exact spelling.
    fn cached_destination(&self, repository: &[u8]) -> Option<(&str, &Arc<RegistryEndpoint>)> {
        match self.destination.get() {
            Some((scope, Ok(endpoint))) if scope.as_bytes() == repository => {
                Some((scope, endpoint))
            }
            _ => None,
        }
    }

    pub(super) fn metadata_endpoint(&self, repository: &[u8]) -> Result<Arc<RegistryEndpoint>> {
        if let Some((_, endpoint)) = self.cached_destination(repository) {
            return Ok(endpoint.clone());
        }
        let value = text(repository)?;
        let (scope, endpoint) = self.admitted(value);
        if scope != value {
            return RegistryEndpoint::native_read(value).map(Arc::new);
        }
        endpoint
            .as_ref()
            .cloned()
            .map_err(|e| anyhow::anyhow!("{e:#}"))
    }

    // Synchronous metadata calls can build their own tagged reference directly
    // from the admitted endpoint. Only untagged transfers need an owned copy.
    pub(super) fn destination<'a>(
        &'a self,
        repository: &'a [u8],
    ) -> Result<crate::CacheDestination<'a>> {
        if let Some((scope, endpoint)) = self.cached_destination(repository) {
            return Ok(crate::CacheDestination(Cow::Borrowed(endpoint), scope));
        }
        self.checked_destination(text(repository)?)
    }

    fn checked_destination<'a>(&'a self, value: &'a str) -> Result<crate::CacheDestination<'a>> {
        let (scope, endpoint) = self.admitted(value);
        if scope != value {
            // Direct bridge callers can supply a different repository.
            return crate::RegistryTarget::parse(value, true)?.repository();
        }
        let endpoint = endpoint.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
        Ok(crate::CacheDestination(Cow::Borrowed(endpoint), scope))
    }

    fn configure_helpers(&mut self, mappings: &[u8]) -> Result<()> {
        self.helpers = crate::CredentialHelpers::from_nix(text(mappings)?)?;
        Ok(())
    }
}

impl Settings<'_> {
    fn paths(&self) -> Result<(&str, &str)> {
        Ok((text(self.netrc_file)?, text(self.ca_file)?))
    }

    pub(super) fn owned(&self, session: &CacheReadSession) -> Result<TransportSettings> {
        let (netrc_file, ca_file) = self.paths()?;
        Ok(TransportSettings {
            netrc_file: crate::shared_path(netrc_file),
            credential_helpers: session.helpers.clone(),
            ca_file: crate::shared_path(ca_file),
            connect_timeout: self.connect_timeout,
            stalled_download_timeout: self.stalled_download_timeout,
        })
    }
}

pub(super) fn call(f: impl FnOnce() -> Result<()>) -> Status {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => Status::default(),
        Ok(Err(e)) => Status {
            code: if is_missing(&e) { 1 } else { -1 },
            message: format!("{e:#}").replace('\0', " "),
        },
        Err(_) => Status {
            code: -1,
            message: "Rust transport panic".into(),
        },
    }
}

pub(super) fn text(value: &[u8]) -> Result<&str> {
    ensure!(!value.contains(&0), "unexpected NUL in native input");
    Ok(std::str::from_utf8(value)?)
}

fn native_session(
    policy: NarRecoverySettings,
    suppress: bool,
    download_kib: u32,
    suffix: &[u8],
) -> Box<CacheReadSession> {
    let mut recovery = recovery::Recovery::new(policy, suppress);
    recovery.options = oci_transport::RequestOptions {
        download_kib,
        agent_suffix: (!suffix.is_empty()).then(|| Arc::from(suffix)),
    };
    Box::new(CacheReadSession {
        recovery: Arc::new(recovery),
        ..Default::default()
    })
}

fn admit_destination(session: &CacheReadSession, repository: &[u8]) -> Status {
    call(|| {
        let value = text(repository)?;
        let (scope, endpoint) = session.admitted(value);
        ensure!(scope == value, "store publication destination changed");
        endpoint
            .as_ref()
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("{e:#}"))
    })
}

fn begin_publication(session: &CacheReadSession) -> Box<Publication> {
    Box::new(session.uploads.begin())
}

pub(super) fn interrupt(session: &CacheReadSession) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session.interrupt.send_replace(());
    }));
}

fn disabled(session: &CacheReadSession, cause: &mut String) -> bool {
    if let Some(message) = session.recovery.cause() {
        *cause = message;
        true
    } else {
        false
    }
}

pub(crate) struct SourceSlot(Option<crate::source::ResolvedSource>);

fn resolve_source(
    session: &CacheReadSession,
    probe: &Interrupt,
    reference: &[u8],
    settings: &Settings<'_>,
) -> SourceResult {
    source_result(session, Some(probe), reference, settings)
}

pub(super) fn source_result(
    session: &CacheReadSession,
    probe: Option<&Interrupt>,
    reference: &[u8],
    settings: &Settings<'_>,
) -> SourceResult {
    let mut source = Box::new(SourceSlot(None));
    let mut digest = String::new();
    let status = call(|| {
        let request = crate::SourceRequest::parse(text(reference)?, None)?;
        let settings = settings.owned(session)?;
        let (resolved, id) =
            session.run_sync(probe, session.recovery.run(request.resolve(&settings)))?;
        digest = id;
        source.0 = Some(resolved);
        Ok(())
    });
    SourceResult {
        status,
        source,
        digest,
    }
}

fn fetch_source(
    session: &CacheReadSession,
    probe: &Interrupt,
    source: Box<SourceSlot>,
    expected: &[u8],
    mismatch: &mut String,
    fd: &mut i32,
) -> Status {
    call(|| {
        let source = source.0.context("missing resolved source")?;
        let expected = if expected.is_empty() {
            None
        } else {
            Some(expected.try_into()?)
        };
        let (file, _) = session.run_sync(
            Some(probe),
            session
                .recovery
                .run(source.fetch(crate::source::SourceRead::Native { expected, mismatch })),
        )?;
        *fd = file.into_raw_fd();
        Ok(())
    })
}

fn cache_has(
    session: &CacheReadSession,
    probe: &Interrupt,
    repository: &[u8],
    settings: &Settings<'_>,
    key: &[u8],
) -> Status {
    let mut exists = false;
    let mut status = call(|| {
        let request =
            CacheRead::with_endpoint(text(key)?, || Ok(session.destination(repository)?.0))?;
        let settings = settings.owned(session)?;
        exists = session.run_sync(
            Some(probe),
            session
                .recovery
                .run(request.exists(&settings, Some(&session.pool))),
        )?;
        Ok(())
    });
    if status.code == 0 && !exists {
        status.code = 1;
    }
    status
}

fn cache_get(
    session: &CacheReadSession,
    probe: &Interrupt,
    repository: &[u8],
    settings: &Settings<'_>,
    key: &[u8],
    mut sink: Pin<&mut Output>,
) -> Status {
    call(|| {
        let repository = text(repository)?;
        let request = CacheRead::with_endpoint(text(key)?, || {
            Ok(session.checked_destination(repository)?.0)
        })?;
        let settings = settings.owned(session)?;
        let content = session.run_sync(
            Some(probe),
            session
                .recovery
                .run(request.read_with_pool(&settings, Some(&session.pool))),
        )?;
        native::transfer(content, |data| sink.as_mut().write(data))
    })
}

// SAFETY: Nix owns this rewound anonymous spool throughout the synchronous
// call. Duplicate the descriptor before polling any asynchronous operation.
unsafe fn cache_put_nar(
    session: &CacheReadSession,
    probe: &Interrupt,
    repository: &[u8],
    settings: &Settings<'_>,
    key: &[u8],
    fd: i32,
) -> Status {
    call(|| {
        use std::os::fd::BorrowedFd;
        let repository = session.destination(repository)?;
        let key = crate::cache::WriteKey::parse(text(key)?)?;
        ensure!(
            matches!(key, crate::cache::WriteKey::Nar(_)),
            "expected native NAR key"
        );
        let settings = settings.owned(session)?;
        let file = std::fs::File::from(unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?);
        session.run_sync(
            Some(probe),
            session.recovery.scope(crate::cache::cache_put_file(
                repository,
                &settings,
                key,
                file,
                None,
                Some(&session.uploads),
            )),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn cache_put(
    session: &CacheReadSession,
    probe: &Interrupt,
    repository: &[u8],
    settings: &Settings<'_>,
    key: &[u8],
    mut source: Pin<&mut Input>,
    size_hint: usize,
    signing: bool,
) -> Status {
    call(|| {
        let key = text(key)?;
        let repository = session.destination(repository)?;
        let key = crate::cache::WriteKey::parse(key)?;
        let metadata = key.metadata();
        let size = native::UploadSize::new(size_hint, metadata)?;
        let signature_hash = match (&key, signing && metadata) {
            (crate::cache::WriteKey::NarInfo(hash), true) => Some(*hash),
            (_, true) => bail!("expected narinfo key"),
            (_, false) => None,
        };
        let settings = settings.owned(session)?;
        let read = |data: &mut [u8], count: &mut usize| source.as_mut().read(data, count);
        if metadata {
            let bytes = size.read_metadata(read)?;
            if let Some(hash) = signature_hash {
                return session.run_sync(
                    Some(probe),
                    session.recovery.scope(crate::cache::update_signatures(
                        repository,
                        &settings,
                        hash,
                        bytes,
                        Some(&session.uploads.pool),
                    )),
                );
            }
            return session.run_sync(
                Some(probe),
                session.recovery.scope(crate::cache::cache_put_bytes(
                    repository,
                    &settings,
                    key,
                    bytes,
                    Some(&session.uploads),
                )),
            );
        }
        let (bytes, encoded) = size.read_file(read)?;
        // The SDK already chose to upload even if it supplied a stream
        // rather than a seekable spool. Keep that decision on both paths.
        session.run_sync(
            Some(probe),
            session.recovery.scope(crate::cache::cache_put_file(
                repository,
                &settings,
                key,
                bytes,
                Some(encoded),
                Some(&session.uploads),
            )),
        )
    })
}

fn submit_narinfo(
    session: &CacheReadSession,
    repository: &[u8],
    settings: &Settings<'_>,
    key: &[u8],
    connections: usize,
    done: cxx::UniquePtr<ffi::Completion>,
) {
    metadata::submit(
        session,
        repository,
        settings,
        key,
        connections,
        metadata::Completion::new(done),
        metadata::narinfo_key,
    );
}
fn submit_realisation(
    session: &CacheReadSession,
    repository: &[u8],
    settings: &Settings<'_>,
    key: &[u8],
    connections: usize,
    done: cxx::UniquePtr<ffi::Completion>,
) {
    metadata::submit(
        session,
        repository,
        settings,
        key,
        connections,
        metadata::Completion::new(done),
        metadata::realisation_key,
    );
}

// Repository errors have always surfaced on the first read, after open.
pub(crate) enum NarSlot {
    Empty,
    Failed(Option<anyhow::Error>),
    Open(NarStream),
}

pub(super) fn nar_open(
    session: &CacheReadSession,
    repository: &[u8],
    settings: &Settings<'_>,
    recovery: NarRecoverySettings,
    key: &[u8],
    file_size: u64,
    status: &mut Status,
) -> Box<NarSlot> {
    let mut out = Box::new(NarSlot::Empty);
    *status = call(|| {
        let d = stream_descriptor(text(key)?, file_size)?;
        let repository = match session.checked_destination(text(repository)?) {
            Ok(repository) => repository.0.into_owned(),
            Err(error) => {
                // Invalid settings are synchronous open errors even on this path.
                settings.paths()?;
                *out = NarSlot::Failed(Some(error));
                return Ok(());
            }
        };
        let settings = settings.owned(session)?;
        let mut interrupt = session.interrupt.subscribe();
        let pool = session.pool.clone();
        // Leave four native reader chunks of room for download/restore overlap.
        let (reader, writer) = tokio::io::duplex(256 * 1024);
        let failures = session.recovery.clone();
        let signal = interrupt.clone();
        let stream = NarStream::spawn(session, reader, async move {
            tokio::select! {
                biased;
                Ok(()) = interrupt.changed() => bail!("NAR transfer interrupted"),
                result = crate::interrupt::scoped(signal, failures.run(async {
                    let r = repository.open(&settings, Some(&pool)).await?;
                    // Nix may start a read on its 512 KiB copy coroutine.
                    // Keep the transfer state off that stack across polls.
                    Box::pin(d.transfer().stage(
                        &r.transport, &r.reference, writer, recovery.policy(),
                        |retry| tokio::time::sleep(recovery.delay(retry)),
                    )).await.map(|_| ())
                })) => result,
            }
        })?;
        *out = NarSlot::Open(stream);
        Ok(())
    });
    out
}

pub(super) fn nar_read(stream: &mut NarSlot, data: &mut [u8], count: &mut usize) -> Status {
    call(|| {
        ensure!(!data.is_empty(), "empty NAR buffer");
        match stream {
            NarSlot::Empty => bail!("null NAR stream"),
            NarSlot::Failed(error) => {
                return Err(error.take().context("NAR stream already finished")?);
            }
            NarSlot::Open(reader) => *count = reader.read(data)?,
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_admission_is_lazy_and_scoped_to_the_exact_repository() {
        let session = CacheReadSession::default();
        let scope = "oci://example.invalid/cache";
        assert!(session.destination.get().is_none());
        let first = session.destination(scope.as_bytes()).unwrap();
        let (stored, endpoint) = session.destination.get().unwrap();
        assert_eq!(stored, scope);
        let admitted = endpoint.as_ref().unwrap().as_ref();
        assert!(std::ptr::eq(first.0.as_ref(), admitted));
        assert!(std::ptr::eq(first.1, stored.as_str()));
        assert_eq!(admit_destination(&session, scope.as_bytes()).code, 0);

        let cached = session.destination(scope.as_bytes()).unwrap();
        assert!(std::ptr::eq(cached.0.as_ref(), admitted));
        let hash = "00000000000000000000000000000000";
        let tagged = cached.0.tagged(hash.into());
        assert_eq!(tagged.reference.tag(), Some(hash));
        assert_eq!(admitted.reference.tag(), Some("latest"));
        let alias = session
            .destination(b"https://example.invalid/cache")
            .unwrap();
        assert!(matches!(alias.0, Cow::Owned(_)));
        assert_eq!(alias.1, "https://example.invalid/cache");

        let other = b"oci+http://example.invalid/cache";
        assert!(session.destination(other).unwrap().0.plaintext);
        assert_eq!(admit_destination(&session, other).code, -1);
        assert!(!session.destination(scope.as_bytes()).unwrap().0.plaintext);
        assert!(session.runtime.lock().unwrap().is_none());
    }

    #[test]
    fn nar_open_keeps_native_input_and_settings_errors_synchronous() {
        let session = CacheReadSession::default();
        let key = format!("nar/{}-4.nar", "0".repeat(64));
        let valid = Settings::default();
        let invalid = Settings {
            netrc_file: b"\xff",
            ..Default::default()
        };
        let scope = b"oci://example.invalid/cache";
        for (repository, settings) in [
            (b"\xff".as_slice(), &valid),
            (scope, &invalid),
            (scope, &invalid),
            (b"oci://example.invalid/cache:tag", &invalid),
        ] {
            let mut status = Status::default();
            let stream = nar_open(
                &session,
                repository,
                settings,
                NarRecoverySettings::default(),
                key.as_bytes(),
                4,
                &mut status,
            );
            assert_eq!(status.code, -1);
            assert!(status.message.contains("utf-8"));
            assert!(matches!(*stream, NarSlot::Empty));
        }
        assert_eq!(session.destination.get().unwrap().0.as_bytes(), scope);
        assert!(session.runtime.lock().unwrap().is_none());
    }

    #[test]
    fn repository_error_waits_for_read_without_starting_a_driver() {
        let session = CacheReadSession::default();
        let mut status = Status::default();
        let key = format!("nar/{}-4.nar", "0".repeat(64));
        let mut stream = nar_open(
            &session,
            b"oci://example.invalid/cache:tag",
            &Settings::default(),
            NarRecoverySettings::default(),
            key.as_bytes(),
            4,
            &mut status,
        );
        assert_eq!(status.code, 0);
        let mut count = 0;
        let status = nar_read(&mut stream, &mut [0; 4], &mut count);
        assert_eq!(status.code, -1);
        assert!(status.message.contains("without a tag or digest"));
        assert_eq!(count, 0);
        assert!(session.metadata.lock().unwrap().is_none());
        assert!(session.runtime.lock().unwrap().is_none());
    }
}
