//! Synchronous CXX entry points. The existing session drives asynchronous work.
use crate::{
    CacheReadSession, NarStream, Registry, TransportSettings, cache_get_read, cache_has_read,
    is_missing, metadata, native, recovery, stream_descriptor,
};
use anyhow::{Context, Result, bail, ensure};
use ffi::{Input, Interrupt, NarRecoverySettings, Output, Settings, SourceResult, Status};
use std::{os::fd::IntoRawFd, pin::Pin, sync::Arc};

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
            size: u64,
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
    fn configure_helpers(&mut self, mappings: &[u8]) -> Result<()> {
        self.helpers = crate::CredentialHelpers::from_nix(text(mappings)?)?;
        Ok(())
    }
}

impl Settings<'_> {
    pub(super) fn owned(&self, session: &CacheReadSession) -> Result<TransportSettings> {
        Ok(TransportSettings {
            netrc_file: text(self.netrc_file)?.to_owned(),
            credential_helpers: session.helpers.clone(),
            ca_file: text(self.ca_file)?.to_owned(),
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
        agent_suffix: suffix.to_vec(),
    };
    Box::new(CacheReadSession {
        recovery: Arc::new(recovery),
        ..Default::default()
    })
}

pub(super) fn interrupt(session: &CacheReadSession) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        session.interrupt.send_replace(());
    }));
}

fn disabled(session: &CacheReadSession, cause: &mut String) -> bool {
    if let Some(message) = session.recovery.cause() {
        *cause = message.replace('\0', " ");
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
        let settings = settings.owned(session)?;
        let resolved = session.run_sync(
            probe,
            session
                .recovery
                .run(crate::source::resolve(text(reference)?, &settings)),
        )?;
        digest = resolved.digest.clone();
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
    fd: &mut i32,
) -> Status {
    call(|| {
        let source = source.0.context("missing resolved source")?;
        let (file, _, _) =
            session.run_sync(Some(probe), session.recovery.run(source.fetch(false)))?;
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
        exists = session.run_sync(
            Some(probe),
            session.recovery.run(cache_has_read(
                text(repository)?,
                &settings.owned(session)?,
                text(key)?,
                Some(&session.pool),
            )),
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
        let key = text(key)?;
        if crate::cache::bounded_cache_key(key) {
            let bytes = session.run_sync(
                Some(probe),
                session.recovery.run(crate::cache::cache_get_bytes_read(
                    text(repository)?,
                    &settings.owned(session)?,
                    key,
                    Some(&session.pool),
                )),
            )?;
            for chunk in bytes.chunks(65536) {
                ensure!(sink.as_mut().write(chunk) == 0, "Nix sink rejected bytes");
            }
            return Ok(());
        }
        let file = session.run_sync(
            Some(probe),
            session.recovery.run(cache_get_read(
                text(repository)?,
                &settings.owned(session)?,
                key,
                Some(&session.pool),
            )),
        )?;
        native::transfer(file, |data| sink.as_mut().write(data))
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
    size: u64,
) -> Status {
    call(|| {
        use std::os::fd::BorrowedFd;
        let file = std::fs::File::from(unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?);
        ensure!(
            file.metadata()?.len() == size,
            "native NAR spool size mismatch"
        );
        session.run_sync(
            Some(probe),
            session.recovery.options.scope(crate::cache::put_nar(
                text(repository)?,
                &settings.owned(session)?,
                text(key)?,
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
        let repository = text(repository)?;
        crate::validate_registry_reference(repository)?;
        if native::is_metadata(key)? {
            let bytes = native::read_metadata_upload(
                |data, count| source.as_mut().read(data, count),
                size_hint,
            )?;
            if signing {
                return session.run_sync(
                    Some(probe),
                    session
                        .recovery
                        .options
                        .scope(crate::cache::update_signatures(
                            repository,
                            &settings.owned(session)?,
                            key,
                            bytes,
                        )),
                );
            }
            return session.run_sync(
                Some(probe),
                session
                    .recovery
                    .options
                    .scope(crate::cache::cache_put_bytes(
                        repository,
                        &settings.owned(session)?,
                        key,
                        bytes,
                        Some(&session.uploads),
                    )),
            );
        }
        let (bytes, encoded) = native::read_upload(
            |data, count| source.as_mut().read(data, count),
            size_hint,
            false,
        )?;
        // The SDK already chose to upload even if it supplied a stream
        // rather than a seekable spool. Keep that decision on both paths.
        if key.starts_with("nar/") {
            return session.run_sync(
                Some(probe),
                session.recovery.options.scope(crate::cache::put_nar(
                    repository,
                    &settings.owned(session)?,
                    key,
                    bytes,
                    Some(encoded),
                    Some(&session.uploads),
                )),
            );
        }
        session.run_sync(
            Some(probe),
            session
                .recovery
                .options
                .scope(crate::cache::cache_put_with_identity(
                    repository,
                    &settings.owned(session)?,
                    key,
                    bytes,
                    size_hint,
                    Some(encoded),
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

// A failed open has no stream. A successful open has one exclusive owner
// whose destructor preserves NarStream's existing abort and join behavior.
pub(crate) struct NarSlot(Option<NarStream>);

pub(super) fn nar_open(
    session: &CacheReadSession,
    repository: &[u8],
    settings: &Settings<'_>,
    recovery: NarRecoverySettings,
    key: &[u8],
    file_size: u64,
    status: &mut Status,
) -> Box<NarSlot> {
    let mut out = Box::new(NarSlot(None));
    *status = call(|| {
        let mut interrupt = session.interrupt.subscribe();
        let d = stream_descriptor(text(key)?, file_size)?;
        let repository = text(repository)?.to_owned();
        let settings = settings.owned(session)?;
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
                    let r = Registry::open(&repository, &settings, Some(&pool)).await?;
                    r.transport.store_auth_if_needed(&r.reference, &r.auth).await;
                    // Nix may start a read on its 512 KiB copy coroutine.
                    // Keep the transfer state off that stack across polls.
                    Box::pin(r.transport.stage_blob(
                        &r.reference, &d, writer, recovery.policy(),
                        |retry| tokio::time::sleep(recovery.delay(retry)),
                    )).await.map(|_| ())
                })) => result,
            }
        })?;
        out.0 = Some(stream);
        Ok(())
    });
    out
}

pub(super) fn nar_read(stream: &mut NarSlot, data: &mut [u8], count: &mut usize) -> Status {
    call(|| {
        ensure!(!data.is_empty(), "empty NAR buffer");
        *count = stream.0.as_mut().context("null NAR stream")?.read(data)?;
        Ok(())
    })
}
