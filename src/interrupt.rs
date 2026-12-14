//! Synchronous native calls can be waiting on a socket or doing local spool I/O.
//! Keep the signal scoped to this future, including callback re-entry.
use crate::CacheReadSession;
use anyhow::{Result, bail, ensure};
use std::io::{self, Read, Seek};
use tokio::sync::watch;

tokio::task_local! {
    static SIGNAL: watch::Receiver<()>;
}

impl CacheReadSession {
    pub(crate) fn run_sync<T>(
        &self,
        probe: Option<&crate::bridge::ffi::Interrupt>,
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let mut signal = self.interrupt.subscribe();
        // A callback copied before subscription might already have fired.
        ensure!(
            !probe.is_some_and(|check| check.interrupted()),
            "OCI transfer interrupted"
        );
        self.runtime()?
            .block_on(SIGNAL.scope(signal.clone(), async {
                tokio::select! {
                    biased;
                    _ = signal.changed() => bail!("OCI transfer interrupted"),
                    result = work => result,
                }
            }))
    }
}

pub(crate) async fn scoped<T>(signal: watch::Receiver<()>, work: impl Future<Output = T>) -> T {
    SIGNAL.scope(signal, work).await
}

// spawn_blocking does not inherit task locals. Keep both helper cancellation
// and paced client construction in the originating request's scope.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let signal = SIGNAL.try_with(Clone::clone).ok();
    let options = oci_transport::RequestOptions::current();
    tokio::task::spawn_blocking(move || {
        options.sync_scope(|| match signal {
            Some(signal) => SIGNAL.sync_scope(signal, || {
                check()?;
                work()
            }),
            None => work(),
        })
    })
    .await?
}

pub(crate) fn check() -> io::Result<()> {
    if SIGNAL
        .try_with(|rx| rx.has_changed().unwrap_or(true))
        .unwrap_or(false)
    {
        // Interrupted is automatically retried by std::io::copy.
        return Err(io::Error::other("OCI transfer interrupted"));
    }
    Ok(())
}

pub(crate) struct Reader<R>(pub(crate) R);
impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        check()?;
        self.0.read(buf)
    }
}

pub(crate) fn identity(file: &mut std::fs::File) -> Result<crate::FileIdentity> {
    file.rewind()?;
    let result = oci_transport::reader_identity(&mut Reader(&mut *file))?;
    file.rewind()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_source_request_interrupts_without_transferring_a_descriptor() {
        use std::{
            ffi::CString,
            io::{BufRead, BufReader},
            net::TcpListener,
            thread,
            time::{Duration, Instant},
        };

        let session = CacheReadSession::default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let reference = CString::new(format!(
            "oci+http://{}/source:ordinary",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let signal = session.interrupt.clone();
        let server = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("no source request: {e}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = BufReader::new(socket);
            let mut line = String::new();
            loop {
                line.clear();
                assert!(request.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
            }
            signal.send_replace(());
            // No response: cancellation and runtime cleanup must close the socket.
            assert_eq!(request.read(&mut [0]).unwrap(), 0);
        });
        let settings = crate::bridge::ffi::Settings::default();
        let result = crate::bridge::source_result(&session, None, reference.as_bytes(), &settings);
        drop(session);
        server.join().unwrap();
        assert_eq!(result.status.code, -1);
        assert!(result.digest.is_empty());
        let message = result.status.message;
        assert!(message.contains("interrupted"), "{message}");
    }

    #[test]
    fn interrupt_drops_pending_work_and_allows_next_call() {
        let session = CacheReadSession::default();
        let guard = std::sync::Arc::new(());
        let held = guard.clone();
        let result = session.run_sync(None, async {
            let _held = held;
            session.interrupt.send_replace(());
            assert!(check().is_err());
            std::future::pending::<Result<()>>().await
        });
        assert!(result.is_err());
        assert_eq!(std::sync::Arc::strong_count(&guard), 1);
        session.run_sync(None, async { Ok(check()?) }).unwrap();
    }
}
