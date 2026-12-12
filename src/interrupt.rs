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
    pub(crate) fn run_sync<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        let mut signal = self.interrupt.subscribe();
        // A callback copied before subscription might already have fired.
        ensure!(
            !self.interrupted.is_some_and(|check| check() != 0),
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
            ffi::{CStr, CString},
            io::{BufRead, BufReader},
            net::TcpListener,
            ptr, thread,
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
        let settings = crate::StrataTransportSettings {
            netrc_file: c"".as_ptr(),
            ca_file: c"".as_ptr(),
            connect_timeout: 0,
            stalled_download_timeout: 0,
        };
        let mut fd = -2;
        let mut resolved = ptr::null_mut();
        let mut error = ptr::null_mut();
        let status = unsafe {
            crate::strata_session_source_get_fd(
                &session,
                reference.as_ptr(),
                &settings,
                &mut fd,
                &mut resolved,
                &mut error,
            )
        };
        drop(session);
        server.join().unwrap();
        assert_eq!((status, fd), (-1, -1));
        assert!(resolved.is_null());
        assert!(!error.is_null());
        let message = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::strata_free(error) };
        assert!(message.contains("interrupted"), "{message}");
    }

    #[test]
    fn interrupt_drops_pending_work_and_allows_next_call() {
        let session = CacheReadSession::default();
        let guard = std::sync::Arc::new(());
        let held = guard.clone();
        let result = session.run_sync(async {
            let _held = held;
            session.interrupt.send_replace(());
            assert!(check().is_err());
            std::future::pending::<Result<()>>().await
        });
        assert!(result.is_err());
        assert_eq!(std::sync::Arc::strong_count(&guard), 1);
        session.run_sync(async { Ok(check()?) }).unwrap();
    }
}
