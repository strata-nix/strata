//! Retry individual idempotent reads before delivery. The NAR producer
//! retains its own range and digest recovery, and writes never enter read().
use crate::transport::NarRecoverySettings;
use anyhow::Result;
use oci_client::errors::OciDistributionError as Distribution;
use std::{
    error::Error,
    io,
    sync::Mutex,
    time::{Duration, Instant},
};

tokio::task_local! {
    static POLICY: NarRecoverySettings;
}

pub(crate) fn policy() -> NarRecoverySettings {
    POLICY.try_with(|p| *p).unwrap_or_default()
}

// Absence, retryability and disabling a substituter are separate decisions.
// A final denial is a transfer failure even though replay cannot fix it.
fn suppresses(error: &anyhow::Error) -> bool {
    !crate::is_missing(error)
        && matches!(
            error.downcast_ref::<Distribution>(),
            Some(
                Distribution::ServerError { .. }
                    | Distribution::RegistryError { .. }
                    | Distribution::UnauthorizedError { .. }
                    | Distribution::AuthenticationFailure { .. }
                    | Distribution::RegistryTokenDecodeError(_)
                    | Distribution::RequestError(_)
                    | Distribution::TransportError(_)
            )
        )
}

struct Retry(Option<u16>);

fn retry(error: &anyhow::Error, determinate: bool) -> Option<Retry> {
    let error = error.downcast_ref::<Distribution>()?;
    let mut cause: &(dyn Error + 'static) = match error {
        Distribution::ServerError { code, .. } | Distribution::RegistryError { code, .. } => {
            return match *code {
                501 | 505 | 511 => None,
                408 | 429 | 500..=599 => Some(Retry(Some(*code))),
                _ => None,
            };
        }
        Distribution::RequestError(e) if e.is_timeout() => {
            return determinate.then_some(Retry(None));
        }
        Distribution::RequestError(e) if !e.is_builder() && !e.is_redirect() => e,
        Distribution::TransportError(e) if e.is::<io::Error>() => e.as_ref(),
        // Includes auth exchange errors, bad descriptors, local IO and missing objects.
        _ => return None,
    };
    loop {
        if let Some(io) = cause.downcast_ref::<io::Error>() {
            match io.kind() {
                io::ErrorKind::TimedOut if !determinate => return None,
                io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::TimedOut
                | io::ErrorKind::BrokenPipe => return Some(Retry(None)),
                _ => {}
            }
        }
        cause = cause.source()?;
    }
}

pub(crate) async fn read<T, F: Future<Output = Result<T>>>(
    mut get: impl FnMut() -> F,
) -> Result<T> {
    let Ok(policy) = POLICY.try_with(|p| *p) else {
        return get().await;
    };
    let mut attempt = 1;
    loop {
        let (result, hint) = oci_transport::read_attempt(get()).await;
        let Err(error) = &result else { return result };
        let Some(Retry(status)) = retry(error, policy.determinate != 0) else {
            return result;
        };
        if attempt >= policy.attempts {
            return result;
        }
        let floor = hint
            .as_deref()
            .and_then(oci_client::client::parse_retry_after);
        tokio::time::sleep(policy.backoff(attempt, status, floor)).await;
        attempt += 1;
    }
}

#[derive(Default)]
pub(crate) struct Recovery {
    policy: NarRecoverySettings,
    pub(crate) options: oci_transport::RequestOptions,
    suppress: bool,
    disabled: Mutex<Option<(Instant, String)>>,
}

impl Recovery {
    pub(crate) fn new(policy: NarRecoverySettings, suppress: bool) -> Self {
        Self {
            policy,
            suppress,
            ..Default::default()
        }
    }

    // Make retry settings available to nested reads without retrying or
    // suppressing an entire publication.
    pub(crate) async fn scope<T>(&self, work: impl Future<Output = T>) -> T {
        self.options.scope(POLICY.scope(self.policy, work)).await
    }

    pub(crate) async fn run<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        let result = self.scope(work).await;
        if self.suppress
            && let Err(error) = &result
            && suppresses(error)
        {
            let mut state = self.disabled.lock().unwrap_or_else(|e| e.into_inner());
            if state
                .as_ref()
                .is_none_or(|(until, _)| *until <= Instant::now())
            {
                *state = Some((
                    Instant::now() + Duration::from_secs(60),
                    if self.policy.determinate != 0 {
                        String::new()
                    } else {
                        let mut reason = format!("{error:#}").replace('\0', " ");
                        if reason.len() > 8192 {
                            reason.truncate(reason.floor_char_boundary(8192));
                            reason.shrink_to_fit();
                        }
                        reason
                    },
                ));
            }
        }
        result
    }

    pub(crate) fn cause(&self) -> Option<String> {
        let mut state = self.disabled.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((until, reason)) = &*state
            && *until > Instant::now()
        {
            return Some(reason.clone());
        }
        *state = None;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: u16) -> anyhow::Error {
        Distribution::ServerError {
            code,
            url: "https://registry.example".into(),
            message: "fixture".into(),
        }
        .into()
    }

    #[test]
    fn disabled_store_retains_only_the_native_diagnostic_budget() {
        for determinate in [0, 1] {
            let recovery = Recovery::new(
                NarRecoverySettings {
                    determinate,
                    ..Default::default()
                },
                true,
            );
            let result: Result<()> = crate::runtime().unwrap().block_on(
                recovery.run(async { Err(status(503).context("reading metadata ".repeat(1024))) }),
            );
            assert!(result.is_err());
            assert_eq!(
                recovery.cause().unwrap().len(),
                if determinate == 0 { 8192 } else { 0 }
            );
        }
    }

    #[test]
    fn publication_retries_only_the_nested_read() {
        crate::runtime().unwrap().block_on(async {
            let policy = NarRecoverySettings {
                attempts: 2,
                ..Default::default()
            };
            let recovery = Recovery::new(policy, true);
            let mut reads = 0;
            let mut writes = 0;
            let result: Result<()> = recovery
                .scope(async {
                    read(|| {
                        reads += 1;
                        std::future::ready(if reads == 1 { Err(status(503)) } else { Ok(()) })
                    })
                    .await?;
                    writes += 1;
                    Err(status(503))
                })
                .await;
            assert!(result.is_err());
            assert_eq!((reads, writes), (2, 1));
            assert!(recovery.cause().is_none());
        });
    }

    #[test]
    fn retry_only_transient_reads_then_suppress_terminal_failures() {
        crate::runtime().unwrap().block_on(async {
            let policy = NarRecoverySettings {
                attempts: 3,
                ..Default::default()
            };
            for code in [400, 401, 403, 404, 410, 429, 501, 503] {
                let recovery = Recovery::new(policy, true);
                let mut calls = 0;
                let result = recovery
                    .run(read(|| {
                        calls += 1;
                        std::future::ready(if calls == 3 {
                            Ok(())
                        } else {
                            Err(status(code))
                        })
                    }))
                    .await;
                let transient = matches!(code, 429 | 503);
                assert_eq!(calls, if transient { 3 } else { 1 });
                assert_eq!(result.is_ok(), transient);
                assert_eq!(
                    recovery.cause().is_some(),
                    matches!(code, 400 | 401 | 403 | 501)
                );
            }
            assert!(suppresses(
                &Distribution::UnauthorizedError {
                    url: "fixture".into()
                }
                .into()
            ));
            assert!(suppresses(
                &Distribution::AuthenticationFailure {
                    status: 401,
                    reason: "fixture".into()
                }
                .into()
            ));
            for code in [404, 410] {
                assert!(!suppresses(&status(code)));
                assert!(suppresses(
                    &status(code).context(crate::ExistingCacheArtifact)
                ));
            }
            let recovery = Recovery::new(policy, true);
            assert!(
                recovery
                    .run::<()>(async { anyhow::bail!("invalid descriptor") })
                    .await
                    .is_err()
            );
            assert!(recovery.cause().is_none());
            for suppress in [false, true] {
                let recovery = Recovery::new(policy, suppress);
                let mut calls = 0;
                let result: Result<()> = recovery
                    .run(read(|| {
                        calls += 1;
                        std::future::ready(Err(status(503)))
                    }))
                    .await;
                assert!(result.is_err());
                assert_eq!(calls, 3);
                assert_eq!(recovery.cause().is_some(), suppress);
                *recovery.disabled.lock().unwrap() = Some((Instant::now(), "expired".into()));
                assert!(recovery.cause().is_none());
            }
        });
    }
}
