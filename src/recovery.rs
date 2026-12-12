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

enum Failure {
    Retry(Option<u16>),
    Terminal,
}

fn classify(error: &anyhow::Error, determinate: bool) -> Option<Failure> {
    let error = error.downcast_ref::<Distribution>()?;
    let mut cause: &(dyn Error + 'static) = match error {
        Distribution::ServerError { code, .. } | Distribution::RegistryError { code, .. } => {
            return match *code {
                501 | 505 | 511 => Some(Failure::Terminal),
                408 | 429 | 500..=599 => Some(Failure::Retry(Some(*code))),
                _ => None,
            };
        }
        Distribution::RequestError(e) if e.is_timeout() => {
            return Some(if determinate {
                Failure::Retry(None)
            } else {
                Failure::Terminal
            });
        }
        Distribution::RequestError(e) if !e.is_builder() && !e.is_redirect() => e,
        Distribution::TransportError(e) if e.is::<io::Error>() => e.as_ref(),
        // Includes auth exchange errors, bad descriptors, local IO and missing objects.
        _ => return None,
    };
    loop {
        if let Some(io) = cause.downcast_ref::<io::Error>() {
            match io.kind() {
                io::ErrorKind::TimedOut if !determinate => return Some(Failure::Terminal),
                io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::TimedOut
                | io::ErrorKind::BrokenPipe => return Some(Failure::Retry(None)),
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
        let Some(Failure::Retry(status)) = classify(error, policy.determinate != 0) else {
            return result;
        };
        if attempt >= policy.attempts {
            return result;
        }
        // Never retry earlier than requested when we cannot interpret a date.
        let floor = match hint {
            None => None,
            Some(value) => match value.trim().parse() {
                Ok(seconds) => Some(Duration::from_secs(seconds)),
                Err(_) => return result,
            },
        };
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

    pub(crate) async fn run<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        let result = self.options.scope(POLICY.scope(self.policy, work)).await;
        if self.suppress
            && let Err(error) = &result
            && classify(error, self.policy.determinate != 0).is_some()
        {
            let mut state = self.disabled.lock().unwrap_or_else(|e| e.into_inner());
            if state
                .as_ref()
                .is_none_or(|(until, _)| *until <= Instant::now())
            {
                *state = Some((
                    Instant::now() + Duration::from_secs(60),
                    format!("{error:#}"),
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
    fn retry_only_transient_reads_then_suppress_terminal_failures() {
        crate::runtime().unwrap().block_on(async {
            let policy = NarRecoverySettings {
                attempts: 3,
                ..Default::default()
            };
            let recovery = Recovery::new(policy, true);
            for code in [401, 403, 404, 410, 429, 503] {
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
                assert!(recovery.cause().is_none());
            }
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
