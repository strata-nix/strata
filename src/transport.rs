//! Map native Nix transport settings to the existing OCI client configuration.
use crate::TransportSettings;
use anyhow::{Context, Result, ensure};
use oci_client::client::{
    BlobRecovery, BlobRetry, Certificate, CertificateEncoding, ClientConfig, ClientProtocol,
};
use oci_transport::{PoolPolicy, Reference, RegistryAuth, Transport};
use std::{
    io::Read,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

pub use crate::bridge::ffi::NarRecoverySettings;

impl NarRecoverySettings {
    pub(crate) fn policy(self) -> BlobRecovery {
        BlobRecovery {
            max_attempts: self.attempts,
            replay_without_ranges: self.determinate != 0,
            retry_timeouts: self.determinate != 0,
        }
    }

    pub(crate) fn delay(self, retry: BlobRetry) -> Duration {
        self.backoff(
            retry.attempt,
            retry.status.map(|s| s.as_u16()),
            retry.retry_after,
        )
    }

    pub(crate) fn backoff(
        self,
        attempt: u32,
        status: Option<u16>,
        retry_after: Option<Duration>,
    ) -> Duration {
        let base = match status {
            Some(429 | 503) => self.rate_limited_delay_ms,
            _ => self.delay_ms,
        };
        let shift = attempt.saturating_sub(1).min(31);
        let backoff = ((u64::from(base) << shift).min(u64::from(self.max_delay_ms))) as u32;
        let floor = retry_after.map_or(0, |delay| {
            delay.as_millis().min(u128::from(u32::MAX)) as u32
        });
        let millis = if self.jitter == 0 {
            floor.max(backoff)
        } else {
            fastrand::u32(floor..=floor.saturating_add(backoff))
        };
        Duration::from_millis(u64::from(millis))
    }
}

pub(crate) fn new(plaintext: bool, settings: &TransportSettings) -> Result<Transport> {
    Transport::new(client_config(plaintext, settings)?)
}

pub(crate) fn for_helper(authority: &str, settings: &TransportSettings) -> Result<Transport> {
    Transport::for_credential_origin(client_config(false, settings)?, authority)
}

// Native readers and writers use separate store-local pools. Every operation
// resolves current credentials and explicit CA bytes before reusing a client.
#[derive(Clone, Default)]
pub(crate) struct ReadPool {
    state: Arc<Mutex<ReadState>>,
    resolving: Arc<Mutex<Weak<Resolution>>>,
}

// Only concurrent readers may share a resolution. The weak slot never
// extends the lifetime of resolved credentials or CA bytes.
struct Resolution {
    key: PoolPolicy,
    settings: TransportSettings,
    uid: (rustix::process::Uid, rustix::process::Uid),
    result: tokio::sync::OnceCell<(Transport, Arc<RegistryAuth>)>,
}

#[derive(Default)]
struct ReadState {
    entry: Option<(ReadPolicy, Transport)>,
    // Reuse the read buffer across Nix workers, never the result of a read.
    bundle: Vec<u8>,
}

#[derive(PartialEq, Eq)]
struct ReadPolicy {
    transport: PoolPolicy,
    helper: bool,
    netrc_file: String,
    ca_file: String,
    bundle: Vec<u8>,
    uid: rustix::process::Uid,
    euid: rustix::process::Uid,
}

impl ReadPool {
    pub(crate) async fn resolve(
        &self,
        plaintext: bool,
        settings: &TransportSettings,
        reference: &Reference,
    ) -> Result<(Transport, Arc<RegistryAuth>)> {
        let load = || {
            let pool = self.clone();
            let settings = settings.clone();
            let reference = reference.clone();
            crate::interrupt::blocking(move || pool.reader(plaintext, &settings, &reference))
        };
        if !plaintext && settings.ca_file.is_empty() {
            return load().await;
        }
        let scope = format!("{}/{}", reference.registry(), reference.repository());
        let Some(key) = PoolPolicy::with_separate_roots(&base_config(plaintext, settings), &scope)
        else {
            return load().await;
        };
        let uid = (rustix::process::getuid(), rustix::process::geteuid());
        let flight = {
            let mut slot = self
                .resolving
                .lock()
                .map_err(|_| anyhow::anyhow!("OCI resolution unavailable"))?;
            slot.upgrade()
                .filter(|f| {
                    !f.result.initialized()
                        && f.key == key
                        && f.uid == uid
                        && f.settings.netrc_file == settings.netrc_file
                        && f.settings.ca_file == settings.ca_file
                        && f.settings
                            .credential_helpers
                            .same_session(&settings.credential_helpers)
                })
                .unwrap_or_else(|| {
                    let flight = Arc::new(Resolution {
                        key,
                        settings: settings.clone(),
                        uid,
                        result: Default::default(),
                    });
                    *slot = Arc::downgrade(&flight);
                    flight
                })
        };
        // Every resolution is bound privately before publication.
        Ok(flight.result.get_or_try_init(load).await?.clone())
    }

    pub(crate) fn reader(
        &self,
        plaintext: bool,
        settings: &TransportSettings,
        reference: &Reference,
    ) -> Result<(Transport, Arc<RegistryAuth>)> {
        let resolved = settings.credential_helpers.resolve(reference, plaintext);
        let helper = matches!(resolved, Ok(Some(_)));
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("OCI read pool unavailable"))?;
        // Dropping the entry on resolution errors prevents a later call
        // from silently reviving the old policy. No request holds this lock.
        let previous = state.entry.take();
        crate::interrupt::check()?;
        let auth = match resolved? {
            Some(auth) => auth,
            None => Arc::new(crate::netrc::registry_auth(
                reference.registry(),
                &settings.netrc_file,
            )?),
        };
        // Bind while the client is private. Concurrent waiters on the same
        // resolution must never race to insert the first auth-store entry.
        let bound_reader = |config| -> Result<Transport> {
            let client = if helper {
                Transport::for_credential_origin(config, reference.registry())?
            } else {
                Transport::new(config)?
            };
            ensure!(
                client.try_bind_shared(reference, auth.clone()),
                "bind fresh OCI reader"
            );
            Ok(client)
        };
        let mut config = base_config(plaintext, settings);
        if !plaintext && settings.ca_file.is_empty() {
            state.bundle = Vec::new();
            return Ok((bound_reader(config)?, auth));
        }

        let mut bundle = std::mem::take(&mut state.bundle);
        bundle.clear();
        if !plaintext {
            std::fs::File::open(&settings.ca_file)
                .and_then(|mut file| file.read_to_end(&mut bundle))
                .context("read Nix ssl-cert-file")?;
        }
        // Compare the complete input to the PEM splitter. A match is valid
        // only against a previously parsed, successfully constructed client.
        let scope = format!("{}/{}", reference.registry(), reference.repository());
        let Some(transport) = PoolPolicy::with_separate_roots(&config, &scope) else {
            if !plaintext {
                config.tls_certs_only = bundle_certificates(&bundle)?;
            }
            return Ok((bound_reader(config)?, auth));
        };
        let key = ReadPolicy {
            transport,
            helper,
            netrc_file: settings.netrc_file.clone(),
            ca_file: settings.ca_file.clone(),
            bundle,
            uid: rustix::process::getuid(),
            euid: rustix::process::geteuid(),
        };
        if let Some((policy, client)) = previous
            && policy == key
            && let Some(reader) = client.try_clone_for_read(reference, &auth)
        {
            state.bundle = key.bundle;
            state.entry = Some((policy, client));
            return Ok((reader, auth));
        }
        if !plaintext {
            config.tls_certs_only = bundle_certificates(&key.bundle)?;
        }
        let reader = bound_reader(config)?;
        state.entry = Some((key, reader.clone()));
        Ok((reader, auth))
    }
}

fn bundle_certificates(bytes: &[u8]) -> Result<Vec<Certificate>> {
    ca_certificates(std::str::from_utf8(bytes).context("read Nix ssl-cert-file")?)
}

fn base_config(plaintext: bool, settings: &TransportSettings) -> ClientConfig {
    ClientConfig {
        protocol: if plaintext {
            ClientProtocol::Http
        } else {
            ClientProtocol::Https
        },
        platform_resolver: None,
        use_monolithic_push: true,
        connect_timeout: (settings.connect_timeout != 0)
            .then(|| std::time::Duration::from_secs(settings.connect_timeout)),
        read_timeout: (settings.stalled_download_timeout != 0)
            .then(|| std::time::Duration::from_secs(settings.stalled_download_timeout)),
        ..Default::default()
    }
}

fn client_config(plaintext: bool, settings: &TransportSettings) -> Result<ClientConfig> {
    let mut config = base_config(plaintext, settings);
    if !plaintext && !settings.ca_file.is_empty() {
        let pem = std::fs::read(&settings.ca_file).context("read Nix ssl-cert-file")?;
        config.tls_certs_only = bundle_certificates(&pem)?;
    }
    Ok(config)
}

// A Nix CA bundle may contain multiple PEM certificates. Pass each certificate
// separately so the OCI client's single-certificate parser does not drop roots.
fn ca_certificates(mut pem: &str) -> Result<Vec<Certificate>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certificates = Vec::new();
    while let Some(start) = pem.find(BEGIN) {
        pem = &pem[start..];
        let end = pem.find(END).context("incomplete Nix CA certificate")? + END.len();
        certificates.push(Certificate {
            encoding: CertificateEncoding::Pem,
            data: pem.as_bytes()[..end].to_vec(),
        });
        pem = &pem[end..];
    }
    ensure!(
        !certificates.is_empty(),
        "Nix CA bundle contains no certificates"
    );
    Ok(certificates)
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn ca_bundle_keeps_every_certificate_and_rejects_empty_input() {
        let first = "-----BEGIN CERTIFICATE-----\nfirst\n-----END CERTIFICATE-----";
        let second = "-----BEGIN CERTIFICATE-----\nsecond\n-----END CERTIFICATE-----";
        let certs = ca_certificates(&format!("# comment\n{first}\n{second}\n")).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[1].data, second.as_bytes());
        assert!(ca_certificates("").is_err());
        assert!(ca_certificates("-----BEGIN CERTIFICATE-----").is_err());
    }

    #[test]
    fn native_timeout_and_protocol_policy_mapping() {
        let settings = TransportSettings {
            connect_timeout: 7,
            stalled_download_timeout: 23,
            ..Default::default()
        };
        let config = client_config(false, &settings).unwrap();
        assert!(matches!(config.protocol, ClientProtocol::Https));
        assert_eq!(
            config.connect_timeout,
            Some(std::time::Duration::from_secs(7))
        );
        assert_eq!(
            config.read_timeout,
            Some(std::time::Duration::from_secs(23))
        );
        let unlimited = TransportSettings {
            connect_timeout: 0,
            stalled_download_timeout: 0,
            ..Default::default()
        };
        let config = client_config(true, &unlimited).unwrap();
        assert!(matches!(config.protocol, ClientProtocol::Http));
        assert_eq!(config.connect_timeout, None);
        assert_eq!(config.read_timeout, None);
    }

    #[test]
    fn native_nar_retry_policy_and_delay() {
        let mut settings = NarRecoverySettings {
            attempts: 5,
            delay_ms: 100,
            rate_limited_delay_ms: 5000,
            max_delay_ms: 60000,
            jitter: 0,
            determinate: 0,
        };
        let mut retry = BlobRetry {
            attempt: 1,
            status: None,
            retry_after: None,
        };
        let policy = settings.policy();
        assert_eq!(policy.max_attempts, 5);
        assert!(!policy.replay_without_ranges);
        assert!(!policy.retry_timeouts);
        assert_eq!(settings.delay(retry), Duration::from_millis(100));
        retry.attempt = 2;
        assert_eq!(settings.delay(retry), Duration::from_millis(200));
        retry.status = Some(503_u16.try_into().unwrap());
        assert_eq!(settings.delay(retry), Duration::from_millis(10000));
        retry.attempt = 50;
        assert_eq!(settings.delay(retry), Duration::from_secs(60));
        retry.retry_after = Some(Duration::from_secs(70));
        assert_eq!(settings.delay(retry), Duration::from_secs(70));

        settings.jitter = 1;
        settings.determinate = 1;
        let policy = settings.policy();
        assert!(policy.replay_without_ranges);
        assert!(policy.retry_timeouts);
        assert!(
            (Duration::from_secs(70)..=Duration::from_secs(130)).contains(&settings.delay(retry))
        );

        retry.retry_after = Some(Duration::from_secs(u32::MAX.into()));
        assert_eq!(
            settings.delay(retry),
            Duration::from_millis(u32::MAX.into())
        );
    }

    #[test]
    fn ambient_https_resolves_current_credentials_without_pooling() {
        let netrc = tempfile::NamedTempFile::new().unwrap();
        let settings = TransportSettings {
            netrc_file: netrc.path().to_str().unwrap().into(),
            ..Default::default()
        };
        let reference = "registry.example/cache:fixture".parse().unwrap();
        let pool = ReadPool::default();
        crate::runtime().unwrap().block_on(async {
            let mut previous = None;
            for password in ["first", "second"] {
                std::fs::write(
                    netrc.path(),
                    format!("machine registry.example login fixture password {password}"),
                )
                .unwrap();
                let (reader, auth) = pool.resolve(false, &settings, &reference).await.unwrap();
                assert_eq!(Arc::strong_count(&auth), 2);
                drop(reader);
                assert_eq!(Arc::strong_count(&auth), 1);
                assert_eq!(
                    *auth,
                    RegistryAuth::Basic("fixture".into(), password.into())
                );
                if let Some(previous) = previous.replace(auth.clone()) {
                    assert!(!Arc::ptr_eq(&previous, &auth));
                    assert_eq!(
                        *previous,
                        RegistryAuth::Basic("fixture".into(), "first".into())
                    );
                }
                assert!(pool.state.lock().unwrap().entry.is_none());
            }
        });
    }

    #[test]
    #[ignore = "requires STRATA_OCI_TEST_CA and a proxy-free test environment"]
    fn concurrent_resolution_observes_subsequent_netrc_and_trust_changes() {
        use std::{
            fs,
            pin::pin,
            task::{Context, Waker},
        };
        let root = tempfile::tempdir().unwrap();
        let ca = root.path().join("roots");
        let netrc = root.path().join("netrc");
        let fixture = fs::read(std::env::var("STRATA_OCI_TEST_CA").unwrap()).unwrap();
        fs::write(&ca, &fixture).unwrap();
        fs::write(
            &netrc,
            "machine registry.example login fixture password first",
        )
        .unwrap();
        let settings = TransportSettings {
            netrc_file: netrc.to_str().unwrap().into(),
            ca_file: ca.to_str().unwrap().into(),
            ..Default::default()
        };
        let reference = "registry.example/cache:fixture".parse().unwrap();
        let pool = ReadPool::default();
        let resolve = || pool.resolve(false, &settings, &reference);
        crate::runtime().unwrap().block_on(async {
            let mut first = pin!(resolve());
            let mut second = pin!(resolve());
            {
                // Hold the reader until both callers have joined the same lookup.
                let _guard = pool.state.lock().unwrap();
                let mut cx = Context::from_waker(Waker::noop());
                assert!(first.as_mut().poll(&mut cx).is_pending());
                let flight = pool.resolving.lock().unwrap().upgrade().unwrap();
                let readers = Arc::strong_count(&pool.state);
                assert!(second.as_mut().poll(&mut cx).is_pending());
                assert_eq!(Arc::strong_count(&pool.state), readers);
                assert!(Arc::ptr_eq(
                    &flight,
                    &pool.resolving.lock().unwrap().upgrade().unwrap()
                ));
            }
            let (a, b) = tokio::join!(first, second);
            let expected = RegistryAuth::Basic("fixture".into(), "first".into());
            let a = a.unwrap().1;
            let b = b.unwrap().1;
            assert!(Arc::ptr_eq(&a, &b));
            assert_eq!(*a, expected);
            fs::write(
                &netrc,
                "machine registry.example login fixture password second",
            )
            .unwrap();
            let rotated = RegistryAuth::Basic("fixture".into(), "second".into());
            let refreshed = resolve().await.unwrap().1;
            assert!(!Arc::ptr_eq(&a, &refreshed));
            assert_eq!(*refreshed, rotated);
            assert_eq!(*a, expected);
            fs::write(&ca, "empty trust bundle").unwrap();
            assert!(resolve().await.is_err());
            assert!(pool.state.lock().unwrap().entry.is_none());
            fs::write(&ca, &fixture).unwrap();
            assert_eq!(*resolve().await.unwrap().1, rotated);
        });
    }

    #[test]
    fn invalid_native_ca_configuration_fails_closed() {
        let settings = TransportSettings {
            ca_file: "/nonexistent/strata-ca.pem".into(),
            ..Default::default()
        };
        assert!(new(false, &settings).is_err());
        assert!(new(true, &settings).is_ok());
        let reference = "localhost:5000/cache:fixture".parse().unwrap();
        let pool = ReadPool::default();
        let (reader, _) = pool.reader(true, &settings, &reference).unwrap();
        let other = RegistryAuth::Basic("other".into(), "test".into());
        assert!(reader.try_clone_for_read(&reference, &other).is_none());
        assert!(pool.reader(false, &settings, &reference).is_err());
    }
}
