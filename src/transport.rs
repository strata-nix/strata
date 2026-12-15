//! Map native Nix transport settings to the existing OCI client configuration.
use crate::{CredentialHelpers, TransportSettings};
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
    key: Arc<PoolPolicy>,
    paths: ReadPaths,
    helpers: CredentialHelpers,
    uid: (rustix::process::Uid, rustix::process::Uid),
    result: tokio::sync::OnceCell<(Transport, Arc<RegistryAuth>)>,
}

// Share the path bytes between concurrent lookup, blocking I/O and the
// retained policy without keeping the helper session in the pool entry.
#[derive(Clone, PartialEq, Eq)]
struct ReadPaths {
    netrc_file: Option<Arc<str>>,
    ca_file: Option<Arc<str>>,
}

#[derive(Default)]
struct ReadState {
    entry: Option<(ReadPolicy, Transport)>,
    // Reuse the read buffer across Nix workers, never the result of a read.
    bundle: Vec<u8>,
}

#[derive(PartialEq, Eq)]
struct ReadPolicy {
    transport: Arc<PoolPolicy>,
    helper: bool,
    paths: ReadPaths,
    bundle: Vec<u8>,
    uid: rustix::process::Uid,
    euid: rustix::process::Uid,
}

fn repository_policy(config: &ClientConfig, reference: &Reference) -> Option<PoolPolicy> {
    PoolPolicy::with_separate_roots(config, || {
        format!("{}/{}", reference.registry(), reference.repository())
    })
}

impl ReadPool {
    pub(crate) async fn resolve(
        &self,
        plaintext: bool,
        settings: &TransportSettings,
        reference: &Reference,
    ) -> Result<(Transport, Arc<RegistryAuth>)> {
        let netrc_file = (!settings.netrc_file.is_empty()).then_some(&settings.netrc_file);
        let ca_file = (!settings.ca_file.is_empty()).then_some(&settings.ca_file);
        let config = base_config(plaintext, settings);
        let key = if plaintext || ca_file.is_some() {
            repository_policy(&config, reference)
        } else {
            None
        };
        let paths = || ReadPaths {
            netrc_file: netrc_file.cloned(),
            ca_file: ca_file.cloned(),
        };
        let load = |paths, key| {
            let pool = self.clone();
            let helpers = settings.credential_helpers.clone();
            let reference = reference.clone();
            crate::interrupt::blocking(move || {
                pool.reader(config, paths, key, &helpers, &reference)
            })
        };
        let Some(key) = key else {
            return load(paths(), None).await;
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
                        && *f.key == key
                        && f.uid == uid
                        && f.paths.netrc_file.as_ref() == netrc_file
                        && f.paths.ca_file.as_ref() == ca_file
                        && f.helpers.same_session(&settings.credential_helpers)
                })
                .unwrap_or_else(|| {
                    let flight = Arc::new(Resolution {
                        key: Arc::new(key),
                        paths: paths(),
                        helpers: settings.credential_helpers.clone(),
                        uid,
                        result: Default::default(),
                    });
                    *slot = Arc::downgrade(&flight);
                    flight
                })
        };
        // Every resolution is bound privately before publication.
        Ok(flight
            .result
            .get_or_try_init(|| load(flight.paths.clone(), Some(flight.key.clone())))
            .await?
            .clone())
    }

    fn reader(
        &self,
        mut config: ClientConfig,
        paths: ReadPaths,
        key: Option<Arc<PoolPolicy>>,
        helpers: &CredentialHelpers,
        reference: &Reference,
    ) -> Result<(Transport, Arc<RegistryAuth>)> {
        let plaintext = matches!(config.protocol, ClientProtocol::Http);
        let resolved = helpers.resolve(reference, plaintext);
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
                paths.netrc_file.as_deref().unwrap_or_default(),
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
        let mut bundle = std::mem::take(&mut state.bundle);
        bundle.clear();
        if !plaintext {
            let Some(ca_file) = paths.ca_file.as_deref() else {
                return Ok((bound_reader(config)?, auth));
            };
            std::fs::File::open(ca_file)
                .and_then(|mut file| file.read_to_end(&mut bundle))
                .context("read Nix ssl-cert-file")?;
        }
        // Proxy eligibility can change during resolution. The configuration
        // and pacing are unchanged, so reuse the flight's repository key.
        let transport = match key {
            Some(key) => PoolPolicy::allows_separate_roots(&config).then_some(key),
            None => repository_policy(&config, reference).map(Arc::new),
        };
        let Some(transport) = transport else {
            if !plaintext {
                config.tls_certs_only = bundle_certificates(&bundle)?;
            }
            return Ok((bound_reader(config)?, auth));
        };
        // Compare the complete input to the PEM splitter. A match is valid
        // only against a previously parsed, successfully constructed client.
        let key = ReadPolicy {
            transport,
            helper,
            paths,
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
        let pem = std::fs::read(settings.ca_file.as_ref()).context("read Nix ssl-cert-file")?;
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
    fn plaintext_reuse_tracks_repository_and_pacing() {
        let pool = ReadPool::default();
        let settings = TransportSettings::default();
        let eligible =
            PoolPolicy::with_separate_roots(&base_config(true, &settings), String::new).is_some();
        crate::runtime().unwrap().block_on(async {
            // Only the pooled client keeps its original binding alive after
            // the caller drops the reader and its credential snapshot.
            let mut previous = Weak::new();
            for (target, kib, reuse) in [
                ("registry.example/cache:first", 0, false),
                ("registry.example/cache:next", 0, true),
                ("registry.example/other:next", 0, false),
                ("registry.example/other:next", 1, false),
                ("registry.example/other:last", 2, true),
            ] {
                let reference = target.parse().unwrap();
                let options = oci_transport::RequestOptions {
                    download_kib: kib,
                    agent_suffix: Some(target.as_bytes().into()),
                };
                let (reader, auth) = options
                    .scope(pool.resolve(true, &settings, &reference))
                    .await
                    .unwrap();
                drop(reader);
                assert_eq!(previous.upgrade().is_some(), eligible && reuse);
                if !reuse {
                    previous = Arc::downgrade(&auth);
                }
                assert_eq!(pool.state.lock().unwrap().entry.is_some(), eligible);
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
        let native = crate::bridge::ffi::Settings {
            netrc_file: netrc.as_os_str().as_encoded_bytes(),
            ca_file: ca.as_os_str().as_encoded_bytes(),
            ..Default::default()
        };
        let session = crate::CacheReadSession::default();
        let settings = native.owned(&session).unwrap();
        // A separate callback has equal paths in distinct allocations.
        let waiter = native.owned(&session).unwrap();
        let reference = "registry.example/cache:fixture".parse().unwrap();
        let pool = ReadPool::default();
        let resolve = || pool.resolve(false, &settings, &reference);
        crate::runtime().unwrap().block_on(async {
            let mut first = pin!(resolve());
            let mut second = pin!(pool.resolve(false, &waiter, &reference));
            let (paths, key) = {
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
                assert!(Arc::ptr_eq(
                    flight.paths.netrc_file.as_ref().unwrap(),
                    &settings.netrc_file
                ));
                assert!(Arc::ptr_eq(
                    flight.paths.ca_file.as_ref().unwrap(),
                    &settings.ca_file
                ));
                (flight.paths.clone(), flight.key.clone())
            };
            let (a, b) = tokio::join!(first, second);
            let expected = RegistryAuth::Basic("fixture".into(), "first".into());
            let a = a.unwrap().1;
            let b = b.unwrap().1;
            assert!(Arc::ptr_eq(&a, &b));
            assert_eq!(*a, expected);
            {
                let state = pool.state.lock().unwrap();
                let (policy, _) = state.entry.as_ref().unwrap();
                assert!(Arc::ptr_eq(&key, &policy.transport));
                assert!(Arc::ptr_eq(
                    paths.netrc_file.as_ref().unwrap(),
                    policy.paths.netrc_file.as_ref().unwrap()
                ));
                assert!(Arc::ptr_eq(
                    paths.ca_file.as_ref().unwrap(),
                    policy.paths.ca_file.as_ref().unwrap()
                ));
            }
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
        let rt = crate::runtime().unwrap();
        let (reader, _) = rt
            .block_on(pool.resolve(true, &settings, &reference))
            .unwrap();
        let other = RegistryAuth::Basic("other".into(), "test".into());
        assert!(reader.try_clone_for_read(&reference, &other).is_none());
        assert!(
            rt.block_on(pool.resolve(false, &settings, &reference))
                .is_err()
        );
    }
}
