//! Standard reqwest-backed HTTP service for the upstream OCI transport API.
use anyhow::{Result, ensure};
use oci_client::{
    Client,
    client::{Certificate, CertificateEncoding, ClientConfig, ClientProtocol},
    transport::{Body, BoxError, EffectiveUrl, Request},
};
use std::sync::Arc;

// Keep Retry-After with the read future even on a shared HTTP client.
// The pinned OCI error type does not expose response headers.
tokio::task_local! {
    static RETRY_AFTER: std::cell::RefCell<Option<String>>;
}

pub async fn read_attempt<T>(read: impl Future<Output = T>) -> (T, Option<String>) {
    RETRY_AFTER
        .scope(Default::default(), async {
            let result = read.await;
            (result, RETRY_AFTER.with(|hint| hint.take()))
        })
        .await
}

/// Per-operation settings, applied after client selection. They do not change
/// TLS, redirects, authentication, or the pool's identity.
#[derive(Clone, Default)]
pub struct RequestOptions {
    pub download_kib: u32,
    pub agent_suffix: Option<Arc<[u8]>>,
}

tokio::task_local! {
    static OPTIONS: RequestOptions;
}

impl RequestOptions {
    /// Client construction needs pacing only. The HTTP service borrows the
    /// suffix from the operation that actually sends each request.
    pub fn for_client() -> Self {
        Self {
            download_kib: OPTIONS
                .try_with(|options| options.download_kib)
                .unwrap_or(0),
            ..Self::default()
        }
    }

    pub fn sync_scope<T>(self, create: impl FnOnce() -> T) -> T {
        OPTIONS.sync_scope(self, create)
    }

    pub async fn scope<T>(&self, work: impl Future<Output = T>) -> T {
        OPTIONS.scope(self.clone(), work).await
    }
}

fn paced() -> bool {
    OPTIONS
        .try_with(|options| options.download_kib != 0)
        .unwrap_or(false)
}

async fn network_wait<T>(
    timeout: Option<std::time::Duration>,
    work: impl Future<Output = reqwest::Result<T>>,
) -> Result<T, BoxError> {
    if let Some(timeout) = timeout {
        return Ok(tokio::time::timeout(timeout, work)
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??);
    }
    Ok(work.await?)
}

// Limit delivery per response, in KiB/s as in Nix. Reqwest resets its body
// timer before handing off a chunk. For paced responses time only network
// waits so neither our own sleep nor a slow downstream sink counts as a stall.
fn paced_response(
    mut response: reqwest::Response,
    kib: u32,
    timeout: Option<std::time::Duration>,
) -> http::Response<Body> {
    use tokio::time::{Duration, Instant, sleep_until};

    if let Ok(uri) = http::Uri::try_from(response.url().as_str()) {
        response.extensions_mut().insert(EffectiveUrl(uri));
    }
    if kib == 0 {
        return http::Response::from(response).map(Body::wrap);
    }
    let mut head = http::Response::new(());
    *head.status_mut() = response.status();
    *head.version_mut() = response.version();
    std::mem::swap(head.headers_mut(), response.headers_mut());
    std::mem::swap(head.extensions_mut(), response.extensions_mut());
    let stream = futures_util::stream::try_unfold(response, move |mut response| async move {
        let start = Instant::now();
        let chunk = network_wait(timeout, response.chunk()).await?;
        if let Some(bytes) = &chunk {
            let budget = Duration::from_secs_f64(bytes.len() as f64 / (f64::from(kib) * 1024.0));
            if start.elapsed() < budget {
                sleep_until(start + budget).await;
            }
        }
        Ok::<_, BoxError>(chunk.map(|bytes| (bytes, response)))
    });
    head.map(|_| Body::wrap(reqwest::Body::wrap_stream(stream)))
}

fn validate_policy(config: &ClientConfig) -> Result<()> {
    ensure!(
        !config.accept_invalid_certificates,
        "transport requires certificate and hostname verification"
    );
    ensure!(
        matches!(
            config.protocol,
            ClientProtocol::Https | ClientProtocol::Http
        ),
        "transport requires an explicit HTTP or HTTPS protocol"
    );
    Ok(())
}

fn build_http(config: &ClientConfig) -> Result<reqwest::Client> {
    validate_policy(config)?;
    let mut builder = reqwest::Client::builder()
        .redirect(oci_client::transport::registry_redirect_policy())
        .user_agent(config.user_agent)
        .https_only(matches!(config.protocol, ClientProtocol::Https));
    if !config.tls_certs_only.is_empty() {
        let certs = config
            .tls_certs_only
            .iter()
            .map(reqwest::Certificate::try_from)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        builder = builder.tls_certs_only(certs);
    }
    let extra_certs = config
        .extra_root_certificates
        .iter()
        .map(reqwest::Certificate::try_from)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    builder = builder.tls_certs_merge(extra_certs);
    if let Some(timeout) = config.read_timeout
        && !paced()
    {
        builder = builder.read_timeout(timeout);
    }
    if let Some(timeout) = config.connect_timeout {
        builder = builder.connect_timeout(timeout);
    }
    let no_proxy = config
        .no_proxy
        .as_deref()
        .and_then(reqwest::NoProxy::from_string);
    if let Some(proxy) = &config.https_proxy {
        builder = builder.proxy(reqwest::Proxy::https(proxy)?.no_proxy(no_proxy.clone()));
    }
    if let Some(proxy) = &config.http_proxy {
        builder = builder.proxy(reqwest::Proxy::http(proxy)?.no_proxy(no_proxy));
    }
    Ok(builder.build()?)
}

fn with_http(
    config: ClientConfig,
    http: reqwest::Client,
    credential_origin: Option<reqwest::Url>,
) -> Client {
    // Pass the fully prepared OCI requests through the standard HTTP stack.
    let agent = config.user_agent;
    let timeout = config.read_timeout.filter(|_| paced());
    let service = tower::service_fn(move |mut request: Request| {
        let http = http.clone();
        let permitted = credential_origin.as_ref().is_none_or(|origin| {
            !request.headers().contains_key(http::header::AUTHORIZATION)
                || same_origin(origin, request.uri())
        });
        async move {
            if !permitted {
                return Err(
                    "credential helper requires a same-origin registry token service".into(),
                );
            }
            let download_kib = OPTIONS
                .try_with(|options| {
                    let suffix = options.agent_suffix.as_deref().unwrap_or_default();
                    if !suffix.is_empty() {
                        let mut value = Vec::with_capacity(agent.len() + 1 + suffix.len());
                        value.extend_from_slice(agent.as_bytes());
                        value.push(b' ');
                        value.extend_from_slice(suffix);
                        request.headers_mut().insert(
                            http::header::USER_AGENT,
                            http::HeaderValue::try_from(value)?,
                        );
                    }
                    Ok::<_, BoxError>(options.download_kib)
                })
                .unwrap_or(Ok(0))?;
            let response =
                network_wait(timeout, http.execute(reqwest::Request::try_from(request)?)).await?;
            let _ = RETRY_AFTER.try_with(|hint| {
                *hint.borrow_mut() = response
                    .headers()
                    .get(http::header::RETRY_AFTER)
                    .map(|v| v.to_str().unwrap_or_default().to_owned());
            });
            Ok::<_, BoxError>(paced_response(response, download_kib, timeout))
        }
    });
    Client::new_with_transport(config, service)
}

fn same_origin(origin: &reqwest::Url, uri: &http::Uri) -> bool {
    reqwest::Url::parse(&uri.to_string()).is_ok_and(|url| url.origin() == origin.origin())
}

pub(crate) fn for_credential_origin(config: ClientConfig, authority: &str) -> Result<Client> {
    ensure!(
        matches!(config.protocol, ClientProtocol::Https),
        "registry credentials require HTTPS"
    );
    let origin = reqwest::Url::parse(&format!("https://{authority}"))?;
    let http = build_http(&config)?;
    Ok(with_http(config, http, Some(origin)))
}

pub(crate) fn new(config: ClientConfig) -> Result<Client> {
    let http = build_http(&config)?;
    Ok(with_http(config, http, None))
}

// A read session shares only the standard HTTP client. The upstream OCI
// client is constructed anew for each operation, just as in new().
#[derive(Default)]
pub struct ReadPool {
    entry: std::sync::Mutex<Option<(PoolPolicy, reqwest::Client)>>,
}

/// Comparable identity of an explicitly resolved HTTP transport and caller scope.
#[derive(PartialEq, Eq)]
pub struct PoolPolicy {
    scope: String,
    https: bool,
    user_agent: &'static str,
    connect_timeout: Option<std::time::Duration>,
    read_timeout: Option<std::time::Duration>,
    paced: bool,
    roots: Vec<(bool, Vec<u8>)>,
    extra_roots: Vec<(bool, Vec<u8>)>,
}

fn certificate_key(certificates: &[Certificate]) -> Vec<(bool, Vec<u8>)> {
    certificates
        .iter()
        .map(|cert| {
            (
                matches!(cert.encoding, CertificateEncoding::Pem),
                cert.data.clone(),
            )
        })
        .collect()
}

impl PoolPolicy {
    /// Returns no reusable identity for ambient trust or proxy settings.
    pub fn resolved(config: &ClientConfig, scope: &str) -> Option<Self> {
        if config.tls_certs_only.is_empty() {
            return None;
        }
        Self::with_separate_roots(config, || scope.to_owned())
    }

    /// Only for callers that also key on the complete explicit CA bundle.
    /// The caller must freshly resolve and compare those bytes on every read.
    pub fn with_separate_roots(
        config: &ClientConfig,
        scope: impl FnOnce() -> String,
    ) -> Option<Self> {
        Self::allows_separate_roots(config).then(|| Self::from_config(config, scope()))
    }

    /// Recheck eligibility before retaining a previously keyed configuration.
    /// Callers must independently compare the explicit roots.
    pub fn allows_separate_roots(config: &ClientConfig) -> bool {
        // Do not retain an implicitly loaded system trust snapshot or an
        // ambient proxy policy across operations. Fresh standard construction
        // remains the fallback for these policies and on other platforms.
        // The locked workspace leaves reqwest's system-proxy feature off,
        // so automatic proxy discovery on macOS only reads the variables below.
        validate_policy(config).is_ok()
            && cfg!(any(target_os = "linux", target_os = "macos"))
            && config.https_proxy.is_none()
            && config.http_proxy.is_none()
            && config.no_proxy.is_none()
            && [
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
                "REQUEST_METHOD",
            ]
            .iter()
            .all(|name| std::env::var_os(name).is_none())
    }

    fn from_config(config: &ClientConfig, scope: impl Into<String>) -> Self {
        Self {
            scope: scope.into(),
            https: matches!(config.protocol, ClientProtocol::Https),
            user_agent: config.user_agent,
            connect_timeout: config.connect_timeout,
            read_timeout: config.read_timeout,
            paced: paced(),
            roots: certificate_key(&config.tls_certs_only),
            extra_roots: certificate_key(&config.extra_root_certificates),
        }
    }
}

pub(crate) fn new_pooled(config: ClientConfig, pool: &ReadPool, scope: &str) -> Result<Client> {
    validate_policy(&config)?;
    let key = PoolPolicy::resolved(&config, scope);
    let http = {
        let mut entry = pool
            .entry
            .lock()
            .map_err(|_| anyhow::anyhow!("HTTP read pool unavailable"))?;
        match key {
            Some(key) => {
                if entry.as_ref().is_none_or(|(previous, _)| *previous != key) {
                    *entry = None;
                    *entry = Some((key, build_http(&config)?));
                }
                entry.as_ref().unwrap().1.clone()
            }
            None => {
                *entry = None;
                build_http(&config)?
            }
        }
    };
    Ok(with_http(config, http, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn blocking_scope_reuses_the_captured_suffix() {
        let options = RequestOptions {
            download_kib: 128,
            agent_suffix: Some(b"strata-test".as_slice().into()),
        };
        let suffix = options.agent_suffix.as_ref().unwrap().as_ptr();
        options.sync_scope(|| {
            let client_options = RequestOptions::for_client();
            assert_eq!(client_options.download_kib, 128);
            assert!(client_options.agent_suffix.is_none());
            client_options.sync_scope(|| assert!(paced()));
            OPTIONS.with(|active| {
                assert_eq!(active.agent_suffix.as_ref().unwrap().as_ptr(), suffix);
                assert_eq!(active.download_kib, 128);
            });
        });
        assert!(!paced());
    }

    #[test]
    fn async_scopes_share_suffix_bytes_and_restore_the_outer_request() {
        let suffix: Arc<[u8]> = b"strata-test".as_slice().into();
        let options = RequestOptions {
            download_kib: 128,
            agent_suffix: Some(suffix.clone()),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for _ in 0..2 {
            runtime.block_on(options.scope(async {
                RequestOptions::default()
                    .scope(async {
                        OPTIONS.with(|active| assert!(active.agent_suffix.is_none()));
                    })
                    .await;
                OPTIONS.with(|active| {
                    assert!(Arc::ptr_eq(active.agent_suffix.as_ref().unwrap(), &suffix));
                    assert_eq!(active.download_kib, 128);
                });
            }));
            assert!(!paced());
        }
    }

    #[test]
    fn effective_url_survives_both_response_modes() {
        use reqwest::ResponseBuilderExt;

        let url = "https://cdn.example:8443/blob%2Fpart?version=2";
        for kib in [0, 128] {
            let response = http::Response::builder()
                .url(url.parse().unwrap())
                .status(206)
                .body("part")
                .unwrap();
            let response = paced_response(response.into(), kib, None);
            assert_eq!(response.status(), 206);
            assert_eq!(response.extensions().get::<EffectiveUrl>().unwrap().0, url);
        }
    }

    #[test]
    fn credential_origin_includes_scheme_and_port() {
        let origin = reqwest::Url::parse("https://registry.example:5443").unwrap();
        for (url, expected) in [
            ("https://registry.example:5443/token", true),
            ("https://registry.example/token", false),
            ("https://auth.example:5443/token", false),
            ("http://registry.example:5443/token", false),
        ] {
            assert_eq!(same_origin(&origin, &url.parse().unwrap()), expected);
        }
    }

    #[test]
    fn pool_policy_matches_exact_resolved_transport_settings() {
        let mut config = ClientConfig {
            tls_certs_only: vec![Certificate {
                encoding: CertificateEncoding::Pem,
                data: b"first fixture certificate".to_vec(),
            }],
            ..Default::default()
        };
        let scope = String::from("registry.example/cache");
        let buffer = scope.as_ptr();
        let original = PoolPolicy::from_config(&config, scope);
        assert_eq!(original.scope.as_ptr(), buffer);
        assert!(original == PoolPolicy::from_config(&config, "registry.example/cache"));
        assert!(original != PoolPolicy::from_config(&config, "registry.example/other"));
        let original_timeout = config.connect_timeout;
        config.connect_timeout = Some(Duration::from_secs(1));
        assert!(original != PoolPolicy::from_config(&config, "registry.example/cache"));
        config.connect_timeout = original_timeout;
        config.tls_certs_only[0].data = b"second fixture certificate".to_vec();
        assert!(original != PoolPolicy::from_config(&config, "registry.example/cache"));
        config.tls_certs_only[0].data = b"first fixture certificate".to_vec();
        config.protocol = ClientProtocol::Http;
        assert!(original != PoolPolicy::from_config(&config, "registry.example/cache"));
    }

    #[test]
    fn implicit_trust_and_explicit_proxy_keep_fresh_transport() {
        let mut config = ClientConfig::default();
        assert!(PoolPolicy::resolved(&config, "registry.example/cache").is_none());
        config.tls_certs_only = vec![Certificate {
            encoding: CertificateEncoding::Pem,
            data: b"fixture certificate".to_vec(),
        }];
        config.https_proxy = Some("https://proxy.example".into());
        assert!(
            PoolPolicy::with_separate_roots(&config, || panic!("unused proxy scope")).is_none()
        );
        assert!(PoolPolicy::resolved(&config, "registry.example/cache").is_none());
    }
}
