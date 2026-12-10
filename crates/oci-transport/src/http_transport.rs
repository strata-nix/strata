//! Standard reqwest-backed HTTP service for the upstream OCI transport API.
use anyhow::{Result, ensure};
use oci_client::{
    Client,
    client::{ClientConfig, ClientProtocol},
    transport::{Body, BoxError, EffectiveUrl, Request},
};

pub(crate) fn new(config: ClientConfig) -> Result<Client> {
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
    let mut builder = reqwest::Client::builder()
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
    if let Some(timeout) = config.read_timeout {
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
    let http = builder.build()?;
    // Pass the fully prepared OCI requests through the standard HTTP stack.
    let service = tower::service_fn(move |request: Request| {
        let http = http.clone();
        async move {
            let response = http.execute(reqwest::Request::try_from(request)?).await?;
            let effective_url = response.url().clone();
            let mut response = http::Response::from(response).map(Body::wrap);
            if let Ok(uri) = http::Uri::try_from(effective_url.as_str()) {
                response.extensions_mut().insert(EffectiveUrl(uri));
            }
            Ok::<_, BoxError>(response)
        }
    });
    Ok(Client::new_with_transport(config, service))
}
