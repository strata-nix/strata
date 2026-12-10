//! Map native Nix transport settings to the existing OCI client configuration.
use crate::TransportSettings;
use anyhow::{Context, Result, ensure};
use oci_client::client::{Certificate, CertificateEncoding, ClientConfig, ClientProtocol};
use oci_transport::{ReadPool, Transport};

pub(crate) fn new(plaintext: bool, settings: &TransportSettings) -> Result<Transport> {
    Transport::new(client_config(plaintext, settings)?)
}

pub(crate) fn new_pooled(
    plaintext: bool,
    settings: &TransportSettings,
    pool: &ReadPool,
    scope: &str,
) -> Result<Transport> {
    Transport::new_pooled(client_config(plaintext, settings)?, pool, scope)
}

fn client_config(plaintext: bool, settings: &TransportSettings) -> Result<ClientConfig> {
    let mut config = ClientConfig {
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
    };
    if !settings.ca_file.is_empty() {
        let pem = std::fs::read_to_string(&settings.ca_file).context("read Nix ssl-cert-file")?;
        config.tls_certs_only = ca_certificates(&pem)?;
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
    fn invalid_native_ca_configuration_fails_closed() {
        let settings = TransportSettings {
            ca_file: "/nonexistent/strata-ca.pem".into(),
            ..Default::default()
        };
        assert!(new(false, &settings).is_err());
    }
}
