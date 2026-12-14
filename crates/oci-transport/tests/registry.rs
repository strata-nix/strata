use oci_transport::{
    ClientConfig, MANIFEST, OciImageManifest, ReadPool, Reference, RegistryAuth, RegistryOperation,
    Transport, config_descriptor, digest, spool, verify_manifest_digest,
};
use std::io::Read;

#[test]
#[ignore = "requires a disposable ordinary OCI registry"]
fn ordinary_manifest_blob_roundtrip() {
    registry_roundtrip(false);
}

#[test]
#[ignore = "requires a disposable ordinary HTTPS OCI registry with explicit CA"]
fn ordinary_pooled_manifest_blob_roundtrip() {
    assert!(std::env::var_os("STRATA_OCI_TEST_CA").is_some());
    registry_roundtrip(true);
}

fn registry_roundtrip(pooled: bool) {
    let registry = std::env::var("STRATA_OCI_TEST_REGISTRY").unwrap();
    let reference: Reference = format!("{registry}/ordinary/artifact:roundtrip")
        .parse()
        .unwrap();
    let client_config = || {
        let mut config = ClientConfig {
            protocol: oci_client::client::ClientProtocol::Http,
            platform_resolver: None,
            use_monolithic_push: true,
            ..Default::default()
        };
        if let Ok(ca_file) = std::env::var("STRATA_OCI_TEST_CA") {
            config.protocol = oci_client::client::ClientProtocol::Https;
            config.tls_certs_only = vec![oci_client::client::Certificate {
                encoding: oci_client::client::CertificateEncoding::Pem,
                data: std::fs::read(ca_file).unwrap(),
            }];
        }
        config
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let client = Transport::new(client_config()).unwrap();
        let auth = RegistryAuth::Anonymous;
        client
            .auth(&reference, &auth, RegistryOperation::Push)
            .await
            .unwrap();
        let payload = vec![42u8; 2 * 1024 * 1024];
        let layer = config_descriptor("application/vnd.oci.image.layer.v1.tar", &payload).unwrap();
        client
            .upload_blob(&reference, spool(&mut payload.as_slice()).unwrap(), &layer)
            .await
            .unwrap();
        let config_bytes = b"{}".to_vec();
        let config =
            config_descriptor("application/vnd.oci.image.config.v1+json", &config_bytes).unwrap();
        client
            .push_blob(&reference, config_bytes, &config.digest)
            .await
            .unwrap();
        let manifest = serde_json::to_vec(&OciImageManifest {
            schema_version: 2,
            media_type: Some(MANIFEST.into()),
            config,
            layers: vec![layer.clone()],
            ..Default::default()
        })
        .unwrap();
        let id = digest(&manifest);
        let published = client
            .push_manifest_raw(&reference, manifest.clone())
            .await
            .unwrap();
        assert_eq!(published, id);
        let pool = ReadPool::default();
        for _ in 0..if pooled { 2 } else { 1 } {
            let pooled_reader;
            let reader = if pooled {
                pooled_reader =
                    Transport::new_pooled(client_config(), &pool, "ordinary/artifact").unwrap();
                &pooled_reader
            } else {
                &client
            };
            let (received, claimed) = reader
                .pull_manifest_raw(&reference, &auth, &[MANIFEST])
                .await
                .unwrap();
            assert_eq!(received.as_ref(), manifest);
            assert_eq!(
                verify_manifest_digest(received.as_ref(), &claimed, Some(&id)).unwrap(),
                id
            );
            let mut file = reader.pull_blob(&reference, &layer).await.unwrap();
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, payload);
        }
    });
}
