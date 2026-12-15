use crate::{OciDescriptor, Reference, Transport};
use anyhow::Result;
use oci_client::client::BlobRecovery;

impl Transport {
    // The caller has admitted the descriptor and owns whole-read retries.
    // Use the same header, size and EOF checks as a recovering stream.
    pub(super) async fn pull_once(
        &self,
        reference: &Reference,
        d: &OciDescriptor,
        writer: impl tokio::io::AsyncWrite,
    ) -> Result<()> {
        self.client
            .pull_blob_with_recovery(
                reference,
                &d.digest,
                u64::try_from(d.size).ok(),
                writer,
                BlobRecovery {
                    max_attempts: 1,
                    replay_without_ranges: false,
                    retry_timeouts: false,
                },
                |_| std::future::ready(()),
            )
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config_descriptor, digest, file_identity, spool};
    use oci_client::{Client, transport::Body};
    use std::convert::Infallible;
    use std::io::{Read, Seek};

    #[test]
    fn descriptor_size_bounds_writes_without_content_length() {
        let service = tower::service_fn(|_| {
            std::future::ready(Ok::<_, Infallible>(http::Response::new(Body::from("abc"))))
        });
        let transport = Transport {
            client: Client::new_with_transport(Default::default(), service),
        };
        let reference: Reference = "registry.example/cache:fixture".parse().unwrap();
        let mut descriptor = config_descriptor("text/plain", b"abc").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for (size, succeeds) in [(0, false), (2, false), (3, true), (4, false), (-1, true)] {
            descriptor.size = size;
            let mut output = Vec::new();
            let result =
                runtime.block_on(transport.pull_once(&reference, &descriptor, &mut output));
            assert_eq!(result.is_ok(), succeeds);
            if matches!(size, 0 | 2) {
                assert!(output.is_empty());
            } else {
                assert_eq!(output, b"abc");
            }
        }
    }

    #[test]
    fn descriptor_reads_check_headers_before_streaming_and_digests_at_eof() {
        use sha2::{Digest, Sha512};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let reference: Reference = "registry.example/cache:fixture".parse().unwrap();
        let descriptor = config_descriptor("text/plain", b"abc").unwrap();
        let sha512 = |data: &[u8]| format!("sha512:{:x}", Sha512::digest(data));
        for (length, claim, bodies, succeeds) in [
            (4, descriptor.digest.clone(), 0, false),
            (3, digest(b"xyz"), 0, false),
            (3, sha512(b"abc"), 3, true),
            (3, sha512(b"xyz"), 3, false),
        ] {
            let reads = Arc::new(AtomicUsize::new(0));
            let counter = reads.clone();
            let service = tower::service_fn(move |_| {
                let counter = counter.clone();
                let stream = futures_util::stream::once(async move {
                    counter.fetch_add(1, Ordering::Relaxed);
                    Ok::<_, Infallible>("abc")
                });
                let response = http::Response::builder()
                    .header("Content-Length", length)
                    .header("Docker-Content-Digest", &claim)
                    .body(Body::wrap(reqwest::Body::wrap_stream(stream)))
                    .unwrap();
                std::future::ready(Ok::<_, Infallible>(response))
            });
            let transport = Transport {
                client: Client::new_with_transport(Default::default(), service),
            };
            runtime.block_on(async {
                let bytes = transport.pull_blob_bytes(&reference, &descriptor, 3).await;
                assert_eq!(bytes.is_ok(), succeeds);
                if let Ok(bytes) = bytes {
                    assert_eq!(bytes, b"abc");
                }
                assert_eq!(
                    transport
                        .pull_blob_discard(&reference, &descriptor)
                        .await
                        .is_ok(),
                    succeeds
                );
                let file = transport.pull_blob(&reference, &descriptor).await;
                assert_eq!(file.is_ok(), succeeds);
                if let Ok(mut file) = file {
                    let mut received = Vec::new();
                    file.read_to_end(&mut received).unwrap();
                    assert_eq!(received, b"abc");
                }
            });
            assert_eq!(reads.load(Ordering::Relaxed), bodies);
        }
    }

    #[test]
    fn file_spools_are_rewound_for_streaming() {
        let bytes = vec![13u8; 131_073];
        let mut file = spool(&mut bytes.as_slice()).unwrap();
        assert_eq!(file.stream_position().unwrap(), 0);
        let identity = file_identity(&mut file).unwrap();
        assert_eq!(identity.size, bytes.len() as u64);
        assert_eq!(file.stream_position().unwrap(), 0);
        let mut received = Vec::new();
        file.read_to_end(&mut received).unwrap();
        assert_eq!(received, bytes);
    }
}
