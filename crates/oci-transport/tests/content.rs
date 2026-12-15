use oci_transport::{config_descriptor, digest, file_identity, spool, verify_manifest_digest};
use std::io::{Read, Seek};

#[test]
fn ordinary_artifact_content_identity() {
    let bytes = b"ordinary OCI artifact payload";
    let descriptor = config_descriptor("application/octet-stream", bytes).unwrap();
    let mut file = spool(&mut bytes.as_slice()).unwrap();
    let identity = file_identity(&mut file).unwrap();
    let streamed = identity.descriptor("application/octet-stream").unwrap();
    assert_eq!(streamed.media_type, descriptor.media_type);
    assert_eq!(streamed.digest, descriptor.digest);
    assert_eq!(streamed.size, descriptor.size);
    assert_eq!(file.stream_position().unwrap(), 0);
    let mut received = Vec::new();
    file.read_to_end(&mut received).unwrap();
    assert_eq!(received, bytes);
    let id = digest(bytes);
    assert_eq!(verify_manifest_digest(bytes, &id, Some(&id)).unwrap(), id);
}
