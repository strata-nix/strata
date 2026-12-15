use super::*;
use oci_transport::{reader_identity, spool};
use sha2::{Digest, Sha256};
#[test]
fn explicit_registry_references_preserve_authority() {
    let digest = format!("sha256:{}", "a".repeat(64));
    for authority in [
        "registry",
        "Registry",
        "registry-1",
        "registry:5000",
        "registry:443",
        "registry.example",
        "localhost",
    ] {
        for (suffix, tag, hash) in [
            ("".to_owned(), Some("latest"), None),
            (":release".to_owned(), Some("release"), None),
            (format!("@{digest}"), None, Some(digest.as_str())),
            (
                format!(":release@{digest}"),
                Some("release"),
                Some(digest.as_str()),
            ),
        ] {
            let value = format!("{authority}/team/cache{suffix}");
            let (selected, reference) = parse_explicit_reference(&value, false).unwrap();
            assert_eq!(selected, authority);
            assert_eq!(reference.registry(), authority);
            assert_eq!(reference.repository(), "team/cache");
            assert_eq!(reference.tag(), tag);
            assert_eq!(reference.digest(), hash);
        }
    }
    for authority in [
        "",
        "registry name",
        "-registry",
        "registry-",
        "registry:port",
    ] {
        assert!(
            parse_explicit_reference(&format!("{authority}/team/cache"), false).is_err(),
            "{authority}"
        );
    }
    assert!(parse_explicit_reference("registry/Team/cache", false).is_err());
}

#[test]
fn registry_reference_admission_matches_transport_hosts() {
    for authority in [
        "127.0.0.1:5000",
        "127.1",
        "0x7f.01:00443",
        "registry.1st",
        "registry.256",
        "127.0.0.256:5000",
        "127.08",
        "registry.0Xff",
        "4294967296:443",
    ] {
        let valid = url::Url::parse(&format!("https://{authority}/v2/")).is_ok();
        let source = format!("oci://{authority}/team/source:release");
        let cache = format!("oci+http://{authority}/team/cache");
        for target in [
            RegistryTarget::source_destination(&source),
            RegistryTarget::parse(&cache, true),
        ] {
            assert_eq!(target.is_ok(), valid, "{authority}");
            if let Ok(target) = target {
                assert_eq!(target.reference.registry(), authority);
            }
        }
        assert_eq!(validate_cache_destination(&cache).is_ok(), valid, "{cache}");
    }
}

#[test]
fn simple_cache_references_preserve_identity() {
    let hash = "yny85c6c9zy1kgyqgzyz1s08dxd9xv7i";
    for authority in ["127.0.0.1:15001", "localhost", "reg:443", "cache-1.example"] {
        let host = authority.split(':').next().unwrap();
        for repo in ["cache", "team/a.b_c-d", "other/a.b_c-d", &"a".repeat(255)] {
            for path in [repo.to_owned(), format!("{repo}:{hash}")] {
                let direct = simple_cache_reference(authority, host, &path).unwrap();
                let value = format!("{authority}/{path}");
                let expected = parse_explicit_reference(&value, false).unwrap();
                assert_eq!((authority, direct), expected);
                assert_eq!(parse_explicit_reference(&value, true).unwrap(), expected);
            }
        }
    }
}

#[test]
fn native_read_reference_matches_original_parser() {
    fn check(value: &str) {
        match (
            parse_explicit_reference(value, false),
            parse_explicit_reference(value, true),
        ) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{value:?}"),
            (Err(a), Err(b)) => {
                use oci_spec::distribution::ParseError;
                assert_eq!(
                    a.downcast_ref::<ParseError>(),
                    b.downcast_ref::<ParseError>()
                );
                assert_eq!(format!("{a:#}"), format!("{b:#}"), "{value:?}");
            }
            results => panic!("{value:?}: {results:?}"),
        }
    }
    for host in [
        "registry",
        "Registry",
        "localhost",
        "docker.io",
        "index.docker.io",
        "example.org",
        "reg:5000",
        "bad:port",
        "bad..host",
        "user@reg",
        "[::1]:443",
    ] {
        for path in [
            "cache",
            "a/b",
            "a__b",
            "a--b",
            "a//b",
            "a/../b",
            "a/B",
            "a%2fb",
            "a:tag",
            "a:héllo",
            "a@sha256:abc",
            &"a".repeat(256),
            &format!("a:tag@sha256:{}", "f".repeat(64)),
        ] {
            check(&format!("{host}/{path}"));
        }
    }
    // Change one byte at every position, including every delimiter and the hash.
    let seed = b"cache-1.example:5000/team/a_b.c-d:yny85c6c9zy1kgyqgzyz1s08dxd9xv7i";
    for i in 0..seed.len() {
        for b in 0..=127 {
            let mut bytes = *seed;
            bytes[i] = b;
            check(std::str::from_utf8(&bytes).unwrap());
        }
    }
}

#[test]
fn source_fd_reports_failure_without_transferring_a_file() {
    let settings = StrataTransportSettings {
        netrc_file: c"/dev/null".as_ptr(),
        ca_file: c"".as_ptr(),
        connect_timeout: 2,
        stalled_download_timeout: 2,
    };
    let mut fd = -2;
    let mut resolved = std::ptr::null_mut();
    let mut error = std::ptr::null_mut();
    let result = unsafe {
        strata_source_get_fd(
            c"not-an-oci-reference".as_ptr(),
            &settings,
            &mut fd,
            &mut resolved,
            &mut error,
        )
    };
    assert_eq!(result, -1);
    assert_eq!(fd, -1);
    assert!(resolved.is_null());
    assert!(!error.is_null());
    unsafe { strata_free(error) };
}

#[test]
fn native_read_session_retains_one_runtime_across_callers() {
    let session = CacheReadSession::default();
    let first = session.runtime().unwrap();
    std::thread::scope(|scope| {
        for i in 0..4 {
            let first = &first;
            let session = &session;
            scope.spawn(move || {
                let runtime = session.runtime().unwrap();
                assert!(Arc::ptr_eq(first, &runtime));
                assert_eq!(runtime.block_on(async { i }), i);
            });
        }
    });
}

#[test]
fn nar_stream_binds_encoded_size_to_the_cached_key() {
    let id = Sha256::digest(b"blob");
    let key = format!("nar/{id:x}-4.nar");
    for size in [0, 4] {
        assert_eq!(stream_descriptor(&key, size).unwrap().size, 4);
    }
    assert!(stream_descriptor(&key, 5).is_err());
    assert!(stream_descriptor(&format!("nar/{id:x}--1.nar"), 0).is_err());
    for suffix in [".nar.zst", ".nar.xz", ".nar"] {
        let key = format!("nar/{}{suffix}", nix_base32(&id));
        let descriptor = stream_descriptor(&key, 4).unwrap();
        assert_eq!(descriptor.digest.as_str(), digest(b"blob"));
        assert_eq!(descriptor.size, 4);
        assert_eq!(stream_descriptor(&key, 0).unwrap().size, -1);
        assert!(stream_descriptor(&key, u64::MAX).is_err());
    }
}

#[test]
fn checked_nar_files_keep_key_size_and_digest_across_retries() {
    let rt = runtime().unwrap();
    let id = Sha256::digest(b"blob");
    let canonical = format!("nar/{id:x}-4.nar");
    let native = format!("nar/{}.nar.zst", nix_base32(&id));
    for (key, determinate, body, succeeds) in [
        (&canonical, 0, b"blob".as_slice(), true),
        (&native, 1, b"blob", true),
        (&format!("nar/{id:x}-3.nar"), 1, b"blob", false),
        (&native, 0, b"xxxx", false),
    ] {
        let (repo, server) =
            registry_responses(vec![("GET", 503, vec![]), ("GET", 200, body.to_vec())]);
        let policy = NarRecoverySettings {
            attempts: 2,
            determinate,
            ..Default::default()
        };
        let result = rt.block_on(policy.read(cache_get(&repo, &Default::default(), key)));
        server.join().unwrap();
        if succeeds {
            let mut file = result.unwrap();
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, body);
        } else {
            assert!(result.is_err());
        }
    }
}

#[test]
fn native_nar_stream_rejects_repository_selectors_before_credentials() {
    let credentials = tempfile::tempdir().unwrap();
    let credentials_path = credentials.path().to_string_lossy();
    let settings = bridge::ffi::Settings {
        netrc_file: credentials_path.as_bytes(),
        ca_file: b"",
        connect_timeout: 2,
        stalled_download_timeout: 2,
    };
    let session = CacheReadSession::default();
    let key = format!(
        "nar/{}-4.nar",
        digest(b"blob").strip_prefix("sha256:").unwrap()
    );
    for suffix in [
        ":release".to_owned(),
        ":latest".to_owned(),
        format!("@sha256:{}", "a".repeat(64)),
    ] {
        let repository = format!("oci+http://localhost:5000/cache{suffix}");
        let mut status = bridge::ffi::Status::default();
        let mut stream = bridge::nar_open(
            &session,
            repository.as_bytes(),
            &settings,
            transport::NarRecoverySettings::default(),
            key.as_bytes(),
            4,
            &mut status,
        );
        assert_eq!(status.code, 0, "{}", status.message);
        let mut bytes = [0; 4];
        let mut count = 0;
        let status = bridge::nar_read(&mut stream, &mut bytes, &mut count);
        assert_eq!(status.code, -1);
        assert!(
            status
                .message
                .contains("repository without a tag or digest"),
            "{}",
            status.message
        );
        assert_eq!(count, 0);
        assert_eq!(bytes, [0; 4]);
    }
}

#[test]
fn nar_stream_requires_producer_success_before_eof() {
    use tokio::io::AsyncWriteExt;
    for fail in [false, true] {
        let session = CacheReadSession::default();
        let (reader, mut writer) = tokio::io::duplex(4);
        let mut stream = NarStream::spawn(&session, reader, async move {
            writer.write_all(b"blob").await?;
            ensure!(!fail, "late verification error");
            Ok(())
        })
        .unwrap();
        let mut buf = [0; 4];
        assert_eq!(stream.read(&mut buf).unwrap(), 4);
        assert_eq!(&buf, b"blob");
        let end = stream.read(&mut buf);
        if fail {
            assert_eq!(end.unwrap_err().to_string(), "late verification error");
        } else {
            assert_eq!(end.unwrap(), 0);
        }
        assert!(stream.producer.is_none());
    }
}

#[test]
fn native_nar_stream_recovers_but_requires_the_final_digest() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    let session = CacheReadSession::default();
    for (suffix, expected_status) in [("ob", 0), ("xx", -1)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let repository = CString::new(format!(
            "oci+http://{}/cache",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let blob_hash = digest(b"blob");
        let key = CString::new(format!(
            "nar/{}-4.nar",
            blob_hash.strip_prefix("sha256:").unwrap()
        ))
        .unwrap();
        let server = std::thread::spawn(move || {
            for resume in [false, true] {
                let (mut socket, _) = listener.accept().unwrap();
                let headers = BufReader::new(&socket)
                    .lines()
                    .map(|line| line.unwrap().to_ascii_lowercase())
                    .take_while(|line| !line.is_empty())
                    .collect::<Vec<_>>();
                assert_eq!(headers.iter().any(|line| line == "range: bytes=2-"), resume);
                if resume {
                    write!(socket, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-3/4\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{suffix}").unwrap();
                } else {
                    socket.write_all(b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbl").unwrap();
                }
            }
        });
        let settings = bridge::ffi::Settings {
            netrc_file: b"/dev/null",
            ca_file: b"",
            connect_timeout: 2,
            stalled_download_timeout: 2,
        };
        let recovery = transport::NarRecoverySettings {
            attempts: 2,
            delay_ms: 0,
            rate_limited_delay_ms: 0,
            max_delay_ms: 0,
            jitter: 0,
            determinate: 0,
        };
        let mut status = bridge::ffi::Status::default();
        let mut stream = bridge::nar_open(
            &session,
            repository.as_bytes(),
            &settings,
            recovery,
            key.as_bytes(),
            4,
            &mut status,
        );
        assert_eq!(status.code, 0);
        drop(repository);
        let mut bytes = Vec::new();
        let mut buffer = [0; 4];
        let end = loop {
            let mut count = 0;
            status = bridge::nar_read(&mut stream, &mut buffer, &mut count);
            if status.code != 0 || count == 0 {
                break status.code;
            }
            bytes.extend_from_slice(&buffer[..count]);
        };
        drop(stream);
        if end != 0 {
            let message = status.message;
            assert!(message.contains("Digest error"), "{message}");
        }
        assert_eq!(end, expected_status);
        assert_eq!(bytes, format!("bl{suffix}").as_bytes());
        server.join().unwrap();
    }
}

#[test]
fn nar_stream_full_pipe_does_not_block_the_shared_driver() {
    use std::{sync::mpsc, thread, time::Duration};
    use tokio::io::AsyncWriteExt;

    let session = CacheReadSession::default();
    let (ready, rx) = mpsc::channel();
    let open = |data: &'static [u8]| {
        let (reader, mut writer) = tokio::io::duplex(1);
        let ready = ready.clone();
        NarStream::spawn(&session, reader, async move {
            writer.write_all(&data[..1]).await?;
            ready.send(thread::current().id())?;
            writer.write_all(&data[1..]).await?;
            Ok(())
        })
        .unwrap()
    };

    // Neither consumer has entered block_on. The second task must make
    // progress on the very same thread while the first pipe is full.
    let slow = open(b"ab");
    let driver = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let mut fast = open(b"x");
    assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), driver);
    let mut buf = [0];
    assert_eq!(fast.read(&mut buf).unwrap(), 1);
    assert_eq!(&buf, b"x");
    assert_eq!(fast.read(&mut buf).unwrap(), 0);

    let task = slow.producer.as_ref().unwrap().abort_handle();
    assert!(!task.is_finished());
    drop(slow);
    assert!(task.is_finished());
}

#[test]
fn direct_nar_reads_answer_the_blob_challenge_without_discovery() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let repository = format!("oci+http://{}/cache", listener.local_addr().unwrap());
    let id = digest(b"blob");
    let key = format!("nar/{}-4.nar", id.strip_prefix("sha256:").unwrap());
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "GET"] {
            for authorized in [false, true] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut lines = BufReader::new(&stream).lines().map(|line| line.unwrap());
                assert_eq!(
                    lines.next().unwrap(),
                    format!("{method} /v2/cache/blobs/{id} HTTP/1.1")
                );
                let auth = lines
                    .take_while(|s| !s.is_empty())
                    .find(|s| s.to_ascii_lowercase().starts_with("authorization:"));
                assert_eq!(
                    auth.as_deref().map(|s| s.split_once(':').unwrap().1.trim()),
                    authorized.then_some("Basic dXNlcjpwYXNz")
                );
                let reply = if authorized {
                    "200 OK\r\nContent-Length: 4"
                } else {
                    "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"registry\"\r\nContent-Length: 0"
                };
                write!(stream, "HTTP/1.1 {reply}\r\nConnection: close\r\n\r\n").unwrap();
                if authorized && method == "GET" {
                    stream.write_all(b"blob").unwrap();
                }
            }
        }
    });

    let mut netrc = tempfile::NamedTempFile::new().unwrap();
    writeln!(netrc, "machine 127.0.0.1 login user password pass").unwrap();
    let settings = TransportSettings {
        netrc_file: netrc.path().to_str().unwrap().into(),
        ..Default::default()
    };
    let rt = runtime().unwrap();
    assert!(
        rt.block_on(cache_has(&repository, &settings, &key))
            .unwrap()
    );
    let mut blob = rt
        .block_on(cache_get(&repository, &settings, &key))
        .unwrap();
    let mut bytes = Vec::new();
    blob.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"blob");
    server.join().unwrap();
}

#[test]
fn nar_probes_check_only_known_encoded_sizes() {
    use oci_client::errors::OciDistributionError;

    let rt = runtime().unwrap();
    let pool = ReadPool::default();
    let settings = TransportSettings::default();
    let hash = Sha256::digest(b"blob");
    let probe = |key: String| {
        let (repo, server) = registry_responses(vec![("HEAD", 200, b"blob".to_vec())]);
        let result = rt.block_on(cache_has_read(&repo, &settings, &key, Some(&pool)));
        server.join().unwrap();
        result
    };
    assert!(probe(format!("nar/{}.nar.zst", nix_base32(&hash))).unwrap());
    assert!(probe(format!("nar/{hash:x}-4.nar")).unwrap());
    let error = probe(format!("nar/{hash:x}-0.nar")).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<OciDistributionError>(),
        Some(OciDistributionError::SpecViolationError(_))
    ));
}

#[test]
fn cache_put_uploads_a_missing_nar_once_without_discovery() {
    use std::io::{BufRead, BufReader};

    let rt = runtime().unwrap();
    let encoded = zstd::stream::encode_all(nar::regular_file().as_slice(), 3).unwrap();
    let key = format!("nar/{}.nar.zst", nix_base32(&Sha256::digest(&encoded)));
    let settings = TransportSettings::default();
    for status in [404, 410] {
        let (repo, server) = registry_responses(vec![("HEAD", status, vec![])]);
        assert!(!rt.block_on(cache_has(&repo, &settings, &key)).unwrap());
        server.join().unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let repo = format!("oci+http://{}/cache", listener.local_addr().unwrap());
        let expected = encoded.clone();
        let server = std::thread::spawn(move || {
            let id = digest(&expected);
            let blob = format!("/v2/cache/blobs/{id}");
            let upload = "/v2/cache/blobs/uploads/fixture";
            for (request, reply) in [
                (format!("HEAD {blob}"), format!("{status} Missing")),
                (
                    "POST /v2/cache/blobs/uploads/".into(),
                    format!("202 Accepted\r\nLocation: {upload}"),
                ),
                (
                    format!("PUT {upload}?digest={}", id.replace(':', "%3A")),
                    format!("201 Created\r\nLocation: {blob}"),
                ),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&socket);
                let mut lines = reader.by_ref().lines();
                assert_eq!(
                    lines.next().unwrap().unwrap(),
                    format!("{request} HTTP/1.1")
                );
                for line in lines {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                if request.starts_with("PUT ") {
                    let mut body = vec![0; expected.len()];
                    reader.read_exact(&mut body).unwrap();
                    assert_eq!(body, expected);
                }
                write!(
                    socket,
                    "HTTP/1.1 {reply}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
        });
        let file = spool(&mut encoded.as_slice()).unwrap();
        rt.block_on(cache_put(&repo, &settings, &key, file, encoded.len()))
            .unwrap();
        server.join().unwrap();
    }
}

#[test]
fn cache_put_requires_confirmed_absence_before_upload() {
    use oci_client::errors::OciDistributionError as Error;

    let rt = runtime().unwrap();
    let encoded = zstd::stream::encode_all(nar::regular_file().as_slice(), 3).unwrap();
    let key = format!("nar/{}.nar.zst", nix_base32(&Sha256::digest(&encoded)));
    let settings = TransportSettings::default();
    let put = |status, body| {
        let (repo, server) = registry_responses(vec![("HEAD", status, body)]);
        let file = spool(&mut encoded.as_slice()).unwrap();
        let result = rt.block_on(cache_put(&repo, &settings, &key, file, encoded.len()));
        server.join().unwrap();
        result.map_err(|e| e.downcast::<Error>().unwrap())
    };
    put(200, encoded.clone()).unwrap();
    // A successful HEAD with a contradictory Content-Length is inconclusive.
    assert!(matches!(
        put(200, vec![]),
        Err(Error::SpecViolationError(_))
    ));
    assert!(matches!(
        put(401, vec![]),
        Err(Error::UnauthorizedError { .. })
    ));
    assert!(matches!(
        put(403, vec![]),
        Err(Error::ServerError { code: 403, .. })
    ));
}

#[test]
fn registry_missing_envelopes_are_cache_misses() {
    use oci_client::errors::OciDistributionError;
    for status in [404, 410] {
        for code in [
            "MANIFEST_UNKNOWN",
            "NAME_UNKNOWN",
            "BLOB_UNKNOWN",
            "NOT_FOUND",
        ] {
            let envelope =
                serde_json::from_value(serde_json::json!({"errors":[{"code":code}]})).unwrap();
            let error = OciDistributionError::RegistryError {
                code: status,
                envelope,
                url: "https://registry.example/v2/test".into(),
            };
            assert_eq!(ffi(std::ptr::null_mut(), || Err(error.into())), 1);
        }
        for codes in [
            vec!["UNAUTHORIZED"],
            vec!["DENIED"],
            vec!["MANIFEST_UNKNOWN", "DENIED"],
            vec!["BLOB_UNKNOWN", "UNRECOGNIZED"],
            vec![],
        ] {
            let envelope=serde_json::from_value(serde_json::json!({"errors":codes.into_iter().map(|code|serde_json::json!({"code":code})).collect::<Vec<_>>()})).unwrap();
            let error = OciDistributionError::RegistryError {
                code: status,
                envelope,
                url: "https://registry.example/v2/test".into(),
            };
            assert_eq!(ffi(std::ptr::null_mut(), || Err(error.into())), -1);
        }
    }
}
#[test]
fn non_missing_status_envelopes_remain_errors() {
    use oci_client::errors::OciDistributionError;
    for status in [400, 401, 403, 409, 429, 500, 503] {
        let envelope = serde_json::from_value(serde_json::json!({
            "errors": [{"code": "MANIFEST_UNKNOWN"}]
        }))
        .unwrap();
        let error = OciDistributionError::RegistryError {
            code: status,
            envelope,
            url: "https://registry.example/v2/test".into(),
        };
        assert_eq!(ffi(std::ptr::null_mut(), || Err(error.into())), -1);
    }
}
#[test]
#[ignore = "requires disposable registry in STRATA_TEST_REGISTRY and STRATA_TEST_NETRC credentials"]
fn registry_cache_miss() {
    extern "C" fn reject_unexpected_bytes(_: *mut c_void, _: *const u8, _: usize) -> i32 {
        -1
    }

    let repository = CString::new(std::env::var("STRATA_TEST_REGISTRY").unwrap()).unwrap();
    let netrc_file = CString::new(std::env::var("STRATA_TEST_NETRC").unwrap()).unwrap();
    let ca_file = CString::new("").unwrap();
    let settings = StrataTransportSettings {
        netrc_file: netrc_file.as_ptr(),
        ca_file: ca_file.as_ptr(),
        connect_timeout: 15,
        stalled_download_timeout: 300,
    };
    let key = CString::new("00000000000000000000000000000000.narinfo").unwrap();
    let mut error = std::ptr::null_mut();
    let result = unsafe {
        strata_cache_get(
            repository.as_ptr(),
            &settings,
            key.as_ptr(),
            Some(reject_unexpected_bytes),
            std::ptr::null_mut(),
            &mut error,
        )
    };
    let message = if error.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned()
    };
    unsafe {
        strata_free(error);
    }
    assert_eq!(result, 1, "{message}");
}
extern "C" fn cursor_source(
    ctx: *mut c_void,
    buffer: *mut u8,
    capacity: usize,
    count: *mut usize,
) -> c_int {
    let cursor = unsafe { &mut *ctx.cast::<std::io::Cursor<Vec<u8>>>() };
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer, capacity) };
    match cursor.read(bytes) {
        Ok(n) => {
            unsafe {
                *count = n;
            }
            0
        }
        Err(_) => -1,
    }
}
#[test]
fn native_callback_reader() {
    let bytes = vec![42u8; 100_000];
    let mut cursor = std::io::Cursor::new(bytes.clone());
    let result = read_source(
        Some(cursor_source),
        (&mut cursor as *mut std::io::Cursor<Vec<u8>>).cast(),
        bytes.len(),
        false,
    )
    .unwrap();
    let (mut result, copied) = result;
    assert_eq!(
        file_identity(&mut result).unwrap(),
        reader_identity(&mut std::io::Cursor::new(bytes)).unwrap()
    );
    assert_eq!(copied, file_identity(&mut result).unwrap());
}
#[test]
fn native_callback_metadata_honors_small_declared_size() {
    let mut cursor = std::io::Cursor::new(b"ordinary metadata".to_vec());
    assert!(
        read_source(
            Some(cursor_source),
            (&mut cursor as *mut std::io::Cursor<Vec<u8>>).cast(),
            3,
            true
        )
        .is_err()
    );
    assert_eq!(cursor.position(), 4);
    let mut cursor = std::io::Cursor::new(b"ordinary metadata".to_vec());
    assert!(
        read_source(
            Some(cursor_source),
            (&mut cursor as *mut std::io::Cursor<Vec<u8>>).cast(),
            MAX_METADATA_BYTES as usize + 1,
            true
        )
        .is_err()
    );
    assert_eq!(cursor.position(), 0);
}
#[test]
fn streaming_codec_roundtrips_and_compressed_identities() {
    for compression in [Compression::None, Compression::Zstd, Compression::Xz] {
        let mut raw = tempfile::tempfile().unwrap();
        let chunk = [42u8; 65536];
        for _ in 0..64 {
            raw.write_all(&chunk).unwrap();
        }
        let expected = file_identity(&mut raw).unwrap();
        let mut encoded = encode(raw, compression).unwrap();
        let proof = NarProof::inspect(&mut encoded, compression).unwrap();
        assert_eq!(proof.raw, expected);
        if compression != Compression::None {
            assert!(proof.encoded.size < proof.raw.size);
        }
        let key = format!(
            "nar/{}.nar{}",
            nix_base32(&proof.encoded.hash),
            match compression {
                Compression::None => "",
                Compression::Zstd => ".zst",
                Compression::Xz => ".xz",
            }
        );
        assert_eq!(
            any_nar_descriptor(&key).unwrap().digest,
            proof.encoded.digest()
        );
    }
}
#[test]
fn canonical_oci_protocols() {
    assert!(!protocol_is_plaintext("oci").unwrap());
    assert!(protocol_is_plaintext("oci+http").unwrap());
    assert!(!protocol_is_plaintext("https").unwrap());
    assert!(protocol_is_plaintext("http").unwrap());
    for bytes in [[0u8; 32], [255u8; 32], Sha256::digest(b"native NAR").into()] {
        assert_eq!(decode_nix32(&nix_base32(&bytes)).unwrap(), bytes);
    }
}
#[test]
#[ignore = "requires STRATA_TEST_REGISTRY and STRATA_TEST_CACHE pointing at disposable registry and native cache"]
fn registry_native_cache_write() {
    let repository = std::env::var("STRATA_TEST_REGISTRY").unwrap();
    let netrc_file = TransportSettings {
        netrc_file: std::env::var("STRATA_TEST_NETRC").unwrap().into(),
        ..Default::default()
    };
    let directory = std::path::PathBuf::from(std::env::var("STRATA_TEST_CACHE").unwrap());
    let metadata = std::fs::read_dir(&directory)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "narinfo"))
        .unwrap();
    let key = metadata.file_name().unwrap().to_str().unwrap();
    let text = std::fs::read_to_string(&metadata).unwrap();
    let f = fields(&text).unwrap();
    let url = f["URL"];
    let nar = std::fs::read(directory.join(url)).unwrap();
    let rt = runtime().unwrap();
    rt.block_on(cache_put(
        &repository,
        &netrc_file,
        url,
        spool(&mut std::io::Cursor::new(&nar)).unwrap(),
        nar.len(),
    ))
    .unwrap();
    rt.block_on(cache_put(
        &repository,
        &netrc_file,
        key,
        spool(&mut std::io::Cursor::new(text.as_bytes())).unwrap(),
        text.len(),
    ))
    .unwrap();
    assert!(
        rt.block_on(cache_has(&repository, &netrc_file, url))
            .unwrap()
    );
    assert!(
        rt.block_on(cache_has(&repository, &netrc_file, key))
            .unwrap()
    );
    let mut read = Vec::new();
    rt.block_on(cache_get(&repository, &netrc_file, url))
        .unwrap()
        .read_to_end(&mut read)
        .unwrap();
    assert_eq!(read, nar);
    for (side_key, bytes) in [
        (key.replace(".narinfo", ".ls"), b"listing".as_slice()),
        (
            format!(
                "log/{}",
                f["StorePath"].strip_prefix("/nix/store/").unwrap()
            ),
            b"build log",
        ),
    ] {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        rt.block_on(cache_put(
            &repository,
            &netrc_file,
            &side_key,
            file,
            bytes.len(),
        ))
        .unwrap();
        let mut actual = Vec::new();
        rt.block_on(cache_get(&repository, &netrc_file, &side_key))
            .unwrap()
            .read_to_end(&mut actual)
            .unwrap();
        assert_eq!(actual, bytes);
    }
    let mut stored = String::new();
    rt.block_on(cache_get(&repository, &netrc_file, key))
        .unwrap()
        .read_to_string(&mut stored)
        .unwrap();
    let sf = fields(&stored).unwrap();
    assert!(sf["URL"].starts_with("nar/"));
    assert!(
        rt.block_on(cache_has(&repository, &netrc_file, sf["URL"]))
            .unwrap()
    );
    assert_eq!(
        text.lines()
            .filter(|l| !l.starts_with("URL: "))
            .collect::<Vec<_>>(),
        stored
            .lines()
            .filter(|l| !l.starts_with("URL: "))
            .collect::<Vec<_>>()
    );
}
#[test]
#[ignore = "requires STRATA_TEST_REGISTRY, STRATA_TEST_NETRC and STRATA_TEST_NAR for disposable source codec publication"]
fn registry_source_codec_roundtrips_and_legacy_raw() {
    let repository = std::env::var("STRATA_TEST_REGISTRY").unwrap();
    let netrc = TransportSettings {
        netrc_file: std::env::var("STRATA_TEST_NETRC").unwrap().into(),
        ..Default::default()
    };
    let path = std::env::var("STRATA_TEST_NAR").unwrap();
    let expected = file_identity(&mut File::open(&path).unwrap()).unwrap();
    let rt = runtime().unwrap();
    let check_hash = |reference: &str| {
        let (mut received, _) = rt
            .block_on(source_get_checked(reference, &netrc, Some(&expected.sri())))
            .unwrap();
        assert_eq!(file_identity(&mut received).unwrap(), expected);
        let error = rt
            .block_on(source_get_checked(reference, &netrc, Some("different")))
            .unwrap_err();
        assert!(error.to_string().contains("source narHash does not match"));
    };
    for (name, compression) in [
        ("none", Compression::None),
        ("zstd", Compression::Zstd),
        ("xz", Compression::Xz),
    ] {
        let registry = Registry::new(&format!("{repository}:source-{name}"), &netrc).unwrap();
        let source = PreparedSource::new(File::open(&path).unwrap(), compression).unwrap();
        assert_eq!(source.nar_hash(), expected.sri());
        let reference = rt.block_on(registry.publish_source(source)).unwrap();
        check_hash(&reference);
        let (mut received, _) = rt.block_on(source_get(&reference, &netrc)).unwrap();
        assert_eq!(file_identity(&mut received).unwrap(), expected);
    }
    let registry = Registry::new(&format!("{repository}:source-legacy"), &netrc).unwrap();
    rt.block_on(registry.transport.auth(
        &registry.reference,
        &registry.auth,
        RegistryOperation::Push,
    ))
    .unwrap();
    let descriptor = expected.descriptor(Compression::None.media_type()).unwrap();
    rt.block_on(registry.upload_blob(File::open(path).unwrap(), &descriptor))
        .unwrap();
    let digest = rt
        .block_on(registry.publish_metadata(
            SOURCE,
            SOURCE_CONFIG,
            br#"{"version":1}"#.to_vec(),
            descriptor,
        ))
        .unwrap();
    let reference = registry.immutable_uri(&digest);
    check_hash(&reference);
    let (mut received, _) = rt.block_on(source_get(&reference, &netrc)).unwrap();
    assert_eq!(file_identity(&mut received).unwrap(), expected);
}
#[test]
fn source_destinations_exclude_digests_before_authentication() {
    for tag in ["", ":release"] {
        let url = format!(
            "oci://registry.example/source{tag}@sha256:{}",
            "a".repeat(64)
        );
        let registry = Registry::new(&url, &TransportSettings::default()).unwrap();
        assert!(registry.reference.digest().is_some());
        let file = spool(&mut nar::regular_file().as_slice()).unwrap();
        let source = PreparedSource::new(file, Compression::None).unwrap();
        let error = runtime()
            .unwrap()
            .block_on(registry.publish_source(source))
            .unwrap_err();
        assert!(error.to_string().contains("tag destination"));
    }
}

#[test]
fn explicit_reference() {
    let r: Reference = "example.com/team/source:latest".parse().unwrap();
    assert_eq!(r.repository(), "team/source");
    assert!(Registry::new("example.com/source:tag", &TransportSettings::default()).is_err());
}
#[test]
fn package_transcoding_preserves_native_identity_and_optional_metadata() {
    let h = "00000000000000000000000000000000";
    for compression in [Compression::None, Compression::Xz, Compression::Zstd] {
        for (with_file_hash, with_file_size) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let raw = spool(&mut nar::regular_file().as_slice()).unwrap();
            let mut input = encode(raw, compression).unwrap();
            let original = NarProof::inspect(&mut input, compression).unwrap();
            let mut text = format!(
                "StorePath: /nix/store/{h}-hello\nURL: nar/local.nar\nCompression: {}\nNarHash: {}\nNarSize: {}\nReferences: \nSig: first:b25l\nSig: second:dHdv\nCA: fixed:r:sha256:{}\n",
                match compression {
                    Compression::None => "none",
                    Compression::Xz => "xz",
                    Compression::Zstd => "zstd",
                },
                original.raw.sri(),
                original.raw.size,
                nix_base32(&original.raw.hash),
            );
            if with_file_hash {
                text.push_str(&format!("FileHash: {}\n", original.encoded.sri()));
            }
            if with_file_size {
                text.push_str(&format!("FileSize: {}\n", original.encoded.size));
            }
            narinfo_syntax::import_fields(&text).unwrap();
            assert_eq!(
                oci_transport::inspect_identity(
                    &mut streaming::decoded_reader(&mut input, compression).unwrap(),
                    nar::validate
                )
                .unwrap(),
                original.raw
            );
            validate_cache_fields(&text, &original).unwrap();
            let mut output = tempfile::tempfile().unwrap();
            let (checked, proof) = snapshot_import(&mut input, compression, &mut output).unwrap();
            assert_eq!(checked, original);
            assert_eq!(proof.raw, original.raw);
            assert_eq!(proof.compression, Compression::Zstd);
            assert_eq!(
                NarProof::inspect(&mut output, Compression::Zstd).unwrap(),
                proof
            );
            if compression == Compression::Zstd {
                assert_eq!(proof.encoded, original.encoded);
            }
            let normalized = rewritten_metadata(
                text.clone(),
                &proof.descriptor().unwrap(),
                (compression != Compression::Zstd).then_some(&proof.encoded),
            )
            .unwrap();
            let normalized = String::from_utf8(normalized).unwrap();
            check_narinfo(&fields(&normalized).unwrap(), h).unwrap();
            assert_oci_nar_key(fields(&normalized).unwrap()["URL"]);
            validate_cache_fields(&normalized, &proof).unwrap();
            let fields = fields(&normalized).unwrap();
            assert_eq!(fields["Compression"], "zstd");
            assert_eq!(fields.contains_key("FileHash"), with_file_hash);
            assert_eq!(fields.contains_key("FileSize"), with_file_size);
            if with_file_hash && compression != Compression::Zstd {
                assert_eq!(
                    fields["FileHash"],
                    format!("sha256:{}", nix_base32(&proof.encoded.hash))
                );
            }
            let native_fields = |value: &str| {
                value
                    .lines()
                    .filter(|line| {
                        !["URL: ", "Compression: ", "FileHash: ", "FileSize: "]
                            .iter()
                            .any(|prefix| line.starts_with(prefix))
                    })
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            };
            assert_eq!(native_fields(&text), native_fields(&normalized));
        }
    }
}
#[test]
fn optional_native_fields_preserve_metadata_and_derive_oci_identity() {
    let h = "00000000000000000000000000000000";
    let mut file = spool(&mut nar::regular_file().as_slice()).unwrap();
    let proof = NarProof::inspect(&mut file, Compression::None).unwrap();
    let text = format!(
        "StorePath: /nix/store/{h}-hello\nURL: nar/local.nar\nCompression: none\nNarHash: {}\nNarSize: {}\nSig: first:b25l\nSig: second:dHdv\nCA: fixed:r:sha256:{}\n",
        proof.raw.sri(),
        proof.raw.size,
        nix_base32(&proof.raw.hash)
    );
    for optional in [
        String::new(),
        format!(
            "FileHash: {}\nFileSize: {}\nReferences: \n",
            proof.encoded.sri(),
            proof.encoded.size
        ),
    ] {
        let original = format!("{text}{optional}");
        narinfo_syntax::import_fields(&original).unwrap();
        validate_cache_fields(&original, &proof).unwrap();
        let descriptor = proof.descriptor().unwrap();
        let rewritten = rewritten_metadata(original.clone(), &descriptor, None).unwrap();
        let rewritten = String::from_utf8(rewritten).unwrap();
        check_narinfo(&fields(&rewritten).unwrap(), h).unwrap();
        assert_oci_nar_key(fields(&rewritten).unwrap()["URL"]);
        validate_cache_descriptor(&fields(&rewritten).unwrap(), &descriptor).unwrap();
        assert_eq!(
            original
                .lines()
                .filter(|l| !l.starts_with("URL: "))
                .collect::<Vec<_>>(),
            rewritten
                .lines()
                .filter(|l| !l.starts_with("URL: "))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            fields(&rewritten).unwrap().contains_key("FileSize"),
            !optional.is_empty()
        );
    }
    assert!(validate_cache_fields(&format!("{text}FileSize: 1\n"), &proof).is_err());
    assert!(
        validate_cache_descriptor(
            &fields("FileSize: 1\n").unwrap(),
            &proof.descriptor().unwrap()
        )
        .is_err()
    );
}
#[test]
fn config_missing_after_manifest_is_not_a_cache_miss() {
    let missing = anyhow::Error::new(
        oci_client::errors::OciDistributionError::ImageManifestNotFoundError(
            "ordinary absent tag".into(),
        ),
    );
    assert!(is_missing(&missing));
    let existing = missing.context(ExistingCacheArtifact);
    assert!(!is_missing(&existing));
}
#[test]
fn metadata_budget_is_independent_of_nar_descriptors() {
    let mut d = artifact::config_descriptor(NARINFO, b"metadata").unwrap();
    d.size = MAX_METADATA_BYTES as i64;
    ensure_metadata_size(&d).unwrap();
    d.size += 1;
    assert!(ensure_metadata_size(&d).is_err());
    d.media_type = NAR.into();
    artifact::validate_descriptor(&d, false).unwrap();
    let file = tempfile::tempfile().unwrap();
    file.set_len(MAX_METADATA_BYTES + 1).unwrap();
    assert!(read_metadata(file).is_err());
}
#[test]
fn native_cache_path_basename() {
    let h = "00000000000000000000000000000000";
    let basename = format!("{h}-hello-tools+1.0");
    assert_eq!(native_store_path_hash(&basename).unwrap(), h);
    assert!(native_store_path_hash("incomplete-store-path").is_err());
}
#[test]
fn native_metadata() {
    let h = "00000000000000000000000000000000";
    let text = format!(
        "StorePath: /nix/store/{h}-hello\nURL: nar/0000000000000000000000000000000000000000000000000000000000000000-96.nar\nCompression: none\nNarHash: sha256:{}\nNarSize: 96\nReferences: \nSig: key:one\nSig: key:two\n",
        "0".repeat(64)
    );
    check_narinfo(&fields(&text).unwrap(), h).unwrap();
    assert_oci_nar_key(fields(&text).unwrap()["URL"]);
    assert_eq!(store_hash(h).unwrap(), h);
}
fn assert_oci_nar_key(key: &str) {
    assert_eq!(nar_key(&any_nar_descriptor(key).unwrap()), key);
}

#[test]
fn nar_dispatch_requires_the_prefix_codec_and_canonical_size() {
    let name = format!("{}.nar.zst", "0".repeat(52));
    assert!(WriteKey::parse(&name).is_err());
    assert!(any_nar_descriptor(&name).is_err());
    assert!(matches!(
        WriteKey::parse(&format!("nar/{name}")),
        Ok(WriteKey::Nar(_))
    ));
    assert!(WriteKey::parse(&format!("nar/{}.nar.xz", "0".repeat(52))).is_err());
    let hash = "0".repeat(64);
    for key in [
        format!("{hash}-1.nar"),
        format!("nar/{hash}-01.nar"),
        format!("nar/{hash}-+1.nar"),
        format!("nar/{hash}--0.nar"),
    ] {
        assert!(any_nar_descriptor(&key).is_err(), "{key}");
    }
    assert_oci_nar_key(&format!("nar/{hash}-1.nar"));
}

#[test]
fn native_nix_base32() {
    assert_eq!(
        nix_base32(&Sha256::digest(b"hello")),
        "094qif9n4cq4fdg459qzbhg1c6wywawwaaivx0k0x8xhbyx4vwic"
    );
}
#[test]
fn content_identity() {
    assert_eq!(
        digest(b"hello"),
        "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
}

/// A finite loopback transcript. Closing the listener after the last reply
/// also turns unexpected additional reads into ordinary connection errors.
pub(crate) fn registry_responses(
    responses: Vec<(&'static str, u16, Vec<u8>)>,
) -> (String, std::thread::JoinHandle<()>) {
    use std::io::{BufRead, BufReader};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let repo = format!("oci+http://{}/cache", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for (method, status, body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(&stream).lines().map(|line| line.unwrap());
            assert!(
                lines
                    .next()
                    .unwrap()
                    .starts_with(&format!("{method} /v2/cache/"))
            );
            for line in lines {
                if line.is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            if method != "HEAD" {
                stream.write_all(&body).unwrap();
            }
        }
    });
    (repo, server)
}

#[test]
fn cache_reads_are_admitted_before_configuration_or_credentials() {
    let repository = "oci://registry.example/cache";
    for (repo, key, error) in [
        (repository, "unsupported", "unsupported cache key"),
        (repository, "invalid.narinfo", "invalid Nix store hash"),
        (repository, "nar/invalid.nar", "invalid NAR blob key"),
        (
            "oci://registry.example/cache:tag",
            "00000000000000000000000000000000.narinfo",
            "cache access requires a repository without a tag or digest",
        ),
    ] {
        assert_eq!(
            CacheRead::parse(repo, key).err().unwrap().to_string(),
            error
        );
    }
    for key in [
        "00000000000000000000000000000000.narinfo",
        "00000000000000000000000000000000.ls",
        "log/00000000000000000000000000000000-fixture",
        "nar/0000000000000000000000000000000000000000000000000000000000000000-1.nar",
    ] {
        CacheRead::parse(repository, key).unwrap();
    }
}

#[test]
fn raw_source_checks_declared_identity_before_transfer_and_preserves_registry_failure() {
    let raw = nar::regular_file();
    let layer = artifact::config_descriptor(NAR, &raw).unwrap();
    let hash = oci_transport::reader_identity(&mut raw.as_slice())
        .unwrap()
        .sri();
    for (size, expected, transfer) in [
        (raw.len() + 1, hash.clone(), false),
        (
            raw.len(),
            FileIdentity {
                hash: [1; 32],
                size: 0,
            }
            .sri(),
            false,
        ),
        (raw.len(), hash, true),
    ] {
        let config = serde_json::json!({"version":2,"narSize":size,"narHash":expected});
        let (manifest, _) = artifact::encode_manifest(
            SOURCE,
            SOURCE_CONFIG_V2,
            layer.clone(),
            &serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        let mut replies = vec![("GET", 200, manifest)];
        if transfer {
            replies.push(("GET", 503, vec![]));
        }
        let (repo, server) = registry_responses(replies);
        let error = runtime()
            .unwrap()
            .block_on(source_get(&format!("{repo}:fixture"), &Default::default()))
            .unwrap_err();
        if transfer {
            assert!(
                matches!(
                    error.downcast_ref::<oci_client::errors::OciDistributionError>(),
                    Some(oci_client::errors::OciDistributionError::ServerError { code: 503, .. })
                ),
                "{error:#}"
            );
        } else {
            assert!(error.to_string().contains("mismatch"), "{error:#}");
        }
        server.join().unwrap();
    }
}

#[test]
fn standalone_and_pooled_narinfo_reads_preserve_the_original_bytes() {
    let hash = "00000000000000000000000000000000";
    let layer = artifact::config_descriptor(NAR, &nar::regular_file()).unwrap();
    let text = format!(
        "StorePath: /nix/store/{hash}-fixture\nNarSize: {}\nNarHash: {}\nURL: {}\nCompression: none\nExtra: vendor: value\nSig: a:b25l\nSig: b:dHdv\n",
        layer.size,
        layer.digest,
        nar_key(&layer)
    );
    let (manifest, _) = artifact::encode_manifest(CACHE, NARINFO, layer, text.as_bytes()).unwrap();
    let key = format!("{hash}.narinfo");
    let pool = ReadPool::default();
    for session in [None, Some(&pool)] {
        let (repo, server) = registry_responses(vec![("GET", 200, manifest.clone())]);
        let CacheContent::Metadata(bytes) = runtime()
            .unwrap()
            .block_on(cache_get_read(&repo, &Default::default(), &key, session))
            .unwrap()
        else {
            panic!("narinfo must stay in memory")
        };
        assert_eq!(bytes, text.as_bytes());
        server.join().unwrap();
    }
}

#[test]
fn standalone_narinfo_requires_a_store_name_and_nar_hash() {
    let rt = runtime().unwrap();
    let hash = "0".repeat(32);
    let key = format!("{hash}.narinfo");
    let settings = TransportSettings::default();
    let raw = nar::regular_file();
    let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
    let layer = artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
    let text = format!(
        "StorePath: /nix/store/{hash}-fixture\nNarSize: {}\nNarHash: {}\nURL: {}\nCompression: zstd\n",
        raw.len(),
        digest(&raw),
        nar_key(&layer)
    );
    for (record, reason) in [
        (text.replace("fixture", ""), "store path name"),
        (text.replace("fixture", ".-item"), "store path name"),
        (text.replace("fixture", "two words"), "store path name"),
        (text.replace(&hash, &"1".repeat(32)), "store path mismatch"),
        (text.replace(&digest(&raw), ""), "NarHash"),
        (text.replace("NarHash:", "Other:"), "NarHash"),
        // Matching the raw spelling cannot establish compressed identity.
        (format!("{text}FileHash: {}\n", digest(&raw)), "FileHash"),
    ] {
        let (manifest, _) =
            artifact::encode_manifest(CACHE, NARINFO, layer.clone(), record.as_bytes()).unwrap();
        let (repo, server) = registry_responses(vec![("GET", 200, manifest); 3]);
        let file = spool(&mut record.as_bytes()).unwrap();
        for result in [
            rt.block_on(cache_get(&repo, &settings, &key)).map(drop),
            rt.block_on(cache_get_bytes(&repo, &settings, &key))
                .map(drop),
            rt.block_on(cache_has(&repo, &settings, &key)).map(drop),
            rt.block_on(cache_put(&repo, &settings, &key, file, 0)),
            rt.block_on(cache_put_bytes(
                CacheDestination::parse(&repo).unwrap(),
                &settings,
                WriteKey::parse(&key).unwrap(),
                record.into_bytes(),
                None,
            )),
        ] {
            let error = result.unwrap_err();
            assert!(error.to_string().contains(reason), "{error:#}");
        }
        server.join().unwrap();
    }
}

#[test]
fn package_reads_and_probes_bind_plain_identity_and_decoded_size() {
    let raw = nar::regular_file();
    let id = oci_transport::reader_identity(&mut raw.as_slice()).unwrap();
    let hash = "0".repeat(32);
    let key = format!("{hash}.narinfo");
    let settings = TransportSettings::default();
    let pool = ReadPool::default();
    let rt = runtime().unwrap();
    let plain = id.descriptor(NAR).unwrap();
    let zstd = artifact::config_descriptor(
        Compression::Zstd.media_type(),
        &zstd::stream::encode_all(raw.as_slice(), 3).unwrap(),
    )
    .unwrap();
    let short = artifact::config_descriptor(Compression::Zstd.media_type(), &[0; 11]).unwrap();
    for (layer, codec, size, nar_hash, expected) in [
        (
            &short,
            "zstd",
            id.size,
            id.sri(),
            Some("invalid cache NAR layer size"),
        ),
        (&plain, "none", id.size, id.sri(), None),
        (&plain, "none", id.size + 8, id.sri(), Some("plain NAR")),
        (&plain, "none", id.size, digest(b"other"), Some("plain NAR")),
        (&zstd, "zstd", id.size, id.sri(), None),
        (&zstd, "zstd", 88, id.sri(), Some("invalid native NarSize")),
        (&zstd, "zstd", 97, id.sri(), Some("invalid native NarSize")),
    ] {
        for optional in [
            String::new(),
            format!("FileSize: {}\nFileHash: {}\n", layer.size, layer.digest),
        ] {
            let text = format!(
                "StorePath: /nix/store/{hash}-fixture\nNarSize: {size}\nNarHash: {nar_hash}\nURL: {}\nCompression: {codec}\n{optional}",
                nar_key(layer)
            );
            let (manifest, _) =
                artifact::encode_manifest(CACHE, NARINFO, layer.clone(), text.as_bytes()).unwrap();
            for session in [None, Some(&pool)] {
                let (repo, server) = registry_responses(vec![("GET", 200, manifest.clone()); 2]);
                let read = rt
                    .block_on(cache_get_read(&repo, &settings, &key, session))
                    .map(|_| true);
                let exists = rt.block_on(cache_has_read(&repo, &settings, &key, session));
                for result in [read, exists] {
                    if let Some(reason) = expected {
                        let error = result.unwrap_err();
                        assert!(error.to_string().contains(reason), "{error:#}");
                    } else {
                        assert!(result.unwrap());
                    }
                }
                server.join().unwrap();
            }
        }
    }
}

#[test]
fn compressed_receipts_require_possible_sizes_before_availability() {
    let raw = nar::regular_file();
    let path = format!("/nix/store/{}-fixture", "0".repeat(32));
    let local =
        serde_json::json!({&path:{"narSize":raw.len(),"narHash":digest(&raw),"references":[]}});
    let settings = TransportSettings::default();
    let rt = runtime().unwrap();
    for (codec, name) in [(Compression::Zstd, "zstd"), (Compression::Xz, "xz")] {
        let mut encoded = Vec::new();
        encode(spool(&mut raw.as_slice()).unwrap(), codec)
            .unwrap()
            .read_to_end(&mut encoded)
            .unwrap();
        let impossible = if codec == Compression::Zstd {
            &[5, 10, 11, 27, 30][..]
        } else {
            &[5, 44, 48, 52, 53, 56][..]
        };
        for len in impossible.iter().copied().chain([encoded.len()]) {
            let layer = artifact::config_descriptor(codec.media_type(), &encoded[..len]).unwrap();
            let text = format!(
                "StorePath: {path}\nNarSize: {}\nNarHash: {}\nURL: {}\nCompression: {name}\n",
                raw.len(),
                digest(&raw),
                nar_key(&layer)
            );
            let (manifest, _) =
                artifact::encode_manifest(CACHE, NARINFO, layer, text.as_bytes()).unwrap();
            let external: OciImageManifest = serde_json::from_slice(&manifest).unwrap();
            let bytes = serde_json::to_vec(&external).unwrap();
            let id = digest(&bytes);
            let mut replies = vec![("GET", 200, bytes)];
            if len == encoded.len() {
                replies.extend([
                    ("GET", 200, text.into_bytes()),
                    ("HEAD", 200, encoded.clone()),
                ]);
            }
            let (repo, server) = registry_responses(replies);
            let closure = NativeClosure::parse(
                &serde_json::to_vec(&local).unwrap(),
                std::slice::from_ref(&path),
            )
            .unwrap();
            let result = rt.block_on(
                CacheDestination::parse(&repo)
                    .unwrap()
                    .cache_references(&settings, closure),
            );
            if len == encoded.len() {
                assert_eq!(result.unwrap(), [format!("{repo}@{id}")]);
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "invalid cache NAR layer size"
                );
            }
            server.join().unwrap();
        }
    }
}

#[test]
fn plain_receipt_checks_both_native_identities_before_availability() {
    check_plain_receipts(false);
    check_plain_receipts(true);
}

fn check_plain_receipts(external: bool) {
    let raw = nar::regular_file();
    let len = raw.len();
    let identity = reader_identity(&mut raw.as_slice()).unwrap();
    for (hash_matches, size, file_matches, ending, status) in [
        (false, len, None, "\n", None),
        (true, len + 8, None, "\n", None),
        (true, len, None, "\n", Some(404)),
        (false, len, Some(true), "\n", None),
        (true, len + 8, Some(true), "\n", None),
        (true, len, Some(false), "\n", None),
        (true, len, None, "", None),
        (true, len, None, "\r\n", None),
        (true, len, Some(true), "\n", Some(404)),
        (true, len, Some(true), "\n", Some(200)),
        (true, len, None, "\n", Some(200)),
        (true, len, None, "\nProvenance: vendor: value\n", Some(200)),
    ] {
        let hash = "00000000000000000000000000000000";
        let path = format!("/nix/store/{hash}-fixture");
        let layer = identity.descriptor(NAR).unwrap();
        let alias = if external {
            identity.sri()
        } else {
            layer.digest.clone()
        };
        let native = if hash_matches {
            alias.clone()
        } else {
            digest(b"another")
        };
        let file = match file_matches {
            Some(true) => format!("FileHash: {alias}\n"),
            Some(false) => format!("FileHash: {}\n", digest(b"another")),
            None => String::new(),
        };
        let text = format!(
            "StorePath: {path}\nNarSize: {size}\nNarHash: {native}\nURL: {}\n{file}Compression: none{ending}",
            nar_key(&layer)
        );
        let local =
            serde_json::json!({&path:{"narSize":size,"narHash":native,"references":[],"ca":null}});
        let closure = NativeClosure::parse(&serde_json::to_vec(&local).unwrap(), &[path]).unwrap();
        let (manifest, _) =
            artifact::encode_manifest(CACHE, NARINFO, layer, text.as_bytes()).unwrap();
        let mut replies = if external {
            let parsed: OciImageManifest = serde_json::from_slice(&manifest).unwrap();
            let mut replies = vec![("GET", 200, serde_json::to_vec(&parsed).unwrap())];
            if hash_matches && size == len {
                replies.push(("GET", 200, text.into_bytes()));
            }
            replies
        } else {
            vec![("GET", 200, manifest)]
        };
        if let Some(status) = status {
            replies.push(("HEAD", status, raw.clone()));
        }
        let (repo, server) = registry_responses(replies);
        let destination = CacheDestination::parse(&repo).unwrap();
        cache::HASH_DECODES.set(0);
        let result = runtime()
            .unwrap()
            .block_on(destination.cache_references(&Default::default(), closure));
        match status {
            Some(200) => {
                assert_eq!(result.unwrap().len(), 1);
                // Only the external fixture uses SRI alongside the OCI hex digest.
                assert_eq!(cache::HASH_DECODES.get(), if external { 2 } else { 1 });
            }
            Some(_) => assert!(result.unwrap_err().to_string().contains("unavailable")),
            None if ending != "\n" => {
                assert!(result.unwrap_err().to_string().contains("native narinfo"))
            }
            None if file_matches == Some(false) => {
                assert!(result.unwrap_err().to_string().contains("FileHash"))
            }
            None => assert!(result.unwrap_err().to_string().contains("plain NAR")),
        }
        server.join().unwrap();
    }
}

#[test]
fn source_publication_returns_the_immutable_manifest_uri() {
    let raw = nar::regular_file();
    let source =
        PreparedSource::new(spool(&mut raw.as_slice()).unwrap(), Compression::None).unwrap();
    let config = serde_json::to_vec(&serde_json::json!({
        "version": 2, "narHash": source.nar_hash(), "narSize": raw.len()
    }))
    .unwrap();
    let layer = artifact::config_descriptor(NAR, &raw).unwrap();
    let (manifest, _) =
        artifact::encode_manifest(SOURCE, SOURCE_CONFIG_V2, layer, &config).unwrap();
    let (repo, server) = registry_responses(vec![
        ("HEAD", 200, raw),
        ("HEAD", 200, config),
        ("PUT", 201, vec![]),
    ]);
    let r = Registry::new(&format!("{repo}:latest"), &Default::default()).unwrap();
    let uri = runtime()
        .unwrap()
        .block_on(r.publish_source(source))
        .unwrap();
    assert_eq!(uri, format!("{repo}@{}", digest(&manifest)));
    server.join().unwrap();
}

// A malformed inline spelling distinguishes size admission from decoding.
// The external variant gets no blob response from the fixture registry.
pub(crate) fn short_configs(inline: &[u8]) -> [Vec<u8>; 2] {
    let mut short: serde_json::Value = serde_json::from_slice(inline).unwrap();
    let config = short["config"].as_object_mut().unwrap();
    config.insert("size".into(), (config["size"].as_u64().unwrap() - 1).into());
    config.insert("data".into(), "!".into());
    let inline = serde_json::to_vec(&short).unwrap();
    short["config"].as_object_mut().unwrap().remove("data");
    [inline, serde_json::to_vec(&short).unwrap()]
}

#[test]
fn narinfo_config_minima_precede_inline_decode_and_external_fetch() {
    let hash = "0".repeat(32);
    let key = format!("{hash}.narinfo");
    let pool = ReadPool::default();
    let rt = runtime().unwrap();
    for (codec, name, encoded, decoded) in [
        (Compression::Xz, "xz", 128, 96),
        (Compression::Zstd, "zstd", 96, 96),
        (Compression::Zstd, "zstd", 10000, 96),
        (Compression::None, "none", 112, 112),
    ] {
        let id = reader_identity(&mut vec![0; encoded].as_slice()).unwrap();
        let layer = id.descriptor(codec.media_type()).unwrap();
        let sri = id.sri();
        for session in [None, Some(&pool)] {
            // Exercise the transport boundary itself. Nix parses the original
            // bytes on pooled reads, including the name and compressed hash.
            let suffix = if session.is_none() { "x" } else { "" };
            let digest = match codec {
                Compression::None => sri.trim_end_matches('='),
                _ if session.is_none() => "AA",
                _ => "",
            };
            let shortest = format!(
                "StorePath: /nix/store/{hash}-{suffix}\nURL: {}\nCompression: {name}\nNarHash: {digest}\nNarSize: {decoded}\n",
                nar_key(&layer)
            );
            let (inline, _) =
                artifact::encode_manifest(CACHE, NARINFO, layer.clone(), shortest.as_bytes())
                    .unwrap();
            let (repo, server) = registry_responses(vec![("GET", 200, inline.clone())]);
            let body = rt
                .block_on(cache_get_read(&repo, &Default::default(), &key, session))
                .unwrap();
            let CacheContent::Metadata(bytes) = body else {
                panic!("expected narinfo")
            };
            assert_eq!(bytes, shortest.as_bytes());
            server.join().unwrap();

            for bytes in short_configs(&inline) {
                let (repo, server) = registry_responses(vec![("GET", 200, bytes)]);
                let error = rt
                    .block_on(cache_has_read(&repo, &Default::default(), &key, session))
                    .unwrap_err();
                assert_eq!(error.root_cause().to_string(), "undersized Strata config");
                server.join().unwrap();
            }
        }
    }
}

#[test]
fn receipt_and_signing_use_the_known_path_before_config_consumption() {
    check_receipt_and_signing_minimum(None);
    // The shortest CA spelling accepted by the receipt syntax.
    check_receipt_and_signing_minimum(Some("text:md5:AAAAAAAAAAAAAAAAAAAAAA=="));
}

fn check_receipt_and_signing_minimum(ca: Option<&str>) {
    let raw = nar::regular_file();
    let id = reader_identity(&mut raw.as_slice()).unwrap();
    let encoded = zstd::stream::encode_all(raw.as_slice(), 3).unwrap();
    let layer = artifact::config_descriptor(Compression::Zstd.media_type(), &encoded).unwrap();
    let hash = "0".repeat(32);
    let path = format!("/nix/store/{hash}-fixture");
    let local =
        serde_json::json!({&path:{"narSize":id.size,"narHash":id.sri(),"references":[], "ca":ca}});
    let mut shortest = format!(
        "StorePath: {path}\nURL: {}\nCompression: zstd\nNarHash: {}\nNarSize: {}\n",
        nar_key(&layer),
        id.sri().trim_end_matches('='),
        id.size
    );
    if let Some(ca) = ca {
        shortest.push_str(&format!("CA: {ca}\n"));
    }
    let (inline, _) =
        artifact::encode_manifest(CACHE, NARINFO, layer, shortest.as_bytes()).unwrap();
    let rt = runtime().unwrap();
    let proposal = format!("{shortest}Sig: new:bmV3\n");
    let replies = vec![
        ("GET", 200, inline.clone()),
        ("HEAD", 200, encoded.clone()),
        ("GET", 200, inline.clone()),
        ("HEAD", 200, encoded),
        ("HEAD", 200, proposal.as_bytes().to_vec()),
        ("PUT", 201, vec![]),
    ];
    for (valid, transcript) in short_configs(&inline)
        .into_iter()
        .map(|bytes| (false, vec![("GET", 200, bytes); 2]))
        .chain([(true, replies)])
    {
        let (repo, server) = registry_responses(transcript);
        let closure = NativeClosure::parse(
            &serde_json::to_vec(&local).unwrap(),
            std::slice::from_ref(&path),
        )
        .unwrap();
        let receipt = rt.block_on(
            CacheDestination::parse(&repo)
                .unwrap()
                .cache_references(&Default::default(), closure),
        );
        let signing = rt.block_on(update_signatures(
            CacheDestination::parse(&repo).unwrap(),
            &Default::default(),
            &hash,
            proposal.as_bytes().to_vec(),
            None,
        ));
        if valid {
            assert_eq!(receipt.unwrap(), [format!("{repo}@{}", digest(&inline))]);
            signing.unwrap();
        } else {
            for error in [receipt.unwrap_err(), signing.unwrap_err()] {
                assert_eq!(error.root_cause().to_string(), "undersized Strata config");
            }
        }
        server.join().unwrap();
    }
}

#[test]
fn metadata_config_limit_applies_before_decode_or_fetch() {
    let body = vec![b'x'; MAX_METADATA_BYTES as usize];
    let mut descriptor = artifact::config_descriptor(NARINFO, &body).unwrap();
    let (repo, server) = registry_responses(vec![("GET", 200, body.clone())]);
    let registry = Registry::new(&repo, &Default::default()).unwrap();
    runtime().unwrap().block_on(async {
        descriptor.size += 1;
        let manifest = ManifestDescriptors::new(OciImageManifest {
            config: descriptor,
            ..Default::default()
        })
        .unwrap();
        for data in [None, Some(String::new())] {
            let error = registry.config_bytes(&manifest, data, 1).await.unwrap_err();
            assert_eq!(error.to_string(), "Strata metadata exceeds 16 MiB limit");
        }
        let mut m = manifest.into_inner();
        m.config.size -= 1;
        let manifest = ManifestDescriptors::new(m).unwrap();
        assert_eq!(
            registry.config_bytes(&manifest, None, 1).await.unwrap(),
            body
        );
    });
    server.join().unwrap();
}

#[test]
fn native_metadata_unknown_size_stops_at_first_excess_byte() {
    for size in [MAX_METADATA_BYTES, MAX_METADATA_BYTES + 1] {
        let mut remaining = size;
        let result = read_metadata_upload(
            |buffer, count| {
                *count = buffer.len().min(remaining as usize);
                remaining -= *count as u64;
                0
            },
            0,
        );
        assert_eq!(remaining, 0);
        if size == MAX_METADATA_BYTES {
            assert_eq!(result.unwrap().len() as u64, size);
        } else {
            assert!(result.unwrap_err().to_string().contains("metadata limit"));
        }
    }
}

#[test]
fn public_metadata_files_stop_at_the_first_excess_byte() {
    let rt = runtime().unwrap();
    let settings = TransportSettings::default();
    let repo = "oci+http://127.0.0.1:1/cache";
    let hash = "0".repeat(32);
    for key in [
        format!("{hash}.ls"),
        format!("debuginfo/{}.debug", "0".repeat(40)),
        format!("build-trace-v2/{hash}-test.drv/out.doi"),
        format!("{hash}.narinfo"),
    ] {
        let size = MAX_METADATA_BYTES + 4096;
        for hint in [size as usize, 0] {
            let file = tempfile::tempfile().unwrap();
            file.set_len(size).unwrap();
            let mut cursor = file.try_clone().unwrap();
            cursor.seek(SeekFrom::Start(7)).unwrap();
            let error = rt
                .block_on(cache_put(repo, &settings, &key, file, hint))
                .unwrap_err();
            assert_eq!(error.to_string(), "Strata metadata exceeds 16 MiB limit");
            // Duplicated file handles share the offset of the last read.
            assert_eq!(
                cursor.stream_position().unwrap(),
                if hint == 0 { MAX_METADATA_BYTES + 1 } else { 7 },
                "{key}, hint {hint}"
            );
        }
    }
}

#[test]
fn narinfo_publication_rejects_decidable_errors_before_proof_lookup() {
    let rt = runtime().unwrap();
    let h = "0".repeat(32);
    let url = format!("nar/{}.nar.zst", "0".repeat(52));
    let base = format!("StorePath: /nix/store/{h}-test\nURL: {url}\nCompression: zstd\n");
    let raw = format!("NarHash: sha256:{}\nNarSize: 96\n", "0".repeat(52));
    let mut large = format!("{raw}FileSize: 100\nExtra: ");
    large.push_str(&"x".repeat(MAX_METADATA_BYTES as usize - base.len() - large.len() - 1));
    large.push('\n');
    // An unknown size still needs two digits in the rewritten URL.
    let mut unknown = format!("{raw}Extra: ");
    let one_digit = "nar/-.nar".len() + 64 + 1;
    let fixed = base.len() - url.len() + unknown.len() + 1;
    unknown.push_str(&"x".repeat(MAX_METADATA_BYTES as usize - fixed - one_digit));
    unknown.push('\n');
    for (suffix, expected) in [
        (large, "Strata metadata exceeds 16 MiB limit"),
        (unknown, "Strata metadata exceeds 16 MiB limit"),
        (format!("{raw}FileSize: 0\n"), "empty zstd NAR"),
        (
            format!("{raw}FileSize: 27\n"),
            "invalid cache NAR layer size",
        ),
        (
            format!("{raw}FileSize: 10\n"),
            "invalid cache NAR layer size",
        ),
        (
            raw.replace("NarSize: 96", "NarSize: 97"),
            "invalid native NarSize",
        ),
        (
            format!("{raw}FileHash: sha256:{}\n", "1".repeat(64)),
            "native FileHash",
        ),
        (
            raw.replace("NarSize: 96", "NarSize: 0"),
            "invalid native NarSize",
        ),
        ("NarSize: 1\n".into(), "missing NarHash"),
        ("NarHash: invalid\nNarSize: 1\n".into(), "NarHash"),
    ] {
        let error = rt
            .block_on(cache_put_bytes(
                CacheDestination::parse("oci+http://127.0.0.1:1/cache").unwrap(),
                &Default::default(),
                WriteKey::NarInfo(&h),
                format!("{base}{suffix}").into_bytes(),
                None,
            ))
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error:#}");
    }
}

#[test]
fn rewrite_only_replaces_exact_fields_in_validated_records() {
    let original = "URLHint: URL: original\nURL: original\nSig: first:a\nExtension: FileSize: 7\nFileSizeHint: 77\nSig: second:b\n";
    fields(original).unwrap();
    let descriptor = artifact::config_descriptor(NAR, b"nar").unwrap();
    assert_eq!(
        rewritten_metadata(original.to_owned(), &descriptor, None).unwrap(),
        original
            .replace(
                "\nURL: original\n",
                &format!("\nURL: {}\n", nar_key(&descriptor))
            )
            .as_bytes()
    );
}

#[test]
fn cache_publication_rejects_selectors_before_consuming_input() {
    let rt = runtime().unwrap();
    let key = CString::new(format!("nar/{}.nar.zst", "0".repeat(52))).unwrap();
    let settings = StrataTransportSettings {
        netrc_file: c"".as_ptr(),
        ca_file: c"".as_ptr(),
        connect_timeout: 1,
        stalled_download_timeout: 1,
    };
    for suffix in [":latest".into(), format!("@sha256:{}", "a".repeat(64))] {
        let repo = format!("oci+http://127.0.0.1:1/cache{suffix}");
        let error = rt
            .block_on(cache_put(
                &repo,
                &Default::default(),
                key.to_str().unwrap(),
                tempfile::tempfile().unwrap(),
                1,
            ))
            .unwrap_err();
        assert!(error.to_string().contains("without a tag or digest"));
        let repo = CString::new(repo).unwrap();
        let mut input = std::io::Cursor::new(vec![0u8]);
        let mut message = std::ptr::null_mut();
        unsafe {
            let code = strata_cache_put(
                repo.as_ptr(),
                &settings,
                key.as_ptr(),
                Some(cursor_source),
                std::ptr::from_mut(&mut input).cast(),
                1,
                &mut message,
            );
            assert_eq!(code, -1);
            assert!(!message.is_null());
            assert!(
                CStr::from_ptr(message)
                    .to_str()
                    .unwrap()
                    .contains("without a tag or digest")
            );
            strata_free(message);
        }
        assert_eq!(input.position(), 0);
    }
}

#[test]
fn callback_upload_settings_reject_before_consuming_input() {
    let invalid = c"/ordinary/invalid-\xff".as_ptr();
    let empty = c"".as_ptr();
    let repository = c"oci+http://127.0.0.1:1/cache";
    for (netrc_file, ca_file) in [(invalid, empty), (empty, invalid)] {
        let settings = StrataTransportSettings {
            netrc_file,
            ca_file,
            connect_timeout: 1,
            stalled_download_timeout: 1,
        };
        for key in [
            format!("{}.narinfo", "0".repeat(32)),
            format!("nar/{}.nar.zst", "0".repeat(52)),
            format!("log/{}-fixture", "0".repeat(32)),
        ] {
            let key = CString::new(key).unwrap();
            let mut input = std::io::Cursor::new(b"ordinary callback fixture".to_vec());
            let mut message = std::ptr::null_mut();
            unsafe {
                let code = strata_cache_put(
                    repository.as_ptr(),
                    &settings,
                    key.as_ptr(),
                    Some(cursor_source),
                    std::ptr::from_mut(&mut input).cast(),
                    0,
                    &mut message,
                );
                assert_eq!(code, -1);
                assert!(!message.is_null());
                assert!(CStr::from_ptr(message).to_str().unwrap().contains("utf-8"));
                strata_free(message);
            }
            assert_eq!(input.position(), 0);
        }
    }
}

#[test]
fn callback_spool_rejects_wrong_key_before_decode() {
    let encoded = zstd::stream::encode_all(nar::regular_file().as_slice(), 3).unwrap();
    let mut input = std::io::Cursor::new(encoded);
    let (file, identity) = read_source(
        Some(cursor_source),
        std::ptr::from_mut(&mut input).cast(),
        0,
        false,
    )
    .unwrap();
    let mut position = file.try_clone().unwrap();
    position.rewind().unwrap();
    let error = runtime()
        .unwrap()
        .block_on(cache_put_file(
            CacheDestination::parse("oci+http://127.0.0.1:1/cache").unwrap(),
            &Default::default(),
            WriteKey::Nar([0; 32]),
            file,
            Some(identity),
            None,
        ))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "native NAR key does not match encoded bytes"
    );
    assert_eq!(position.stream_position().unwrap(), 0);
}
