//! Nix parses the account's helper mapping at plugin startup. Credentials are
//! private to one CLI operation or native store/source session.
use anyhow::{Context, Result, bail, ensure};
use oci_transport::{Reference, RegistryAuth};
use rustix::process::{self, Pid, Signal};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::{CStr, OsStr},
    io::{ErrorKind, Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_BYTES: u64 = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);
const REFRESH: Duration = Duration::from_secs(300);

#[derive(Clone, Default)]
pub struct CredentialHelpers(Option<Arc<Helpers>>);

impl std::fmt::Debug for CredentialHelpers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredentialHelpers { .. }")
    }
}

struct Helpers {
    programs: BTreeMap<String, PathBuf>,
    home: PathBuf,
    uid: process::Uid,
    resolved: Mutex<Option<(String, Arc<RegistryAuth>, Instant)>>,
}

impl CredentialHelpers {
    /// The companion CLI asks the Nix plugin for its frozen, non-secret setting.
    /// Privileged helpers are enabled only within the native plugin itself.
    pub fn for_cli(mappings: &str) -> Result<Self> {
        if process::geteuid().is_root() {
            return Ok(Self::default());
        }
        Self::from_nix(mappings)
    }

    pub(crate) fn from_nix(mappings: &str) -> Result<Self> {
        let uid = process::geteuid();
        if mappings.trim().is_empty() {
            return Ok(Self::default());
        }
        ensure!(
            uid == process::getuid() && process::getgid() == process::getegid(),
            "registry credential helpers require matching process identities"
        );
        let home = account_home(uid.as_raw())?.context("credential helper account has no home")?;
        let home = if uid.is_root() {
            let path = home
                .canonicalize()
                .context("cannot resolve service account home")?;
            trusted_root_path(&path)?;
            path
        } else {
            home
        };
        Self::new(mappings, home)
    }

    fn new(mappings: &str, home: PathBuf) -> Result<Self> {
        let mut programs = BTreeMap::new();
        for pair in mappings.split_ascii_whitespace() {
            let (host, program) = pair
                .split_once('=')
                .context("invalid strata-credential-helpers setting")?;
            ensure!(
                !host.is_empty()
                    && programs
                        .insert(host.to_owned(), PathBuf::from(program))
                        .is_none(),
                "invalid registry credential helper mapping"
            );
        }
        Ok(Self(Some(Arc::new(Helpers {
            programs,
            home,
            uid: process::geteuid(),
            resolved: Mutex::default(),
        }))))
    }

    pub(crate) fn same_session(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }

    pub(crate) fn resolve(
        &self,
        reference: &Reference,
        plaintext: bool,
    ) -> Result<Option<Arc<RegistryAuth>>> {
        let Some(config) = &self.0 else {
            return Ok(None);
        };
        let authority = reference.registry();
        let Some(program) = config.programs.get(authority) else {
            return Ok(None);
        };
        ensure!(
            !plaintext && reference.resolve_registry() == authority,
            "credential helper requires the exact HTTPS registry authority"
        );
        ensure!(
            config.uid == process::geteuid()
                && config.uid == process::getuid()
                && process::getegid() == process::getgid(),
            "credential helper account changed"
        );
        let mut cached = config
            .resolved
            .lock()
            .map_err(|_| anyhow::anyhow!("credential lookup unavailable"))?;
        crate::interrupt::check()?;
        if let Some((host, auth, when)) = cached.as_ref()
            && host == authority
            && when.elapsed() < REFRESH
        {
            return Ok(Some(auth.clone()));
        }
        *cached = None;
        if config.uid.is_root() {
            trusted_root_path(program)?;
        }
        let auth = Arc::new(get(program, &config.home, authority, TIMEOUT)?);
        *cached = Some((authority.to_owned(), auth.clone(), Instant::now()));
        Ok(Some(auth))
    }
}

// Validate from the filesystem root down. No unprivileged process can replace
// a checked component. The sticky Nix store permits builders to create entries,
// but not to replace an existing root-owned store path.
fn trusted_root_path(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "service helper path must be absolute");
    let mut prefix = PathBuf::new();
    for part in path.components() {
        ensure!(
            matches!(part, Component::RootDir | Component::Normal(_)),
            "invalid service helper path"
        );
        prefix.push(part);
        let meta = prefix
            .symlink_metadata()
            .context("cannot inspect service helper path")?;
        let sticky_store = prefix == Path::new("/nix/store") && meta.mode() & 0o1002 == 0o1000;
        ensure!(
            meta.uid() == 0 && !meta.is_symlink() && (meta.mode() & 0o022 == 0 || sticky_store),
            "service helper path must be root-owned, symlink-free and not writable by others"
        );
    }
    Ok(())
}

// Use the account database, never HOME, XDG_CONFIG_HOME, the current project,
// or the path of a potentially flake-selected netrc.
fn account_home(uid: u32) -> Result<Option<PathBuf>> {
    let mut buf = vec![0; MAX_BYTES as usize];
    let mut entry = std::mem::MaybeUninit::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: getpwuid_r writes into entry and buf. Copy pw_dir while both are live.
    unsafe {
        let rc = libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        );
        ensure!(rc == 0, "unable to resolve credential helper account");
        if result.is_null() || (*result).pw_dir.is_null() {
            return Ok(None);
        }
        let dir = PathBuf::from(OsStr::from_bytes(
            CStr::from_ptr((*result).pw_dir).to_bytes(),
        ));
        Ok(dir.is_absolute().then_some(dir))
    }
}

#[derive(Deserialize)]
struct Reply {
    #[serde(rename = "ServerURL")]
    server: Option<String>,
    #[serde(rename = "Username")]
    username: String,
    #[serde(rename = "Secret")]
    secret: String,
}

fn get(program: &Path, home: &Path, authority: &str, timeout: Duration) -> Result<RegistryAuth> {
    ensure!(
        program.is_absolute()
            && program
                .file_name()
                .is_some_and(|n| n.as_bytes().starts_with(b"docker-credential-")),
        "configure an absolute path to a docker-credential-* executable"
    );
    let file = program
        .metadata()
        .context("cannot open registry credential helper")?;
    ensure!(
        file.is_file()
            && (file.uid() == 0 || file.uid() == process::geteuid().as_raw())
            && file.mode() & 0o022 == 0,
        "registry credential helper must be user- or root-owned and not writable by others"
    );
    // A single write must fit in an empty pipe even if the helper never reads.
    ensure!(authority.len() <= 512, "registry authority too long");
    let mut child = Command::new(program)
        .arg("get")
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("unable to start registry credential helper")?;
    let reply = read_reply(&mut child, authority, timeout);
    if reply.is_err() && matches!(child.try_wait(), Ok(None)) {
        if process::kill_process_group(Pid::from_child(&child), Signal::KILL).is_err() {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
    let reply = reply?;
    ensure!(
        reply.server.is_none_or(|s| s == authority)
            && !reply.username.is_empty()
            && !reply.secret.is_empty()
            && !reply.username.contains([':', '\r', '\n', '\0'])
            && !reply.secret.contains(['\r', '\n', '\0']),
        "invalid registry credential helper reply"
    );
    // Docker's <token> denotes a refresh/identity token, not an OCI access token.
    ensure!(
        reply.username != "<token>",
        "Docker identity tokens are not supported"
    );
    Ok(RegistryAuth::Basic(reply.username, reply.secret))
}

// Do not install an async process-wide SIGCHLD handler inside Nix. This runs
// only for an explicitly configured registry, once per session or refresh.
fn read_reply(child: &mut Child, authority: &str, timeout: Duration) -> Result<Reply> {
    let deadline = Instant::now() + timeout;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(authority.as_bytes())?;
    let stdout = child.stdout.take().unwrap();
    rustix::io::ioctl_fionbio(&stdout, true)?;
    let mut reader = stdout.take(MAX_BYTES + 1);
    let mut bytes = Vec::new();
    loop {
        crate::interrupt::check()?;
        ensure!(
            Instant::now() < deadline,
            "registry credential helper timed out"
        );
        match reader.read_to_end(&mut bytes) {
            Ok(_) if reader.limit() == 0 => bail!("registry credential helper reply too large"),
            Ok(_) => {
                if let Some(status) = child.try_wait()? {
                    ensure!(status.success(), "registry credential helper failed");
                    return serde_json::from_slice(&bytes)
                        .map_err(|_| anyhow::anyhow!("invalid registry credential helper reply"));
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => (),
            Err(_) => bail!("cannot read registry credential helper reply"),
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Registry, TransportSettings};
    use std::os::unix::fs::PermissionsExt;

    const HOST: &str = "registry.example:5443";
    fn script(home: &Path, body: &str) -> PathBuf {
        let program = home.join("docker-credential-fixture");
        std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        program
    }

    #[test]
    fn exact_override_refreshes_per_operation_and_supports_native_store() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700)).unwrap();
        let program = script(
            home,
            r#"
            test "$#" = 1 && test "$1" = get || exit 1
            IFS= read -r host || :
            test "$host" = registry.example:5443 || exit 2
            read -r secret < "$HOME/ticket" || exit 3
            printf '{"Username":"AWS","Secret":"%s","ServerURL":"%s"}' "$secret" "$host"
        "#,
        );
        let mapping = format!("{HOST}={}", program.display());
        let netrc = home.join("netrc");
        std::fs::write(
            &netrc,
            "machine registry.example login local password fallback",
        )
        .unwrap();
        let fresh = || TransportSettings {
            netrc_file: netrc.to_string_lossy().into_owned(),
            credential_helpers: CredentialHelpers::new(&mapping, home.into()).unwrap(),
            ..Default::default()
        };
        let settings = fresh();
        let other = Registry::new("oci://registry.example:5000/cache", &settings).unwrap();
        let local = RegistryAuth::Basic("local".into(), "fallback".into());
        assert_eq!(other.auth, local);
        assert!(Registry::new("oci+http://registry.example:5443/cache", &settings).is_err());
        let url = "oci://registry.example:5443/cache";
        assert!(Registry::new(url, &settings).is_err()); // mapped but not logged in
        let fallback = TransportSettings {
            netrc_file: settings.netrc_file.clone(),
            ..Default::default()
        };
        let pool = Default::default();
        assert_eq!(
            crate::runtime()
                .unwrap()
                .block_on(Registry::open(url, &fallback, Some(&pool)))
                .unwrap()
                .auth
                .unwrap()
                .as_ref(),
            &local
        );
        let ticket = home.join("ticket");
        std::fs::write(&ticket, "first\n").unwrap();
        let initial = Registry::new(url, &settings).unwrap();
        assert_eq!(
            initial.auth,
            RegistryAuth::Basic("AWS".into(), "first".into())
        );
        let pooled = || {
            crate::runtime()
                .unwrap()
                .block_on(Registry::open(url, &settings, Some(&pool)))
                .unwrap()
                .auth
                .unwrap()
        };
        let snapshot = pooled();
        assert_eq!(*snapshot, initial.auth);
        assert!(Arc::ptr_eq(&snapshot, &pooled()));
        let owners = Arc::strong_count(&snapshot);
        let reader = crate::runtime()
            .unwrap()
            .block_on(Registry::open(url, &settings, None))
            .unwrap();
        assert!(reader.auth.is_none());
        assert_eq!(Arc::strong_count(&snapshot), owners + 1);
        drop(reader);
        assert_eq!(Arc::strong_count(&snapshot), owners);
        std::fs::write(&ticket, "second\n").unwrap();
        assert_eq!(Registry::new(url, &settings).unwrap().auth, initial.auth);
        assert_eq!(
            Registry::new(url, &fresh()).unwrap().auth,
            RegistryAuth::Basic("AWS".into(), "second".into())
        );
        settings
            .credential_helpers
            .0
            .as_ref()
            .unwrap()
            .resolved
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .2 -= REFRESH;
        let refreshed = pooled();
        assert!(!Arc::ptr_eq(&snapshot, &refreshed));
        assert_eq!(
            *refreshed,
            RegistryAuth::Basic("AWS".into(), "second".into())
        );
        assert_eq!(*snapshot, initial.auth);
        assert!(!format!("{settings:?}").contains("first"));
    }

    #[test]
    fn nar_open_interrupt_stops_a_running_helper_before_its_deadline() {
        use crate::{CacheReadSession, bridge};
        if process::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("started");
        let program = script(
            dir.path(),
            r#"echo started > "$HOME/started"; while :; do :; done"#,
        );
        let session = CacheReadSession {
            helpers: CredentialHelpers::new(
                &format!("{HOST}={}", program.display()),
                dir.path().into(),
            )
            .unwrap(),
            ..Default::default()
        };
        let mut status = bridge::ffi::Status::default();
        let key = format!("nar/{}-4.nar", "a".repeat(64));
        let mut stream = bridge::nar_open(
            &session,
            format!("oci://{HOST}/cache").as_bytes(),
            &Default::default(),
            Default::default(),
            key.as_bytes(),
            4,
            &mut status,
        );
        assert_eq!(status.code, 0);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !marker.exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let start = Instant::now();
        bridge::interrupt(&session);
        let mut count = 0;
        let result = bridge::nar_read(&mut stream, &mut [0; 4], &mut count);
        assert!(result.message.contains("interrupted"), "{}", result.message);
        drop(stream);
        drop(session);
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn helper_failures_are_bounded_and_do_not_echo_output() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        for body in [
            "echo private-fixture; echo private-fixture >&2; exit 1",
            "echo private-fixture",
            r#"echo '{"Username":"<token>","Secret":"private-fixture"}'"#,
            r#"echo '{"Username":"test","Secret":"private-fixture","ServerURL":"other.example"}'"#,
            "printf '%070000d' 1",
        ] {
            let e = get(&script(home, body), home, HOST, TIMEOUT).unwrap_err();
            assert!(!format!("{e:#}").contains("private-fixture"));
        }
        let stalled = script(home, "while :; do :; done");
        let e = get(&stalled, home, HOST, Duration::from_millis(50)).unwrap_err();
        assert!(e.to_string().contains("timed out"));
        assert!(get(Path::new("docker-credential-fixture"), home, HOST, TIMEOUT).is_err());
    }
}
