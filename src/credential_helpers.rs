//! Optional, per-operation Docker credential lookup for the CLI and evaluator.
//! Neither Nix settings nor an OCI reference can supply a program to run.
use anyhow::{Context, Result, bail, ensure};
use oci_transport::{Reference, RegistryAuth};
use rustix::{
    fs::{Mode, OFlags, openat},
    process::{self, Pid, Signal},
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::{CStr, OsStr},
    fs::File,
    io::{ErrorKind, Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

const MAX_BYTES: u64 = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Default)]
pub struct CredentialHelpers(Option<Arc<Helpers>>);

impl std::fmt::Debug for CredentialHelpers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredentialHelpers { .. }")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Helpers {
    #[serde(rename = "credHelpers")]
    programs: BTreeMap<String, PathBuf>,
    #[serde(skip)]
    home: PathBuf,
    // A single command (including a closure publish) targets one registry.
    #[serde(skip)]
    resolved: OnceLock<(String, RegistryAuth)>,
}

impl CredentialHelpers {
    pub fn for_user() -> Result<Self> {
        let uid = process::geteuid();
        if uid.is_root() || uid != process::getuid() || process::getgid() != process::getegid() {
            return Ok(Self::default());
        }
        let Some(home) = account_home(uid.as_raw())? else {
            return Ok(Self::default());
        };
        Self::load(&home, uid.as_raw())
    }

    fn load(home: &Path, uid: u32) -> Result<Self> {
        // A missing file must not impose any new layout or permission
        // requirements on users of the ordinary netrc path.
        if matches!(std::fs::symlink_metadata(home.join(".config/strata/credential-helpers.json")), Err(e) if e.kind() == ErrorKind::NotFound)
        {
            return Ok(Self::default());
        }
        let mut path = File::open(home)?;
        let owner = path.metadata()?;
        ensure!(
            owner.uid() == uid && owner.mode() & 0o022 == 0,
            "credential helper home must be user-owned and not writable by others"
        );
        for name in [".config", "strata", "credential-helpers.json"] {
            let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
            if name != "credential-helpers.json" {
                flags |= OFlags::DIRECTORY;
            }
            path = match openat(&path, name, flags, Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(rustix::io::Errno::NOENT) => return Ok(Self::default()),
                Err(_) => bail!("cannot open Strata credential helper configuration"),
            };
            let meta = path.metadata()?;
            ensure!(
                meta.uid() == uid && meta.mode() & 0o022 == 0,
                "credential helper configuration must be user-owned and not writable by others"
            );
        }
        ensure!(
            path.metadata()?.is_file(),
            "credential helper configuration must be a regular file"
        );
        let mut data = Vec::new();
        path.take(MAX_BYTES + 1).read_to_end(&mut data)?;
        ensure!(
            data.len() <= MAX_BYTES as usize,
            "credential helper configuration too large"
        );
        let mut config: Helpers = serde_json::from_slice(&data)
            .map_err(|_| anyhow::anyhow!("invalid Strata credential helper configuration"))?;
        config.home = home.to_owned();
        Ok(Self(Some(Arc::new(config))))
    }

    pub(crate) fn resolve(
        &self,
        reference: &Reference,
        plaintext: bool,
    ) -> Result<Option<RegistryAuth>> {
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
        if let Some((host, auth)) = config.resolved.get() {
            ensure!(
                host == authority,
                "credential helper operation changed registries"
            );
            return Ok(Some(auth.clone()));
        }
        let auth = get(program, &config.home, authority, TIMEOUT)?;
        let _ = config.resolved.set((authority.to_owned(), auth.clone()));
        Ok(Some(auth))
    }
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
// only on a synchronous user transfer, never on the cache metadata scheduler.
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
    fn exact_user_override_refreshes_per_operation_and_leaves_native_store_alone() {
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
        let config = home.join(".config/strata");
        std::fs::create_dir_all(&config).unwrap();
        for path in [home.join(".config"), config.clone()] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let file = config.join("credential-helpers.json");
        std::fs::write(
            &file,
            serde_json::json!({"credHelpers": { (HOST): program }}).to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let netrc = home.join("netrc");
        std::fs::write(
            &netrc,
            "machine registry.example login local password fallback",
        )
        .unwrap();
        let fresh = || TransportSettings {
            netrc_file: netrc.to_string_lossy().into_owned(),
            credential_helpers: CredentialHelpers::load(home, process::geteuid().as_raw()).unwrap(),
            ..Default::default()
        };
        let settings = fresh();
        let other = Registry::new("oci://registry.example:5000/cache", &settings).unwrap();
        let local = RegistryAuth::Basic("local".into(), "fallback".into());
        assert_eq!(other.auth, local);
        assert!(Registry::new("oci+http://registry.example:5443/cache", &settings).is_err());
        let url = "oci://registry.example:5443/cache";
        assert!(Registry::new(url, &settings).is_err()); // mapped but not logged in
        let native = Registry::new_read(url, &settings, Some(&Default::default())).unwrap();
        assert_eq!(native.auth, local);
        let ticket = home.join("ticket");
        std::fs::write(&ticket, "first\n").unwrap();
        let initial = Registry::new(url, &settings).unwrap();
        assert_eq!(
            initial.auth,
            RegistryAuth::Basic("AWS".into(), "first".into())
        );
        std::fs::write(&ticket, "second\n").unwrap();
        assert_eq!(Registry::new(url, &settings).unwrap().auth, initial.auth);
        assert_eq!(
            Registry::new(url, &fresh()).unwrap().auth,
            RegistryAuth::Basic("AWS".into(), "second".into())
        );
        assert!(!format!("{settings:?}").contains("first"));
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
