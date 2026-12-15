use anyhow::{Context, Result, bail, ensure};
use oci_client::secrets::RegistryAuth;
use std::{
    fs::{File, Metadata},
    io::{Read, Write},
    ops::Range,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::Path,
};

// Nix/curl machine matching uses the hostname, without the registry port.
fn hostname(authority: &str) -> &str {
    if let Some(ipv6) = authority.strip_prefix('[') {
        return ipv6.split_once(']').map_or(ipv6, |(host, _)| host);
    }
    authority
        .split_once(':')
        .map_or(authority, |(host, _)| host)
}

struct Token {
    value: String,
    span: Range<usize>,
}

// Keep byte spans so editing credentials never reformats unrelated text.
fn tokens(text: &str) -> Result<Vec<Token>> {
    let mut result = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        if c == '#' {
            for (_, next) in chars.by_ref() {
                if next == '\n' {
                    break;
                }
            }
            continue;
        }
        let mut value = String::new();
        let mut quoted = false;
        let mut next = Some((start, c));
        let mut end = start;
        while let Some((offset, c)) = next {
            if c.is_whitespace() && !quoted {
                break;
            }
            end = offset + c.len_utf8();
            match c {
                '"' => quoted = !quoted,
                '\\' => {
                    let (offset, escaped) = chars
                        .next()
                        .context("unfinished escape in Nix netrc file")?;
                    end = offset + escaped.len_utf8();
                    value.push(match escaped {
                        'n' if quoted => '\n',
                        'r' if quoted => '\r',
                        't' if quoted => '\t',
                        other => other,
                    });
                }
                other => value.push(other),
            }
            next = chars.next();
        }
        ensure!(!quoted, "unfinished quote in Nix netrc file");
        result.push(Token {
            value,
            span: start..end,
        });
    }
    Ok(result)
}

struct Entry {
    host: Option<usize>,
    login: usize,
    password: usize,
    tokens: Range<usize>,
    accounts: usize,
}

#[derive(Default)]
struct Draft {
    start: usize,
    host: Option<usize>,
    login: Option<usize>,
    password: Option<usize>,
    accounts: usize,
}
impl Draft {
    fn finish(self, end: usize) -> Result<Entry> {
        Ok(Entry {
            host: self.host,
            login: self.login.context("missing login in Nix netrc stanza")?,
            password: self
                .password
                .context("missing password in Nix netrc stanza")?,
            tokens: self.start..end,
            accounts: self.accounts,
        })
    }
}

struct Document {
    tokens: Vec<Token>,
    entries: Vec<Entry>,
}
impl Document {
    fn parse(text: &str) -> Result<Self> {
        let tokens = tokens(text)?;
        let mut entries = Vec::new();
        let mut current: Option<Draft> = None;
        let mut i = 0;
        while i < tokens.len() {
            match tokens[i].value.as_str() {
                "machine" | "default" => {
                    if let Some(entry) = current.take() {
                        entries.push(entry.finish(i)?);
                    }
                    let machine = tokens[i].value == "machine";
                    current = Some(Draft {
                        start: i,
                        host: machine.then_some(i + 1),
                        ..Default::default()
                    });
                    if machine {
                        ensure!(
                            i + 1 < tokens.len(),
                            "missing machine hostname in Nix netrc file"
                        );
                        i += 1;
                    }
                }
                "login" | "password" | "account" => {
                    let entry = current
                        .as_mut()
                        .context("credential outside a Nix netrc stanza")?;
                    ensure!(i + 1 < tokens.len(), "missing value in Nix netrc file");
                    match tokens[i].value.as_str() {
                        "login" => ensure!(
                            entry.login.replace(i + 1).is_none(),
                            "duplicate login in Nix netrc stanza"
                        ),
                        "password" => ensure!(
                            entry.password.replace(i + 1).is_none(),
                            "duplicate password in Nix netrc stanza"
                        ),
                        _ => entry.accounts += 1,
                    }
                    i += 1;
                }
                _ => bail!(
                    "unsupported directive in Nix netrc file; use machine, login and password stanzas"
                ),
            }
            i += 1;
        }
        if let Some(entry) = current {
            entries.push(entry.finish(tokens.len())?);
        }
        Ok(Self { tokens, entries })
    }

    fn selected(&self, target: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| {
            entry
                .host
                .is_some_and(|host| self.tokens[host].value.eq_ignore_ascii_case(target))
        })
    }

    fn into_auth(mut self, authority: &str) -> Result<RegistryAuth> {
        let Some(entry) = self.selected(hostname(authority)) else {
            return Ok(RegistryAuth::Anonymous);
        };
        let (login, password) = (entry.login, entry.password);
        validate_basic_username(&self.tokens[login].value)?;
        Ok(RegistryAuth::Basic(
            std::mem::take(&mut self.tokens[login].value),
            std::mem::take(&mut self.tokens[password].value),
        ))
    }

    fn check_editable(&self) -> Result<()> {
        let mut hosts = std::collections::HashSet::new();
        for entry in &self.entries {
            let host = entry
                .host
                .map(|i| self.tokens[i].value.to_ascii_lowercase());
            ensure!(
                hosts.insert(host),
                "duplicate machine or default stanzas cannot be edited safely"
            );
            ensure!(
                entry.accounts <= 1,
                "duplicate account fields cannot be edited safely"
            );
        }
        Ok(())
    }
}

fn validate_basic_username(username: &str) -> Result<()> {
    ensure!(
        !username.contains([':', '\0']),
        "registry username must not contain a colon or NUL byte"
    );
    Ok(())
}

fn parse(text: &str, authority: &str) -> Result<RegistryAuth> {
    Document::parse(text)?.into_auth(authority)
}

fn read_configured(path: &Path) -> Result<Option<String>> {
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => bail!("unable to read configured Nix netrc file"),
    }
}

pub fn registry_auth(authority: &str, netrc_file: &str) -> Result<RegistryAuth> {
    match read_configured(Path::new(netrc_file))? {
        Some(text) => parse(&text, authority),
        None => Ok(RegistryAuth::Anonymous),
    }
}

/// A validated registry authority normalized for native netrc lookup.
pub struct RegistryHost(String);

impl RegistryHost {
    pub fn parse(authority: &str) -> Result<Self> {
        let authority = authority
            .strip_prefix("oci://")
            .or_else(|| authority.strip_prefix("oci+http://"))
            .unwrap_or(authority);
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        ensure!(
            !authority.is_empty()
                && !authority.contains(['/', '?', '#', '@', '\\'])
                && !authority.chars().any(char::is_whitespace),
            "registry credentials require a hostname with optional port"
        );
        let parsed = url::Url::parse(&format!("https://{authority}"))
            .map_err(|_| anyhow::anyhow!("invalid registry hostname"))?;
        ensure!(
            parsed.host().is_some() && parsed.username().is_empty() && parsed.password().is_none(),
            "invalid registry hostname"
        );
        Ok(Self(hostname(authority).to_ascii_lowercase()))
    }

    pub fn status(&self, configured: &Path) -> Result<bool> {
        match read_configured(configured)? {
            Some(text) => Ok(Document::parse(&text)?.selected(&self.0).is_some()),
            None => Ok(false),
        }
    }
}

pub fn status(authority: &str, configured: &Path) -> Result<bool> {
    RegistryHost::parse(authority)?.status(configured)
}

fn validate_file(metadata: &Metadata, uid: u32) -> Result<()> {
    ensure!(metadata.is_file(), "selected netrc must be a regular file");
    ensure!(
        metadata.uid() == uid,
        "selected netrc must be owned by the current user"
    );
    ensure!(
        metadata.mode() & 0o777 == 0o600,
        "selected netrc must have mode 0600"
    );
    Ok(())
}

fn validate_parent(metadata: &Metadata, uid: u32) -> Result<()> {
    ensure!(
        metadata.uid() == uid,
        "netrc parent must be owned by the current user"
    );
    ensure!(
        metadata.mode() & 0o777 == 0o700,
        "netrc parent must have mode 0700"
    );
    Ok(())
}

fn validate_ancestor_mode(mode: u32) -> Result<()> {
    ensure!(
        mode & 0o022 == 0 || mode & 0o1000 != 0,
        "netrc path has a writable shared ancestor"
    );
    Ok(())
}

fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

struct Editor {
    parent: File,
    name: std::ffi::OsString,
    uid: u32,
    original: Option<Metadata>,
    text: String,
}

/// A locally eligible edit matching the exact native Nix setting.
/// The file is opened and locked only when the edit is performed.
pub struct NetrcEdit<'a> {
    host: &'a str,
    parent: &'a Path,
    name: &'a std::ffi::OsStr,
}

fn edit_uid() -> Result<u32> {
    let uid = rustix::process::geteuid().as_raw();
    ensure!(
        uid != 0,
        "credential edits require a non-root user-managed netrc file"
    );
    Ok(uid)
}

impl RegistryHost {
    pub fn edit<'a, P: AsRef<Path>>(
        &'a self,
        selected: &'a Path,
        configured: impl FnOnce() -> Result<P>,
    ) -> Result<NetrcEdit<'a>> {
        edit_uid()?;
        ensure!(selected.is_absolute(), "netrc path must be absolute");
        // Components normalizes repeated separators and dots. Check the spelling first.
        let bytes = selected.as_os_str().as_bytes();
        ensure!(
            bytes[1..]
                .split(|&b| b == b'/')
                .all(|part| !matches!(part, b"" | b"." | b"..")),
            "netrc path must be normalized"
        );
        let parent = selected
            .parent()
            .context("netrc file requires a private parent directory")?;
        let name = selected
            .file_name()
            .context("netrc file requires a filename")?;
        ensure!(
            selected.as_os_str() == configured()?.as_ref().as_os_str(),
            "explicit --netrc-file must exactly match the absolute native Nix netrc-file setting"
        );
        Ok(NetrcEdit {
            host: &self.0,
            parent,
            name,
        })
    }
}

impl Editor {
    fn open(edit: &NetrcEdit<'_>) -> Result<Self> {
        use rustix::fs::{FlockOperation, Mode, OFlags, flock, open, openat};
        // The caller may have waited for interactive input since selection.
        let uid = edit_uid()?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut parent =
            File::from(open("/", flags, Mode::empty()).context("unable to open netrc parent")?);
        // The absolute path was checked above. Descend from the open root.
        for name in edit.parent.iter().skip(1) {
            // Ancestor UIDs can be unmapped in user namespaces. The
            // no-follow traversal anchors the final private directory;
            // that directory and the target still require our UID.
            validate_ancestor_mode(parent.metadata()?.mode())?;
            parent = File::from(
                openat(&parent, name, flags, Mode::empty())
                    .context("netrc parent must contain no symlinks")?,
            );
        }
        validate_parent(&parent.metadata()?, uid)?;
        flock(&parent, FlockOperation::LockExclusive).context("unable to lock netrc directory")?;
        validate_parent(&parent.metadata()?, uid)?;
        let mut editor = Self {
            parent,
            name: edit.name.to_owned(),
            uid,
            original: None,
            text: String::new(),
        };
        if let Some(mut file) = editor.open_target()? {
            let metadata = file.metadata()?;
            validate_file(&metadata, uid)?;
            file.read_to_string(&mut editor.text)
                .context("unable to read selected netrc")?;
            ensure!(
                same_file(&metadata, &file.metadata()?),
                "selected netrc changed while reading"
            );
            editor.original = Some(metadata);
        }
        Ok(editor)
    }

    fn open_target(&self) -> Result<Option<File>> {
        use rustix::fs::{Mode, OFlags, openat};
        match openat(
            &self.parent,
            &self.name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(File::from(fd))),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(_) => bail!("selected netrc must be an accessible regular file without symlinks"),
        }
    }

    fn write(&self, text: &str) -> Result<()> {
        // The descriptor anchors creation and rename to the verified private
        // directory, even if an ancestor is renamed while the command runs.
        validate_parent(&self.parent.metadata()?, self.uid)?;
        use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);
        let (temporary_name, mut temporary) = loop {
            let name = format!(
                ".strata-netrc-{}-{}",
                std::process::id(),
                NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
            );
            match openat(
                &self.parent,
                name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            ) {
                Ok(fd) => break (name, File::from(fd)),
                Err(rustix::io::Errno::EXIST) => continue,
                Err(error) => {
                    return Err(error).context("unable to create private netrc temporary file");
                }
            }
        };
        let result = (|| -> Result<()> {
            temporary
                .write_all(text.as_bytes())
                .context("unable to write private netrc temporary file")?;
            temporary
                .sync_all()
                .context("unable to synchronize netrc temporary file")?;
            validate_file(&temporary.metadata()?, self.uid)?;
            let current = self
                .open_target()?
                .map(|file| file.metadata())
                .transpose()?;
            let unchanged = match (&self.original, current) {
                (None, None) => true,
                (Some(original), Some(current)) => same_file(original, &current),
                _ => false,
            };
            ensure!(
                unchanged,
                "selected netrc changed; retry the credential edit"
            );
            validate_parent(&self.parent.metadata()?, self.uid)?;
            rustix::fs::renameat(
                &self.parent,
                temporary_name.as_str(),
                &self.parent,
                &self.name,
            )
            .context("unable to atomically replace selected netrc")
        })();
        if let Err(error) = result {
            let _ = unlinkat(&self.parent, temporary_name.as_str(), AtFlags::empty());
            return Err(error);
        }
        self.parent
            .sync_all()
            .context("unable to synchronize netrc parent directory")
    }
}

fn quoted(value: &str) -> String {
    let mut result = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            other => result.push(other),
        }
    }
    result.push('"');
    result
}

pub fn login(
    authority: &str,
    configured: &Path,
    selected: &Path,
    username: &str,
    password: &str,
) -> Result<()> {
    RegistryHost::parse(authority)?.login(configured, selected, username, password)
}

pub fn logout(authority: &str, configured: &Path, selected: &Path) -> Result<bool> {
    RegistryHost::parse(authority)?.logout(configured, selected)
}

impl RegistryHost {
    pub fn login(
        &self,
        configured: &Path,
        selected: &Path,
        username: &str,
        password: &str,
    ) -> Result<()> {
        self.edit(selected, || Ok(configured))?
            .login(username, password)
    }

    pub fn logout(&self, configured: &Path, selected: &Path) -> Result<bool> {
        self.edit(selected, || Ok(configured))?.logout()
    }
}

/// A login name checked before acquiring a password.
pub struct LoginUsername<'a>(&'a str);

impl<'a> LoginUsername<'a> {
    pub fn parse(username: &'a str) -> Result<Self> {
        NetrcEdit::validate_username(username)?;
        Ok(Self(username))
    }
}

impl NetrcEdit<'_> {
    /// Check that a login name can be stored and used for HTTP Basic authentication.
    pub fn validate_username(username: &str) -> Result<()> {
        ensure!(!username.is_empty(), "username is required");
        validate_basic_username(username)
    }

    pub fn login(&self, username: &str, password: &str) -> Result<()> {
        self.login_as(LoginUsername::parse(username)?, password)
    }

    /// Save credentials for a username checked before prompting for the password.
    pub fn login_as(&self, username: LoginUsername<'_>, password: &str) -> Result<()> {
        let username = username.0;
        ensure!(
            !password.is_empty() && !password.contains('\0'),
            "registry password must be nonempty and contain no NUL bytes"
        );
        let editor = Editor::open(self)?;
        let document = Document::parse(&editor.text)?;
        document.check_editable()?;
        let mut text = editor.text.clone();
        if let Some(entry) = document.selected(self.host) {
            let mut replacements = vec![
                (document.tokens[entry.login].span.clone(), quoted(username)),
                (
                    document.tokens[entry.password].span.clone(),
                    quoted(password),
                ),
            ];
            replacements.sort_by_key(|(span, _)| std::cmp::Reverse(span.start));
            for (span, value) in replacements {
                text.replace_range(span, &value);
            }
        } else {
            let stanza = format!(
                "machine {}\nlogin {}\npassword {}\n",
                quoted(self.host),
                quoted(username),
                quoted(password)
            );
            if let Some(default) = document.entries.iter().find(|entry| entry.host.is_none()) {
                let position = document.tokens[default.tokens.start].span.start;
                let separator = if position > 0 && !text[..position].ends_with('\n') {
                    "\n"
                } else {
                    ""
                };
                text.insert_str(position, &format!("{separator}{stanza}"));
            } else {
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str(&stanza);
            }
        }

        if text != editor.text {
            editor.write(&text)?;
        }
        Ok(())
    }

    pub fn logout(&self) -> Result<bool> {
        let editor = Editor::open(self)?;
        let document = Document::parse(&editor.text)?;
        document.check_editable()?;
        let Some(entry) = document.selected(self.host) else {
            return Ok(false);
        };
        let mut text = editor.text.clone();
        for token in document.tokens[entry.tokens.clone()].iter().rev() {
            text.replace_range(token.span.clone(), "");
        }
        editor.write(&text)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    #[test]
    fn host_selection_quotes_comments_and_no_default() {
        let text = "# registry credentials\nmachine other.example login other password unrelated\ndefault login broad password never-send\nmachine registry.example login \"user name\" password \"p a\\\"ss\" # comment\n";
        assert_eq!(
            parse(text, "registry.example:5443").unwrap(),
            RegistryAuth::Basic("user name".into(), "p a\"ss".into())
        );
        assert_eq!(
            parse(text, "missing.example").unwrap(),
            RegistryAuth::Anonymous
        );
        assert_eq!(hostname("[::1]:5000"), "::1");
    }

    #[test]
    fn first_matching_machine_transfers_its_login_and_password() {
        let document = Document::parse(
            "machine REGISTRY.example password first login user\n\
             machine registry.example login other password second",
        )
        .unwrap();
        let first = &document.entries[0];
        let login = document.tokens[first.login].value.as_ptr();
        let password = document.tokens[first.password].value.as_ptr();
        let RegistryAuth::Basic(user, secret) =
            document.into_auth("registry.example:5443").unwrap()
        else {
            panic!("expected the first machine");
        };
        assert_eq!((user.as_str(), secret.as_str()), ("user", "first"));
        assert_eq!((user.as_ptr(), secret.as_ptr()), (login, password));
    }

    #[test]
    fn optional_file_and_strict_stanzas() {
        assert_eq!(
            registry_auth("example.com", "").unwrap(),
            RegistryAuth::Anonymous
        );
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(
            registry_auth("example.com", temp.path().join("absent").to_str().unwrap()).unwrap(),
            RegistryAuth::Anonymous
        );
        assert!(parse("machine example.com login user", "example.com").is_err());
        let error = parse(
            "machine example.com login user password \"secret",
            "example.com",
        )
        .unwrap_err()
        .to_string();
        assert!(!error.contains("secret"));
    }

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.path().canonicalize().unwrap().join("registry.netrc");
        (dir, file)
    }
    fn nonroot() -> bool {
        rustix::process::geteuid().as_raw() != 0
    }

    #[test]
    fn only_the_selected_login_must_be_representable_as_basic_auth() {
        let (_dir, file) = fixture();
        std::fs::write(
            &file,
            "machine other.example login \"other:name\" password unrelated\n\
             machine registry.example login user password a:b:c\n\
             machine empty.example login \"\" password password\n",
        )
        .unwrap();
        let path = file.to_str().unwrap();
        assert!(status("other.example", &file).unwrap());
        assert!(registry_auth("other.example:5443", path).is_err());
        assert_eq!(
            registry_auth("empty.example", path).unwrap(),
            RegistryAuth::Basic(String::new(), "password".into())
        );
        assert_eq!(
            registry_auth("registry.example", path).unwrap(),
            RegistryAuth::Basic("user".into(), "a:b:c".into())
        );
        assert_eq!(
            registry_auth("missing.example", path).unwrap(),
            RegistryAuth::Anonymous
        );
    }

    #[test]
    fn login_reserves_colons_for_the_password() {
        if !nonroot() {
            return;
        }
        let (_dir, file) = fixture();
        let host = RegistryHost::parse("registry.example").unwrap();
        let edit = host.edit(&file, || Ok(&file)).unwrap();
        for name in ["", "user:name", "user\0name"] {
            assert!(edit.login(name, "password").is_err());
        }
        for password in ["", "a\0b"] {
            let name = LoginUsername::parse("user name").unwrap();
            assert!(edit.login_as(name, password).is_err());
        }
        assert!(!file.exists());
        edit.login_as(LoginUsername::parse("user name").unwrap(), "a:b:c")
            .unwrap();
        assert_eq!(
            registry_auth("registry.example", file.to_str().unwrap()).unwrap(),
            RegistryAuth::Basic("user name".into(), "a:b:c".into())
        );
    }

    #[test]
    fn private_login_replace_logout_preserves_unrelated_bytes() {
        if !nonroot() {
            return;
        }
        let (_dir, file) = fixture();
        let original = "# header\n# untouched\nmachine other.example login other password unchanged\ndefault login broad password never\n";
        std::fs::write(&file, original).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        login(
            "oci://registry.example:5000",
            &file,
            &file,
            "user name",
            "p a\"ss\\word\n",
        )
        .unwrap();
        let first = std::fs::read_to_string(&file).unwrap();
        assert!(first.starts_with(
            "# header\n# untouched\nmachine other.example login other password unchanged\n"
        ));
        assert!(first.ends_with("default login broad password never\n"));
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert!(status("registry.example:5000", &file).unwrap());
        assert!(!status("missing.example", &file).unwrap());
        assert_eq!(
            registry_auth("registry.example", file.to_str().unwrap()).unwrap(),
            RegistryAuth::Basic("user name".into(), "p a\"ss\\word\n".into())
        );
        let with_comment = first.replace(
            "login \"user name\"",
            "login \"user name\" # keep target comment",
        );
        std::fs::write(&file, &with_comment).unwrap();
        login(
            "registry.example",
            &file,
            &file,
            "replacement",
            "new password",
        )
        .unwrap();
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .contains("# keep target comment")
        );
        assert!(logout("registry.example", &file, &file).unwrap());
        let after = std::fs::read_to_string(&file).unwrap();
        assert!(after.starts_with(
            "# header\n# untouched\nmachine other.example login other password unchanged\n"
        ));
        assert!(after.ends_with("default login broad password never\n"));
        assert!(after.contains("# keep target comment"));
        assert!(!logout("registry.example", &file, &file).unwrap());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), after);
    }

    #[test]
    fn invalid_edit_paths_precede_settings() {
        let host = RegistryHost::parse("registry.example").unwrap();
        for path in [
            "relative",
            "/",
            "/private/./netrc",
            "/private/../netrc",
            "/private/netrc/",
        ] {
            assert!(
                host.edit(Path::new(path), || -> Result<PathBuf> {
                    panic!("unexpected settings query for {path}")
                })
                .is_err()
            );
        }
    }

    #[test]
    fn standalone_edits_require_exact_normalized_paths() {
        let (_dir, file) = fixture();
        let dotted = file.parent().unwrap().join("./registry.netrc");
        assert_eq!(file, dotted);
        for (configured, selected) in [(&dotted, &file), (&dotted, &dotted)] {
            assert!(login("registry.example", configured, selected, "u", "p").is_err());
            assert!(logout("registry.example", configured, selected).is_err());
        }
        assert!(!file.exists());
    }

    #[test]
    fn explicit_private_file_checks() {
        if !nonroot() {
            return;
        }
        let (dir, file) = fixture();
        let other = dir.path().join("different.netrc");
        assert!(login("registry.example", &file, &other, "u", "p").is_err());
        assert!(!other.exists());
        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(login("registry.example", &file, &file, "u", "p").is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            validate_file(
                &std::fs::metadata(&file).unwrap(),
                rustix::process::geteuid().as_raw() + 1
            )
            .is_err()
        );
        let link = dir.path().join("link.netrc");
        symlink(&file, &link).unwrap();
        assert!(login("registry.example", &link, &link, "u", "p").is_err());
        let linked_parent = dir.path().join("linked");
        symlink(dir.path(), &linked_parent).unwrap();
        let nested = linked_parent.join("registry.netrc");
        assert!(login("registry.example", &nested, &nested, "u", "p").is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(login("registry.example", &file, &file, "u", "p").is_err());
    }

    #[test]
    fn ambiguous_or_unsupported_files_are_unchanged() {
        if !nonroot() {
            return;
        }
        for original in [
            "machine registry.example login u password p\nmachine REGISTRY.EXAMPLE login u password p\n",
            "machine registry.example login u password p\nmacdef unsupported\n",
        ] {
            let (_dir, file) = fixture();
            std::fs::write(&file, original).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(login("registry.example", &file, &file, "new", "secret").is_err());
            assert!(logout("registry.example", &file, &file).is_err());
            assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
        }
    }

    #[test]
    fn creates_private_file_and_selects_ipv6_without_port() {
        if !nonroot() {
            return;
        }
        let (_dir, file) = fixture();
        assert!(!logout("registry.example", &file, &file).unwrap());
        assert!(!file.exists());
        login("oci+http://[::1]:5000", &file, &file, "user", "password").unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert!(status("[::1]:5000", &file).unwrap());
        assert_eq!(
            registry_auth("[::1]:5000", file.to_str().unwrap()).unwrap(),
            RegistryAuth::Basic("user".into(), "password".into())
        );
        assert!(logout("[::1]:5000", &file, &file).unwrap());
        assert!(!status("[::1]:5000", &file).unwrap());
    }

    #[test]
    fn refuses_nonregular_targets_and_observed_changes() {
        if !nonroot() {
            return;
        }
        let (dir, file) = fixture();
        std::fs::create_dir(&file).unwrap();
        assert!(login("registry.example", &file, &file, "user", "password").is_err());
        std::fs::remove_dir(&file).unwrap();
        login("registry.example", &file, &file, "user", "password").unwrap();
        let host = RegistryHost::parse("registry.example").unwrap();
        let edit = host.edit(&file, || Ok(&file)).unwrap();
        let editor = Editor::open(&edit).unwrap();
        let external = "# another ordinary editor changed this file\n";
        std::fs::write(&file, external).unwrap();
        assert!(editor.write("replacement").is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), external);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn ancestor_permissions_allow_normal_namespace_roots() {
        assert!(validate_ancestor_mode(0o750).is_ok());
        assert!(validate_ancestor_mode(0o1777).is_ok());
        assert!(validate_ancestor_mode(0o775).is_err());
        assert!(validate_ancestor_mode(0o777).is_err());
    }
}
