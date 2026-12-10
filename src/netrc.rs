use anyhow::{Context, Result, bail, ensure};
use oci_client::secrets::RegistryAuth;

// Nix/curl machine matching uses the hostname, without the registry port.
fn hostname(authority: &str) -> &str {
    if let Some(ipv6) = authority.strip_prefix('[') {
        return ipv6.split_once(']').map_or(ipv6, |(host, _)| host);
    }
    authority
        .split_once(':')
        .map_or(authority, |(host, _)| host)
}

// Ordinary machine/default stanzas with login, password and optional account.
// Defaults are parsed but never sent. Macros and unknown directives fail closed.
fn tokens(text: &str) -> Result<Vec<String>> {
    let mut result = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        if c == '#' {
            for next in chars.by_ref() {
                if next == '\n' {
                    break;
                }
            }
            continue;
        }
        let mut token = String::new();
        let mut quoted = false;
        let mut next = Some(c);
        while let Some(c) = next {
            match c {
                '"' => quoted = !quoted,
                '\\' => {
                    let escaped = chars
                        .next()
                        .context("unfinished escape in Nix netrc file")?;
                    token.push(match escaped {
                        'n' if quoted => '\n',
                        'r' if quoted => '\r',
                        't' if quoted => '\t',
                        other => other,
                    });
                }
                c if c.is_whitespace() && !quoted => break,
                other => token.push(other),
            }
            next = chars.next();
        }
        ensure!(!quoted, "unfinished quote in Nix netrc file");
        result.push(token);
    }
    Ok(result)
}

#[derive(Default)]
struct Entry {
    host: Option<String>,
    login: Option<String>,
    password: Option<String>,
}
fn finish(entry: Entry, target: &str, selected: &mut Option<RegistryAuth>) -> Result<()> {
    let login = entry.login.context("missing login in Nix netrc stanza")?;
    let password = entry
        .password
        .context("missing password in Nix netrc stanza")?;
    if selected.is_none()
        && entry
            .host
            .is_some_and(|host| host.eq_ignore_ascii_case(target))
    {
        *selected = Some(RegistryAuth::Basic(login, password));
    }
    Ok(())
}
fn parse(text: &str, authority: &str) -> Result<RegistryAuth> {
    let target = hostname(authority);
    let mut words = tokens(text)?.into_iter();
    let mut current = None;
    let mut selected = None;
    while let Some(word) = words.next() {
        match word.as_str() {
            "machine" | "default" => {
                if let Some(entry) = current.take() {
                    finish(entry, target, &mut selected)?;
                }
                current = Some(Entry {
                    host: if word == "machine" {
                        Some(
                            words
                                .next()
                                .context("missing machine hostname in Nix netrc file")?,
                        )
                    } else {
                        None
                    },
                    ..Default::default()
                });
            }
            "login" | "password" | "account" => {
                let entry = current
                    .as_mut()
                    .context("credential outside a Nix netrc stanza")?;
                let value = words.next().context("missing value in Nix netrc file")?;
                match word.as_str() {
                    "login" => ensure!(
                        entry.login.replace(value).is_none(),
                        "duplicate login in Nix netrc stanza"
                    ),
                    "password" => ensure!(
                        entry.password.replace(value).is_none(),
                        "duplicate password in Nix netrc stanza"
                    ),
                    _ => {}
                }
            }
            _ => bail!(
                "unsupported directive in Nix netrc file; use machine, login and password stanzas"
            ),
        }
    }
    if let Some(entry) = current {
        finish(entry, target, &mut selected)?;
    }
    Ok(selected.unwrap_or(RegistryAuth::Anonymous))
}
pub fn registry_auth(authority: &str, netrc_file: &str) -> Result<RegistryAuth> {
    if netrc_file.is_empty() {
        return Ok(RegistryAuth::Anonymous);
    }
    match std::fs::read_to_string(netrc_file) {
        Ok(text) => parse(&text, authority),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(RegistryAuth::Anonymous),
        Err(_) => bail!("unable to read configured Nix netrc file"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
