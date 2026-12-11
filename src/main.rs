use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::{
    io::{IsTerminal, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use strata::{
    Compression, PreparedSource, Registry, TransportSettings, file_identity, publish_cache, runtime,
};

#[derive(Parser)]
#[command(
    version,
    about = "Publish Nix sources and caches through OCI registries"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}
#[derive(Subcommand)]
enum Commands {
    /// Publish and fetch exact source trees
    Source {
        #[command(subcommand)]
        command: SourceCommand,
    },
    /// Publish a native locked flake snapshot
    Flake {
        #[command(subcommand)]
        command: FlakeCommand,
    },
    /// Translate standard binary caches (native nix copy is preferred)
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Manage local credentials in Nix's configured netrc file
    Registry {
        #[command(subcommand)]
        command: RegistryCommand,
    },
}
#[derive(Subcommand)]
enum SourceCommand {
    /// Publish one exact tree; prints its immutable OCI reference
    Publish {
        #[arg(long, value_name = "OCI_REFERENCE")]
        to: String,
        path: PathBuf,
        /// Standard NAR transport codec
        #[arg(long, value_enum, default_value = "zstd")]
        compression: Compression,
    },
    /// Fetch a source as a native NAR on stdout
    Fetch { reference: String },
}
#[derive(Subcommand)]
enum FlakeCommand {
    /// Archive without changing locks, then publish that exact root snapshot
    Publish {
        #[arg(long, value_name = "OCI_REFERENCE")]
        to: String,
        #[arg(default_value = ".")]
        flake: String,
        /// Standard NAR transport codec
        #[arg(long, value_enum, default_value = "zstd")]
        compression: Compression,
    },
}
#[derive(Subcommand)]
enum CacheCommand {
    /// Verify a none/zstd/xz cache closure and publish zstd OCI packages
    Import {
        #[arg(long, value_name = "OCI_REPOSITORY")]
        to: String,
        directory: PathBuf,
    },
    /// Export a native store closure and import it into OCI
    Publish {
        #[arg(long, value_name = "OCI_REPOSITORY")]
        to: String,
        #[arg(required=true,num_args=1..,value_name="STORE_PATH")]
        paths: Vec<String>,
    },
    /// Read one native cache metadata or NAR object to stdout
    Get { repository: String, key: String },
}
#[derive(Subcommand)]
enum RegistryCommand {
    /// Save credentials locally; the next registry operation verifies access
    Login {
        host: String,
        /// Explicit target; must match Nix's resolved netrc-file setting
        #[arg(long)]
        netrc_file: PathBuf,
        #[arg(long)]
        username: Option<String>,
        /// Read the password or PAT from stdin instead of a no-echo TTY prompt
        #[arg(long)]
        password_stdin: bool,
    },
    /// Remove this host's credentials from the explicitly selected native file
    Logout {
        host: String,
        #[arg(long)]
        netrc_file: PathBuf,
    },
    /// Report local credential presence without contacting the registry
    Status { host: String },
}
fn nix_setting_output(output: &[u8]) -> Result<String> {
    let path = std::str::from_utf8(output)
        .context("Nix setting is not UTF-8")?
        .trim_end_matches(['\r', '\n']);
    ensure!(
        !path.contains(['\r', '\n', '\0']),
        "unexpected Nix setting output"
    );
    Ok(path.into())
}
fn nix_setting(name: &str) -> Result<String> {
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command",
            "config",
            "show",
            name,
        ])
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("read Nix {name} setting"))?;
    ensure!(
        output.status.success(),
        "unable to resolve Nix {name} setting"
    );
    nix_setting_output(&output.stdout)
}
fn transport_settings() -> Result<TransportSettings> {
    Ok(TransportSettings {
        netrc_file: nix_setting("netrc-file")?,
        ca_file: nix_setting("ssl-cert-file")?,
        connect_timeout: nix_setting("connect-timeout")?
            .parse()
            .context("invalid Nix connect-timeout")?,
        stalled_download_timeout: nix_setting("stalled-download-timeout")?
            .parse()
            .context("invalid Nix stalled-download-timeout")?,
    })
}
fn dump_tree(path: &Path) -> Result<std::fs::File> {
    let mut file = tempfile::tempfile()?;
    let status = Command::new("nix-store")
        .arg("--dump")
        .arg(path)
        .stdout(Stdio::from(file.try_clone()?))
        .status()
        .context("run native nix-store --dump")?;
    ensure!(status.success(), "native source NAR export failed");
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}
fn publish_nar(
    reference: &str,
    source: PreparedSource,
    settings: &TransportSettings,
) -> Result<String> {
    runtime()?.block_on(Registry::new(reference, settings)?.publish_source(source))
}
fn publish_tree(
    reference: &str,
    path: &Path,
    compression: Compression,
    settings: &TransportSettings,
) -> Result<String> {
    publish_nar(
        reference,
        PreparedSource::new(dump_tree(path)?, compression)?,
        settings,
    )
}
fn flake_json(operation: &str, flake: &str) -> Result<serde_json::Value> {
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "flake",
            operation,
            "--json",
            "--no-update-lock-file",
            flake,
        ])
        .stderr(Stdio::inherit())
        .output()
        .context("run native flake snapshot command")?;
    ensure!(
        output.status.success(),
        "native flake snapshot failed; ensure every input is locked and available"
    );
    serde_json::from_slice(&output.stdout).context("invalid native flake snapshot output")
}
fn require_root_flake(metadata: &serde_json::Value) -> Result<()> {
    for key in ["resolved", "locked"] {
        if let Some(dir) = metadata.get(key).and_then(|attrs| attrs.get("dir")) {
            ensure!(
                dir.as_str() == Some(""),
                "flake publish supports the repository root only; the selected flake has a subdirectory"
            );
        }
    }
    Ok(())
}
fn snapshot_path(value: &serde_json::Value) -> Result<&Path> {
    Ok(Path::new(
        value
            .get("path")
            .and_then(|p| p.as_str())
            .context("native flake snapshot omitted root path")?,
    ))
}
fn uri_value(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}
fn source_metadata(
    reference: String,
    nar_hash: &str,
    metadata: Option<&serde_json::Value>,
) -> String {
    let mut attrs = vec![format!("narHash={}", uri_value(nar_hash))];
    if let Some(locked) = metadata.and_then(|m| m.get("locked")) {
        for name in ["rev", "revCount", "lastModified"] {
            if let Some(value) = locked.get(name) {
                let value = match value {
                    serde_json::Value::String(s) => Some(s.clone()),
                    serde_json::Value::Number(n) => Some(n.to_string()),
                    _ => None,
                };
                if let Some(value) = value {
                    attrs.push(format!("{name}={}", uri_value(&value)));
                }
            }
        }
    }
    format!("{reference}?{}", attrs.join("&"))
}
fn source_reference(reference: &str) -> Result<(&str, Option<String>)> {
    let Some((transport, query)) = reference.split_once('?') else {
        return Ok((reference, None));
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut nar_hash = None;
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        ensure!(
            matches!(
                name.as_ref(),
                "narHash" | "rev" | "revCount" | "lastModified"
            ),
            "unsupported source URI attribute"
        );
        ensure!(
            seen.insert(name.to_string()),
            "duplicate source URI attribute"
        );
        if name == "narHash" {
            nar_hash = Some(value.into_owned());
        }
    }
    Ok((transport, nar_hash))
}
fn fetched_source(
    reference: &str,
    settings: &TransportSettings,
) -> Result<(std::fs::File, String)> {
    let (transport, expected) = source_reference(reference)?;
    let (mut file, digest) = runtime()?.block_on(strata::source_get(transport, settings))?;
    if let Some(expected) = expected {
        let actual = file_identity(&mut file)?.sri();
        ensure!(
            expected == actual,
            "source narHash does not match fetched native NAR"
        );
        file.seek(SeekFrom::Start(0))?;
    }
    Ok((file, digest))
}
fn login_username(value: Option<String>) -> Result<String> {
    if let Some(value) = value {
        ensure!(!value.is_empty(), "username is required");
        return Ok(value);
    }
    ensure!(
        std::io::stdin().is_terminal(),
        "--username is required without an interactive terminal"
    );
    eprint!("Username: ");
    std::io::stderr().flush()?;
    let mut value = String::new();
    std::io::stdin().read_line(&mut value)?;
    let value = value.trim_end_matches(['\r', '\n']).to_owned();
    ensure!(!value.is_empty(), "username is required");
    Ok(value)
}
fn login_password(from_stdin: bool) -> Result<String> {
    let value = if from_stdin {
        let mut value = String::new();
        std::io::stdin()
            .read_to_string(&mut value)
            .context("read password from stdin")?;
        if value.ends_with('\n') {
            value.pop();
        }
        if value.ends_with('\r') {
            value.pop();
        }
        value
    } else {
        ensure!(
            std::io::stdin().is_terminal(),
            "use --password-stdin without an interactive terminal"
        );
        rpassword::prompt_password("Password or PAT: ").context("read password from terminal")?
    };
    ensure!(!value.is_empty(), "password or PAT is required");
    Ok(value)
}
fn validate_login_input(command: &Commands, interactive: bool) -> Result<()> {
    if let Commands::Registry {
        command:
            RegistryCommand::Login {
                username,
                password_stdin,
                ..
            },
    } = command
    {
        ensure!(
            username.as_ref().is_none_or(|u| !u.is_empty()),
            "username is required"
        );
        ensure!(
            interactive || username.is_some(),
            "--username is required without an interactive terminal"
        );
        ensure!(
            interactive || *password_stdin,
            "use --password-stdin without an interactive terminal"
        );
    }
    Ok(())
}
fn main() -> Result<()> {
    // Clap handles help, version and invalid invocations before consulting Nix.
    let cli = Cli::parse();
    validate_login_input(&cli.command, std::io::stdin().is_terminal())?;
    let settings = match &cli.command {
        // Credential management resolves only the native credential path.
        Commands::Registry { .. } => TransportSettings {
            netrc_file: nix_setting("netrc-file")?,
            ..Default::default()
        },
        _ => transport_settings()?,
    };
    match cli.command {
        Commands::Source {
            command:
                SourceCommand::Publish {
                    to,
                    path,
                    compression,
                },
        } => println!("{}", publish_tree(&to, &path, compression, &settings)?),
        Commands::Source {
            command: SourceCommand::Fetch { reference },
        } => {
            let (mut file, digest) = fetched_source(&reference, &settings)?;
            std::io::copy(&mut file, &mut std::io::stdout().lock())?;
            eprintln!("{digest}");
        }
        Commands::Flake {
            command:
                FlakeCommand::Publish {
                    to,
                    flake,
                    compression,
                },
        } => {
            let archive = flake_json("archive", &flake)?;
            let metadata = flake_json("metadata", &flake)?;
            require_root_flake(&metadata)?;
            let source = PreparedSource::new(dump_tree(snapshot_path(&archive)?)?, compression)?;
            let hash = source.nar_hash();
            let hash_matches =
                metadata.pointer("/locked/narHash").and_then(|h| h.as_str()) == Some(hash.as_str());
            let verified_metadata = if metadata.get("path").is_some() {
                ensure!(
                    snapshot_path(&archive)? == snapshot_path(&metadata)? || hash_matches,
                    "flake root changed while preparing its snapshot; retry with an immutable input"
                );
                Some(&metadata)
            } else if hash_matches {
                Some(&metadata)
            } else {
                None
            };
            let published = publish_nar(&to, source, &settings)?;
            println!("{}", source_metadata(published, &hash, verified_metadata));
        }
        Commands::Cache {
            command: CacheCommand::Import { to, directory },
        } => {
            for reference in runtime()?.block_on(publish_cache(&to, &settings, &directory))? {
                println!("{reference}");
            }
        }
        Commands::Cache {
            command: CacheCommand::Publish { to, paths },
        } => {
            let directory = tempfile::tempdir()?;
            let destination = format!("file://{}?compression=zstd", directory.path().display());
            let status = Command::new("nix")
                .args([
                    "--extra-experimental-features",
                    "nix-command",
                    "copy",
                    "--to",
                    &destination,
                ])
                .args(paths)
                .status()?;
            ensure!(status.success(), "native closure export failed");
            for reference in runtime()?.block_on(publish_cache(&to, &settings, directory.path()))? {
                println!("{reference}");
            }
        }
        Commands::Cache {
            command: CacheCommand::Get { repository, key },
        } => {
            let mut file = runtime()?.block_on(strata::cache_get(&repository, &settings, &key))?;
            std::io::copy(&mut file, &mut std::io::stdout().lock())?;
        }
        Commands::Registry {
            command:
                RegistryCommand::Login {
                    host,
                    netrc_file: selected,
                    username,
                    password_stdin,
                },
        } => {
            ensure!(
                Path::new(&settings.netrc_file) == selected,
                "--netrc-file must match the native Nix netrc-file setting"
            );
            let username = login_username(username)?;
            let password = login_password(password_stdin)?;
            strata::registry_login(
                &host,
                Path::new(&settings.netrc_file),
                &selected,
                &username,
                &password,
            )?;
            println!("Credentials saved locally; registry access has not been verified.");
        }
        Commands::Registry {
            command:
                RegistryCommand::Logout {
                    host,
                    netrc_file: selected,
                },
        } => {
            if strata::registry_logout(&host, Path::new(&settings.netrc_file), &selected)? {
                println!("Credentials removed locally.");
            } else {
                println!("No matching local credentials.");
            }
        }
        Commands::Registry {
            command: RegistryCommand::Status { host },
        } => {
            if strata::registry_status(&host, Path::new(&settings.netrc_file))? {
                println!("Credentials configured in the native Nix netrc file.");
            } else {
                println!("Credentials absent from the native Nix netrc file.");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nix_resolved_netrc_path() {
        assert_eq!(
            nix_setting_output(b"/secure/registry credentials.netrc\n").unwrap(),
            "/secure/registry credentials.netrc"
        );
        assert!(nix_setting_output(b"first\nsecond\n").is_err());
    }
    #[test]
    fn command_parse_and_help() {
        use clap::error::ErrorKind;
        assert_eq!(
            Cli::try_parse_from(["strata", "--help"])
                .err()
                .unwrap()
                .kind(),
            ErrorKind::DisplayHelp
        );
        assert_eq!(
            Cli::try_parse_from(["strata", "--version"])
                .err()
                .unwrap()
                .kind(),
            ErrorKind::DisplayVersion
        );
        assert!(
            Cli::try_parse_from([
                "strata",
                "source",
                "publish",
                "--to",
                "oci://example.com/tree:tag",
                "."
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "strata",
                "flake",
                "publish",
                "--to",
                "oci://example.com/tree:tag"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "strata",
                "registry",
                "login",
                "example.com",
                "--netrc-file",
                "/private/netrc",
                "--username",
                "user",
                "--password-stdin"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "strata",
                "cache",
                "publish",
                "--to",
                "oci://example.com/cache"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "strata",
                "registry",
                "login",
                "example.com",
                "--password",
                "value"
            ])
            .is_err()
        );
    }
    #[test]
    fn noninteractive_login_requires_explicit_input() {
        let cli = Cli::try_parse_from([
            "strata",
            "registry",
            "login",
            "example.com",
            "--netrc-file",
            "/private/netrc",
        ])
        .unwrap();
        assert!(validate_login_input(&cli.command, false).is_err());
        let cli = Cli::try_parse_from([
            "strata",
            "registry",
            "login",
            "example.com",
            "--netrc-file",
            "/private/netrc",
            "--username",
            "user",
            "--password-stdin",
        ])
        .unwrap();
        validate_login_input(&cli.command, false).unwrap();
    }
    #[test]
    fn returned_source_uri_attributes() {
        let (transport, hash) = source_reference(
            "oci://example.com/tree@sha256:abc?narHash=sha256-a%2Bb%3D&revCount=3",
        )
        .unwrap();
        assert_eq!(transport, "oci://example.com/tree@sha256:abc");
        assert_eq!(hash.as_deref(), Some("sha256-a+b="));
    }
    #[test]
    fn archived_root_and_metadata() {
        let archive = serde_json::json!({"path":"/nix/store/exact-source"});
        assert_eq!(
            source_metadata(
                "oci://example.com/tree@sha256:abc".into(),
                "sha256-a+b=",
                None
            ),
            "oci://example.com/tree@sha256:abc?narHash=sha256-a%2Bb%3D"
        );
        assert_eq!(
            snapshot_path(&archive).unwrap(),
            Path::new("/nix/store/exact-source")
        );
        assert_eq!(
            source_metadata(
                "oci://example.com/tree@sha256:abc".into(),
                "sha256-a+b=",
                Some(
                    &serde_json::json!({"locked":{"narHash":"sha256-a+b=","lastModified":42,"rev":"abc"}})
                )
            ),
            "oci://example.com/tree@sha256:abc?narHash=sha256-a%2Bb%3D&rev=abc&lastModified=42"
        );
    }
}
