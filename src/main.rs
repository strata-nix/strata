use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::{
    io::{IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use strata::{Compression, LoginUsername, PreparedSource, Registry, TransportSettings, runtime};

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
        /// Registry tag destination without a digest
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
        /// Registry tag destination without a digest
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
        #[arg(long, value_parser = setting_path)]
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
        #[arg(long, value_parser = setting_path)]
        netrc_file: PathBuf,
    },
    /// Report local credential presence without contacting the registry
    Status { host: String },
}
fn setting_path(path: &str) -> Result<PathBuf> {
    ensure!(
        !path.contains(['\r', '\n', '\0']),
        "unexpected character in Nix setting path"
    );
    Ok(path.into())
}

fn nix_setting_output(output: &[u8]) -> Result<PathBuf> {
    let value = std::str::from_utf8(output).context("Nix setting is not UTF-8")?;
    setting_path(value.trim_end_matches(['\r', '\n']))
}
const HELPER_SETTING: &str = "strata-credential-helpers";

fn nix_setting(name: &str) -> Result<PathBuf> {
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command",
            "config",
            "show",
            name,
        ])
        .output()
        .with_context(|| format!("read Nix {name} setting"))?;
    std::io::stderr().write_all(&output.stderr)?;
    ensure!(
        output.status.success(),
        "unable to resolve Nix {name} setting"
    );
    nix_setting_output(&output.stdout)
}
fn transport_settings() -> Result<(
    TransportSettings,
    strata::NarRecoverySettings,
    bool,
    Option<bool>,
)> {
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command",
            "config",
            "show",
            "--json",
        ])
        .output()
        .context("read Nix transfer settings")?;
    std::io::stderr().write_all(&output.stderr)?;
    ensure!(
        output.status.success(),
        "unable to resolve Nix transfer settings"
    );
    // The full configuration can contain unrelated secrets. Never print it.
    let config = serde_json::from_slice(&output.stdout)?;
    let (settings, policy) = parse_transport_settings(&config)?;
    let compat = config
        .get("nix-219-compat")
        .map(|setting| {
            setting["value"]
                .as_bool()
                .context("invalid nix-219-compat setting")
        })
        .transpose()?;
    Ok((
        settings,
        policy,
        config.get(HELPER_SETTING).is_some(),
        compat,
    ))
}

fn parse_transport_settings(
    config: &serde_json::Value,
) -> Result<(TransportSettings, strata::NarRecoverySettings)> {
    let value = |name: &str| &config[name]["value"];
    let path = |name: &str| -> Result<std::sync::Arc<str>> {
        let raw = value(name)
            .as_str()
            .with_context(|| format!("invalid Nix {name}"))?;
        ensure!(
            !raw.contains(['\r', '\n', '\0']),
            "invalid path in Nix {name}"
        );
        Ok(if raw.is_empty() {
            Default::default()
        } else {
            raw.into()
        })
    };
    let number = |name: &str| {
        value(name)
            .as_u64()
            .with_context(|| format!("invalid Nix {name}"))
    };
    let helpers = if rustix::process::geteuid().is_root() || config.get(HELPER_SETTING).is_none() {
        strata::CredentialHelpers::default()
    } else {
        let mappings = value(HELPER_SETTING)
            .as_object()
            .context("invalid Nix helper setting")?;
        let mut pairs = String::new();
        for (host, program) in mappings {
            let program = program.as_str().context("invalid Nix helper setting")?;
            ensure!(
                !host.contains('=')
                    && !host.contains(char::is_whitespace)
                    && !program.contains(char::is_whitespace),
                "invalid Nix helper mapping"
            );
            pairs.push_str(host);
            pairs.push('=');
            pairs.push_str(program);
            pairs.push(' ');
        }
        strata::CredentialHelpers::for_cli(&pairs)?
    };
    let settings = TransportSettings {
        netrc_file: path("netrc-file")?,
        credential_helpers: helpers,
        ca_file: if value("ssl-cert-file").is_null() && config.get("ssl-cert-file").is_some() {
            Default::default()
        } else {
            path("ssl-cert-file")?
        },
        connect_timeout: number("connect-timeout")?,
        stalled_download_timeout: number("stalled-download-timeout")?,
    };
    // Standalone reads use conservative range-only recovery. Older Nix
    // installations without these options keep their single attempt.
    let policy = if config.get("filetransfer-retry-attempts").is_some() {
        strata::NarRecoverySettings {
            attempts: number("filetransfer-retry-attempts")?.try_into()?,
            delay_ms: number("filetransfer-retry-delay")?.try_into()?,
            rate_limited_delay_ms: number("filetransfer-retry-delay-rate-limited")?.try_into()?,
            max_delay_ms: number("filetransfer-retry-max-delay")?.try_into()?,
            jitter: value("filetransfer-retry-jitter")
                .as_bool()
                .context("invalid Nix retry jitter")?
                .into(),
            determinate: 0,
        }
    } else {
        Default::default()
    };
    Ok((settings, policy))
}
fn dump_nar(command: &mut Command, compression: Compression) -> Result<PreparedSource> {
    let mut child = command
        .stdout(Stdio::piped())
        .spawn()
        .context("run native source NAR export")?;
    let result = PreparedSource::from_reader(&mut child.stdout.take().unwrap(), compression);
    if result.is_err() {
        // Stop an exporter blocked on a full pipe after preparation failed.
        let _ = child.kill();
    }
    let status = child.wait();
    let source = result?;
    let status = status.context("wait for native source NAR export")?;
    ensure!(status.success(), "native source NAR export failed");
    Ok(source)
}
fn tree_dump_command(path: &Path) -> Command {
    // Legacy nix-store classifies positional arguments again after option parsing.
    let mut command = Command::new("nix-store");
    command.arg("--dump");
    if path.as_os_str().as_encoded_bytes().starts_with(b"-") {
        command.arg(Path::new(".").join(path));
    } else {
        command.arg(path);
    }
    command
}
fn dump_store_path(path: &Path, compression: Compression) -> Result<PreparedSource> {
    dump_nar(
        Command::new("nix")
            .args([
                "--extra-experimental-features",
                "nix-command",
                "store",
                "dump-path",
                "--",
            ])
            .arg(path),
        compression,
    )
}
fn source_destination(reference: &str) -> Result<(Registry<()>, Option<bool>)> {
    let target = strata::RegistryTarget::source_destination(reference)?;
    let (settings, _, _, compat) = transport_settings()?;
    Ok((target.connect_for_publication(&settings)?, compat))
}
fn flake_command(operation: &str, flake: &str) -> Command {
    let mut command = Command::new("nix");
    command.args([
        "--extra-experimental-features",
        "nix-command flakes",
        "flake",
        operation,
        "--json",
        "--no-update-lock-file",
        "--",
        flake,
    ]);
    command
}
fn flake_json(operation: &str, flake: &str) -> Result<serde_json::Value> {
    let output = flake_command(operation, flake)
        .stderr(Stdio::inherit())
        .output()
        .context("run native flake snapshot command")?;
    ensure!(
        output.status.success(),
        "native flake snapshot failed; ensure every input is locked and available"
    );
    serde_json::from_slice(&output.stdout).context("invalid native flake snapshot output")
}
fn locked_flake_url(metadata: &serde_json::Value) -> Result<&str> {
    metadata
        .get("url")
        .and_then(|url| url.as_str())
        .filter(|url| !url.is_empty())
        .context("native flake metadata omitted the locked reference")
}
fn flake_dir(attrs: &serde_json::Value) -> Result<Option<&str>> {
    attrs
        .get("dir")
        .map(|dir| dir.as_str().context("invalid native flake directory"))
        .transpose()
        .map(|dir| dir.filter(|dir| !dir.is_empty()))
}
fn native_flake_ref(reference: &str) -> Result<serde_json::Value> {
    // Native URL parsing is the authority for selector replay. Quote the
    // literal as a Nix string, including its interpolation delimiter.
    ensure!(
        !reference.chars().any(char::is_control),
        "invalid native locked flake reference"
    );
    let literal = serde_json::to_string(reference)?.replace("${", r"\${");
    let expr = format!("builtins.parseFlakeRef {literal}");
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "eval",
            "--json",
            "--expr",
            &expr,
        ])
        .stderr(Stdio::inherit())
        .output()
        .context("parse native locked flake reference")?;
    ensure!(
        output.status.success(),
        "unable to replay native locked flake reference"
    );
    serde_json::from_slice(&output.stdout).context("invalid native flake selector output")
}
/// The pinned forge schemes replace a named ref with a full commit during
/// native locking. Only this exact origin-preserving transition may drop ref.
fn forge_ref_resolved(
    attrs: &serde_json::Map<String, serde_json::Value>,
    locked: &serde_json::Value,
    replay: &serde_json::Value,
) -> bool {
    let scheme = attrs.get("type").and_then(|value| value.as_str());
    if !matches!(scheme, Some("github" | "gitlab" | "sourcehut"))
        || locked.get("type").and_then(|value| value.as_str()) != scheme
        || replay.get("type").and_then(|value| value.as_str()) != scheme
        || attrs
            .get("ref")
            .and_then(|value| value.as_str())
            .is_none_or(str::is_empty)
        || attrs.contains_key("rev")
        || locked.get("ref").is_some()
        || replay.get("ref").is_some()
    {
        return false;
    }
    let rev = locked.get("rev").and_then(|value| value.as_str());
    if rev.is_none_or(|rev| rev.len() != 40 || !rev.bytes().all(|byte| byte.is_ascii_hexdigit()))
        || replay.get("rev") != locked.get("rev")
    {
        return false;
    }
    for key in ["owner", "repo"] {
        if attrs
            .get(key)
            .and_then(|value| value.as_str())
            .is_none_or(str::is_empty)
            || attrs.get(key) != locked.get(key)
            || locked.get(key) != replay.get(key)
        {
            return false;
        }
    }
    attrs.get("host") == locked.get("host") && locked.get("host") == replay.get("host")
}
fn verify_selector_replay(metadata: &serde_json::Value, replay: &serde_json::Value) -> Result<()> {
    let locked = metadata
        .get("locked")
        .and_then(|v| v.as_object())
        .context("native flake metadata omitted locked attributes")?;
    let locked_value = &metadata["locked"];
    ensure!(
        flake_dir(locked_value)? == flake_dir(replay)?,
        "native locked reference does not preserve the selected directory"
    );
    for (key, value) in locked {
        // These are observations about the fetched tree, not selectors.
        // Check the NAR identity independently after native archival.
        if matches!(
            key.as_str(),
            "dir"
                | "narHash"
                | "revCount"
                | "lastModified"
                | "dirtyRev"
                | "dirtyShortRev"
                | "__final"
        ) {
            continue;
        }
        ensure!(
            replay.get(key) == Some(value),
            "native locked URL cannot replay source attribute {key}; use an explicitly supported immutable reference"
        );
    }
    // Supplied options are not optional observations. The native resolver
    // may replace an indirect origin's identity fields, but the remaining
    // input options must survive URL replay. Diagnose any lossy projection.
    for name in ["original", "resolved"] {
        if let Some(attrs) = metadata.get(name).and_then(|attrs| attrs.as_object()) {
            for (key, value) in attrs {
                if matches!(
                    key.as_str(),
                    "type" | "id" | "url" | "path" | "owner" | "repo" | "dir" | "__final"
                ) {
                    continue;
                }
                if key == "ref" {
                    // Native registry resolution may forward a ref from an
                    // indirect alias to a concrete forge input. Validate the
                    // concrete transition, not the unresolved alias identity.
                    let concrete = if name == "original"
                        && attrs.get("type").and_then(|value| value.as_str()) == Some("indirect")
                        && !attrs.contains_key("rev")
                    {
                        metadata
                            .get("resolved")
                            .and_then(|value| value.as_object())
                            .filter(|resolved| resolved.get("ref") == Some(value))
                    } else {
                        Some(attrs)
                    };
                    if concrete.is_some_and(|attrs| forge_ref_resolved(attrs, locked_value, replay))
                    {
                        continue;
                    }
                }
                ensure!(
                    replay.get(key) == Some(value),
                    "native locked URL cannot preserve supplied source option {key}"
                );
            }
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
const URI_VALUE_ENCODE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
fn uri_value(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, URI_VALUE_ENCODE).to_string()
}
/// Verify any available native root binding, independently of the selector.
/// A reported narHash must agree even when the path agrees.
fn bind_source_metadata<'a>(
    archive: &Path,
    metadata: &'a serde_json::Value,
    replay: &serde_json::Value,
    nar_hash: &str,
) -> Result<Option<&'a serde_json::Value>> {
    let path_matches = if metadata.get("path").is_some() {
        archive == snapshot_path(metadata)?
    } else {
        false
    };
    let hash_matches = if let Some(value) = metadata.pointer("/locked/narHash") {
        let expected = value.as_str().context("invalid native flake narHash")?;
        ensure!(
            expected == nar_hash,
            "flake root changed while preparing its snapshot; retry with an immutable input"
        );
        true
    } else {
        false
    };
    ensure!(
        metadata.get("path").is_none() || path_matches || hash_matches,
        "flake root changed while preparing its snapshot; retry with an immutable input"
    );
    let locked = &metadata["locked"];
    let clean_revision = locked.get("dirtyRev").is_none()
        && locked.get("dirtyShortRev").is_none()
        && locked
            .get("rev")
            .and_then(|value| value.as_str())
            .is_some_and(|rev| !rev.is_empty())
        && locked.get("rev") == replay.get("rev");
    let git_origin = matches!(
        locked.get("type").and_then(|value| value.as_str()),
        Some("git" | "github" | "gitlab" | "sourcehut")
    );
    if git_origin {
        // Matching bytes alone do not bind Git history. Replay of the exact
        // clean revision with its original native options does.
        return Ok(clean_revision.then_some(metadata));
    }
    // Non-Git metadata is a native declaration about the tree, not an
    // authenticated commit history. Retain it only with exact tree evidence.
    Ok((hash_matches || path_matches).then_some(metadata))
}
fn prepare_flake_source<'a>(
    prefetched: &serde_json::Value,
    metadata: &'a serde_json::Value,
    replay: &serde_json::Value,
    compression: Compression,
) -> Result<(PreparedSource, Option<&'a serde_json::Value>)> {
    let path = Path::new(
        prefetched
            .get("storePath")
            .and_then(|value| value.as_str())
            .context("native flake prefetch omitted root path")?,
    );
    let expected_hash = prefetched
        .get("hash")
        .and_then(|value| value.as_str())
        .context("native flake prefetch omitted NAR hash")?;
    let verified_metadata = bind_source_metadata(path, metadata, replay, expected_hash)?;
    let source = dump_store_path(path, compression)?;
    ensure!(
        expected_hash == source.nar_hash(),
        "native flake prefetch NAR hash does not match root snapshot"
    );
    Ok((source, verified_metadata))
}
fn source_query(
    nar_hash: &str,
    dir: Option<&str>,
    metadata: Option<&serde_json::Value>,
) -> Result<String> {
    let mut attrs = vec![format!("narHash={}", uri_value(nar_hash))];
    if let Some(dir) = dir.filter(|dir| !dir.is_empty()) {
        attrs.push(format!("dir={}", uri_value(dir)));
    }
    if let Some(locked) = metadata.and_then(|metadata| metadata.get("locked")) {
        if let Some(rev) = locked.get("rev") {
            let rev = rev
                .as_str()
                .filter(|rev| !rev.is_empty())
                .context("invalid native flake revision")?;
            attrs.push(format!("rev={}", uri_value(rev)));
        }
        for name in ["revCount", "lastModified"] {
            if let Some(value) = locked.get(name) {
                let value = value
                    .as_u64()
                    .with_context(|| format!("invalid native flake {name}"))?;
                attrs.push(format!("{name}={value}"));
            }
        }
    }
    Ok(attrs.join("&"))
}
fn source_reference(reference: &str) -> Result<(&str, Option<String>)> {
    let Some((transport, query)) = reference.split_once('?') else {
        return Ok((reference, None));
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut nar_hash = None;
    for pair in query.split('&') {
        let (name, value) = pair
            .split_once('=')
            .context("invalid source URI attribute")?;
        let name = percent_encoding::percent_decode_str(name)
            .decode_utf8()
            .context("invalid source URI attribute name")?;
        let value = percent_encoding::percent_decode_str(value)
            .decode_utf8()
            .context("invalid source URI attribute value")?;
        ensure!(
            matches!(
                name.as_ref(),
                "narHash" | "rev" | "revCount" | "lastModified" | "dir"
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
fn registry_settings(host: &str) -> Result<(strata::RegistryHost, PathBuf)> {
    let host = strata::RegistryHost::parse(host)?;
    Ok((host, nix_setting("netrc-file")?))
}

fn read_username(
    mut input: impl std::io::BufRead,
    value: &mut String,
) -> Result<LoginUsername<'_>> {
    input.read_line(value)?;
    value.truncate(value.trim_end_matches(['\r', '\n']).len());
    LoginUsername::parse(value)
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
        rpassword::prompt_password("Password or PAT: ").context("read password from terminal")?
    };
    ensure!(!value.is_empty(), "password or PAT is required");
    Ok(value)
}
fn validate_login_input(
    command: &Commands,
    is_terminal: impl FnOnce() -> bool,
) -> Result<Option<LoginUsername<'_>>> {
    if let Commands::Registry {
        command:
            RegistryCommand::Login {
                username,
                password_stdin,
                ..
            },
    } = command
    {
        let username = username.as_deref().map(LoginUsername::parse).transpose()?;
        if (username.is_none() || !password_stdin) && !is_terminal() {
            ensure!(
                username.is_some(),
                "--username is required without an interactive terminal"
            );
            anyhow::bail!("use --password-stdin without an interactive terminal");
        }
        return Ok(username);
    }
    Ok(None)
}
fn main() -> Result<()> {
    // Clap handles help, version and invalid invocations before consulting Nix.
    let cli = Cli::parse();
    let supplied_username = validate_login_input(&cli.command, || std::io::stdin().is_terminal())?;
    match cli.command {
        Commands::Source {
            command:
                SourceCommand::Publish {
                    to,
                    path,
                    compression,
                },
        } => {
            let (registry, _) = source_destination(&to)?;
            let source = dump_nar(&mut tree_dump_command(&path), compression)?;
            println!("{}", runtime()?.block_on(registry.publish_source(source))?);
        }
        Commands::Source {
            command: SourceCommand::Fetch { reference },
        } => {
            let (transport, expected) = source_reference(&reference)?;
            let request = strata::SourceRequest::parse(transport, expected.as_deref())?;
            let (settings, policy, _, _) = transport_settings()?;
            let (mut file, digest) = runtime()?.block_on(policy.read(request.read(&settings)))?;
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
            let (registry, compat) = source_destination(&to)?;
            // Let native Nix choose and lock the flake, including its directory.
            // Fetch that exact reference, not a second resolution of a
            // potentially mutable original reference.
            let metadata = flake_json("metadata", &flake)?;
            let locked_url = locked_flake_url(&metadata)?;
            let dir = flake_dir(&metadata["locked"])?;
            ensure!(
                dir.is_none() || compat != Some(true),
                "native subdirectory publication requires nix-219-compat disabled"
            );
            let replay = native_flake_ref(locked_url)?;
            verify_selector_replay(&metadata, &replay)?;
            // Native prefetch materializes only the root with the same native
            // fetcher authority; the locked input graph was checked above.
            let prefetched = flake_json("prefetch", locked_url)?;
            let (source, verified_metadata) =
                prepare_flake_source(&prefetched, &metadata, &replay, compression)?;
            let hash = source.nar_hash();
            let query = source_query(hash, dir, verified_metadata)?;
            let published = runtime()?.block_on(registry.publish_source(source))?;
            println!("{published}?{query}");
        }
        Commands::Cache {
            command: CacheCommand::Import { to, directory },
        } => {
            let destination = strata::CacheDestination::parse(&to)?;
            let (settings, ..) = transport_settings()?;
            for reference in runtime()?.block_on(destination.import(&settings, &directory))? {
                println!("{reference}");
            }
        }
        Commands::Cache {
            command: CacheCommand::Publish { ref to, ref paths },
        } => {
            let destination = strata::CacheDestination::parse(to)?;
            let (settings, policy, plugin, _) = transport_settings()?;
            let references =
                if plugin && (to.starts_with("oci://") || to.starts_with("oci+http://")) {
                    // Resolve mutable installables only once. Both the closure
                    // observation and copy use the resulting native store paths.
                    let path_info = |args: &[&str], paths: &[String]| -> Result<Vec<u8>> {
                        let output = Command::new("nix")
                            .args(["--extra-experimental-features", "nix-command", "path-info"])
                            .args(args)
                            .arg("--")
                            .args(paths)
                            .output()?;
                        std::io::stderr().write_all(&output.stderr)?;
                        ensure!(output.status.success(), "cannot resolve native store paths");
                        Ok(output.stdout)
                    };
                    let roots = String::from_utf8(path_info(&[], paths)?)?
                        .lines()
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                    ensure!(!roots.is_empty(), "empty native roots");
                    let closure = strata::NativeClosure::parse(
                        &path_info(&["--recursive", "--json", "--json-format", "1"], &roots)?,
                        &roots,
                    )?;
                    let mut copy = Command::new("nix")
                        .args([
                            "--extra-experimental-features",
                            "nix-command",
                            "copy",
                            "--to",
                            to,
                            "--no-recursive",
                            "--stdin",
                        ])
                        .stdin(Stdio::piped())
                        .spawn()?;
                    let sent = closure.write_paths(copy.stdin.take().unwrap());
                    let status = copy.wait()?;
                    ensure!(status.success(), "native closure copy failed");
                    sent?;
                    runtime()?
                        .block_on(policy.read(destination.cache_references(&settings, closure)))?
                } else {
                    runtime()?.block_on(destination.publish_native_export(&settings, paths))?
                };
            for reference in references {
                println!("{reference}");
            }
        }
        Commands::Cache {
            command: CacheCommand::Get { repository, key },
        } => {
            let request = strata::CacheRead::parse(&repository, &key)?;
            let (settings, policy, _, _) = transport_settings()?;
            let content = runtime()?.block_on(policy.read(request.read(&settings)))?;
            let mut stdout = std::io::stdout().lock();
            match content {
                strata::CacheContent::Metadata(bytes) => stdout.write_all(&bytes)?,
                strata::CacheContent::File(mut file) => {
                    std::io::copy(&mut file, &mut stdout)?;
                }
            }
        }
        Commands::Registry {
            command:
                RegistryCommand::Login {
                    ref host,
                    netrc_file: ref selected,
                    password_stdin,
                    ..
                },
        } => {
            let host = strata::RegistryHost::parse(host)?;
            let edit = host.edit(selected, || nix_setting("netrc-file"))?;
            let mut prompted = String::new();
            let username = match supplied_username {
                Some(name) => name,
                None => {
                    eprint!("Username: ");
                    std::io::stderr().flush()?;
                    read_username(std::io::stdin().lock(), &mut prompted)?
                }
            };
            let password = login_password(password_stdin)?;
            edit.login_as(username, &password)?;
            println!("Credentials saved locally; registry access has not been verified.");
        }
        Commands::Registry {
            command:
                RegistryCommand::Logout {
                    host,
                    netrc_file: selected,
                },
        } => {
            let host = strata::RegistryHost::parse(&host)?;
            let edit = host.edit(&selected, || nix_setting("netrc-file"))?;
            if edit.logout()? {
                println!("Credentials removed locally.");
            } else {
                println!("No matching local credentials.");
            }
        }
        Commands::Registry {
            command: RegistryCommand::Status { host },
        } => {
            let (host, netrc) = registry_settings(&host)?;
            if host.status(&netrc)? {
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
    fn native_source_operands_preserve_the_selection() {
        use std::os::unix::ffi::OsStrExt;

        for (path, operand) in [
            ("my tree", "my tree"),
            ("/tmp/my tree", "/tmp/my tree"),
            ("./-tree", "./-tree"),
            ("-tree", "./-tree"),
            ("--", "./--"),
            ("-", "./-"),
        ] {
            let command = tree_dump_command(Path::new(path));
            assert_eq!(command.get_args().collect::<Vec<_>>(), ["--dump", operand]);
        }
        let path = Path::new(std::ffi::OsStr::from_bytes(b"-\xff"));
        let command = tree_dump_command(path);
        assert_eq!(command.get_args().last().unwrap().as_bytes(), b"./-\xff");
        let error = tree_dump_command(Path::new("a\0b")).output().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

        for operation in ["metadata", "prefetch"] {
            let flake = "path:./project?dir=app";
            let command = flake_command(operation, flake);
            let args = command.get_args().collect::<Vec<_>>();
            assert_eq!(
                &args[3..],
                [operation, "--json", "--no-update-lock-file", "--", flake]
            );
        }
    }

    #[test]
    fn source_destination_is_rejected_before_native_dump() {
        let netrc = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(netrc.path(), "machine registry.example login").unwrap();
        let settings = TransportSettings {
            netrc_file: netrc.path().to_str().unwrap().into(),
            ..Default::default()
        };
        let error = source_destination(&format!(
            "oci://registry.example/source@sha256:{}",
            "a".repeat(64)
        ))
        .err()
        .expect("invalid destination before Nix discovery");
        assert!(
            error.to_string().contains("requires a tag destination"),
            "{error}"
        );
        let credential_error =
            Registry::source_destination("oci://registry.example/source:release", &settings)
                .err()
                .expect("accepted selectors resolve configured credentials");
        assert!(credential_error.to_string().contains("netrc"));
        let registry = Registry::source_destination(
            "oci://registry.example/source:release",
            &TransportSettings::default(),
        )
        .unwrap();
        assert_eq!(registry.reference.tag(), Some("release"));
    }

    #[test]
    fn flake_declarations_are_bound_before_native_dump() {
        let path = "/nonexistent-source-before-native-dump";
        let replay = serde_json::json!({"type":"path"});
        for (prefetched, metadata, expected) in [
            (
                serde_json::json!({"storePath":path}),
                serde_json::json!({"path":path,"locked":{}}),
                "prefetch omitted NAR hash",
            ),
            (
                serde_json::json!({"storePath":path,"hash":"prefetch-hash"}),
                serde_json::json!({"path":path,"locked":{"narHash":"different-hash"}}),
                "flake root changed",
            ),
            (
                serde_json::json!({"storePath":path,"hash":"prefetch-hash"}),
                serde_json::json!({"path":"/other-source","locked":{}}),
                "flake root changed",
            ),
        ] {
            let result = prepare_flake_source(&prefetched, &metadata, &replay, Compression::Zstd);
            let error = result.err().expect("contradictory native declaration");
            assert!(error.to_string().contains(expected), "{error:#}");
        }
    }

    #[test]
    fn native_dump_requires_success_after_partial_output() {
        for compression in [Compression::None, Compression::Zstd, Compression::Xz] {
            assert!(
                dump_nar(
                    Command::new("sh").args(["-c", "printf partial; exit 17"]),
                    compression
                )
                .is_err()
            );
            let source = dump_nar(
                Command::new("sh").args(["-c", "printf complete"]),
                compression,
            )
            .unwrap();
            let expected = oci_transport::reader_identity(&mut b"complete".as_slice()).unwrap();
            assert_eq!(source.nar_hash(), expected.sri());
        }
    }
    #[test]
    fn batched_nix_settings_keep_paths_and_read_policy() {
        let mut cfg = serde_json::json!({
            "netrc-file":{"value":"/some directory/netrc"},
            "ssl-cert-file":{"value":null},
            "connect-timeout":{"value":4},
            "stalled-download-timeout":{"value":9},
            "filetransfer-retry-attempts":{"value":3},
            "filetransfer-retry-delay":{"value":7},
            "filetransfer-retry-delay-rate-limited":{"value":13},
            "filetransfer-retry-max-delay":{"value":27},
            "filetransfer-retry-jitter":{"value":false}
        });
        let (settings, policy) = parse_transport_settings(&cfg).unwrap();
        assert_eq!(settings.netrc_file.as_ref(), "/some directory/netrc");
        assert!(settings.ca_file.is_empty());
        assert_eq!(
            (settings.connect_timeout, settings.stalled_download_timeout),
            (4, 9)
        );
        assert_eq!(
            (
                policy.attempts,
                policy.delay_ms,
                policy.rate_limited_delay_ms,
                policy.max_delay_ms,
                policy.jitter
            ),
            (3, 7, 13, 27, 0)
        );
        cfg["connect-timeout"]["value"] = serde_json::json!("unknown");
        assert!(parse_transport_settings(&cfg).is_err());
    }

    #[test]
    fn cli_helper_settings_preserve_exact_hosts_and_validate_mappings() {
        let mut cfg = serde_json::json!({
            "netrc-file":{"value":""}, "ssl-cert-file":{"value":null},
            "connect-timeout":{"value":4}, "stalled-download-timeout":{"value":9}
        });
        for invalid in [
            serde_json::json!([]),
            serde_json::json!({"example.org": 42}),
            serde_json::json!({"bad=host": "/bin/helper"}),
            serde_json::json!({"bad host": "/bin/helper"}),
            serde_json::json!({"example.org": "/bad path"}),
        ] {
            cfg[HELPER_SETTING]["value"] = invalid;
            assert_eq!(
                parse_transport_settings(&cfg).is_ok(),
                rustix::process::geteuid().is_root()
            );
        }
        cfg[HELPER_SETTING]["value"] = serde_json::json!({
            "a.example": "/bin/docker-credential-first",
            "b.example:5443": "/bin/docker-credential-second=local"
        });
        let (settings, _) = parse_transport_settings(&cfg).unwrap();
        // Plaintext rejects an exact helper match before invoking any program.
        for host in ["a.example", "b.example:5443", "b.example"] {
            let result = Registry::new(&format!("oci+http://{host}/cache"), &settings);
            assert_eq!(
                result.is_ok(),
                rustix::process::geteuid().is_root() || host == "b.example"
            );
        }
    }

    #[test]
    fn nix_resolved_netrc_path() {
        assert_eq!(
            nix_setting_output(b"/secure/registry credentials.netrc\n").unwrap(),
            Path::new("/secure/registry credentials.netrc")
        );
        assert!(nix_setting_output(b"first\nsecond\n").is_err());
    }
    #[test]
    fn edit_paths_must_be_representable_by_nix_settings() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        for action in ["login", "logout"] {
            let parse = |path: &OsStr| {
                Cli::try_parse_from(
                    ["strata", "registry", action, "example.com", "--netrc-file"]
                        .map(OsStr::new)
                        .into_iter()
                        .chain([path]),
                )
            };
            for path in [
                b"/private/\xff".as_slice(),
                b"/private/a\rb",
                b"/private/a\nb",
                b"/private/a\n",
            ] {
                assert!(parse(OsStr::from_bytes(path)).is_err(), "{action} {path:?}");
            }
            parse(OsStr::new("/private/α b\t ")).unwrap();
        }
    }

    #[test]
    fn command_parse_and_help() {
        use clap::error::ErrorKind;
        for (flag, expected) in [
            ("--help", ErrorKind::DisplayHelp),
            ("--version", ErrorKind::DisplayVersion),
        ] {
            let error = Cli::try_parse_from(["strata", flag]).err().unwrap();
            assert_eq!(error.kind(), expected, "{flag}");
        }
        let target = "oci://example.com/tree:tag";
        Cli::try_parse_from(["strata", "source", "publish", "--to", target, "."]).unwrap();
        Cli::try_parse_from(["strata", "flake", "publish", "--to", target]).unwrap();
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
    fn invalid_registry_host_precedes_nix_settings() {
        let error = registry_settings("registry.example/repository")
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "registry credentials require a hostname with optional port"
        );
    }

    #[test]
    fn prompted_username_preserves_spaces_and_stops_at_one_line() {
        let mut input = " α name \r\nnext\n".as_bytes();
        let mut name = String::new();
        read_username(&mut input, &mut name).unwrap();
        assert_eq!(name, " α name ");
        assert_eq!(input, b"next\n");
        for line in ["\n", "user:name\n", "user\0name\n"] {
            assert!(read_username(line.as_bytes(), &mut String::new()).is_err());
        }
    }

    #[test]
    fn noninteractive_login_requires_explicit_input() {
        let login = [
            "strata",
            "registry",
            "login",
            "example.com",
            "--netrc-file",
            "/private/netrc",
        ];
        let cli = Cli::try_parse_from(login).unwrap();
        assert!(validate_login_input(&cli.command, || false).is_err());
        assert!(
            validate_login_input(&cli.command, || true)
                .unwrap()
                .is_none()
        );

        let cli = Cli::try_parse_from(login.into_iter().chain(["--username", "user"])).unwrap();
        assert!(validate_login_input(&cli.command, || false).is_err());

        let credentials = ["--username", "user", "--password-stdin"];
        let cli = Cli::try_parse_from(login.into_iter().chain(credentials)).unwrap();
        let no_probe = || panic!("unexpected stdin terminal query");
        assert!(
            validate_login_input(&cli.command, no_probe)
                .unwrap()
                .is_some()
        );
        for name in ["", "user:name", "user\0name"] {
            let cli = Cli::try_parse_from(login.into_iter().chain(["--username", name])).unwrap();
            assert!(validate_login_input(&cli.command, no_probe).is_err());
        }
        let cli = Cli::try_parse_from(["strata", "registry", "status", "example.com"]).unwrap();
        assert!(
            validate_login_input(&cli.command, no_probe)
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn invalid_source_attributes_are_rejected_locally() {
        for query in [
            "unsupported=value",
            "narHash=one&narHash=two",
            "narHash",
            "%ff=value",
            "narHash=%ff",
        ] {
            assert!(
                source_reference(&format!("oci://registry.example/source:tag?{query}")).is_err()
            );
        }
    }
    #[test]
    fn returned_source_uri_attributes() {
        let (transport, hash) = source_reference(
            "oci://example.com/tree@sha256:abc?narHash=sha256-a%2Bb%3D&revCount=3&dir=apps%2Fa%20b%2Bc",
        )
        .unwrap();
        assert_eq!(transport, "oci://example.com/tree@sha256:abc");
        assert_eq!(hash.as_deref(), Some("sha256-a+b="));
    }
    #[test]
    fn archived_root_and_metadata() {
        let archive = Path::new("/nix/store/exact-source");
        let hash = "sha256-a+b=";
        assert_eq!(
            source_query(hash, None, None).unwrap(),
            "narHash=sha256-a%2Bb%3D"
        );
        let metadata = serde_json::json!({"path":"/nix/store/exact-source","locked":{
            "type":"path","narHash":hash,"lastModified":0,"revCount":0,"dir":"apps/a b+c%&#"
        }});
        let replay = serde_json::json!({"type":"path","dir":"apps/a b+c%&#"});
        verify_selector_replay(&metadata, &replay).unwrap();
        let bound = bind_source_metadata(archive, &metadata, &replay, hash).unwrap();
        assert_eq!(
            source_query(hash, flake_dir(&metadata["locked"]).unwrap(), bound).unwrap(),
            "narHash=sha256-a%2Bb%3D&dir=apps%2Fa%20b%2Bc%25%26%23&revCount=0&lastModified=0"
        );
        assert_eq!(
            source_query(hash, Some(""), None).unwrap(),
            "narHash=sha256-a%2Bb%3D"
        );
        let contradictory =
            serde_json::json!({"path":"/nix/store/exact-source","locked":{"narHash":"different"}});
        assert!(bind_source_metadata(archive, &contradictory, &replay, hash).is_err());
        let alternative =
            serde_json::json!({"path":"/nix/store/other-source","locked":{"narHash":hash}});
        assert!(
            bind_source_metadata(archive, &alternative, &replay, hash)
                .unwrap()
                .is_some()
        );
    }
    #[test]
    fn native_replay_and_optional_history_are_separate() {
        let archive = Path::new("/nix/store/exact-source");
        let hash = "sha256-a+b=";
        let rev = "1111111111111111111111111111111111111111";
        let replay = serde_json::json!({"type":"git","url":"file:///repo","rev":rev,"dir":"apps"});
        let metadata = serde_json::json!({"locked":{"type":"git","url":"file:///repo","rev":rev,
            "dir":"apps","revCount":0}});
        verify_selector_replay(&metadata, &replay).unwrap();
        let bound = bind_source_metadata(archive, &metadata, &replay, hash).unwrap();
        assert_eq!(
            source_query(hash, Some("apps"), bound).unwrap(),
            format!("narHash=sha256-a%2Bb%3D&dir=apps&rev={rev}&revCount=0")
        );

        let unbound = serde_json::json!({"locked":{"type":"path","path":"/mutable","lastModified":7,"dir":"apps"}});
        let path_replay = serde_json::json!({"type":"path","path":"/mutable","dir":"apps"});
        verify_selector_replay(&unbound, &path_replay).unwrap();
        let optional = bind_source_metadata(archive, &unbound, &path_replay, hash).unwrap();
        assert_eq!(
            source_query(hash, Some("apps"), optional).unwrap(),
            "narHash=sha256-a%2Bb%3D&dir=apps"
        );

        let dropped = serde_json::json!({"resolved":{"allRefs":true},"locked":metadata["locked"]});
        assert!(verify_selector_replay(&dropped, &replay).is_err());
    }
    #[test]
    fn native_forge_ref_to_revision_replay() {
        let rev = "1111111111111111111111111111111111111111";
        for scheme in ["github", "gitlab", "sourcehut"] {
            let original = serde_json::json!({"type":scheme,"owner":"team","repo":"project","host":"forge.example","ref":"stable"});
            let locked = serde_json::json!({"type":scheme,"owner":"team","repo":"project","host":"forge.example","rev":rev,"narHash":"tree-hash"});
            let replay = locked.clone();
            let metadata =
                serde_json::json!({"original":original,"resolved":original,"locked":locked});
            verify_selector_replay(&metadata, &replay).unwrap();
            let mut default_host = metadata.clone();
            for name in ["original", "resolved", "locked"] {
                default_host[name].as_object_mut().unwrap().remove("host");
            }
            let mut default_replay = replay.clone();
            default_replay.as_object_mut().unwrap().remove("host");
            verify_selector_replay(&default_host, &default_replay).unwrap();
            let mut changed = metadata.clone();
            changed["resolved"]["host"] = serde_json::json!("other.example");
            assert!(verify_selector_replay(&changed, &replay).is_err());
            let mut dropped = metadata.clone();
            dropped["original"]["allRefs"] = serde_json::json!(true);
            assert!(verify_selector_replay(&dropped, &replay).is_err());
        }
    }
    #[test]
    fn declared_tarball_metadata_requires_replayable_constraints() {
        let metadata = serde_json::json!({
            "original":{"type":"tarball","url":"https://example.invalid/tree.tar.gz","rev":"1111111111111111111111111111111111111111"},
            "locked":{"type":"tarball","url":"https://example.invalid/tree.tar.gz","rev":"1111111111111111111111111111111111111111","narHash":"tree"}
        });
        let replay = serde_json::json!({"type":"tarball","url":"https://example.invalid/tree.tar.gz","narHash":"tree"});
        assert!(verify_selector_replay(&metadata, &replay).is_err());
    }
    #[test]
    fn native_indirect_forge_forwarded_ref_replay() {
        let rev = "1111111111111111111111111111111111111111";
        let resolved = serde_json::json!({"type":"github","owner":"team","repo":"project","host":"forge.example","ref":"stable"});
        let locked = serde_json::json!({"type":"github","owner":"team","repo":"project","host":"forge.example","rev":rev,"narHash":"tree"});
        let replay = locked.clone();
        let metadata = serde_json::json!({
            "original":{"type":"indirect","id":"alias","ref":"stable"},
            "resolved":resolved,"locked":locked
        });
        verify_selector_replay(&metadata, &replay).unwrap();
        let mut wrong_ref = metadata.clone();
        wrong_ref["original"]["ref"] = serde_json::json!("other");
        assert!(verify_selector_replay(&wrong_ref, &replay).is_err());
        let mut wrong_host = metadata.clone();
        wrong_host["resolved"]["host"] = serde_json::json!("other.example");
        assert!(verify_selector_replay(&wrong_host, &replay).is_err());
        let mut lost_option = metadata.clone();
        lost_option["original"]["allRefs"] = serde_json::json!(true);
        assert!(verify_selector_replay(&lost_option, &replay).is_err());
    }
}
