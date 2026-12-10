use anyhow::{Context, Result, bail, ensure};
use std::{io::Write, path::Path, process::Command};
use strata::{Registry, SOURCE, SOURCE_CONFIG, publish_cache, runtime};
fn netrc_setting_output(output: &[u8]) -> Result<String> {
    let path = std::str::from_utf8(output)
        .context("Nix netrc-file setting is not UTF-8")?
        .trim_end_matches(['\r', '\n']);
    ensure!(
        !path.contains(['\r', '\n', '\0']),
        "unexpected Nix netrc-file setting output"
    );
    Ok(path.into())
}
fn netrc_file() -> Result<String> {
    let output = Command::new("nix")
        .args([
            "--extra-experimental-features",
            "nix-command",
            "config",
            "show",
            "netrc-file",
        ])
        .output()
        .context("read Nix netrc-file setting")?;
    ensure!(
        output.status.success(),
        "unable to resolve Nix netrc-file setting"
    );
    netrc_setting_output(&output.stdout)
}
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = runtime()?;
    let netrc_file = netrc_file()?;
    match args.first().map(String::as_str) {
        Some("publish-source") if args.len() == 3 => {
            let nar = Command::new("nix-store")
                .args(["--dump", &args[2]])
                .output()
                .context("run native nix-store --dump")?;
            ensure!(
                nar.status.success(),
                "nix-store --dump failed: {}",
                String::from_utf8_lossy(&nar.stderr)
            );
            let r = Registry::new(&args[1], &netrc_file)?;
            println!(
                "{}",
                rt.block_on(r.publish(
                    SOURCE,
                    SOURCE_CONFIG,
                    br#"{"version":1}"#.to_vec(),
                    nar.stdout
                ))?
            );
        }
        Some("publish-cache") if args.len() == 3 => {
            for p in rt.block_on(publish_cache(&args[1], &netrc_file, Path::new(&args[2])))? {
                println!("{p}");
            }
        }
        Some("publish-path") if args.len() >= 3 => {
            let temp = tempfile::tempdir()?;
            let dest = format!("file://{}?compression=none", temp.path().display());
            let status = Command::new("nix")
                .args(["copy", "--to", &dest])
                .args(&args[2..])
                .status()?;
            ensure!(status.success(), "native nix copy failed");
            for p in rt.block_on(publish_cache(&args[1], &netrc_file, temp.path()))? {
                println!("{p}");
            }
        }
        Some("fetch-source") if args.len() == 2 => {
            let (mut f, id) = rt.block_on(strata::source_get(&args[1], &netrc_file))?;
            std::io::copy(&mut f, &mut std::io::stdout().lock())?;
            eprintln!("{id}");
        }
        Some("cache-get") if args.len() == 3 => {
            let mut f = rt.block_on(strata::cache_get(&args[1], &netrc_file, &args[2]))?;
            std::io::copy(&mut f, &mut std::io::stdout().lock())?;
            std::io::stdout().flush()?;
        }
        _ => bail!(
            "usage: strata publish-source REF PATH | publish-cache REPO DIRECTORY | publish-path REPO STORE_PATH... | fetch-source REF | cache-get REPO KEY"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nix_resolved_netrc_path() {
        assert_eq!(
            netrc_setting_output(b"/secure/registry credentials.netrc\n").unwrap(),
            "/secure/registry credentials.netrc"
        );
        assert_eq!(netrc_setting_output(b"\n").unwrap(), "");
        assert!(netrc_setting_output(b"first\nsecond\n").is_err());
    }
}
