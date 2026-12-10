"""Positive Linux functionality in one loopback-only disposable Nix store."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import time
import sys
import urllib.request

root = Path.cwd()
shared = Path(os.environ["STRATA_SHARED"])
phase = sys.argv[1]
Path(os.environ["HOME"]).mkdir()
receipts = []


def run(*args, env=None):
    result = subprocess.run(args, text=True, capture_output=True, env=env)
    receipts.append({"command": list(args), "stdout": result.stdout, "stderr": result.stderr})
    if result.returncode:
        raise RuntimeError(json.dumps(receipts[-1], indent=2))
    return result.stdout.strip()


config = """experimental-features = nix-command flakes
build-users-group =
substituters =
builders =
flake-registry =
sandbox = true
sandbox-fallback = false
require-sigs = true
substitute = true
"""
os.environ["NIX_CONFIG"] = config + "plugin-files = " + os.environ["STRATA_PLUGIN"] + "\n"
receipts.append({"nix_version": run("nix", "--version"), "plugin_sha256": hashlib.sha256(Path(os.environ["STRATA_PLUGIN"]).read_bytes()).hexdigest()})
assert len(Path("/proc/net/route").read_text().splitlines()) == 1
assert shutil.which("git") is None
passwords = shared / "htpasswd"
if phase == "producer":
    passwords.write_text(run(os.environ["STRATA_HTPASSWD"], "-Bbn", "strata", "prototype-test") + "\n")
registry_config = root / "registry.yml"
registry_config.write_text(f"""version: 0.1
log:
  level: warn
storage:
  filesystem:
    rootdirectory: {shared}/registry
http:
  addr: 127.0.0.1:15000
auth:
  htpasswd:
    realm: Strata prototype
    path: {passwords}
""")
auth = base64.b64encode(b"strata:prototype-test").decode()
docker = Path(os.environ["HOME"]) / ".docker"
docker.mkdir()
(docker / "config.json").write_text(json.dumps({"auths": {"127.0.0.1:15000": {"auth": auth}}}))
repo = "http://127.0.0.1:15000/prototype"
source_repo = "http://127.0.0.1:15000/source"
cache_uri = "oci+http://127.0.0.1:15000/prototype"
registry_log = open(root / "registry.log", "w")
daemon = None
daemon_log = None
registry = subprocess.Popen([os.environ["STRATA_REGISTRY"], "serve", str(registry_config)], stdout=registry_log, stderr=registry_log)
try:
    for attempt in range(100):
        try:
            request = urllib.request.Request("http://127.0.0.1:15000/v2/", headers={"Authorization": "Basic " + auth})
            urllib.request.urlopen(request, timeout=1).read()
            break
        except OSError:
            time.sleep(0.05)
    else:
        raise RuntimeError("disposable registry did not start")

    if phase == "consumer":
        handoff = json.loads((shared / "handoff.json").read_text())
        source_uri, output = handoff["source"], handoff["output"]
        receipts.append({"fresh_consumer": {path: Path(path).exists() for path in handoff["closure"]}})
        assert not Path(output).exists()
        assert all(not Path(path).exists() for path in handoff["closure"])
        os.environ["NIX_CONFIG"] += "substituters = " + cache_uri + "\ntrusted-public-keys = " + (shared / "signing-public").read_text().strip() + "\nmax-jobs = 0\n"
        daemon_log = open(root / "daemon.log", "w")
        socket = root / "daemon.sock"
        daemon_command = ["nix", "--store", "local"]
        if os.environ["STRATA_VARIANT"] == "determinate":
            daemon_command += ["--extra-experimental-features", "daemon-trust-override"]
        daemon_command += ["daemon", "--force-untrusted", "--socket-path", str(socket)]
        daemon = subprocess.Popen(daemon_command, stdout=daemon_log, stderr=daemon_log)
        for attempt in range(100):
            if socket.exists():
                break
            if daemon.poll() is not None:
                raise RuntimeError("isolated native daemon exited: " + (root / "daemon.log").read_text())
            time.sleep(0.05)
        else:
            raise RuntimeError("isolated native daemon did not open socket")
        os.environ["NIX_REMOTE"] = "unix://" + str(socket)
        assert run("nix", "build", "--no-link", "--print-out-paths", source_uri) == output
        assert Path(output).read_text().splitlines()[0] == "OCI_SOURCE_OK:FOD_OK"
        closure = run("nix", "path-info", "--recursive", output).splitlines()
        assert sorted(closure) == sorted(handoff["closure"])
        run("nix", "flake", "archive", "--json", source_uri)
        registry.terminate()
        registry.wait()
        run("nix", "store", "verify", "--sigs-needed", "1", *closure)
        receipts.append({"consumer_closure": closure, "registry_stopped": True})
        assert run("nix", "eval", "--offline", "--raw", source_uri + "#value") == "nested:nested"
    else:
        declared = root / "declared-source"
        declared.write_text("FOD_OK")
        expected_hash = run("nix", "hash", "file", "--type", "sha256", "--base16", str(declared))
        fixed_path = run("nix-store", "--add-fixed", "sha256", str(declared))
        run("strata", "publish-path", repo, fixed_path)
        run("nix-store", "--delete", fixed_path)
        os.environ["NIX_CONFIG"] += "substituters = " + cache_uri + "\n"

        # Source trees carry the same NAR format whether Nix treats them as flakes or files.
        ordinary = root / "ordinary"
        ordinary.mkdir()
        shutil.copytree(Path(os.environ["STRATA_FIXTURE_TOOLS"]) / "bin", ordinary / "bin")
        (ordinary / "setup").write_text(":\n")
        (ordinary / "message").write_text("OCI_SOURCE_OK")
        ordinary_ref = run("strata", "publish-source", source_repo + ":ordinary", str(ordinary)).splitlines()[-1]
        duplicate_ref = run("strata", "publish-source", source_repo + ":ordinary-copy", str(ordinary)).splitlines()[-1]
        assert duplicate_ref.split("@")[-1] == ordinary_ref.split("@")[-1]
        ordinary_uri = ordinary_ref.replace("http://", "oci+http://", 1)
        nested = root / "nested"
        nested.mkdir()
        (nested / "flake.nix").write_text('''{
          inputs.raw = { url = "%s"; flake = false; };
          outputs = { self, raw }: {
            value = "nested";
            legacyPackages.x86_64-linux.bashInteractive = builtins.derivation {
              name = "strata-fixture-bash"; system = "x86_64-linux";
              builder = "${raw}/bin/bash";
              args = [ "-c" "$tool mkdir -p $out/bin; $tool ln -s $shell $out/bin/bash" ];
              tool = "${raw}/bin/busybox";
              shell = "${raw}/bin/bash";
            };
          };
        }''' % ordinary_uri)
        nested_ref = run("strata", "publish-source", source_repo + ":nested", str(nested)).splitlines()[-1]
        nested_uri = nested_ref.replace("http://", "oci+http://", 1)
        source = root / "source"
        source.mkdir()
        # This build uses only explicitly seeded runtime tools and declared OCI inputs.
        (source / "flake.nix").write_text('''{
     inputs.raw = { url = "%s"; flake = false; };
     inputs.child.url = "%s";
     inputs.alias.follows = "child";
     inputs.nixpkgs.follows = "child";
     outputs = { self, raw, child, alias, ... }: let package =
       let fixed = builtins.derivation {
         name = "declared-source";
         system = "x86_64-linux";
         builder = "builtin:fetchurl";
         url = "https://declared.invalid/source";
         outputHashAlgo = "sha256";
         outputHashMode = "flat";
         outputHash = "%s";
       }; in builtins.derivation {
         name = "strata-functional";
         system = "x86_64-linux";
         builder = "${raw}/bin/bash";
         outputs = [ "out" ];
         STRATA_DEV = "DEVELOP_OK";
         stdenv = raw;
         args = [ "-c" "echo $(<${raw}/message):$(<${fixed}) > $out; echo ${raw} >> $out; echo ${fixed} >> $out" ];
       }; in {
         value = child.value + ":" + alias.value;
         packages.x86_64-linux.default = package;
         devShells.x86_64-linux.default = package;
       };
    }''' % (ordinary_uri, nested_uri, expected_hash))
        run("nix", "flake", "lock", "path:" + str(source))
        source_ref = run("strata", "publish-source", source_repo + ":root", str(source)).splitlines()[-1]
        source_uri = source_ref.replace("http://", "oci+http://", 1)
        metadata = json.loads(run("nix", "flake", "metadata", "--json", "oci+http://127.0.0.1:15000/source:root"))
        assert metadata["locked"]["narHash"].startswith("sha256-")
        assert "@sha256:" in metadata["locked"]["url"]
        assert run("nix", "eval", "--raw", source_uri + "#value") == "nested:nested"
        output = run("nix", "build", "--no-link", "--print-out-paths", source_uri)
        assert Path(output).read_text().splitlines()[0] == "OCI_SOURCE_OK:FOD_OK"
        run("nix", "flake", "archive", "--json", source_uri)
        assert run("nix", "develop", source_uri, "-c", os.environ["STRATA_BASH"], "-c", 'printf %s "$STRATA_DEV"') == "DEVELOP_OK"
        stock_cache = "file://" + str(root / "stock-cache")
        run("nix", "copy", "--to", stock_cache, output)
        run("nix", "path-info", "--store", stock_cache, output)
        stock_flake = root / "stock-flake"
        stock_flake.mkdir()
        (stock_flake / "flake.nix").write_text('{ outputs = { self }: { value = "stock"; }; }')
        os.environ["PATH"] += ":" + os.environ["STRATA_GIT"]
        run("git", "init", str(stock_flake))
        run("git", "-C", str(stock_flake), "add", "flake.nix")
        run("git", "-C", str(stock_flake), "-c", "user.email=test@example.invalid", "-c", "user.name=Fixture", "commit", "-m", "fixture")
        revision = run("git", "-C", str(stock_flake), "rev-parse", "HEAD")
        assert run("nix", "eval", "--raw", "git+file://" + str(stock_flake) + "?rev=" + revision + "#value") == "stock"

        secret, public = root / "signing-secret", shared / "signing-public"
        run("nix-store", "--generate-binary-cache-key", "strata-functional", str(secret), str(public))
        run("nix", "store", "sign", "--recursive", "--key-file", str(secret), output)
        closure = run("nix", "path-info", "--recursive", output).splitlines()
        assert len(closure) >= 3, closure
        run("strata", "publish-path", repo, output)
        (shared / "handoff.json").write_text(json.dumps({"source": source_uri, "output": output, "closure": closure}))
finally:
    if daemon is not None and daemon.poll() is None:
        daemon.terminate()
        daemon.wait()
    if daemon_log is not None:
        daemon_log.close()
    if registry.poll() is None:
        registry.terminate()
        registry.wait()
    registry_log.close()
    (root / "receipts.json").write_text(json.dumps(receipts, indent=2))
print(json.dumps({"result": "PASS", "operations": len(receipts), "output": output}))
