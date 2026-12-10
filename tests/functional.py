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
receipts.append({
    "nix_version": run("nix", "--version"),
    "nix_executable": shutil.which("nix"),
    "plugin": os.environ["STRATA_PLUGIN"],
    "plugin_sha256": hashlib.sha256(Path(os.environ["STRATA_PLUGIN"]).read_bytes()).hexdigest(),
    "strata_executable": shutil.which("strata"),
    "strata_sha256": hashlib.sha256(Path(shutil.which("strata")).read_bytes()).hexdigest(),
})
assert len(Path("/proc/net/route").read_text().splitlines()) == 1
assert shutil.which("git") is None
passwords = shared / "htpasswd"
if phase == "producer":
    entries = []
    for account, password in (("client", "fixture-client"), ("daemon", "fixture-daemon")):
        entry = subprocess.run([os.environ["STRATA_HTPASSWD"], "-Bbn", account, password], capture_output=True, text=True)
        if entry.returncode:
            raise RuntimeError("fixture registry account setup failed")
        entries.append(entry.stdout.strip())
    passwords.write_text("\n".join(entries) + "\n")
    passwords.chmod(0o600)
registry_config = root / "registry.yml"
registry_config.write_text(f"""version: 0.1
log:
  level: info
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
auth = base64.b64encode(b"client:fixture-client").decode()
client_netrc = root / "client.netrc"
client_netrc.write_text("machine 127.0.0.1 login client password fixture-client\n")
client_netrc.chmod(0o600)
admin_netrc = root / "administrator.netrc"
admin_netrc.write_text("machine 127.0.0.1 login daemon password fixture-daemon\n")
admin_netrc.chmod(0o600)
assert client_netrc.stat().st_mode & 0o777 == 0o600
assert admin_netrc.stat().st_mode & 0o777 == 0o600
os.environ["NIX_CONFIG"] += "netrc-file = " + str(client_netrc) + "\n"
assert run("nix", "config", "show", "netrc-file") == str(client_netrc)
assert not (Path(os.environ["HOME"]) / ".docker").exists()
receipts.append({"auth_configuration": {"scope": "client", "netrc_file": str(client_netrc), "mode": "0600", "docker_config_absent": True}})
repo = "oci+http://127.0.0.1:15000/prototype"
source_repo = "oci+http://127.0.0.1:15000/source"
cache_uri = repo
translation_repo = "oci+http://127.0.0.1:15000/translated"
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

    https_ref = "oci://registry.example.invalid/source@sha256:" + "a" * 64
    parsed = json.loads(run("nix", "eval", "--json", "--expr", "builtins.parseFlakeRef " + json.dumps(https_ref)))
    assert parsed["type"] == "oci" and parsed["url"] == https_ref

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
        daemon_env = os.environ.copy()
        daemon_env["NIX_CONFIG"] += "netrc-file = " + str(admin_netrc) + "\n"
        assert run("nix", "config", "show", "netrc-file", env=daemon_env) == str(admin_netrc)
        assert client_netrc != admin_netrc
        receipts.append({"auth_configuration": {"scope": "daemon-administrator", "netrc_file": str(admin_netrc), "mode": "0600", "distinct_from_client": True}})
        daemon = subprocess.Popen(daemon_command, stdout=daemon_log, stderr=daemon_log, env=daemon_env)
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
        authenticated_requests = sum("auth.user.name=daemon" in line for line in (root / "registry.log").read_text().splitlines())
        assert authenticated_requests > 0
        receipts.append({"daemon_authentication": {"administrator_account_requests": authenticated_requests, "client_setting_not_used_for_daemon": True}})
        run("nix", "store", "verify", "--sigs-needed", "1", *closure)
        receipts.append({"consumer_closure": closure, "registry_stopped": True})
        assert run("nix", "eval", "--offline", "--raw", source_uri + "#value") == "nested:nested"
    else:
        declared = root / "declared-source"
        declared.write_text("FOD_OK")
        expected_hash = run("nix", "hash", "file", "--type", "sha256", "--base16", str(declared))
        fixed_path = run("nix-store", "--add-fixed", "sha256", str(declared))
        fixed_ref = run("strata", "publish-path", translation_repo, fixed_path).splitlines()[-1]
        assert fixed_ref.startswith(translation_repo + "@sha256:")
        run("nix-store", "--delete", fixed_path)
        os.environ["NIX_CONFIG"] += "substituters = " + translation_repo + "\n"

        # Source trees carry the same NAR format whether Nix treats them as flakes or files.
        ordinary = root / "ordinary"
        ordinary.mkdir()
        shutil.copytree(Path(os.environ["STRATA_FIXTURE_TOOLS"]) / "bin", ordinary / "bin")
        (ordinary / "setup").write_text(":\n")
        (ordinary / "message").write_text("OCI_SOURCE_OK")
        ordinary_ref = run("strata", "publish-source", source_repo + ":ordinary", str(ordinary)).splitlines()[-1]
        duplicate_ref = run("strata", "publish-source", source_repo + ":ordinary-copy", str(ordinary)).splitlines()[-1]
        assert duplicate_ref.split("@")[-1] == ordinary_ref.split("@")[-1]
        assert ordinary_ref.startswith(source_repo + "@sha256:")
        ordinary_uri = ordinary_ref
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
        assert nested_ref.startswith(source_repo + "@sha256:")
        nested_uri = nested_ref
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
        snapshot = json.loads(run("nix", "flake", "archive", "--json", "--no-update-lock-file", "path:" + str(source)))
        snapshot_path = Path(snapshot["path"])
        source_hash = run("nix", "hash", "path", "--sri", str(source))
        assert run("nix", "hash", "path", "--sri", str(snapshot_path)) == source_hash
        source_ref = run("strata", "publish-source", source_repo + ":root", str(snapshot_path)).splitlines()[-1]
        assert source_ref.startswith(source_repo + "@sha256:")
        source_uri = source_ref
        metadata = json.loads(run("nix", "flake", "metadata", "--json", source_repo + ":root"))
        assert metadata["locks"] == json.loads((source / "flake.lock").read_text())
        assert metadata["locked"]["narHash"] == source_hash
        receipts.append({"native_snapshot_publish": {"snapshot": str(snapshot_path), "reference": source_ref, "narHash": source_hash, "locks_preserved": True}})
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
        # Native copy uses Nix's write order and passes its original signed metadata.
        local_info = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", output))
        run("nix", "copy", "--to", cache_uri, output)
        remote_info = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", "--store", cache_uri, output))
        assert run("nix", "store", "cat", "--store", cache_uri, output) == Path(output).read_text().strip()
        assert set(local_info) == set(remote_info) == set(closure)
        preserved = ("narHash", "narSize", "references", "signatures", "deriver", "ca")
        for path in closure:
            assert local_info[path]["signatures"], path
            for field in preserved:
                assert local_info[path][field] == remote_info[path][field], (path, field)
            assert remote_info[path]["ultimate"] is False
        # Repeating an ordinary copy leaves every complete OCI blob unchanged.
        blob_root = shared / "registry/docker/registry/v2/blobs"
        before = {str(path.relative_to(blob_root)): path.stat().st_size for path in blob_root.rglob("data")}
        run("nix", "copy", "--to", cache_uri, output)
        after = {str(path.relative_to(blob_root)): path.stat().st_size for path in blob_root.rglob("data")}
        assert before == after and before
        repeated_info = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", "--store", cache_uri, output))
        assert remote_info == repeated_info
        receipts.append({"native_copy": {"preserved_fields": preserved, "closure": closure, "repeat_blob_count": len(after), "repeat_reused_blobs": True}})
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
client_source_requests = sum("auth.user.name=client" in line and "/v2/source/" in line for line in (root / "registry.log").read_text().splitlines())
assert client_source_requests > 0
receipts.append({"client_authentication": {"native_setting_source_requests": client_source_requests, "docker_configuration_used": False}})
(root / "receipts.json").write_text(json.dumps(receipts, indent=2))
print(json.dumps({"result": "PASS", "operations": len(receipts), "output": output}))
