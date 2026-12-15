"""Positive Linux functionality in one loopback-only disposable Nix store."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import shlex
import time
import sys
import urllib.request
import urllib.parse
import functools
import http.server
import threading
from native_cache import publish_auxiliary
from streaming import artifact, cache_artifact, run_streaming

root = Path.cwd()
shared = Path(os.environ["STRATA_SHARED"])
phase = sys.argv[1]
Path(os.environ["HOME"]).mkdir()
receipts = []


def run(*args, env=None, input_text=None, cwd=None):
    result = subprocess.run(args, text=True, capture_output=True, env=env, input=input_text, cwd=cwd)
    if input_text and input_text.strip() in result.stdout + result.stderr:
        raise RuntimeError("CLI exposed credential input")
    receipts.append({"command": list(args), "stdout": result.stdout, "stderr": result.stderr})
    if cwd is not None:
        receipts[-1]["cwd"] = str(cwd)
    if result.returncode:
        raise RuntimeError(json.dumps(receipts[-1], indent=2))
    return result.stdout.strip()


def source_fetch_matches(reference, path):
    fetched = subprocess.run(["strata", "source", "fetch", reference], capture_output=True)
    expected = subprocess.run(["nix-store", "--dump", str(path)], capture_output=True, check=True).stdout
    assert fetched.returncode == 0 and fetched.stdout == expected
    receipts.append({"source_fetch": {"reference": reference, "bytes": len(fetched.stdout), "sha256": hashlib.sha256(fetched.stdout).hexdigest()}})


def daemon_build_authentication(offset, operation, output):
    expected_uri = "/v2/prototype/manifests/" + Path(output).name.split("-", 1)[0]
    log = (root / "registry.log").read_bytes()
    requests = []
    for line in log[offset:].decode().splitlines():
        fields = dict(token.split("=", 1) for token in shlex.split(line) if "=" in token)
        if fields.get("http.request.uri") == expected_uri and "auth.user.name" in fields:
            requests.append({"account": fields["auth.user.name"],
                             "method": fields.get("http.request.method"),
                             "uri": fields["http.request.uri"]})
    assert requests and all(request["account"] == "daemon" for request in requests), requests
    receipts.append({"daemon_authentication": {"operation": operation, "output": output,
                     "log_start_byte": offset, "log_end_byte": len(log),
                     "manifest_requests": requests}})


def metadata_config(reference, embedded=True):
    """Read standard OCI metadata and its independently published config blob."""
    parsed = urllib.parse.urlsplit(reference)
    path = parsed.path.lstrip("/")
    repository, identifier = path.split("@", 1) if "@" in path else path.rsplit(":", 1)
    base = "http://" + parsed.netloc + "/v2/" + repository
    headers = {"Authorization": "Basic " + auth, "Accept": "application/vnd.oci.image.manifest.v1+json"}
    with urllib.request.urlopen(urllib.request.Request(base + "/manifests/" + identifier, headers=headers)) as response:
        raw = response.read()
        manifest_digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if response.headers.get("Docker-Content-Digest"):
            assert response.headers["Docker-Content-Digest"] == manifest_digest
    if identifier.startswith("sha256:"):
        assert identifier == manifest_digest
    manifest = json.loads(raw)
    descriptor = manifest["config"]
    with urllib.request.urlopen(urllib.request.Request(base + "/blobs/" + descriptor["digest"], headers=headers)) as response:
        config_bytes = response.read()
    assert descriptor["size"] == len(config_bytes)
    assert descriptor["digest"] == "sha256:" + hashlib.sha256(config_bytes).hexdigest()
    assert ("data" in descriptor) == embedded
    if embedded:
        assert len(config_bytes) <= 32 * 1024
        assert base64.b64decode(descriptor["data"], validate=True) == config_bytes
    receipts.append({"metadata_config": {"reference": reference, "manifest_digest": manifest_digest,
                    "config_digest": descriptor["digest"], "config_bytes": len(config_bytes),
                    "embedded": embedded, "published_blob_verified": True}})
    return manifest, config_bytes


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
client_parent = root / "client-auth"
admin_parent = root / "admin-auth"
client_parent.mkdir(mode=0o700)
admin_parent.mkdir(mode=0o700)
client_netrc = client_parent / "registry.netrc"
unrelated_entry = "# Preserve this unrelated host.\nmachine unrelated.example login retained password fixture-unrelated\n"
client_netrc.write_text(unrelated_entry)
client_netrc.chmod(0o600)
admin_netrc = admin_parent / "registry.netrc"
admin_netrc.write_text("machine 127.0.0.1 login daemon password fixture-daemon\n")
admin_netrc.chmod(0o600)
admin_digest = hashlib.sha256(admin_netrc.read_bytes()).hexdigest()
assert client_netrc.stat().st_mode & 0o777 == 0o600
assert admin_netrc.stat().st_mode & 0o777 == 0o600
os.environ["NIX_CONFIG"] += "netrc-file = " + str(client_netrc) + "\n"
assert run("nix", "config", "show", "netrc-file") == str(client_netrc)
assert not (Path(os.environ["HOME"]) / ".docker").exists()

# Help and usage validation must not invoke Nix or read credential settings.
cli = shutil.which("strata")
canary_bin = root / "canary-bin"
canary_bin.mkdir()
canary = root / "unexpected-nix-call"
for executable in ("nix", "nix-store"):
    probe = canary_bin / executable
    probe.write_text("#!" + sys.executable + "\nfrom pathlib import Path\nPath(" + repr(str(canary)) + ").touch()\nraise SystemExit(99)\n")
    probe.chmod(0o700)
help_env = os.environ.copy()
help_env["PATH"] = str(canary_bin)
help_env["NIX_CONFIG"] = "netrc-file = " + str(root / "missing-credentials") + "\n"
help_cases = [(), ("source",), ("flake",), ("cache",), ("registry",), ("registry", "login")]
assert run(cli, "--version", env=help_env).startswith("strata ")
for command in help_cases:
    text = run(cli, *command, "--help", env=help_env)
    assert "Usage:" in text
for command in [(), ("unknown-command",), ("publish-source",), ("source", "publish"), ("cache", "publish"), ("registry", "logout")]:
    result = subprocess.run([cli, *command], env=help_env, text=True, capture_output=True)
    assert result.returncode == 2
    assert "Usage:" in result.stderr
for options in [("--password-stdin",), ("--username", "client"), ("--username", "client:name", "--password-stdin")]:
    result = subprocess.run([cli, "registry", "login", "oci+http://127.0.0.1:15000", "--netrc-file", str(client_netrc), *options], env=help_env, input="", text=True, capture_output=True)
    assert result.returncode == 1
    assert result.stderr
assert not canary.exists()
assert not (root / "missing-credentials").exists()

registry_host = "oci+http://127.0.0.1:15000"
login_args = ("strata", "registry", "login", registry_host, "--netrc-file", str(client_netrc), "--username", "client", "--password-stdin")
for cycle in range(2):
    text = run(*login_args, input_text="fixture-client\n")
    assert "fixture-client" not in text
    assert client_netrc.stat().st_mode & 0o777 == 0o600
    assert unrelated_entry in client_netrc.read_text()
    status = run("strata", "registry", "status", registry_host)
    assert "configured" in status.lower() and "fixture-client" not in status
    if cycle == 0:
        run("strata", "registry", "logout", registry_host, "--netrc-file", str(client_netrc))
        assert unrelated_entry in client_netrc.read_text()
        assert "absent" in run("strata", "registry", "status", registry_host).lower()
assert hashlib.sha256(admin_netrc.read_bytes()).hexdigest() == admin_digest
receipts.append({"cli_contract": {"help_without_config_access": True, "usage_errors_without_config_access": True, "noninteractive_errors_without_config_access": True, "private_login_logout_roundtrip": True, "unrelated_machine_preserved": True, "administrator_file_unchanged": True}})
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
        os.environ["NIX_CONFIG"] += "extra-experimental-features = ca-derivations\n"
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
        daemon_build_start = (root / "registry.log").stat().st_size
        assert run("nix", "build", "--no-link", "--print-out-paths", source_uri) == output
        daemon_build_authentication(daemon_build_start, "source-output-substitution", output)
        assert Path(output).read_text().splitlines()[0] == "OCI_SOURCE_OK:FOD_OK"
        closure = run("nix", "path-info", "--recursive", output).splitlines()
        assert sorted(closure) == sorted(handoff["closure"])
        aux = handoff["auxiliary"]
        assert not Path(aux["output"]).exists() and not Path(aux["drv"]).exists()
        run("nix", "copy", "--from", cache_uri, aux["drv"])
        assert not Path(aux["output"]).exists()
        daemon_build_start = (root / "registry.log").stat().st_size
        assert run("nix", "build", "--no-link", "--print-out-paths", aux["drv"] + "^out") == aux["output"]
        daemon_build_authentication(daemon_build_start, "ca-output-substitution", aux["output"])
        assert Path(aux["output"], aux["member"]).read_text() == "STRATA_DEBUG_MEMBER\n"
        trace = run("nix", "store", "build-trace", "info", aux["drv"] + "^out")
        assert Path(aux["output"]).name in trace
        assert "STRATA_BUILD_LOG" in run("nix", "log", "--store", cache_uri, aux["drv"])
        receipts.append({"floating_ca": {"fresh_store": True, "builders": 0, "output": aux["output"],
                                         "registered_trace": trace, "signed_mapping_used": True}})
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
        for selector in (":tag", ":latest", "@sha256:" + "a" * 64, ":tag@sha256:" + "b" * 64):
            for action, env in [("publish", os.environ), ("publish", os.environ | {"NIX_CONFIG": config}),
                                ("import", os.environ)]:
                invalid = subprocess.run(["strata", "cache", action, "--to", translation_repo + selector,
                                          str(root / "unavailable")], capture_output=True, text=True, env=env)
                assert invalid.returncode and "without a tag or digest" in invalid.stderr and not invalid.stdout
        # Change an ordinary result link after native root resolution.
        # Copy and receipt lookup must still use the original store path.
        link = root / "moving-result"
        link.symlink_to(fixed_path)
        wrapper = root / "resolve-once"
        wrapper.mkdir()
        real_nix = shutil.which("nix")
        (wrapper / "nix").write_text(f"""#!{sys.executable}
import os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
nix = {real_nix!r}
link = Path({str(link)!r})
if 'path-info' in args and str(link) in args:
    subprocess.run([nix, *args], check=True)
    link.unlink()
    link.symlink_to({os.environ["STRATA_FIXTURE_TOOLS"]!r})
elif 'copy' in args:
    assert '--stdin' in args and '--no-recursive' in args
    paths = sys.stdin.read()
    assert paths.splitlines() == [{fixed_path!r}]
    subprocess.run([nix, *args], input=paths, text=True, check=True)
else:
    os.execv(nix, [nix, *args])
""")
        (wrapper / "nix").chmod(0o700)
        fixed_ref = run("strata", "cache", "publish", "--to", translation_repo, str(link),
                        env=os.environ | {"PATH": str(wrapper) + ":" + os.environ["PATH"]}).splitlines()[-1]
        assert link.resolve() == Path(os.environ["STRATA_FIXTURE_TOOLS"])
        assert fixed_ref.startswith(translation_repo + "@sha256:")
        _, fixed_config = metadata_config(fixed_ref)
        assert ("StorePath: " + fixed_path).encode() in fixed_config.splitlines()
        assert run("strata", "cache", "publish", "--to", translation_repo, fixed_path) == fixed_ref
        # With no loaded OCI plugin the same command exports a native file cache.
        fallback_repo = registry_host + "/standalone-closure"
        fallback_ref = run("strata", "cache", "publish", "--to", fallback_repo, fixed_path,
                           env=os.environ | {"NIX_CONFIG": config + "netrc-file = " + str(client_netrc) + "\n"})
        assert fallback_ref.startswith(fallback_repo + "@sha256:")
        assert metadata_config(fallback_ref)[1].splitlines()[0] == fixed_config.splitlines()[0]
        fixed_local = json.loads(run("nix", "path-info", "--json", "--json-format", "1", fixed_path))[fixed_path]
        fixed_remote = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--store", translation_repo, fixed_path))[fixed_path]
        assert fixed_local["ca"] is not None and fixed_local["ca"] == fixed_remote["ca"]
        assert any(line.startswith(b"CA: ") for line in fixed_config.splitlines())
        run("nix-store", "--delete", fixed_path)
        os.environ["NIX_CONFIG"] += "substituters = " + translation_repo + "\n"

        # Source trees carry the same NAR format whether Nix treats them as flakes or files.
        ordinary = root / "ordinary"
        ordinary.mkdir()
        shutil.copytree(Path(os.environ["STRATA_FIXTURE_TOOLS"]) / "bin", ordinary / "bin")
        (ordinary / "setup").write_text(":\n")
        (ordinary / "message").write_text("OCI_SOURCE_OK")
        ordinary_ref = run("strata", "source", "publish", "--to", source_repo + ":ordinary", str(ordinary)).splitlines()[-1]
        duplicate_ref = run("strata", "source", "publish", "--to", source_repo + ":ordinary-copy", str(ordinary)).splitlines()[-1]
        assert duplicate_ref.split("@")[-1] == ordinary_ref.split("@")[-1]
        assert ordinary_ref.startswith(source_repo + "@sha256:")
        ordinary_uri = ordinary_ref
        source_layer = artifact(ordinary_ref, shared, auth, "zstd")
        source_manifest, source_config = metadata_config(ordinary_ref)
        # A normal older manifest still resolves the same published config blob.
        legacy_manifest = json.loads(json.dumps(source_manifest))
        del legacy_manifest["config"]["data"]
        legacy_bytes = json.dumps(legacy_manifest, separators=(",", ":")).encode()
        legacy_digest = "sha256:" + hashlib.sha256(legacy_bytes).hexdigest()
        source_location = urllib.parse.urlsplit(source_repo)
        legacy_url = "http://" + source_location.netloc + "/v2" + source_location.path
        legacy_request = urllib.request.Request(legacy_url + "/manifests/ordinary-legacy", data=legacy_bytes, method="PUT",
            headers={"Authorization": "Basic " + auth, "Content-Type": "application/vnd.oci.image.manifest.v1+json"})
        with urllib.request.urlopen(legacy_request) as response:
            assert response.status == 201
        legacy_ref = source_repo + "@" + legacy_digest
        legacy_read, legacy_config = metadata_config(legacy_ref, embedded=False)
        assert legacy_config == source_config
        assert legacy_read["config"] == {key: value for key, value in source_manifest["config"].items() if key != "data"}
        assert legacy_read["layers"] == source_manifest["layers"]
        source_fetch_matches(legacy_ref, ordinary)
        uncompressed_ref = run("strata", "source", "publish", "--compression", "none", "--to", source_repo + ":ordinary-none", str(ordinary)).splitlines()[-1]
        artifact(uncompressed_ref, shared, auth, "none")
        source_fetch_matches(uncompressed_ref, ordinary)
        ordinary_hash = run("nix", "hash", "path", "--sri", str(ordinary))
        assert source_layer["raw_nar_hash"] == ordinary_hash
        expression = "(builtins.fetchTree { type = \"oci\"; url = " + json.dumps(uncompressed_ref) + "; }).narHash"
        wrong = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

        def reject_source_lock(expr, expected):
            mismatch = expr.replace("; }", '; narHash = "' + wrong + '"; }')
            offset = (root / "registry.log").stat().st_size
            rejected = subprocess.run(["nix", "eval", "--impure", "--raw", "--expr", mismatch],
                                      text=True, capture_output=True)
            # Determinate marks this fetchTree input final. Upstream checks a non-final input.
            assert rejected.returncode == (1 if os.environ["STRATA_VARIANT"] == "determinate" else 102), rejected.stderr
            assert wrong in rejected.stderr and expected in rejected.stderr, rejected.stderr
            requests = (root / "registry.log").read_bytes()[offset:]
            assert b"/manifests/" in requests and b"/blobs/" not in requests, requests

        reject_source_lock(expression, ordinary_hash)
        assert run("nix", "eval", "--raw", "--expr", expression) == ordinary_hash
        # The tag must resolve on each evaluation, but the verified digest
        # already has a rooted native object from the pinned fetch above.
        tag = source_repo + ":ordinary-none"
        mutable = expression.replace(uncompressed_ref, tag)
        offset = (root / "registry.log").stat().st_size
        assert run("nix", "eval", "--impure", "--raw", "--expr", mutable) == ordinary_hash
        requests = (root / "registry.log").read_bytes()[offset:]
        assert b"/manifests/ordinary-none" in requests and b"/blobs/" not in requests
        reject_source_lock(mutable, ordinary_hash)
        source_fetch_matches(ordinary_ref, ordinary)
        # A final tag must retain its URL even on the first native import.
        cold = root / "final-tag"
        cold.mkdir()
        (cold / "message").write_text("distinct final input")
        final_tag = source_repo + ":final-tag"
        run("strata", "source", "publish", "--to", final_tag, str(cold))
        final_hash = run("nix", "hash", "path", "--sri", str(cold))
        reject_source_lock(mutable.replace(tag, final_tag), final_hash)
        locked = mutable.replace(tag, final_tag).replace("; }", '; narHash = "' + final_hash + '"; }')
        offset = (root / "registry.log").stat().st_size
        assert run("nix", "eval", "--impure", "--raw", "--expr", locked) == final_hash
        assert b"/blobs/" in (root / "registry.log").read_bytes()[offset:]
        assert run("nix", "eval", "--impure", "--raw", "--expr", locked) == final_hash
        # Distinct roots force native admission on both sides of the buffer threshold.
        for limit, codec in [(65536, "none"), (1, "zstd")]:
            tree = root / ("admission-" + codec)
            tree.mkdir()
            (tree / "message").write_text(codec)
            ref = run("strata", "source", "publish", "--compression", codec, "--to",
                      source_repo + ":admission-" + codec, str(tree)).splitlines()[-1]
            expression = '(builtins.fetchTree { type = "oci"; url = ' + json.dumps(ref) + '; }).outPath'
            admitted = run("nix", "--option", "nar-buffer-size", str(limit),
                           "eval", "--raw", "--expr", expression)
            expected = subprocess.check_output(["nix-store", "--dump", str(tree)])
            assert (len(expected) < limit) == (codec == "none")
            assert subprocess.check_output(["nix-store", "--dump", admitted]) == expected
            receipts.append({"native_source_admission": {"codec": codec, "nar_buffer_size": limit,
                             "canonical_sha256": hashlib.sha256(expected).hexdigest()}})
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
        nested_ref = run("strata", "source", "publish", "--to", source_repo + ":nested", str(nested)).splitlines()[-1]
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
         args = [ "-c" "echo $(<${raw}/message):$(<${fixed}) > $out; echo ${raw} >> $out; echo ${fixed} >> $out; echo $out >> $out" ];
       }; in {
         value = child.value + ":" + alias.value;
         sourceLastModified = self.lastModified or 0;
         packages.x86_64-linux.default = package;
         devShells.x86_64-linux.default = package;
       };
    }''' % (ordinary_uri, nested_uri, expected_hash))
        run("nix", "flake", "lock", "path:" + str(source))
        snapshot = json.loads(run("nix", "flake", "archive", "--json", "--no-update-lock-file", "path:" + str(source)))
        snapshot_path = Path(snapshot["path"])
        source_hash = run("nix", "hash", "path", "--sri", str(source))
        assert run("nix", "hash", "path", "--sri", str(snapshot_path)) == source_hash
        source_ref = run("strata", "flake", "publish", "--to", source_repo + ":root", cwd=source).splitlines()[-1]
        assert source_ref.startswith(source_repo + "@sha256:")
        source_uri = source_ref
        artifact(source_ref, shared, auth, "zstd")
        source_fetch_matches(source_ref, snapshot_path)
        source_attrs = urllib.parse.parse_qs(urllib.parse.urlsplit(source_ref).query)
        assert source_attrs.get("narHash") == [source_hash]
        if "lastModified" in source_attrs:
            local_modified = run("nix", "eval", "--json", "path:" + str(source) + "#sourceLastModified")
            assert run("nix", "eval", "--json", source_ref + "#sourceLastModified") == local_modified
        receipts.append({"source_metadata": {"native_narHash_bound": True, "lastModified_preserved": "lastModified" in source_attrs, "optional_metadata_requires_native_root_binding": True}})
        metadata = json.loads(run("nix", "flake", "metadata", "--json", source_repo + ":root"))
        assert metadata["locks"] == json.loads((source / "flake.lock").read_text())
        assert metadata["locked"]["narHash"] == source_hash
        receipts.append({"native_snapshot_publish": {"snapshot": str(snapshot_path), "reference": source_ref, "narHash": source_hash, "locks_preserved": True}})
        assert "@sha256:" in metadata["locked"]["url"]
        # The accessor from tag resolution and the locked native input must
        # agree on the scheme prefix and the canonical NAR hash.
        replay = json.loads(run("nix", "flake", "metadata", "--json", metadata["url"]))
        assert metadata["fingerprint"] and replay["fingerprint"] == metadata["fingerprint"]
        assert run("nix", "eval", "--raw", source_uri + "#value") == "nested:nested"
        output = run("nix", "build", "--no-link", "--print-out-paths", source_uri)
        assert Path(output).read_text().splitlines()[0] == "OCI_SOURCE_OK:FOD_OK"
        run("nix", "flake", "archive", "--json", source_uri)
        assert run("nix", "develop", source_uri, "-c", os.environ["STRATA_BASH"], "-c", 'printf %s "$STRATA_DEV"') == "DEVELOP_OK"
        secret, public = root / "signing-secret", shared / "signing-public"
        run("nix-store", "--generate-binary-cache-key", "strata-functional", str(secret), str(public))
        run("nix", "store", "sign", "--recursive", "--key-file", str(secret), output)
        second_secret, second_public = root / "second-signing-secret", root / "second-signing-public"
        run("nix-store", "--generate-binary-cache-key", "strata-functional-second", str(second_secret), str(second_public))
        run("nix", "store", "sign", "--recursive", "--key-file", str(second_secret), output)
        os.environ["NIX_CONFIG"] += "trusted-public-keys = " + public.read_text().strip() + "\n"
        stock_cache_dir = root / "stock-cache"
        stock_cache = "file://" + str(stock_cache_dir) + "?compression=xz"
        run("nix", "copy", "--to", stock_cache, output)
        run("nix", "path-info", "--store", stock_cache, output)
        root_key = Path(output).name.split("-", 1)[0] + ".narinfo"
        root_info = stock_cache_dir / root_key
        original_root = root_info.read_bytes()
        references = next(line.removeprefix("References: ").split()
                          for line in original_root.decode().splitlines()
                          if line.startswith("References: "))
        # The native builder writes its own output path and ordinary dependencies.
        assert Path(output).name in references
        dependency = next(ref for ref in references if ref != Path(output).name)
        dependency_info = stock_cache_dir / (dependency.split("-", 1)[0] + ".narinfo")
        assert dependency_info.is_file()
        repositories = shared / "registry/docker/registry/v2/repositories"

        def reject_import(name, diagnostic):
            target = registry_host + "/" + name
            rejected = subprocess.run(["strata", "cache", "import", "--to", target,
                                       str(stock_cache_dir)], text=True, capture_output=True)
            assert rejected.returncode != 0 and diagnostic in rejected.stderr, rejected.stderr
            assert not rejected.stdout.strip()
            assert not (repositories / name).exists(), "rejected import contacted the write path"
            receipts.append({"checked_import_rejected": {"fixture": name,
                             "returncode": rejected.returncode, "diagnostic": diagnostic,
                             "no_repository_created": True}})

        # An ordinary incomplete file-cache export lacks one dependency record.
        held_dependency = root / "held-dependency.narinfo"
        dependency_info.rename(held_dependency)
        try:
            reject_import("incomplete-cache", "cache closure is incomplete")
        finally:
            held_dependency.rename(dependency_info)
        # A matching hash cannot satisfy a differently named closure member.
        changed_dependency = dependency.split("-", 1)[0] + "-different-name"
        assert changed_dependency != dependency
        changed_references = [changed_dependency if ref == dependency else ref for ref in references]
        root_info.write_bytes(b"".join(
            ("References: " + " ".join(changed_references) + "\n").encode()
            if line.startswith(b"References: ") else line
            for line in original_root.splitlines(keepends=True)))
        try:
            reject_import("different-name-cache", "cache closure is incomplete")
        finally:
            root_info.write_bytes(original_root)
        # Optional metadata must be parseable before publishing any dependency.
        for field, value, diagnostic in [
            ("Deriver", "unfinished", "invalid native Deriver"),
            ("Sig", "unsigned", "invalid native signature"),
            ("CA", "fixed:r:sha256:unknown", "invalid native content address"),
        ]:
            root_info.write_bytes(b"".join(line for line in original_root.splitlines(keepends=True)
                                           if not line.startswith((field + ": ").encode()))
                                  + (field + ": " + value + "\n").encode())
            try:
                reject_import("unfinished-" + field.lower(), diagnostic)
            finally:
                root_info.write_bytes(original_root)
        # A truncated metadata export missing a required field is also rejected.
        root_info.write_bytes(b"".join(line for line in original_root.splitlines(keepends=True)
                                      if not line.startswith(b"StorePath: ")))
        try:
            reject_import("incomplete-metadata", "missing StorePath")
        finally:
            root_info.write_bytes(original_root)

        unsupported_dir = subprocess.run(["nix", "store", "info", "--store",
                                          registry_host + "/other-store?store=/other/store"],
                                         text=True, capture_output=True)
        assert unsupported_dir.returncode != 0 and (
            "requires logical store directory /nix/store" in unsupported_dir.stderr
        ), unsupported_dir.stderr
        receipts.append({"unsupported_logical_store_directory": {"rejected": True,
                         "returncode": unsupported_dir.returncode}})

        imported_repo = "oci+http://127.0.0.1:15000/imported"
        imported = run("strata", "cache", "import", "--to", imported_repo, str(stock_cache_dir)).splitlines()
        assert imported and all(ref.startswith(imported_repo + "@sha256:") for ref in imported)
        imported_info = run("strata", "cache", "get", imported_repo, root_key)
        assert "StorePath: " + output in imported_info
        assert "Compression: zstd" in imported_info
        cache_artifact(imported_repo, output, shared, auth, "zstd")
        local_signed = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", output))
        imported_signed = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", "--store", imported_repo, output))
        assert set(local_signed) == set(imported_signed) and len(imported) == len(local_signed)
        for path in local_signed:
            for field in ("narHash", "narSize", "references", "signatures", "deriver", "ca"):
                assert local_signed[path][field] == imported_signed[path][field], (path, field)
        receipts.append({"checked_import_closure": {"paths": sorted(imported_signed),
                         "root_has_self_reference": True, "native_metadata_preserved": True}})
        # The native serializer canonicalizes a prefixed Base64 hash, signatures,
        # decimal size and reference ordering. Preserve the original spelling
        # and manifest annotations when adding the native signature.
        equivalent_repo = registry_host + "/equivalent-import"
        lines = original_root.decode().splitlines()
        replacements = {"NarHash": local_signed[output]["narHash"].replace("sha256-", "sha256:"),
                        "NarSize": "0" + str(local_signed[output]["narSize"]),
                        "References": " ".join(reversed(references))}
        equivalent = "".join(k + ": " + replacements.get(k, v) + "\n"
                             for k, v in (line.split(": ", 1) for line in lines))
        # Nix writes padded Base64 when it reserializes this signature.
        equivalent = "".join((line.rstrip("=") if line.startswith("Sig: ") else line) + "\n"
                             for line in equivalent.splitlines())
        assert "Sig: " in equivalent and "NarHash: sha256:" in equivalent
        try:
            root_info.write_text(equivalent)
            run("strata", "cache", "import", "--to", equivalent_repo, str(stock_cache_dir))
        finally:
            root_info.write_bytes(original_root)
        tag = root_key.removesuffix(".narinfo")
        target = equivalent_repo + ":" + tag
        envelope, before = metadata_config(target)
        envelope["annotations"] = {"org.opencontainers.image.title": "fixture"}
        envelope["config"]["annotations"] = {"fixture": "preserve"}
        put = urllib.request.Request("http://127.0.0.1:15000/v2/equivalent-import/manifests/" + tag,
            data=json.dumps(envelope).encode(), method="PUT",
            headers={"Authorization": "Basic " + auth, "Content-Type": envelope["mediaType"]})
        with urllib.request.urlopen(put) as response:
            assert response.status == 201
        signer = root / "import-sign-key"
        run("nix-store", "--generate-binary-cache-key", "import-sign", str(signer), str(root / "import-sign-public"))
        run("nix", "store", "sign", "--store", equivalent_repo, "--key-file", str(signer), output)
        signed, after = metadata_config(target)
        assert after.startswith(before + b"Sig: import-sign:")
        assert after.count(b"Sig: ") == before.count(b"Sig: ") + 1
        assert signed["annotations"] == envelope["annotations"] and signed["layers"] == envelope["layers"]
        assert signed["config"]["annotations"] == envelope["config"]["annotations"]
        receipts.append({"equivalent_import_signed": True, "original_bytes_and_annotations": True})
        http_requests = []
        class StockCacheHandler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self):
                http_requests.append(self.path)
                super().do_GET()
            def log_message(self, *_):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(StockCacheHandler, directory=str(stock_cache_dir)))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        transcoded_repo = registry_host + "/transcoded"
        try:
            run("nix", "copy", "--from", "http://127.0.0.1:" + str(server.server_port), "--to", transcoded_repo, output)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
        assert any(path.endswith(".xz") for path in http_requests)
        cache_artifact(transcoded_repo, output, shared, auth, "zstd")
        transcoded_info = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", "--store", transcoded_repo, output))
        for path in local_signed:
            for field in ("narHash", "narSize", "references", "signatures", "deriver", "ca"):
                assert local_signed[path][field] == transcoded_info[path][field], (path, field)
        receipts.append({"standard_cache_transcode": {"input_codec": "xz", "output_codec": "zstd", "native_http_reads": len(http_requests), "metadata_preserved": True}})
        stock_flake = root / "stock-flake"
        stock_flake.mkdir()
        (stock_flake / "flake.nix").write_text('{ outputs = { self }: { value = "stock"; }; }')
        os.environ["PATH"] += ":" + os.environ["STRATA_GIT"]
        run("git", "init", str(stock_flake))
        run("git", "-C", str(stock_flake), "add", "flake.nix")
        run("git", "-C", str(stock_flake), "-c", "user.email=test@example.invalid", "-c", "user.name=Fixture", "commit", "-m", "fixture")
        # Native dir= selection keeps the complete source root. The nested
        # flake intentionally reads a tracked sibling outside its directory.
        dir_selector = "apps/a b+c"
        reserved_selector = "apps/x%&#"
        subflake = stock_flake / dir_selector
        subflake.mkdir(parents=True)
        reserved_flake = stock_flake / reserved_selector
        reserved_flake.mkdir(parents=True)
        (stock_flake / "sibling").write_text("SUBFLAKE_SIBLING\n")
        (subflake / "flake.nix").write_text('''{
          outputs = { self }: {
            value = builtins.readFile ../../sibling;
            identity = {
              value = builtins.readFile ../../sibling;
              rev = self.rev or "";
              shortRev = self.shortRev or "";
              revCount = self.revCount or 0;
              lastModified = self.lastModified or 0;
            };
          };
        }''')
        sublock = subflake / "flake.lock"
        sublock.write_text('{"nodes":{"root":{}},"root":"root","version":7}\n')
        sublock_before = sublock.read_bytes()
        (reserved_flake / "flake.nix").write_text('{ outputs = { self }: { value = "reserved-selector"; }; }')
        (reserved_flake / "flake.lock").write_bytes(sublock_before)
        run("git", "-C", str(stock_flake), "add", "sibling", "apps")
        run("git", "-C", str(stock_flake), "-c", "user.email=test@example.invalid", "-c", "user.name=Fixture", "commit", "-m", "nested flake")
        parent = run("git", "-C", str(stock_flake), "rev-parse", "HEAD")
        tree_id = run("git", "-C", str(stock_flake), "rev-parse", "HEAD^{tree}")
        git_env = os.environ.copy()
        git_env.update({"GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "test@example.invalid",
                        "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "test@example.invalid",
                        "GIT_AUTHOR_DATE": "1700000100 +0000", "GIT_COMMITTER_DATE": "1700000100 +0000"})
        published_subflakes = []
        native_identities = []
        remote_fingerprints = []
        remote_locks = []
        if "Determinate" in run("nix", "--version"):
            # A path origin has no underlying URL attribute. The effective
            # native compatibility mode must still reject its eventual OCI
            # subdirectory reference before publication.
            compat_env = os.environ.copy()
            compat_env["NIX_CONFIG"] += "\nnix-219-compat = true\n"
            compat_input = "path:" + str(stock_flake) + "?dir=" + urllib.parse.quote(dir_selector, safe="")
            rejected = subprocess.run(["strata", "flake", "publish", "--to",
                source_repo + ":compat-path", compat_input], env=compat_env, text=True, capture_output=True)
            assert rejected.returncode != 0 and "nix-219-compat disabled" in rejected.stderr
            assert not rejected.stdout.strip()
            receipts.append({"native_subdirectory_compat": "explicitly unsupported"})
        for label in ("one", "two"):
            # Sibling commits have the same tree, count and timestamp but
            # distinct revisions, making evaluation-visible revision identity
            # the only difference between the published native source URIs.
            subrev = run("git", "-C", str(stock_flake), "commit-tree", tree_id, "-p", parent,
                         env=git_env, input_text="revision " + label + "\n")
            branch = "subflake-" + label
            run("git", "-C", str(stock_flake), "update-ref", "refs/heads/" + branch, subrev)
            root_selected = "git+file://" + str(stock_flake) + "?ref=" + branch + "&rev=" + subrev
            selected = root_selected + "&dir=" + urllib.parse.quote(dir_selector, safe="")
            native_metadata = json.loads(run("nix", "flake", "metadata", "--json", "--no-update-lock-file", selected))
            native_archive = json.loads(run("nix", "flake", "archive", "--json", "--no-update-lock-file", selected))
            native_root = Path(native_archive["path"])
            native_hash = run("nix", "hash", "path", "--sri", str(native_root))
            if "narHash" in native_metadata["locked"]:
                assert native_metadata["locked"]["narHash"] == native_hash
            native_identity = json.loads(run("nix", "eval", "--json", selected + "#identity"))
            assert native_identity["value"] == "SUBFLAKE_SIBLING\n"
            assert native_identity["rev"] == subrev
            published = run("strata", "flake", "publish", "--to", source_repo + ":subflake-" + label, selected)
            attrs = urllib.parse.parse_qs(urllib.parse.urlsplit(published).query)
            assert attrs["dir"] == [dir_selector] and attrs["narHash"] == [native_hash]
            assert "dir=apps%2Fa%20b%2Bc" in published
            for field in ("rev", "revCount", "lastModified"):
                if field in native_metadata["locked"]:
                    assert attrs[field] == [str(native_metadata["locked"][field])]
                else:
                    assert field not in attrs
            source_fetch_matches(published, native_root)
            remote_metadata = json.loads(run("nix", "flake", "metadata", "--json", "--no-update-lock-file", published))
            assert remote_metadata["locked"]["narHash"] == native_hash
            assert remote_metadata["locked"]["dir"] == dir_selector
            assert remote_metadata["locks"] == native_metadata["locks"]
            assert isinstance(remote_metadata.get("fingerprint"), str) and remote_metadata["fingerprint"]
            remote_fingerprints.append(remote_metadata["fingerprint"])
            remote_locks.append(remote_metadata["locks"])
            remote_archive = json.loads(run("nix", "flake", "archive", "--json", "--no-update-lock-file", published))
            assert run("nix", "hash", "path", "--sri", remote_archive["path"]) == native_hash
            assert (Path(remote_archive["path"]) / dir_selector / "flake.nix").is_file()
            if label == "one":
                for root_input in (root_selected, root_selected + "&dir="):
                    root_uri = run("strata", "flake", "publish", "--to", source_repo + ":whole-root", root_input)
                    root_attrs = urllib.parse.parse_qs(urllib.parse.urlsplit(root_uri).query)
                    assert "dir" not in root_attrs and root_attrs["narHash"] == [native_hash]
                    assert root_uri.split("?", 1)[0].rsplit("@", 1)[1] == published.split("?", 1)[0].rsplit("@", 1)[1]
                    assert run("nix", "eval", "--raw", root_uri + "#value") == "stock"
                    source_fetch_matches(root_uri, native_root)
                reserved_input = root_selected + "&dir=" + urllib.parse.quote(reserved_selector, safe="")
                reserved_uri = run("strata", "flake", "publish", "--to", source_repo + ":reserved-selector", reserved_input)
                assert urllib.parse.parse_qs(urllib.parse.urlsplit(reserved_uri).query)["dir"] == [reserved_selector]
                assert reserved_uri.split("?", 1)[0].rsplit("@", 1)[1] == published.split("?", 1)[0].rsplit("@", 1)[1]
                assert run("nix", "eval", "--raw", reserved_uri + "#value") == "reserved-selector"
                source_fetch_matches(reserved_uri, native_root)
            published_subflakes.append(published)
            native_identities.append(native_identity)
            assert sublock.read_bytes() == sublock_before
            assert (reserved_flake / "flake.lock").read_bytes() == sublock_before
        assert native_identities[0]["rev"] != native_identities[1]["rev"]
        assert native_identities[0]["revCount"] == native_identities[1]["revCount"]
        assert native_identities[0]["lastModified"] == native_identities[1]["lastModified"]
        assert published_subflakes[0].split("?", 1)[0] == published_subflakes[1].split("?", 1)[0]
        for index in (0, 1, 0):
            assert json.loads(run("nix", "eval", "--json", published_subflakes[index] + "#identity")) == native_identities[index]
        # Same native source and the same remaining metadata, with revision
        # absent, is another ordinary input identity.
        base, query = published_subflakes[0].split("?", 1)
        no_rev = base + "?" + "&".join(pair for pair in query.split("&") if not pair.startswith("rev="))
        no_rev_identity = native_identities[0] | {"rev": "", "shortRev": ""}
        assert json.loads(run("nix", "eval", "--json", no_rev + "#identity")) == no_rev_identity
        assert json.loads(run("nix", "eval", "--json", published_subflakes[0] + "#identity")) == native_identities[0]
        no_rev_metadata = json.loads(run("nix", "flake", "metadata", "--json", "--no-update-lock-file", no_rev))
        repeat_a = json.loads(run("nix", "flake", "metadata", "--json", "--no-update-lock-file", published_subflakes[0]))
        assert isinstance(no_rev_metadata.get("fingerprint"), str) and no_rev_metadata["fingerprint"]
        assert len(set(remote_fingerprints + [no_rev_metadata["fingerprint"]])) == 3
        assert repeat_a["fingerprint"] == remote_fingerprints[0]
        assert no_rev_metadata["locks"] == repeat_a["locks"] == remote_locks[0] == remote_locks[1]
        for field in ("url", "narHash", "dir", "revCount", "lastModified"):
            assert no_rev_metadata["locked"].get(field) == repeat_a["locked"].get(field)
        assert sublock.read_bytes() == sublock_before
        receipts.append({"native_subdirectory_publication": {
            "references": published_subflakes, "source_root_hash": native_hash,
            "dir": dir_selector, "reserved_dir": reserved_selector, "tracked_sibling_preserved": True,
            "native_metadata_equal": True, "same_tree_distinct_revisions": True,
            "native_fingerprints": remote_fingerprints + [no_rev_metadata["fingerprint"]],
            "source_lock_unchanged": True}})
        revision = run("git", "-C", str(stock_flake), "rev-parse", "HEAD")
        assert run("nix", "eval", "--raw", "git+file://" + str(stock_flake) + "?rev=" + revision + "#value") == "stock"
        closure = run("nix", "path-info", "--recursive", output).splitlines()
        assert len(closure) >= 3, closure
        # Native copy uses Nix's write order and passes its original signed metadata.
        local_info = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", output))
        uncached = cache_uri + "?path-info-cache-size=0"
        for _ in range(2):
            missing = subprocess.run(["nix", "path-info", "--store", uncached, output],
                                     capture_output=True, text=True)
            assert missing.returncode > 0 and "is not valid" in missing.stderr, missing.stderr
        run("nix", "copy", "--to", uncached, output)
        for _ in range(2):
            assert run("nix", "path-info", "--store", uncached, output) == output
        receipts.append({"zero_memory_cache": {"cold_publication": True, "path_queries": 4}})
        remote_info = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", "--store", cache_uri, output))
        assert run("nix", "store", "cat", "--store", cache_uri, output) == Path(output).read_text().strip()
        primary_layer = cache_artifact(cache_uri, output, shared, auth, "zstd")
        _, native_config = metadata_config(cache_uri + ":" + Path(output).name.split("-", 1)[0])
        native_read = subprocess.run(["strata", "cache", "get", cache_uri, root_key], capture_output=True, check=True)
        assert native_config == native_read.stdout
        assert sum(line.startswith(b"Sig: ") for line in native_config.splitlines()) >= 2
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
        # Sign a native upload in a separate process. The SDK may retain
        # the original Nix32 URL in its disk cache.
        sign_repo = registry_host + "/metadata-sign"
        run("nix", "copy", "--to", sign_repo, output)
        sign_ref = sign_repo + ":" + Path(output).name.split("-", 1)[0]
        before_sign, original_info = metadata_config(sign_ref)
        sign_key = root / "metadata-sign-key"
        run("nix-store", "--generate-binary-cache-key", "metadata-sign", str(sign_key), str(root / "metadata-sign-public"))
        for codec in ("none", "xz"):
            offset = (root / "registry.log").stat().st_size
            rejected = subprocess.run(["nix", "store", "sign", "--store", sign_repo + "?compression=" + codec,
                                       "--key-file", str(sign_key), output], capture_output=True, text=True)
            assert rejected.returncode and "requires compression=zstd" in rejected.stderr, rejected.stderr
            # The CLI can query metadata before calling the store's addSignatures.
            log = (root / "registry.log").read_bytes()
            events = log[offset:].decode()
            assert not any("http.request.method=" + method in events for method in ("PUT", "POST", "PATCH"))
            receipts.append({"rejected_signing_codec": codec, "log_start_byte": offset, "log_end_byte": len(log)})
        offset = (root / "registry.log").stat().st_size
        run("nix", "store", "sign", "--store", sign_repo, "--key-file", str(sign_key), output)
        events = (root / "registry.log").read_bytes()[offset:].decode().splitlines()
        body = "/blobs/" + before_sign["layers"][0]["digest"]
        assert any(body in line and "http.request.method=HEAD" in line for line in events)
        assert not any(body in line and "http.request.method=GET" in line for line in events)
        after_sign, signed_info = metadata_config(sign_ref)
        assert before_sign["layers"] == after_sign["layers"]
        assert b"Sig: metadata-sign:" in signed_info and set(original_info.splitlines()) <= set(signed_info.splitlines())
        # A second client signs while this process's disk cache still has
        # the previous metadata. A stale update must leave that signature intact.
        newer = root / "newer-key"
        run("nix-store", "--generate-binary-cache-key", "newer", str(newer), str(root / "newer-public"))
        run("nix", "store", "sign", "--store", sign_repo, "--key-file", str(newer), output,
            env=os.environ | {"XDG_CACHE_HOME": str(root / "newer-cache")})
        _, current = metadata_config(sign_ref)
        assert b"Sig: newer:" in current
        stale = root / "stale-key"
        run("nix-store", "--generate-binary-cache-key", "stale", str(stale), str(root / "stale-public"))
        rejected = subprocess.run(["nix", "store", "sign", "--store", sign_repo, "--key-file", str(stale), output],
                                  capture_output=True, text=True)
        assert rejected.returncode and "signing conflict" in rejected.stderr, rejected.stderr
        assert metadata_config(sign_ref)[1] == current
        # Ordinary directory names may contain URL-reserved characters. Export
        # through the companion CLI, then admit the entire signed closure into
        # a fresh native store from the resulting OCI repository.
        cache_tmp = root / "cache-tmp?#%"
        cache_tmp.mkdir()
        escaped_repo = registry_host + "/published-closure"
        published = run("strata", "cache", "publish", "--to", escaped_repo, output,
                        env=os.environ | {"TMPDIR": str(cache_tmp)}).splitlines()
        assert len(published) == len(closure)
        assert all(ref.startswith(escaped_repo + "@sha256:") for ref in published)
        consumer_store = "local?root=" + str(root / "published-closure-store")
        run("nix", "copy", "--from", escaped_repo, "--to", consumer_store, output)
        admitted = json.loads(run("nix", "path-info", "--json", "--json-format", "1",
                                  "--recursive", "--store", consumer_store, output))
        assert set(admitted) == set(closure)
        for path in closure:
            for field in preserved:
                assert admitted[path][field] == local_info[path][field], (path, field)
        run("nix", "store", "verify", "--store", consumer_store, "--sigs-needed", "1", *closure)
        receipts.append({"cache_publish": {"reserved_tmpdir": True, "signed_closure": closure,
                                          "native_verification": True}})
        for codec in ("none", "xz"):
            target = registry_host + "/requested-" + codec + "?compression=" + codec
            rejected = subprocess.run(["nix", "copy", "--to", target, output], text=True, capture_output=True)
            assert rejected.returncode and "zstd" in rejected.stderr, rejected.stderr
        receipts.append({"package_compression": {"destination": "zstd", "checked_import_source": "xz",
                                                 "unsupported_destination_codecs_rejected": ["none", "xz"]}})
        run_streaming(root, shared, source_repo, registry_host, auth, os.environ["STRATA_TIME"], run, receipts)
        os.environ["NIX_CONFIG"] += "extra-experimental-features = ca-derivations\n"
        aux = publish_auxiliary(run, root, cache_uri, secret, os.environ["STRATA_FIXTURE_TOOLS"])
        for key, kind, media in (
            (aux["listing_key"], "nar-listing", "application/json"),
            (aux["build_trace_key"], "realisation", "application/json"),
            (aux["debug_key"], "debug-info", "application/json"),
            ("log/" + Path(aux["drv"]).name, "build-log", "text/plain"),
        ):
            side_ref = cache_uri + ":cache-file-" + hashlib.sha256(key.encode()).hexdigest()
            side_manifest, side_config = metadata_config(side_ref)
            assert side_manifest["artifactType"] == "application/vnd.strata.cache-file.v1"
            assert side_manifest["config"]["mediaType"] == "application/vnd.strata.cache-file.config.v1+json"
            assert side_manifest["layers"][0]["mediaType"] == media
            assert json.loads(side_config) == {"version": 1, "key": key, "kind": kind}
        receipts.append({"native_auxiliary": aux})
        (shared / "handoff.json").write_text(json.dumps({"source": source_uri, "output": output, "closure": closure,
                                                         "auxiliary": aux}))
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
assert hashlib.sha256(admin_netrc.read_bytes()).hexdigest() == admin_digest
client_source_requests = sum("auth.user.name=client" in line and "/v2/source/" in line for line in (root / "registry.log").read_text().splitlines())
assert client_source_requests > 0
receipts.append({"client_authentication": {"native_setting_source_requests": client_source_requests, "docker_configuration_used": False}})
(root / "receipts.json").write_text(json.dumps(receipts, indent=2))
print(json.dumps({"result": "PASS", "operations": len(receipts), "output": output}))
