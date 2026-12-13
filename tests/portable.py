"""Positive native source/cache smoke; all writes target disposable rooted stores."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import time
import urllib.request
from streaming import artifact, cache_artifact, legacy_cache_fixture

parser = argparse.ArgumentParser()
for name in ("root", "variant", "system", "outputs"):
    parser.add_argument("--" + name, required=True)
args = parser.parse_args()
root = Path(args.root).resolve()
outputs = [item["outputs"]["out"] for item in json.loads(args.outputs)]
plugin, runtime, strata, tools, fixture = map(Path, outputs)
plugin_file = plugin / "lib/strata/libstrata-nix.so"
receipts = []
env = os.environ.copy()
for name in ("NIX_CONFIG", "NIX_REMOTE", "NIX_PATH", "NIX_USER_CONF_FILES"):
    env.pop(name, None)
for name in ("home", "conf", "cache", "tmp", "credentials"):
    (root / name).mkdir(mode=0o700)
env.update({"HOME": str(root / "home"), "XDG_CACHE_HOME": str(root / "cache"),
            "TMPDIR": str(root / "tmp"), "NIX_CONF_DIR": str(root / "conf"),
            "NIX_USER_CONF_FILES": "/dev/null", "PATH": os.pathsep.join(str(p / "bin") for p in (runtime, strata, tools))})
netrc = root / "credentials/registry.netrc"
netrc.write_text("machine unrelated.example login retained password disposable\n")
netrc.chmod(0o600)
env["NIX_CONFIG"] = ("experimental-features = nix-command flakes\nbuild-users-group =\nsubstituters =\n"
                     "builders =\nflake-registry =\nrequire-sigs = true\nplugin-files = " + str(plugin_file) +
                     "\nnetrc-file = " + str(netrc) + "\n")


def run(*command, input_text=None):
    result = subprocess.run(command, env=env, input=input_text, text=True, capture_output=True)
    record = {"command": list(command), "stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}
    receipts.append(record)
    if input_text and input_text.strip() in result.stdout + result.stderr:
        raise RuntimeError("credential appeared in command output")
    if result.returncode:
        raise RuntimeError(json.dumps(record))
    return result.stdout.strip()


def store(name):
    return "local?root=" + str(root / (name + "-store"))


def admit_signed(repository, consumer, output):
    run("nix", "copy", "--from", repository, "--to", consumer, output)
    run("nix", "store", "verify", "--store", consumer, "--sigs-needed", "1", output)


registry = None
try:
    # Plugin settings are replayed after registration. Only the active account
    # file may select a helper, not runtime options or NIX_CONFIG.
    setting = "strata-credential-helpers"
    override = "example.test=/opt/docker-credential-fixture"
    original = env["NIX_CONFIG"]
    env["NIX_CONFIG"] += f"{setting} = {override}\n"
    assert run("nix", "--option", setting, override, "config", "show", setting) == ""
    env["NIX_CONFIG"] = original
    actual_system = run("nix", "eval", "--impure", "--raw", "--expr", "builtins.currentSystem")
    assert actual_system == args.system
    expected_machine = "aarch64" if args.system == "aarch64-linux" else "arm64" if args.system == "aarch64-darwin" else "x86_64"
    assert platform.machine().lower() == expected_machine
    receipts.append({"native_platform": {"system": actual_system, "machine": platform.machine(), "platform": platform.platform()},
                     "nix_version": run("nix", "--version"),
                     "plugin_sha256": hashlib.sha256(plugin_file.read_bytes()).hexdigest(),
                     "strata_sha256": hashlib.sha256((strata / "bin/strata").read_bytes()).hexdigest()})
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    endpoint = f"oci+http://127.0.0.1:{port}"
    password = "portable-disposable-password"
    hashed = run(str(tools / "bin/htpasswd"), "-Bbn", "fixture", password)
    (root / "credentials/htpasswd").write_text(hashed + "\n")
    # Do not include the disposable password hash in uploadable command receipts.
    receipts.pop()
    config = root / "registry.yml"
    config.write_text(f"""version: 0.1
log:
  level: info
storage:
  filesystem:
    rootdirectory: {root}/registry
http:
  addr: 127.0.0.1:{port}
auth:
  htpasswd:
    realm: Strata portable fixture
    path: {root}/credentials/htpasswd
""")
    with (root / "registry.log").open("w") as log:
        registry = subprocess.Popen([str(tools / "bin/registry"), "serve", str(config)], env=env, stdout=log, stderr=log)
    auth = base64.b64encode(("fixture:" + password).encode()).decode()
    for _ in range(100):
        try:
            request = urllib.request.Request(f"http://127.0.0.1:{port}/v2/", headers={"Authorization": "Basic " + auth})
            with urllib.request.urlopen(request, timeout=1) as response:
                response.read()
            break
        except OSError:
            time.sleep(0.05)
    else:
        raise RuntimeError("disposable registry did not start")
    run("strata", "registry", "login", endpoint, "--netrc-file", str(netrc), "--username", "fixture", "--password-stdin", input_text=password + "\n")
    assert netrc.stat().st_mode & 0o777 == 0o600
    assert "configured" in run("strata", "registry", "status", endpoint).lower()
    tree = root / "tree"
    tree.mkdir()
    (tree / "message").write_text("STRATA_PORTABLE_SOURCE\n")
    raw_nar = subprocess.run([str(runtime / "bin/nix-store"), "--dump", str(tree)], env=env, capture_output=True, check=True).stdout
    source_hash = run("nix", "hash", "path", "--sri", str(tree))
    for codec in ("zstd", "none", "xz"):
        reference = run("strata", "source", "publish", "--compression", codec, "--to", endpoint + "/sources:" + codec, str(tree))
        fetched = subprocess.run([str(strata / "bin/strata"), "source", "fetch", reference], env=env, capture_output=True, check=True).stdout
        assert fetched == raw_nar
        expression = 'let tree = builtins.fetchTree { type = "oci"; url = ' + json.dumps(reference) + '; narHash = ' + json.dumps(source_hash) + '; }; in builtins.readFile (tree.outPath + "/message")'
        assert run("nix", "eval", "--impure", "--raw", "--store", store("source-" + codec), "--expr", expression) == "STRATA_PORTABLE_SOURCE"
    producer = store("producer")
    # The flake builds this ordinary input-addressed fixture on the selected native platform.
    # Only the producer is seeded; fresh consumers still require native signatures.
    output = str(fixture)
    run("nix", "copy", "--no-check-sigs", "--to", producer, output)
    secret, public = root / "signing-secret", root / "signing-public"
    run("nix-store", "--generate-binary-cache-key", "strata-portable", str(secret), str(public))
    run("nix", "store", "sign", "--store", producer, "--key-file", str(secret), output)
    env["NIX_CONFIG"] += "trusted-public-keys = " + public.read_text().strip() + "\n"
    before = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--store", producer, output))[output]
    assert before["ca"] is None and before["signatures"], "signed fixture must be input-addressed"
    receipts.append({"signed_fixture": {"path": output, "ca": before["ca"], "signatures": before["signatures"]}})
    # A native file cache may omit encoded metadata and the empty reference set.
    assert before["references"] == []
    local_cache = root / "file-cache"
    run("nix", "copy", "--from", producer, "--to", local_cache.as_uri() + "?compression=xz", output)
    info_file, = local_cache.glob("*.narinfo")
    info_lines = info_file.read_text().splitlines()
    info_file.write_text("".join(line + "\n" for line in info_lines
                                 if not line.startswith(("FileSize:", "FileHash:", "References:"))))
    payload, = (local_cache / "nar").glob("*.xz")
    backing = local_cache / "encoded.nar.xz"
    payload.rename(backing)
    payload.symlink_to(Path("..") / backing.name)
    import_uri = endpoint + "/file-cache"
    run("strata", "cache", "import", "--to", import_uri, str(local_cache))
    imported = run("strata", "cache", "get", import_uri, info_file.name).splitlines()
    assert "Compression: zstd" in imported
    assert all(not line.startswith(("FileSize:", "FileHash:", "References:")) for line in imported)
    assert [line for line in imported if line.startswith("Sig:")] == [
        line for line in info_lines if line.startswith("Sig:")]
    admit_signed(import_uri, store("import"), output)
    consumers = []
    direct = endpoint + "/native-zstd"
    run("nix", "copy", "--from", producer, "--to", direct, output)
    cache_artifact(direct, output, root, auth, "zstd")
    for codec in ("zstd", "none", "xz"):
        conventional = root / ("conventional-" + codec)
        conventional_uri = conventional.as_uri() + "?compression=" + codec
        run("nix", "copy", "--from", producer, "--to", conventional_uri, output)
        original_info, = conventional.glob("*.narinfo")
        original = dict(line.split(": ", 1) for line in original_info.read_text().splitlines())
        original_encoded = hashlib.sha256((conventional / original["URL"]).read_bytes()).hexdigest()
        checked = endpoint + "/checked-" + codec
        reference = run("strata", "cache", "import", "--to", checked, str(conventional))
        encoded = artifact(reference, root, auth, "zstd")
        if codec == "zstd":
            assert encoded["digest"] == "sha256:" + original_encoded
        rewritten = dict(line.split(": ", 1) for line in run("strata", "cache", "get", checked, original_info.name).splitlines())
        for field in ("StorePath", "NarHash", "NarSize", "References", "Deriver", "Sig", "CA"):
            assert original.get(field) == rewritten.get(field), field
        transcoded = endpoint + "/native-transcoded-" + codec
        run("nix", "copy", "--from", conventional_uri, "--to", transcoded, output)
        cache_artifact(transcoded, output, root, auth, "zstd")
        legacy = endpoint + "/legacy-" + codec
        for reference in legacy_cache_fixture(legacy, conventional, auth):
            artifact(reference, root, auth, codec)
        for kind, repository in (("checked", checked), ("native", transcoded), ("legacy", legacy + "?compression=" + codec)):
            after = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--store", repository, output))[output]
            for field in ("narHash", "narSize", "references", "signatures", "ca", "deriver"):
                assert before[field] == after[field], field
            consumer = store("consumer-" + kind + "-" + codec)
            admit_signed(repository, consumer, output)
            consumers.append(consumer)
        receipts.append({"package_codec": {"conventional_input": codec, "new_oci_output": "zstd",
                         "native_transcoding": True, "checked_import": True,
                         "legacy_signed_oci_read": True, "zstd_encoded_bytes_retained": codec == "zstd"}})
    run("strata", "registry", "logout", endpoint, "--netrc-file", str(netrc))
    assert "absent" in run("strata", "registry", "status", endpoint).lower()
    remaining = netrc.read_text()
    preserved = "machine unrelated.example login retained password disposable\n"
    assert remaining.startswith(preserved) and not remaining[len(preserved):].strip()
    assert netrc.stat().st_mode & 0o777 == 0o600
    assert not list(netrc.parent.glob(".strata-netrc-*"))
    registry.terminate()
    registry.wait(timeout=10)
    registry = None
    for consumer in consumers:
        run("nix", "store", "verify", "--store", consumer, "--sigs-needed", "1", output)
    receipts.append({"result": "PASS", "scope": "native rooted-store source codecs, authenticated Distribution, private credential edits, signed OCI cache publication/admission and offline verification", "source_nar_hash": source_hash,
                     "limits": "No namespace isolation or untrusted daemon proof; Linux full functional suite provides that separately. Loopback HTTP only; no external registry publishing."})
    print(json.dumps({"result": "PASS", "system": actual_system, "variant": args.variant, "operations": len(receipts)}))
finally:
    if registry is not None:
        registry.terminate()
        registry.wait(timeout=10)
    (root / "receipts.json").write_text(json.dumps(receipts, indent=2) + "\n")
