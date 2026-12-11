"""Native materialized OCI source smoke, including Determinate global lazy trees."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import time
import urllib.parse
import urllib.request

CONFIG = """experimental-features = nix-command flakes
build-users-group =
substituters =
builders =
flake-registry =
require-sigs = true
netrc-file = /dev/null
connect-timeout = 2
download-attempts = 1
"""


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def environment(directory, args, plugin, lazy_trees=None):
    env = {key: value for key, value in os.environ.items() if not key.startswith("NIX_")}
    for name in ("home", "cache", "conf", "tmp"):
        (directory / name).mkdir(parents=True, mode=0o700)
    env.update({"HOME": str(directory / "home"), "XDG_CACHE_HOME": str(directory / "cache"),
                "TMPDIR": str(directory / "tmp"), "NIX_CONF_DIR": str(directory / "conf"),
                "NIX_USER_CONF_FILES": "/dev/null",
                "PATH": os.pathsep.join(str(Path(p) / "bin") for p in
                                        (args.runtime, args.strata, args.tools, args.git)),
                "NIX_CONFIG": CONFIG + "plugin-files = " + str(plugin) + "\n"})
    # Upstream has no lazy-trees setting at the pinned revision.
    if args.variant == "determinate":
        env["NIX_CONFIG"] += "lazy-trees = " + str(bool(lazy_trees)).lower() + "\nlazy-locks = false\n"
    return env


def run(command, env, receipts):
    start = time.monotonic()
    result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=180)
    record = {"command": command, "returncode": result.returncode,
              "wall_seconds": time.monotonic() - start,
              "stdout": result.stdout, "stderr": result.stderr}
    receipts.append(record)
    if result.returncode:
        raise RuntimeError(json.dumps(record))
    return result.stdout.strip(), record["wall_seconds"]


def store_uri(directory):
    return "local?root=" + str(directory / "store")


def binary(command, env, receipts):
    result = subprocess.run(command, env=env, capture_output=True, timeout=180)
    receipts.append({"command": command, "returncode": result.returncode,
                     "stdout_bytes": len(result.stdout),
                     "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
                     "stderr": result.stderr.decode(errors="replace")})
    if result.returncode:
        raise RuntimeError(json.dumps(receipts[-1]))
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "runtime", "strata", "tools", "plugin", "git"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--variant", choices=("upstream", "determinate"), required=True)
    args = parser.parse_args()
    root = Path(args.root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        parser.error("--root must be an empty disposable directory")
    receipts = []
    report = {"result": "FAIL", "variant": args.variant, "commands": receipts,
              "platform": platform.platform(),
              "hosted_run": {key: os.environ.get(key) for key in
                             ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS", "RUNNER_ARCH")}}
    registry = None
    try:
        plugin = Path(args.plugin) / "lib/strata/libstrata-nix.so"
        producer = root / "producer"
        env = environment(producer, args, plugin)
        env["NIX_REMOTE"] = store_uri(producer)
        report["identities"] = {"runtime": run(["nix", "--version"], env, receipts)[0],
                                "paths": {key: str(Path(getattr(args, key)).resolve()) for key in
                                          ("runtime", "strata", "tools", "plugin", "git")},
                                "plugin_sha256": digest(plugin),
                                "strata_sha256": digest(Path(args.strata) / "bin/strata"),
                                "harness_sha256": digest(__file__)}
        tree = root / "tree"
        tree.mkdir()
        (tree / "value.nix").write_text('"STRATA_INTEGRATION_VALUE"\n')
        (tree / "message").write_text("STRATA_INTEGRATION_SOURCE\n")
        # Keep this fixture unique to the disposable producer, even across
        # repeated smoke runs on a runner with an existing host store.
        (tree / "producer-id").write_bytes(os.urandom(16))
        (tree / "linked").symlink_to("message")
        (tree / "empty").mkdir()
        executable = tree / "executable"
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o755)
        # Include an unread ordinary payload in the native full-tree identity.
        (tree / "payload").write_bytes(hashlib.shake_256(b"strata-source-smoke").digest(1152 * 1024))
        (tree / "flake.nix").write_text('''{
  outputs = { self }: {
    value = import ./value.nix;
    message = builtins.readFile ./linked;
  };
}
''')
        # Archive and publish from the selected rooted producer store, not
        # the runner's ordinary filesystem at the logical store path.
        local_ref = "path:" + str(tree)
        run(["nix", "flake", "lock", local_ref], env, receipts)
        source_hash = run(["nix", "hash", "path", "--sri", str(tree)], env, receipts)[0]
        # A mutable path root need not report a narHash on every native runtime.
        # Explicitly pin the independently measured hash before testing replay.
        pinned_ref = local_ref + "?" + urllib.parse.urlencode({"narHash": source_hash})
        locked = json.loads(run(["nix", "flake", "metadata", "--json", "--no-update-lock-file", pinned_ref], env, receipts)[0])
        locked_ref = locked["url"]
        assert locked["locked"]["narHash"] == source_hash
        snapshot = json.loads(run(["nix", "flake", "archive", "--json", "--no-update-lock-file", locked_ref], env, receipts)[0])
        source_path = snapshot["path"]
        physical_source = producer / "store" / source_path.lstrip("/")
        assert physical_source.is_dir() and not Path(source_path).exists()
        assert run(["nix", "hash", "path", "--sri", str(physical_source)], env, receipts)[0] == source_hash
        raw_nar = binary(["nix-store", "--dump", str(tree)], env, receipts)
        assert binary(["nix", "store", "dump-path", source_path], env, receipts) == raw_nar
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        config = root / "registry.yml"
        config.write_text(f"""version: 0.1
log:
  level: error
storage:
  filesystem:
    rootdirectory: {root}/registry
http:
  addr: 127.0.0.1:{port}
""")
        with (root / "registry.log").open("w") as log:
            registry = subprocess.Popen(["registry", "serve", str(config)], env=env, stdout=log, stderr=log)
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/v2/", timeout=1) as response:
                    response.read()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("disposable registry did not start")
        endpoint = f"oci+http://127.0.0.1:{port}"
        reference = run(["strata", "flake", "publish", "--to", endpoint + "/flake:smoke", locked_ref], env, receipts)[0]
        assert reference.startswith(endpoint + "/flake@sha256:")
        assert urllib.parse.parse_qs(urllib.parse.urlsplit(reference).query)["narHash"] == [source_hash]
        source_reference = run(["strata", "source", "publish", "--to", endpoint + "/source:smoke", str(tree)], env, receipts)[0]
        for uri in (reference, source_reference):
            assert binary(["strata", "source", "fetch", uri], env, receipts) == raw_nar
        report["source"] = {"reference": reference, "source_reference": source_reference,
                            "narHash": source_hash, "narSize": len(raw_nar),
                            "producer_store": env["NIX_REMOTE"], "rooted_only": True}
        git_tree = root / "git-tree"
        git_tree.mkdir()
        (git_tree / "flake.nix").write_text('{ outputs = { self }: { value = "NATIVE_GIT"; }; }\n')
        run(["git", "-C", str(git_tree), "init", "--quiet", "-b", "main"], env, receipts)
        run(["git", "-C", str(git_tree), "add", "flake.nix"], env, receipts)
        run(["git", "-C", str(git_tree), "-c", "user.name=Strata fixture",
             "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "fixture"], env, receipts)
        git_rev = run(["git", "-C", str(git_tree), "rev-parse", "HEAD"], env, receipts)[0]
        git_ref = "git+" + git_tree.as_uri() + "?rev=" + git_rev
        report["routes"] = {}
        modes = ((("lazy-trees-off", False), ("lazy-trees-on", True))
                 if args.variant == "determinate" else (("upstream-default", None),))
        offline = []
        for route, lazy_trees in modes:
            directory = root / route
            current = environment(directory, args, plugin, lazy_trees)
            store = store_uri(directory)
            if lazy_trees is not None:
                assert run(["nix", "config", "show", "lazy-trees"], current, receipts)[0] == str(lazy_trees).lower()
            expr = '''let tree = builtins.fetchTree (builtins.parseFlakeRef %s); in {
  inherit (tree) narHash;
  value = import (tree.outPath + "/value.nix");
  message = builtins.readFile (tree.outPath + "/linked");
  types = builtins.readDir tree.outPath;
}''' % json.dumps(reference)
            output = json.loads(run(["nix", "eval", "--impure", "--json", "--store", store, "--expr", expr], current, receipts)[0])
            assert output["narHash"] == source_hash
            assert output["value"] == "STRATA_INTEGRATION_VALUE"
            assert output["message"] == "STRATA_INTEGRATION_SOURCE\n"
            assert output["types"]["linked"] == "symlink"
            for _ in range(2):
                assert run(["nix", "eval", "--raw", "--store", store, reference + "#value"], current, receipts)[0] == output["value"]
            physical = directory / "store" / source_path.lstrip("/")
            assert physical.is_dir(), "OCI source must be materialized before native archive"
            metadata = json.loads(run(["nix", "flake", "metadata", "--json", "--store", store, reference], current, receipts)[0])
            assert metadata["locked"]["narHash"] == source_hash
            archived = json.loads(run(["nix", "flake", "archive", "--json", "--store", store, reference], current, receipts)[0])
            path = archived["path"]
            assert path == source_path
            assert physical.is_dir() and (physical / "linked").is_symlink()
            assert (physical / "empty").is_dir()
            assert (physical / "executable").stat().st_mode & 0o100
            assert binary(["nix-store", "--dump", str(physical)], current, receipts) == raw_nar
            info = json.loads(run(["nix", "path-info", "--json", "--json-format", "1", "--store", store, path], current, receipts)[0])[path]
            assert info["narHash"] == source_hash and info["narSize"] == len(raw_nar)
            assert run(["nix", "hash", "path", "--sri", str(physical)], current, receipts)[0] == source_hash
            # The same native evaluator handles a regular Git flake and OCI
            # inputs together; the root's native lock graph stays untouched.
            mixed = directory / "mixed"
            mixed.mkdir()
            (mixed / "flake.nix").write_text("""{
  inputs.native.url = %s;
  inputs.oci.url = %s;
  outputs = { self, native, oci }: {
    value = native.value + ":" + oci.value;
    revision = native.rev;
  };
}
""" % (json.dumps(git_ref), json.dumps(reference)))
            mixed_ref = "path:" + str(mixed)
            run(["nix", "flake", "lock", "--store", store, mixed_ref], current, receipts)
            lock_bytes = (mixed / "flake.lock").read_bytes()
            locks = json.loads(lock_bytes)
            inputs = locks["nodes"][locks["root"]]["inputs"]
            git_locked = locks["nodes"][inputs["native"]]["locked"]
            oci_locked = locks["nodes"][inputs["oci"]]["locked"]
            assert git_locked["type"] == "git" and git_locked["rev"] == git_rev
            assert git_locked["narHash"].startswith("sha256-")
            assert oci_locked["type"] == "oci" and oci_locked["narHash"] == source_hash
            assert run(["nix", "eval", "--raw", "--store", store, "--no-update-lock-file",
                        mixed_ref + "#value"], current, receipts)[0] == "NATIVE_GIT:" + output["value"]
            assert run(["nix", "eval", "--raw", "--store", store, "--no-update-lock-file",
                        mixed_ref + "#revision"], current, receipts)[0] == git_rev
            assert (mixed / "flake.lock").read_bytes() == lock_bytes
            report["routes"][route] = {"global_lazy_trees": lazy_trees, "evaluation": output, "path": path,
                                       "narHash": info["narHash"], "narSize": info["narSize"],
                                       "materialized_before_archive": True, "git_rev": git_rev,
                                       "git_narHash": git_locked["narHash"], "mixed_lock_unchanged": True}
            offline.append((route, current, store))
        identities = [{key: data[key] for key in ("evaluation", "path", "narHash", "narSize", "git_rev", "git_narHash")}
                      for data in report["routes"].values()]
        assert all(identity == identities[0] for identity in identities)
        registry.terminate()
        registry.wait(timeout=10)
        registry = None
        for route, current, store in offline:
            assert run(["nix", "eval", "--offline", "--raw", "--store", store, reference + "#value"],
                       current, receipts)[0] == "STRATA_INTEGRATION_VALUE"
            report["routes"][route]["offline_verified"] = True
        report["result"] = "PASS"
        report["limits"] = "Positive small-source CLI smoke on loopback HTTP; no package builds, performance claim, daemon/GC or external registry qualification."
        print(json.dumps({"result": "PASS", "variant": args.variant, "narHash": source_hash}))
    finally:
        if registry is not None:
            registry.terminate()
            registry.wait(timeout=10)
        (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
