"""Positive CLI and native eager/lazy source smoke for the combined PR head."""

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

from benchmark import digest
from lazy_nar import environment, run, store_uri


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
    for name in ("root", "runtime", "strata", "tools", "eager", "lazy"):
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
        plugins = {route: Path(getattr(args, route)) / "lib/strata/libstrata-nix.so"
                   for route in ("eager", "lazy")}
        producer = root / "producer"
        env = environment(producer, args, plugins["eager"])
        report["identities"] = {"runtime": run(["nix", "--version"], env, receipts)[0],
                                "paths": {key: str(Path(getattr(args, key)).resolve()) for key in
                                          ("runtime", "strata", "tools", "eager", "lazy")},
                                "plugins": {route: digest(path) for route, path in plugins.items()},
                                "strata_sha256": digest(Path(args.strata) / "bin/strata"),
                                "harness_sha256": digest(__file__)}
        assert report["identities"]["plugins"]["eager"] != report["identities"]["plugins"]["lazy"]
        tree = root / "tree"
        tree.mkdir()
        (tree / "value.nix").write_text('"STRATA_INTEGRATION_VALUE"\n')
        (tree / "message").write_text("STRATA_INTEGRATION_SOURCE\n")
        (tree / "linked").symlink_to("message")
        (tree / "empty").mkdir()
        # Ordinary source data spanning the verified reader's read-ahead window.
        (tree / "payload").write_bytes(hashlib.shake_256(b"strata-source-smoke").digest(1152 * 1024))
        (tree / "flake.nix").write_text('''{
  outputs = { self }: {
    value = import ./value.nix;
    message = builtins.readFile ./linked;
  };
}
''')
        # The companion publisher consumes the normal native archive path.
        # Only the hosted runner's ordinary Nix store and this fixture are used.
        local_ref = "path:" + str(tree)
        run(["nix", "flake", "lock", local_ref], env, receipts)
        source_hash = run(["nix", "hash", "path", "--sri", str(tree)], env, receipts)[0]
        snapshot = json.loads(run(["nix", "flake", "archive", "--json", "--no-update-lock-file", local_ref], env, receipts)[0])
        source_path = snapshot["path"]
        assert run(["nix", "hash", "path", "--sri", source_path], env, receipts)[0] == source_hash
        raw_nar = binary(["nix-store", "--dump", str(tree)], env, receipts)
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
        reference = run(["strata", "flake", "publish", "--to", endpoint + "/flake:smoke", local_ref], env, receipts)[0]
        assert reference.startswith(endpoint + "/flake@sha256:")
        assert urllib.parse.parse_qs(urllib.parse.urlsplit(reference).query)["narHash"] == [source_hash]
        source_reference = run(["strata", "source", "publish", "--to", endpoint + "/source:smoke", str(tree)], env, receipts)[0]
        for uri in (reference, source_reference):
            assert binary(["strata", "source", "fetch", uri], env, receipts) == raw_nar
        report["source"] = {"reference": reference, "source_reference": source_reference,
                            "narHash": source_hash, "narSize": len(raw_nar)}
        report["routes"] = {}
        for route in ("eager", "lazy"):
            directory = root / route
            current = environment(directory, args, plugins[route])
            store = store_uri(directory)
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
            assert physical.exists() == (route == "eager"), "unexpected eager/lazy evaluation materialization"
            metadata = json.loads(run(["nix", "flake", "metadata", "--json", "--store", store, reference], current, receipts)[0])
            assert metadata["locked"]["narHash"] == source_hash
            archived = json.loads(run(["nix", "flake", "archive", "--json", "--store", store, reference], current, receipts)[0])
            path = archived["path"]
            assert path == source_path
            assert physical.is_dir() and (physical / "linked").is_symlink()
            assert (physical / "empty").is_dir()
            info = json.loads(run(["nix", "path-info", "--json", "--json-format", "1", "--store", store, path], current, receipts)[0])[path]
            assert info["narHash"] == source_hash and info["narSize"] == len(raw_nar)
            assert run(["nix", "hash", "path", "--sri", str(physical)], current, receipts)[0] == source_hash
            report["routes"][route] = {"evaluation": output, "path": path,
                                       "narHash": info["narHash"], "narSize": info["narSize"]}
        assert report["routes"]["eager"] == report["routes"]["lazy"]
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
