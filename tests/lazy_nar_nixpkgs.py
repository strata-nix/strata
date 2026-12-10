"""Hosted scalar nixpkgs evaluation with matched eager and lazy OCI sources."""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import statistics
import subprocess
import time
import urllib.parse
import urllib.request

from benchmark import Meter, RegistryReader, digest, serve
from lazy_nar import allocation, environment, run, store_uri


def evaluation(source_expression, nar_hash):
    return '''let
  source = %s;
  pkgs = import source { system = "x86_64-linux"; config = {}; overlays = []; };
in {
  package = pkgs.hello.name;
  system = pkgs.stdenv.hostPlatform.system;
  nixpkgsVersion = pkgs.lib.version;
  narHash = %s;
}''' % (source_expression, nar_hash)


def discard_trial_store(directory, root):
    store = directory / "store"
    assert directory.parent == root and store.parent == directory
    assert store.is_dir() and not store.is_symlink()
    # Native store directories are read-only. Only this disposable rooted store
    # is made writable so its measured allocations can be reclaimed.
    for path, _, _ in os.walk(store):
        os.chmod(path, 0o700)
    shutil.rmtree(store)
    assert not store.exists()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "runtime", "strata", "tools", "eager", "lazy", "source"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--variant", choices=("upstream", "determinate"), required=True)
    parser.add_argument("--trials", type=int, default=3)
    args = parser.parse_args()
    if args.trials < 3:
        parser.error("at least three paired trials are required")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("this supplemental workload is scoped to native x86_64 Linux")
    root = Path(args.root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        parser.error("--root must be an empty disposable directory")
    source = Path(args.source).resolve()
    if not source.is_dir() or source.is_relative_to(root):
        parser.error("--source must be a pre-existing tree outside the disposable root")
    receipts, measurements = [], []
    report = {"result": "FAIL", "variant": args.variant,
              "platform": {"system": platform.system(), "machine": platform.machine(), "release": platform.release()},
              "hosted_run": {key: os.environ.get(key) for key in
                             ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS", "RUNNER_ARCH")},
              "commands": receipts, "measurements": measurements}
    registry = None
    try:
        plugins = {name: Path(getattr(args, name)) / "lib/strata/libstrata-nix.so" for name in ("eager", "lazy")}
        producer = root / "producer"
        env = environment(producer, args, plugins["eager"])
        lock_path = Path(__file__).resolve().parents[1] / "flake.lock"
        lock = json.loads(lock_path.read_text())
        node = lock["nodes"][lock["root"]]["inputs"]["nixpkgs"]
        locked = lock["nodes"][node]["locked"]
        assert locked["rev"] and locked["narHash"]
        report["identities"] = {"runtime": run(["nix", "--version"], env, receipts)[0],
                                "paths": {key: str(Path(getattr(args, key)).resolve()) for key in
                                          ("runtime", "strata", "tools", "eager", "lazy", "source")},
                                "plugins": {name: digest(path) for name, path in plugins.items()},
                                "nix_sha256": digest(Path(args.runtime) / "bin/nix"),
                                "strata_sha256": digest(Path(args.strata) / "bin/strata"),
                                "harness_sha256": digest(__file__), "flake_lock_sha256": digest(lock_path),
                                "helper_sha256": {name: digest(Path(__file__).with_name(name)) for name in
                                                  ("lazy_nar.py", "benchmark.py")}}
        assert report["identities"]["plugins"]["eager"] != report["identities"]["plugins"]["lazy"]
        source_hash = run(["nix", "hash", "path", "--sri", str(source)], env, receipts)[0]
        assert source_hash == locked["narHash"], "host source does not match the repository's locked nixpkgs"
        source_path = run(["nix-store", "--print-fixed-path", "--recursive", "sha256", source_hash, "source"], env, receipts)[0]
        assert Path(source_path).parent == Path("/nix/store") and source_path.endswith("-source")
        direct_expression = evaluation(json.dumps(str(source)), json.dumps(source_hash))
        expected = json.loads(run(["nix", "eval", "--impure", "--json", "--store", "daemon",
                                   "--expr", direct_expression], env, receipts)[0])
        assert expected["package"].startswith("hello-") and expected["system"] == "x86_64-linux"
        report["source"] = {"locked": locked, "canonical_path": source_path, "expected_value": expected}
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
        published = run(["strata", "source", "publish", "--to", f"oci+http://127.0.0.1:{port}/nixpkgs:fixture",
                         str(source)], env, receipts)[0]
        meter = Meter()
        with serve(RegistryReader, meter, upstream_port=port) as proxy_port:
            reference = published.replace(f"127.0.0.1:{port}", f"127.0.0.1:{proxy_port}", 1)
            reference += "?narHash=" + urllib.parse.quote(source_hash, safe="")
            report["source"]["reference"] = reference
            fetched = "(builtins.fetchTree (builtins.parseFlakeRef " + json.dumps(reference) + "))"
            expression = "let tree = " + fetched + "; in " + evaluation("tree.outPath", "tree.narHash")
            for trial in range(args.trials):
                routes = ("eager", "lazy") if trial % 2 == 0 else ("lazy", "eager")
                for route in routes:
                    directory = root / f"{route}-{trial}"
                    current = environment(directory, args, plugins[route])
                    physical = directory / "store" / source_path.lstrip("/")
                    assert not physical.exists()
                    for phase in ("cold", "warm"):
                        start = meter.cursor()
                        # Pure evaluation excludes the ambient host /nix/store.
                        # Otherwise its prematerialized copy could shadow the
                        # consumer's mounted accessor at the same logical path.
                        output, wall = run(["nix", "eval", "--option", "pure-eval", "true", "--json", "--store", store_uri(directory),
                                            "--expr", expression], current, receipts)
                        counters = meter.since(start)
                        assert json.loads(output) == expected, "OCI evaluation differs from verified filesystem source"
                        assert physical.exists() == (route == "eager"), "unexpected source root materialization"
                        assert (counters["requests"] > 0) == (phase == "cold")
                        measurements.append({"trial": trial, "route": route, "phase": phase,
                                             "wall_seconds": wall, "network": counters,
                                             "root_materialized": physical.exists(), "store": allocation(directory)})
                    # Keep at most one measured consumer tree/backing allocation.
                    discard_trial_store(directory, root)
                    (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")
                cold = [row for row in measurements if row["trial"] == trial and row["phase"] == "cold"]
                assert len(cold) == 2
                assert cold[0]["network"]["response_body_bytes"] == cold[1]["network"]["response_body_bytes"], "paired cold bytes differ"
        summaries = []
        for route in ("eager", "lazy"):
            for phase in ("cold", "warm"):
                rows = [row for row in measurements if row["route"] == route and row["phase"] == phase]
                assert len(rows) == args.trials
                summaries.append({"route": route, "phase": phase, "samples": len(rows),
                                  "median_wall_seconds": statistics.median(row["wall_seconds"] for row in rows),
                                  "median_requests": statistics.median(row["network"]["requests"] for row in rows),
                                  "median_response_body_bytes": statistics.median(row["network"]["response_body_bytes"] for row in rows),
                                  "median_store_allocated_bytes": statistics.median(row["store"]["allocated_bytes"] for row in rows),
                                  "median_store_entries": statistics.median(row["store"]["entries"] for row in rows)})
        report.update({"result": "PASS", "summary": summaries,
                       "limits": "Pure scalar hello.name, platform and lib.version evaluation of the exact locked nixpkgs tree in isolated rooted stores; loopback full-NAR transport, no package builds or WAN measurements."})
        print(json.dumps({"result": "PASS", "variant": args.variant, "summary": summaries}), flush=True)
    finally:
        if registry is not None:
            registry.terminate()
            registry.wait(timeout=10)
        (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
