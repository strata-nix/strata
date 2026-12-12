"""Matched materialized native Git and OCI nixpkgs evaluation on public hosted Linux."""
import argparse
import base64
import contextlib
import hashlib
import json
import math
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
from integration_source_smoke import environment, run, store_uri

PRODUCT = "720902bdb1f6a856ce2ca7c4b8a206e4d4fa15a1"
PRODUCT_TREE = "df476a58158448233b6decd3e143bf4a9a32c8a5"


def evaluation(source_expression):
    # Same scalar workload as the earlier matched nixpkgs harness.
    return '''let
  source = %s;
  pkgs = import source { system = "x86_64-linux"; config = {}; overlays = []; };
in {
  package = pkgs.hello.name;
  system = pkgs.stdenv.hostPlatform.system;
  nixpkgsVersion = pkgs.lib.version;
}''' % source_expression


def materialized_expression(attrs, nar_hash):
    # Native fetchTree receives the expected NAR hash on both routes. Native
    # builtins.path with that same recursive hash makes the real source store
    # object necessary even on upstream's accessor-backed evaluator.
    return """let
  tree = builtins.fetchTree (builtins.fromJSON %s);
  materialized = builtins.path { path = tree.outPath; name = "source"; recursive = true; sha256 = %s; };
in {
  path = toString materialized;
  narHash = tree.narHash;
  scalar = %s;
}
""" % (json.dumps(json.dumps(attrs)), json.dumps(nar_hash), evaluation("materialized"))


def disk_usage(path):
    entries = list(path.rglob("*")) if path.exists() else []
    return {"entries": len(entries), "allocated_bytes": sum(p.lstat().st_blocks * 512 for p in entries)}


def native_environment(directory, args, plugin):
    env = environment(directory, args, plugin or "", False)
    if plugin is None:
        env["NIX_CONFIG"] = "\n".join(line for line in env["NIX_CONFIG"].splitlines()
                                      if not line.startswith("plugin-files =")) + "\n"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    return env


@contextlib.contextmanager
def git_server(repository, git, root):
    # This is the historical harness's disposable, shallow native Git fixture.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    with (root / "git-daemon.log").open("w") as log:
        daemon = subprocess.Popen([git, "daemon", "--verbose", "--reuseaddr", "--export-all", "--listen=127.0.0.1",
                                   "--port=" + str(port), "--base-path=" + str(repository.parent),
                                   str(repository)], stdout=log, stderr=log)
    try:
        for _ in range(100):
            if daemon.poll() is not None:
                raise RuntimeError("Git daemon exited before readiness")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("Git daemon did not start")
        yield f"git://127.0.0.1:{port}/{repository.name}"
    finally:
        daemon.terminate()
        daemon.wait(timeout=10)


def nar_identity(command, env):
    """Independently hash every byte of the canonical native NAR."""
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE) as process:
        sha = hashlib.sha256()
        size = 0
        for chunk in iter(lambda: process.stdout.read(1024 * 1024), b""):
            sha.update(chunk)
            size += len(chunk)
        if process.wait(timeout=180):
            raise RuntimeError("native NAR dump failed")
    return {"narHash": "sha256-" + base64.b64encode(sha.digest()).decode(), "narSize": size,
            "sha256": sha.hexdigest()}


def discard_trial(directory, root):
    assert directory.parent == root and not directory.is_symlink()
    for path, _, _ in os.walk(directory):
        Path(path).chmod(0o700)
    shutil.rmtree(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "product", "runtime", "strata", "tools", "plugin", "source", "source-git", "git"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--variant", choices=("upstream", "determinate"), required=True)
    parser.add_argument("--trials", type=int, default=5)
    args = parser.parse_args()
    assert os.environ.get("GITHUB_ACTIONS") == "true", "Hosted execution only"
    assert platform.system() == "Linux" and platform.machine() == "x86_64"
    assert 3 <= args.trials <= 8
    product = Path(args.product).resolve()
    head = subprocess.check_output(["git", "-C", product, "rev-parse", "HEAD"], text=True).strip()
    tree = subprocess.check_output(["git", "-C", product, "rev-parse", "HEAD^{tree}"], text=True).strip()
    assert head == PRODUCT and tree == PRODUCT_TREE
    assert not subprocess.check_output(["git", "-C", product, "status", "--porcelain"], text=True).strip()
    root = Path(args.root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    assert not any(root.iterdir())
    filesystem = subprocess.check_output(["stat", "-f", "--format=%T", str(root)], text=True).strip()
    assert filesystem not in ("tmpfs", "ramfs")
    source = Path(args.source).resolve()
    assert source.is_dir() and not source.is_relative_to(root)
    git = str(Path(args.git).resolve())
    # Shared environment helper takes package directories; the historical Git
    # executable is the runner's Git, not a new source implementation.
    args.git = str(Path(git).parent.parent)
    plugin = Path(args.plugin) / "lib/strata/libstrata-nix.so"
    receipts, measurements = [], []
    report = {"result": "FAIL", "variant": args.variant, "product": head, "product_tree": tree,
              "controller": os.environ.get("GITHUB_SHA"), "commands": receipts, "measurements": measurements,
              "platform": platform.platform(), "filesystem": filesystem,
              "cpu_count": os.cpu_count(), "hosted_run": {key: os.environ.get(key) for key in
                  ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS", "RUNNER_ARCH")},
              "timing_contract": ("Fresh process native fetchTree with explicit narHash, native recursive builtins.path "
                                  "materialization and identical scalar; elapsed gate includes native path-info and "
                                  "physical directory validity. Scalar/eval-only time is also retained.")}
    registry = None
    stack = contextlib.ExitStack()

    def save():
        (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")

    try:
        env = native_environment(root / "producer", args, plugin)
        lock_path = product / "flake.lock"
        lock = json.loads(lock_path.read_text())
        node = lock["nodes"][lock["root"]]["inputs"]["nixpkgs"]
        locked = lock["nodes"][node]["locked"]
        report["identities"] = {"runtime": run(["nix", "--version"], env, receipts)[0],
                                "plugin": str(plugin.resolve()), "plugin_sha256": digest(plugin),
                                "nix_sha256": digest(Path(args.runtime) / "bin/nix"),
                                "strata_sha256": digest(Path(args.strata) / "bin/strata"),
                                "git_version": run([git, "--version"], env, receipts)[0], "git_sha256": digest(git),
                                "paths": {key: str(Path(getattr(args, key)).resolve()) for key in
                                          ("runtime", "strata", "tools", "source", "source_git")},
                                "harness_sha256": digest(__file__), "flake_lock_sha256": digest(lock_path),
                                "meter_sha256": digest(Path(__file__).with_name("benchmark.py")),
                                "environment_helper_sha256": digest(Path(__file__).with_name("integration_source_smoke.py"))}
        if args.variant == "determinate":
            for setting in ("lazy-trees", "lazy-locks"):
                assert run(["nix", "config", "show", setting], env, receipts)[0] == "false"
        identity = nar_identity(["nix-store", "--dump", str(source)], env)
        source_hash = run(["nix", "hash", "path", "--sri", str(source)], env, receipts)[0]
        assert identity["narHash"] == source_hash == locked["narHash"]
        source_path = run(["nix-store", "--print-fixed-path", "--recursive", "sha256", source_hash, "source"],
                          env, receipts)[0]
        assert Path(source_path).parent == Path("/nix/store") and source_path.endswith("-source")
        expected = json.loads(run(["nix", "eval", "--impure", "--json", "--store", "daemon",
                                   "--expr", evaluation(json.dumps(str(source)))], env, receipts)[0])
        assert expected["package"].startswith("hello-") and expected["system"] == "x86_64-linux"
        report["source"] = {**identity, "locked": locked, "canonical_path": source_path, "expected_scalar": expected}
        repository = Path(args.source_git).resolve()
        revision = run([git, "--git-dir", str(repository), "rev-parse", "refs/heads/fixture"], env, receipts)[0]
        assert revision == locked["rev"]
        git_url = stack.enter_context(git_server(repository, git, root))
        git_attrs = {"type": "git", "url": git_url, "rev": revision, "ref": "fixture",
                     "shallow": True, "narHash": source_hash}
        report["git"] = {"url": git_url, "revision": revision,
                         "transport": "loopback native Git protocol, prepared shallow revision",
                         "requests": None, "response_body_bytes": None,
                         "network_limit": "Git wire bytes and protocol request classes are not measured; daemon connections are counted."}

        def require_materialized(directory, current):
            physical = directory / "store" / source_path.lstrip("/")
            assert physical.is_dir(), "canonical source was not physically materialized"
            info = json.loads(run(["nix", "path-info", "--json", "--json-format", "1", "--store",
                                   store_uri(directory), source_path], current, receipts)[0])[source_path]
            assert info["narHash"] == source_hash and info["narSize"] == identity["narSize"]
            return physical, info

        def check_value(value):
            assert value == {"path": source_path, "narHash": source_hash, "scalar": expected}

        # Independent native Git preflight does not seed any measured client.
        preflight = root / "git-preflight"
        preflight_env = native_environment(preflight, args, None)
        git_expression = materialized_expression(git_attrs, source_hash)
        check_value(json.loads(run(["nix", "eval", "--option", "pure-eval", "true", "--json", "--store",
                                    store_uri(preflight), "--expr", git_expression], preflight_env, receipts)[0]))
        physical, _ = require_materialized(preflight, preflight_env)
        assert nar_identity(["nix-store", "--dump", str(physical)], preflight_env) == identity
        report["git"]["preflight_canonical_nar"] = identity
        discard_trial(preflight, root)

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
        published = run(["strata", "source", "publish", "--compression", "zstd", "--to",
                         f"oci+http://127.0.0.1:{port}/nixpkgs:fixture", str(source)], env, receipts)[0]
        assert published.startswith(f"oci+http://127.0.0.1:{port}/nixpkgs@sha256:")
        assert nar_identity(["strata", "source", "fetch", published], env) == identity
        report["source"]["published"] = published

        meter = Meter()
        with serve(RegistryReader, meter, upstream_port=port) as proxy_port:
            parsed = urllib.parse.urlsplit(published)
            reference = urllib.parse.urlunsplit(parsed._replace(netloc=f"127.0.0.1:{proxy_port}"))
            oci_attrs = {"type": "oci", "url": reference, "narHash": source_hash}
            routes = {"native-git": (None, git_attrs), "oci-materialized": (plugin, oci_attrs)}
            report["routes"] = {name: {"input": attrs, "plugin": str(p) if p else None,
                                      "lazy_trees": False if args.variant == "determinate" else None,
                                      "lazy_locks": False if args.variant == "determinate" else None}
                                for name, (p, attrs) in routes.items()}
            save()
            print("Fixture ready; measuring alternating cold and warm native source evaluations", flush=True)
            for trial in range(args.trials):
                names = list(routes)
                order = names if trial % 2 == 0 else list(reversed(names))
                report.setdefault("trial_order", []).append(order)
                for route in order:
                    assert shutil.disk_usage(root).free >= 2 * 1024 ** 3, "hosted disk reserve"
                    p, attrs = routes[route]
                    directory = root / f"{route}-{trial}"
                    current = native_environment(directory, args, p)
                    if p is None:
                        assert "plugin-files" not in current["NIX_CONFIG"]
                    physical = directory / "store" / source_path.lstrip("/")
                    assert not physical.exists() and not any((directory / "cache").iterdir())
                    expr = materialized_expression(attrs, source_hash)
                    samples = []
                    for phase in ("cold", "warm"):
                        git_start = (root / "git-daemon.log").read_text().count("Connection from")
                        cursor = meter.cursor()
                        start = time.monotonic()
                        usage = directory / f"{phase}.resources"
                        output, eval_wall = run(["/usr/bin/time", "-f", "%U %S %M", "-o", str(usage),
                                                "nix", "eval", "--option", "pure-eval", "true", "--json",
                                                "--store", store_uri(directory), "--expr", expr], current, receipts)
                        user, system, peak = usage.read_text().split()
                        cpu_seconds = float(user) + float(system)
                        peak_rss_kib = int(peak)
                        assert cpu_seconds >= 0 and peak_rss_kib > 0
                        check_value(json.loads(output))
                        physical, native_info = require_materialized(directory, current)
                        # Stop the primary timer only after physical and native validity.
                        gate_wall = time.monotonic() - start
                        oci_counters = meter.since(cursor)
                        git_connections = (root / "git-daemon.log").read_text().count("Connection from") - git_start
                        if route == "oci-materialized":
                            assert git_connections == 0
                            assert (oci_counters["requests"] > 0) == (phase == "cold")
                            counters = {**oci_counters, "git_connections": 0}
                        else:
                            assert oci_counters["requests"] == 0
                            if phase == "cold":
                                assert git_connections > 0, "cold Git fetch did not contact fixture"
                            counters = {"requests": None, "response_body_bytes": None,
                                        "git_connections": git_connections}
                        sample = {"trial": trial + 1, "route": route, "phase": phase, "wall_seconds": gate_wall,
                                  "eval_wall_seconds": eval_wall, "eval_cpu_seconds": cpu_seconds,
                                  "eval_peak_rss_kib": peak_rss_kib, "network": counters, "output": json.loads(output),
                                  "root_materialized": True, "native_valid": True,
                                  "native_narHash": native_info["narHash"], "native_narSize": native_info["narSize"],
                                  "store": disk_usage(directory / "store/nix/store"),
                                  "fetch_cache": disk_usage(directory / "cache")}
                        samples.append(sample)
                        measurements.append(sample)
                    # Full independent NAR observation is outside timing, after
                    # cold and warm, so no extra full-tree read warms the latter.
                    verified = nar_identity(["nix-store", "--dump", str(physical)], current)
                    assert verified == identity, "physical native NAR differs from locked source"
                    for sample in samples:
                        sample["independently_verified_nar"] = verified
                    discard_trial(directory, root)
                    save()
        summaries = []
        for route in routes:
            for phase in ("cold", "warm"):
                rows = [row for row in measurements if row["route"] == route and row["phase"] == phase]
                assert len(rows) == args.trials and all(row["root_materialized"] and row["native_valid"]
                                                        and row["independently_verified_nar"] == identity for row in rows)
                wall = sorted(row["wall_seconds"] for row in rows)
                summaries.append({"route": route, "phase": phase, "samples": len(rows),
                                  "median_wall_seconds": statistics.median(wall),
                                  "p95_nearest_rank_wall_seconds": wall[math.ceil(.95 * len(wall)) - 1],
                                  "median_eval_wall_seconds": statistics.median(row["eval_wall_seconds"] for row in rows),
                                  "median_eval_cpu_seconds": statistics.median(row["eval_cpu_seconds"] for row in rows),
                                  "median_eval_peak_rss_kib": statistics.median(row["eval_peak_rss_kib"] for row in rows),
                                  "median_requests": statistics.median(row["network"]["requests"] for row in rows)
                                      if route == "oci-materialized" else None,
                                  "median_response_body_bytes": statistics.median(row["network"]["response_body_bytes"] for row in rows)
                                      if route == "oci-materialized" else None,
                                  "median_git_connections": statistics.median(row["network"]["git_connections"] for row in rows),
                                  "median_store_entries": statistics.median(row["store"]["entries"] for row in rows),
                                  "median_store_allocated_bytes": statistics.median(row["store"]["allocated_bytes"] for row in rows),
                                  "median_fetch_cache_entries": statistics.median(row["fetch_cache"]["entries"] for row in rows),
                                  "median_fetch_cache_allocated_bytes": statistics.median(row["fetch_cache"]["allocated_bytes"] for row in rows)})
        report["summary"] = summaries
        report["result"] = "PASS"
        report["limits"] = ("One standard hosted x86_64 Linux runner per pinned variant. Loopback Git and OCI HTTP only; "
                            "server/kernel page caches are not dropped, Git byte/request counts unavailable. Store metadata is enumerated between cold and warm on both routes. "
                            "Setup GitHub downloads, publication and full independent NAR dumps excluded from timing. "
                            "CPU and peak RSS are GNU time for the Nix evaluation and waited descendants, not concurrent tree RSS; fixture servers and post-eval validation are excluded. "
                            "Native Git loads no Strata plugin, as in the historical harness. "
                            "Materialization and native validity gate are required on both routes; historical unmaterialized "
                            "Git rows are not directly comparable. Small-sample p95 is descriptive. No package build, WAN, TLS or parity claim.")
        print(json.dumps(summaries, indent=2))
    finally:
        if registry is not None:
            registry.terminate()
            registry.wait(timeout=10)
        stack.close()
        save()


if __name__ == "__main__":
    main()
