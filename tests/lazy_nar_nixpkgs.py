"""Hosted scalar nixpkgs evaluation with matched eager and lazy OCI sources."""

import argparse
import contextlib
import functools
import gzip
import tarfile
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

from benchmark import CacheHandler, Meter, RegistryReader, digest, serve
from lazy_nar import allocation, environment, run, store_uri


def evaluation(source_expression):
    return '''let
  source = %s;
  pkgs = import source { system = "x86_64-linux"; config = {}; overlays = []; };
in {
  package = pkgs.hello.name;
  system = pkgs.stdenv.hostPlatform.system;
  nixpkgsVersion = pkgs.lib.version;
}''' % source_expression



def disk_usage(path):
    entries = list(path.rglob("*")) if path.exists() else []
    return {"entries": len(entries), "allocated_bytes": sum(p.lstat().st_blocks * 512 for p in entries)}


def native_environment(directory, args, plugin):
    env = environment(directory, args, plugin or "")
    if plugin is None:
        env["NIX_CONFIG"] = "\n".join(line for line in env["NIX_CONFIG"].splitlines()
                                          if not line.startswith("plugin-files =")) + "\n"
    env["PATH"] += os.pathsep + str(Path(args.git).resolve().parent)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    return env


@contextlib.contextmanager
def git_server(repository, git, root):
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
    for name in ("root", "runtime", "strata", "tools", "eager", "lazy", "source", "source-git", "git"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--variant", choices=("upstream", "determinate"), required=True)
    parser.add_argument("--trials", type=int)
    parser.add_argument("--profile-probe", type=Path)
    parser.add_argument("--baseline-eager", type=Path)
    parser.add_argument("--baseline-lazy", type=Path)
    args = parser.parse_args()
    if (args.baseline_eager is None) != (args.baseline_lazy is None):
        parser.error("--baseline-eager and --baseline-lazy must be supplied together")
    paired_baseline = args.baseline_eager is not None
    if args.trials is None:
        args.trials = (5 if args.variant == "determinate" else 4) + (2 if paired_baseline else 0)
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
    stack = contextlib.ExitStack()
    try:
        plugins = {name: Path(getattr(args, name)) / "lib/strata/libstrata-nix.so" for name in ("eager", "lazy")}
        if paired_baseline:
            plugins.update({"baseline-" + name: getattr(args, "baseline_" + name) / "lib/strata/libstrata-nix.so"
                            for name in ("eager", "lazy")})
        producer = root / "producer"
        env = native_environment(producer, args, plugins["eager"])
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
        if args.profile_probe is not None:
            from lazy_nar_profile import profile_warm

            report["identities"]["profile_probe_sha256"] = digest(args.profile_probe)
            report["identities"]["profile_harness_sha256"] = digest(Path(__file__).with_name("lazy_nar_profile.py"))
            report["warm_profiles"] = {}
        assert report["identities"]["plugins"]["eager"] != report["identities"]["plugins"]["lazy"]
        if paired_baseline:
            report["identities"]["baseline_paths"] = {
                name: str(getattr(args, "baseline_" + name).resolve()) for name in ("eager", "lazy")}
            for name in ("eager", "lazy"):
                assert report["identities"]["plugins"][name] != report["identities"]["plugins"]["baseline-" + name], \
                    "baseline and candidate plugins must differ"
        source_hash = run(["nix", "hash", "path", "--sri", str(source)], env, receipts)[0]
        assert source_hash == locked["narHash"], "host source does not match the repository's locked nixpkgs"
        source_path = run(["nix-store", "--print-fixed-path", "--recursive", "sha256", source_hash, "source"], env, receipts)[0]
        assert Path(source_path).parent == Path("/nix/store") and source_path.endswith("-source")
        direct_expression = evaluation(json.dumps(str(source)))
        expected = json.loads(run(["nix", "eval", "--impure", "--json", "--store", "daemon",
                                   "--expr", direct_expression], env, receipts)[0])
        assert expected["package"].startswith("hello-") and expected["system"] == "x86_64-linux"
        report["source"] = {"locked": locked, "canonical_path": source_path, "expected_value": expected}
        repository = Path(args.source_git).resolve()
        assert repository.is_dir() and repository != root
        revision = run([args.git, "--git-dir", str(repository), "rev-parse", "refs/heads/fixture"], env, receipts)[0]
        assert revision == locked["rev"]
        git_url = stack.enter_context(git_server(repository, args.git, root))
        git_attrs = {"type": "git", "url": git_url, "rev": revision, "ref": "fixture", "shallow": True}
        report["git"] = {"url": git_url, "revision": revision, "executable": args.git,
                         "version": run([args.git, "--version"], env, receipts)[0], "sha256": digest(args.git),
                         "transport": "loopback git protocol from prepared shallow repository",
                         "network_bytes": None, "network_limit": "Git wire bytes unmetered; daemon connection counts recorded including protocol probes only outside timing"}
        # Preflight proves this commit exports precisely the OCI tree, in a
        # separate consumer whose Git and evaluator caches never seed trials.
        preflight = root / "git-preflight"
        preflight_env = native_environment(preflight, args, None)
        attrs_nix = "builtins.fromJSON " + json.dumps(json.dumps(git_attrs))
        check = "(builtins.fetchTree (" + attrs_nix + ")).narHash"
        verified = run(["nix", "eval", "--raw", "--store", store_uri(preflight), "--expr", check], preflight_env, receipts)[0]
        assert verified == source_hash, "native Git export differs from locked OCI source"
        report["git"]["verified_narHash"] = verified
        discard_trial_store(preflight, root)
        tar_directory = root / "tarball"
        tar_directory.mkdir()
        tarball = tar_directory / "nixpkgs.tar.gz"
        def stable_header(info):
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 1
            return info
        with tarball.open("wb") as output:
            with gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|") as archive:
                    archive.add(source, arcname="source", filter=stable_header)
        tar_meter = Meter()
        tar_port = stack.enter_context(serve(functools.partial(CacheHandler, directory=str(tar_directory)), tar_meter))
        tar_attrs = {"type": "tarball", "url": f"http://127.0.0.1:{tar_port}/nixpkgs.tar.gz", "narHash": source_hash}
        report["tarball"] = {"sha256": digest(tarball), "size": tarball.stat().st_size,
                             "transport": "loopback HTTP, gzip tar archive of verified source with one root directory"}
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
            oci_attrs = {"type": "oci", "url": reference.split("?", 1)[0], "narHash": source_hash}
            routes = {"native-tarball": (None, tar_attrs),
                      "native-git": (None, git_attrs | {"narHash": source_hash}),
                      "oci-eager": (plugins["eager"], oci_attrs),
                      "oci-lazy": (plugins["lazy"], oci_attrs)}
            if args.variant == "determinate":
                routes["native-git-lazy"] = (None, git_attrs)
            if paired_baseline:
                routes["oci-baseline-eager"] = (plugins["baseline-eager"], oci_attrs)
                routes["oci-baseline-lazy"] = (plugins["baseline-lazy"], oci_attrs)
            report["routes"] = {name: {"input": attrs, "plugin": str(plugin) if plugin else None,
                                      "version": ("baseline" if name.startswith("oci-baseline-") else
                                                  "candidate" if name.startswith("oci-") and paired_baseline else
                                                  "current" if name.startswith("oci-") else "native"),
                                      "timed_narHash_check": "narHash" in attrs,
                                      "lazy_locks": name == "native-git-lazy" if args.variant == "determinate" else None}
                                for name, (plugin, attrs) in routes.items()}
            for trial in range(args.trials):
                names = list(routes)
                order = names[trial % len(names):] + names[:trial % len(names)]
                report.setdefault("trial_order", []).append(order)
                for route in order:
                    plugin, attrs = routes[route]
                    directory = root / f"{route}-{trial}"
                    current = native_environment(directory, args, plugin)
                    if route == "native-git-lazy":
                        current["NIX_CONFIG"] = current["NIX_CONFIG"].replace("lazy-locks = false", "lazy-locks = true")
                    if plugin is None:
                        assert "plugin-files" not in current["NIX_CONFIG"]
                    physical = directory / "store" / source_path.lstrip("/")
                    assert not physical.exists() and not any((directory / "cache").iterdir())
                    fetched = "builtins.fetchTree (builtins.fromJSON " + json.dumps(json.dumps(attrs)) + ")"
                    # The commit-only route defers its whole-tree NAR hash.
                    # All routes run the same scalar workload and output shape.
                    expression = "let tree = " + fetched + "; in " + evaluation("tree.outPath")
                    for phase in ("cold", "warm"):
                        git_start = (root / "git-daemon.log").read_text().count("Connection from")
                        start = meter.cursor()
                        tar_start = tar_meter.cursor()
                        output, wall = run(["nix", "eval", "--option", "pure-eval", "true", "--json", "--store", store_uri(directory),
                                            "--expr", expression], current, receipts)
                        oci_counters = meter.since(start)
                        tar_counters = tar_meter.since(tar_start)
                        assert json.loads(output) == expected, "route differs from verified filesystem source"
                        if route.startswith("oci-"):
                            assert physical.exists() == route.endswith("-eager"), "unexpected OCI root materialization"
                        if route.startswith("oci-"):
                            counters = oci_counters
                            assert (counters["requests"] > 0) == (phase == "cold")
                        elif route == "native-tarball":
                            assert oci_counters["requests"] == 0
                            counters = tar_counters
                            assert (counters["requests"] > 0) == (phase == "cold")
                        else:
                            assert oci_counters["requests"] == tar_counters["requests"] == 0
                            counters = {"requests": None, "response_body_bytes": None,
                                        "git_connections": (root / "git-daemon.log").read_text().count("Connection from") - git_start}
                            if phase == "cold":
                                assert counters["git_connections"] > 0, "cold Git fetch did not contact fixture"
                        measurements.append({"trial": trial, "route": route, "phase": phase,
                                             "version": report["routes"][route]["version"],
                                             "wall_seconds": wall, "network": counters, "output": json.loads(output),
                                             "root_materialized": physical.exists(), "store": allocation(directory),
                                             "fetch_cache": disk_usage(directory / "cache")})
                    # Validate lazy Git's full hash only after both timed phases.
                    if args.profile_probe is not None and trial == args.trials - 1:
                        def network_snapshot():
                            return (meter.cursor(), tar_meter.cursor(),
                                    (root / "git-daemon.log").read_text().count("Connection from"))

                        report["warm_profiles"][route] = profile_warm(
                            directory, current, fetched, expression, expected, source_hash,
                            network_snapshot, root / "profiles" / route,
                            probe=args.profile_probe if route == "oci-lazy" else None)
                        if route.startswith("oci-") and route.endswith("-lazy"):
                            assert not physical.exists(), "warm diagnostics materialized the source root"
                    hash_expression = "(" + fetched + ").narHash"
                    checked = run(["nix", "eval", "--option", "pure-eval", "true", "--raw", "--store", store_uri(directory),
                                   "--expr", hash_expression], current, receipts)[0]
                    assert checked == source_hash
                    for sample in measurements:
                        if sample["trial"] == trial and sample["route"] == route:
                            sample["verified_narHash_after_timing"] = checked
                            sample["settings"] = {"pure_eval": True, "substituters": [],
                                                  "lazy_trees": args.variant == "determinate",
                                                  "lazy_locks": route == "native-git-lazy" if args.variant == "determinate" else None}
                    discard_trial_store(directory, root)
                    shutil.rmtree(directory / "cache")
                    (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")
                cold = [row for row in measurements if row["trial"] == trial and row["phase"] == "cold"
                        and row["route"].startswith("oci-")]
                assert len(cold) == (4 if paired_baseline else 2)
                assert len({row["network"]["response_body_bytes"] for row in cold}) == 1, "paired OCI bytes differ"
        summaries = []
        for route in routes:
            for phase in ("cold", "warm"):
                rows = [row for row in measurements if row["route"] == route and row["phase"] == phase]
                assert len(rows) == args.trials
                summaries.append({"route": route, "version": report["routes"][route]["version"],
                                  "phase": phase, "samples": len(rows),
                                  "median_wall_seconds": statistics.median(row["wall_seconds"] for row in rows),
                                  "median_requests": statistics.median(row["network"]["requests"] for row in rows) if not route.startswith("native-git") else None,
                                  "median_response_body_bytes": statistics.median(row["network"]["response_body_bytes"] for row in rows) if not route.startswith("native-git") else None,
                                  "median_git_connections": statistics.median(row["network"]["git_connections"] for row in rows) if route.startswith("native-git") else None,
                                  "median_fetch_cache_allocated_bytes": statistics.median(row["fetch_cache"]["allocated_bytes"] for row in rows),
                                  "median_fetch_cache_entries": statistics.median(row["fetch_cache"]["entries"] for row in rows),
                                  "median_store_allocated_bytes": statistics.median(row["store"]["allocated_bytes"] for row in rows),
                                  "median_store_entries": statistics.median(row["store"]["entries"] for row in rows)})
        report.update({"result": "PASS", "summary": summaries,
                       "limits": "Pure scalar hello.name, platform and lib.version evaluation of the exact locked nixpkgs tree in isolated rooted stores; loopback zstd OCI, gzip tarball and shallow Git protocol have different encoding and fetch semantics; Git wire bytes unmetered; cold means empty client cache/store, warm reuses both in a new process; OS/server cache not flushed; no package builds or WAN measurements."})
        print(json.dumps({"result": "PASS", "variant": args.variant, "summary": summaries}), flush=True)
    finally:
        stack.close()
        if registry is not None:
            registry.terminate()
            registry.wait(timeout=10)
        (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
