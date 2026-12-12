"""Hosted-only, capacity-gated comparison of two immutable transport commits.

Invoke only in GitHub Actions. Both phases use the controller's identical
keepalive meter; all fixture writes use disk-backed RUNNER_TEMP and only allowlisted receipts survive.
"""
import collections
import hashlib
import math
import statistics
import urllib.parse
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

BASE = "c75c459099d4646bf2d8c02cd68aebae2048619e"
CANDIDATE = "b123d6dc1d187172bc58882bb8df024820ac23dc"
TRIALS = 20
ROWS_PER_PHASE = TRIALS * 4
GIB = 1024 ** 3


class Unavailable(RuntimeError):
    pass


def snapshot(path):
    memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    disk = os.statvfs(path)
    return {"total_memory_bytes": int(memory["MemTotal"].split()[0]) * 1024,
            "available_memory_bytes": int(memory["MemAvailable"].split()[0]) * 1024,
            "swap_free_bytes": int(memory["SwapFree"].split()[0]) * 1024,
            "free_disk_bytes": disk.f_bavail * disk.f_frsize, "free_inodes": disk.f_favail}


def gate(path, disk=6 * GIB, memory=4 * GIB, inodes=200000, state=None):
    state = snapshot(path) if state is None else state
    if state["free_disk_bytes"] < disk or state["available_memory_bytes"] < memory or state["free_inodes"] < inodes:
        raise Unavailable("Hosted capacity gate: " + json.dumps(state))
    return state


def command(arguments, scratch, *, output=None, seconds=1500, env=None):
    """Watch only this hosted process group; abort before resource reserves vanish."""
    with output.open("w") if output else open(os.devnull, "w") as destination:
        process = subprocess.Popen(arguments, stdout=destination if output else None, env=env,
                                   start_new_session=True)
        started = time.monotonic()
        try:
            while process.poll() is None:
                gate(scratch, disk=2 * GIB, memory=1536 * 1024 ** 2, inodes=50000)
                if time.monotonic() - started > seconds:
                    raise Unavailable("Hosted phase timeout: " + arguments[0])
                time.sleep(5)
            if process.returncode:
                raise RuntimeError(f"Command failed ({process.returncode}): {arguments}")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()


def read_command(*arguments):
    return subprocess.check_output(arguments, text=True).strip()


def request_class(route, event, blob_classes):
    path = urllib.parse.urlsplit(event["path"]).path
    if route == "http-cache":
        if path == "/nix-cache-info":
            role = "cache-info"
        elif path.endswith(".narinfo"):
            role = "narinfo"
        elif path.startswith("/nar/"):
            role = "nar"
        else:
            role = "other"
    elif "/manifests/" in path:
        role = "manifest"
    elif "/blobs/" in path:
        role = blob_classes.get(path.rsplit("/", 1)[-1], {}).get("class", "other-blob")
    elif path.rstrip("/") == "/v2":
        role = "registry-discovery"
    else:
        role = "other"
    return event["method"] + ":" + role


def cold_summary(metadata, rows):
    workload = "package-closure"
    result = {}
    routes = ("http-cache", "oci-cache")
    for route in routes:
        selected = [row for row in rows if row["workload"] == workload and row["route"] == route and row["temperature"] == "cold"]
        assert len(selected) == TRIALS
        samples = []
        for row in selected:
            network = row["network"]
            events = network["events"]
            classes = collections.Counter()
            body_bytes = collections.Counter()
            unique = collections.defaultdict(set)
            for event in events:
                assert 0 <= event["started_ns"] <= event["headers_sent_ns"] <= event["finished_ns"]
                if route == "oci-cache":
                    assert event["started_ns"] <= event["upstream_headers_ns"] <= event["headers_sent_ns"]
                kind = request_class(route, event, metadata["oci_blob_classes"])
                classes[kind] += 1
                body_bytes[kind] += event["response_body_bytes"]
                unique[kind].add((event["method"], event["path"]))
            assert sum(classes.values()) == network["requests"]
            assert sum(body_bytes.values()) == network["response_body_bytes"]
            samples.append({"trial": row["trial"], "wall_seconds": row["wall_seconds"],
                            "requests": network["requests"], "response_body_bytes": network["response_body_bytes"],
                            "downstream_connections": network["downstream_connections"],
                            "upstream_connections": network["upstream_connections"],
                            "classes": dict(classes), "class_body_bytes": dict(body_bytes),
                            "unique_requests_by_class": {k: len(v) for k, v in unique.items()}})
        times = sorted(row["wall_seconds"] for row in samples)
        aggregate = {"trials": len(samples), "median_wall_seconds": statistics.median(times),
                     "p95_wall_seconds_nearest_rank": times[math.ceil(0.95 * len(times)) - 1],
                     "min_wall_seconds": times[0], "max_wall_seconds": times[-1]}
        for field in ("requests", "response_body_bytes", "downstream_connections", "upstream_connections"):
            aggregate["median_" + field] = statistics.median(row[field] for row in samples)
        for field in ("classes", "class_body_bytes", "unique_requests_by_class"):
            keys = sorted(set().union(*(row[field].keys() for row in samples)))
            aggregate["median_" + field] = {k: statistics.median(row[field].get(k, 0) for row in samples) for k in keys}
        result[route] = {"summary": aggregate, "samples": samples}
    return result


def wire_signature(row):
    events = row["network"]["events"]
    assert len(events) == row["network"]["requests"]
    assert sum(event["response_body_bytes"] for event in events) == row["network"]["response_body_bytes"]
    return collections.Counter((event["method"], event["path"], event["status"],
                                event["response_body_bytes"]) for event in events)


def discovery_events(wire):
    return collections.Counter({event: count for event, count in wire.items()
                                if event[0] == "GET" and event[1].rstrip("/") == "/v2"})


def main():
    variant = sys.argv[1]
    assert variant == "upstream"
    assert os.environ.get("GITHUB_ACTIONS") == "true", "Hosted execution only"
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve()
    assert runner_temp.is_dir() and str(runner_temp) not in ("/tmp", "/dev/shm")
    filesystem = read_command("stat", "-f", "--format=%T", str(runner_temp))
    assert filesystem not in ("tmpfs", "ramfs"), "Disk-backed RUNNER_TEMP required"
    repo = Path(read_command("git", "rev-parse", "--show-toplevel"))
    original = read_command("git", "rev-parse", "HEAD")
    assert not read_command("git", "status", "--porcelain"), "Clean hosted checkout required"
    results = runner_temp / ("strata-hosted-results-" + variant)
    results.mkdir()
    owned = Path(tempfile.mkdtemp(prefix="strata-hosted-work-", dir=runner_temp))
    status = {"status": "incomplete", "variant": variant, "baseline": BASE, "candidate": CANDIDATE,
              "controller_commit": original, "controller_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "cpu_count": os.cpu_count(), "cpu_model": next((line.split(":", 1)[1].strip() for line in
              Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")), "unknown"),
              "filesystem": filesystem, "runner": {key: os.environ.get(key) for key in
              ("RUNNER_ARCH", "RUNNER_OS", "ImageOS", "ImageVersion")}, "resource_samples": []}
    # Snapshot one controller meter before changing the product checkout.
    harness = owned / "harness"
    harness.mkdir()
    harness_hashes = {}
    for name in ("benchmark.sh", "benchmark.py", "benchmark-inputs.nix", "staged_native.py"):
        data = (repo / "tests" / name).read_bytes()
        (harness / name).write_bytes(data)
        harness_hashes[name] = hashlib.sha256(data).hexdigest()
    status["harness_sha256"] = harness_hashes
    status["phase_identities"] = {}
    phases = []
    def deadline(_signum, _frame):
        raise Unavailable("Hosted helper exceeded its 95-minute global deadline")
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(95 * 60)
    try:
        # Refuse an unaccounted Nix/store or daemon scratch filesystem.
        configured_build_dir = read_command("nix", "config", "show", "build-dir")
        if not configured_build_dir:
            raise Unavailable("Hosted installer did not select an explicit build-dir")
        build_dir = Path(configured_build_dir)
        assert build_dir.is_absolute(), "Native Nix build-dir must be absolute"
        status["nix_build_dir"] = str(build_dir)
        existing_build_parent = build_dir
        while not existing_build_parent.exists():
            existing_build_parent = existing_build_parent.parent
        monitored = [runner_temp, Path("/nix/store"), Path("/nix/var/nix"), Path("/tmp"), existing_build_parent]
        devices = {str(path): path.stat().st_dev for path in monitored}
        status["filesystem_devices"] = devices
        if len(set(devices.values())) != 1:
            raise Unavailable("RUNNER_TEMP, Nix store/state and configured build scratch must share one filesystem")
        # Controller-only changes are separate from both exact product trees.
        assert read_command("git", "rev-parse", CANDIDATE + "^") == BASE
        read_command("git", "merge-base", "--is-ancestor", CANDIDATE, original)
        assert not read_command("git", "diff", BASE, CANDIDATE, "--", "flake.nix", "flake.lock", "nix/plugin.nix")
        assert read_command("git", "diff", "--name-only", BASE, CANDIDATE).splitlines() == [
            "crates/oci-transport/src/lib.rs", "crates/oci-transport/src/streaming.rs",
            "include/strata.h", "plugin/strata.cc", "src/lib.rs"]
        lock = read_command("git", "show", CANDIDATE + ":Cargo.lock")
        assert "1111c4d9a7ee4cdc4481526afe7696d0b5976447" in lock
        status["trials_per_route"] = TRIALS
        status["workload"] = "gitMinimal package-closure (original request meter)"
        shared_signing = owned / "shared-signing"
        shared_signing.mkdir(mode=0o700)
        for label, commit, delay in (("baseline", BASE, 0), ("candidate", CANDIDATE, 0),
                                     ("candidate-delayed", CANDIDATE, 12), ("baseline-delayed", BASE, 12)):
            state = snapshot(runner_temp)
            status["resource_samples"].append({"phase": label + "-prepare", **state})
            (results / "result.json").write_text(json.dumps(status, indent=2) + "\n")
            gate(runner_temp, state=state)
            read_command("git", "checkout", "--detach", commit)
            manifest_output = owned / (label + "-manifest-path")
            command(["nix", "build", "--impure", "--no-update-lock-file", "--max-jobs", "1", "--cores", "2",
                     "--out-link", str(owned / (label + "-inputs")), "--print-out-paths",
                     "--file", str(harness / "benchmark-inputs.nix"), "--argstr", "repo", str(repo),
                     "--argstr", "variant", variant, "--argstr", "package", "gitMinimal", "manifest"],
                    runner_temp, output=manifest_output, seconds=2700)
            manifest = Path(manifest_output.read_text().strip())
            inputs = json.loads(manifest.read_text())
            assert isinstance(inputs["pin"], dict) and {"rev", "narHash"} <= inputs["pin"].keys(), "Locked source pin must be a JSON object"
            if label == "baseline":
                command([inputs["runtime"] + "/bin/nix-store", "--generate-binary-cache-key",
                         "strata-benchmark", str(shared_signing / "signing-secret"),
                         str(shared_signing / "signing-public")], runner_temp)
                (shared_signing / "signing-secret").chmod(0o600)
            seed = [inputs[key] for key in ("plugin", "runtime", "strata", "tools", "source", "output")]
            closure = json.loads(read_command(inputs["runtime"] + "/bin/nix", "path-info", "--recursive",
                                              "--json", "--json-format", "1", *seed))
            assert isinstance(closure, dict)
            allocated = inodes = 0
            for path in closure:
                root_stat = os.lstat(path)
                allocated += root_stat.st_blocks * 512
                inodes += 1
                if not stat.S_ISDIR(root_stat.st_mode):
                    continue
                for directory, directories, files in os.walk(path, followlinks=False):
                    for name in directories + files:
                        allocated += os.lstat(Path(directory) / name).st_blocks * 512
                        inodes += 1
            required_disk = max(6 * GIB, 3 * allocated + 2 * GIB)
            required_inodes = max(200000, 3 * inodes + 50000)
            state = snapshot(runner_temp)
            status["resource_samples"].append({"phase": label + "-measure", "seed_allocated_bytes": allocated,
                                               "seed_inodes": inodes, "required_disk_bytes": required_disk,
                                               "required_inodes": required_inodes, **state})
            (results / "result.json").write_text(json.dumps(status, indent=2) + "\n")
            gate(runner_temp, disk=required_disk, inodes=required_inodes, state=state)
            phase_root = owned / label
            phase_root.mkdir()
            phase_results = results / label
            phase_results.mkdir()
            env = dict(os.environ, TMPDIR=str(owned), STRATA_BENCH_ROOT=str(phase_root),
                       STRATA_BENCH_INPUTS_JSON=str(manifest), STRATA_BENCH_PACKAGE="gitMinimal",
                       STRATA_BENCH_SIGNING_KEY_DIR=str(shared_signing), STRATA_BENCH_WORKLOAD="package-closure")
            staged = commit == CANDIDATE
            env["STRATA_BENCH_STAGE"] = "1" if staged else "0"
            env["STRATA_BENCH_DELAY_MS"] = str(delay)
            if staged:
                command([sys.executable, "-B", str(harness / "staged_native.py"), inputs["runtime"] + "/bin/nix",
                         "--plugin", inputs["plugin"] + "/lib/strata/libstrata-nix.so"], runner_temp,
                        output=phase_results / "native-stage.log", seconds=120, env=env)
                status.setdefault("native_stage_gate", {})[label] = "passed"
            try:
                command(["bash", str(harness / "benchmark.sh"), variant, str(TRIALS)], runner_temp, seconds=1500, env=env)
            finally:
                runs = list(phase_root.glob(variant + ".*"))
                if len(runs) == 1:
                    for name in ("inputs.json", "metadata.json", "measurements.json", "summary.json", "benchmark.py", "benchmark.sh"):
                        source = runs[0] / "work" / name
                        if source.is_file():
                            assert source.stat().st_size <= 16 * 1024 ** 2, "Receipt exceeds upload bound"
                            shutil.copyfile(source, phase_results / name)
            metadata = json.loads((phase_results / "metadata.json").read_text())
            rows = json.loads((phase_results / "measurements.json").read_text())
            assert len(rows) == ROWS_PER_PHASE and metadata["trials"] == TRIALS
            assert metadata["workload_selection"] == "package-closure"
            expected_counts = collections.Counter({
                ("package-closure", route, temp): TRIALS
                for route in ("http-cache", "oci-cache") for temp in ("cold", "warm")})
            assert collections.Counter((row["workload"], row["route"], row["temperature"]) for row in rows) == expected_counts
            assert metadata["compression"] == "zstd"
            assert metadata["stage_oci"] == staged and metadata["fixed_delay_ms"] == delay
            assert metadata["nix_version"] == "nix (Nix) 2.36.0"
            (phase_results / "cold-summary.json").write_text(json.dumps(cold_summary(metadata, rows), indent=2) + "\n")
            assert metadata["base_commit"] == commit
            assert metadata["candidate_diff_sha256"] == hashlib.sha256(b"").hexdigest()
            assert metadata["meter_protocol"] == "http11-keepalive-nodelay-trace-v3"
            assert metadata["benchmark_script_sha256"] == harness_hashes["benchmark.py"]
            assert metadata["benchmark_launcher_sha256"] == harness_hashes["benchmark.sh"]
            status["phase_identities"][label] = {"commit": commit, "plugin": inputs["plugin"],
                "strata": inputs["strata"], "plugin_sha256": metadata["plugin_sha256"],
                "strata_sha256": metadata["strata_sha256"]}
            assert hashlib.sha256(Path(inputs["plugin"] + "/lib/strata/libstrata-nix.so").read_bytes()).hexdigest() == metadata["plugin_sha256"]
            assert hashlib.sha256(Path(inputs["strata"] + "/bin/strata").read_bytes()).hexdigest() == metadata["strata_sha256"]
            assert read_command("git", "rev-parse", "HEAD") == commit
            assert not read_command("git", "status", "--porcelain")
            phases.append((inputs, metadata, rows))
            # Remove only this helper's own phase, after receipt extraction.
            for directory, _, _ in os.walk(phase_root):
                Path(directory).chmod(0o700)
            shutil.rmtree(phase_root)
        status["comparisons"] = {}
        for condition, before, after in (("loopback", phases[0], phases[1]),
                                          ("fixed-delay", phases[3], phases[2])):
            for key in ("runtime", "tools", "source", "output", "pin", "package"):
                assert before[0][key] == after[0][key], key
            for key in ("nix_version", "pin", "source", "package_output", "meter_protocol", "benchmark_script_sha256",
                        "benchmark_launcher_sha256", "http_cache_encoded_bytes", "oci_cache_layer_bytes", "package_payloads", "ssl_cert_file"):
                assert before[1][key] == after[1][key], key
            assert before[1]["plugin_sha256"] != after[1]["plugin_sha256"], "Expected distinct baseline/candidate plugins"
            same_cli_bytes = before[1]["strata_sha256"] == after[1]["strata_sha256"]
            assert before[1]["native_paths"].keys() == after[1]["native_paths"].keys()
            for path, info in before[1]["native_paths"].items():
                for field in ("narHash", "narSize", "references", "deriver", "ca"):
                    assert info[field] == after[1]["native_paths"][path][field], (path, field)
                assert sorted(info["signatures"]) == sorted(after[1]["native_paths"][path]["signatures"]), (path, "signatures")
            matched_fields = ("trial", "workload", "route", "temperature", "initially_absent_paths",
                              "preseeded_dependency_paths", "initially_missing_raw_nar_bytes", "result")
            assert [tuple(row[key] for key in matched_fields) for row in before[2]] == [
                tuple(row[key] for key in matched_fields) for row in after[2]], "Workload/results differ"
            assert before[1]["oci_manifests"] == after[1]["oci_manifests"], "Published artifacts changed"
            compared = []
            unexpected = []
            for old, new in zip(before[2], after[2]):
                old_wire, new_wire = wire_signature(old), wire_signature(new)
                old_probes, new_probes = discovery_events(old_wire), discovery_events(new_wire)
                expected = old_wire == new_wire and not old_probes and not new_probes
                compared.append({"trial": old["trial"], "route": old["route"], "temperature": old["temperature"],
                                 "before_requests": sum(old_wire.values()), "after_requests": sum(new_wire.values()),
                                 "before_probes": sum(old_probes.values()), "after_probes": sum(new_probes.values()),
                                 "other_requests_match": expected})
                if not expected or (old["temperature"] == "warm" and (old_wire or new_wire)):
                    unexpected.append(compared[-1])
            status["comparisons"][condition] = {"matched_request_counts": compared, "same_cli_bytes": same_cli_bytes}
            assert not unexpected, unexpected
        status["status"] = "passed"
        status["measurements"] = ROWS_PER_PHASE * 4
    except Unavailable as error:
        status.update(status="unavailable", reason=str(error))
        print("::notice title=Hosted benchmark unavailable::" + str(error))
        raise
    except Exception as error:
        status.update(status="failed", reason=str(error))
        raise
    finally:
        signal.alarm(0)
        (results / "result.json").write_text(json.dumps(status, indent=2) + "\n")
        read_command("git", "checkout", "--detach", original)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write(f"Hosted benchmark ({variant}): **{status['status']}**. "
                          f"{status.get('reason', f'{TRIALS} matched package trials per route/phase; {ROWS_PER_PHASE * 4} cold/warm measurements.')}\n")


if __name__ == "__main__":
    main()
