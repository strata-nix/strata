"""Hosted-only, capacity-gated comparison of two immutable transport commits.

Invoke only in GitHub Actions. Both phases use the controller's identical
keepalive meter; all fixture writes use disk-backed RUNNER_TEMP and only allowlisted receipts survive.
"""
import hashlib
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

BASE = "19fe133b1e9c5c3fe21f6869543950ff033355df"
CANDIDATE = "3fe8391d8bb3528eb15a4790909aae7523e85e5d"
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


def main():
    variant = sys.argv[1]
    assert variant in ("upstream", "determinate")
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
    for name in ("benchmark.sh", "benchmark.py"):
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
        # Only the reviewed Rust spool change and meter/docs differ in this pair.
        changed = set(read_command("git", "diff", "--no-renames", "--name-only", BASE, CANDIDATE).splitlines())
        assert changed == {"src/lib.rs", "tests/benchmark.py", "tests/benchmark.md",
                           "tests/benchmark_meter_test.py"}, changed
        assert read_command("git", "rev-parse", CANDIDATE + ":src/lib.rs") == "6ac4cca9e23e6246e01794c943a10eadbc1f760b"
        assert not read_command("git", "diff", BASE, CANDIDATE, "--", "flake.nix", "flake.lock", "nix",
                                "Cargo.toml", "Cargo.lock", "tests/benchmark.sh")
        for label, commit in (("baseline", BASE), ("candidate", CANDIDATE)):
            state = snapshot(runner_temp)
            status["resource_samples"].append({"phase": label + "-prepare", **state})
            (results / "result.json").write_text(json.dumps(status, indent=2) + "\n")
            gate(runner_temp, state=state)
            read_command("git", "checkout", "--detach", commit)
            manifest_output = owned / (label + "-manifest-path")
            expression = '''{ repo, variant }:
              let flake = builtins.getFlake ("git+file://" + repo);
                  packages = flake.packages.x86_64-linux;
                  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
                  sourceInfo = flake.inputs.nixpkgs.sourceInfo;
              in pkgs.writeText "hosted-benchmark-inputs.json" (builtins.toJSON {
                inherit variant; package = "gitMinimal";
                plugin = (builtins.getAttr ("plugin-" + variant) packages).outPath;
                runtime = (builtins.getAttr ("nix-" + variant) packages).outPath;
                strata = packages.strata.outPath; tools = packages.test-tools.outPath;
                source = flake.inputs.nixpkgs.outPath; output = pkgs.gitMinimal.outPath;
                pin = { inherit (sourceInfo) rev narHash; };
              })'''
            command(["nix", "build", "--impure", "--no-update-lock-file", "--max-jobs", "1", "--cores", "2",
                     "--out-link", str(owned / (label + "-inputs")), "--print-out-paths", "--argstr", "repo", str(repo),
                     "--argstr", "variant", variant, "--expr", expression], runner_temp, output=manifest_output)
            manifest = Path(manifest_output.read_text().strip())
            inputs = json.loads(manifest.read_text())
            assert isinstance(inputs["pin"], dict) and {"rev", "narHash"} <= inputs["pin"].keys(), "Locked source pin must be a JSON object"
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
                       STRATA_BENCH_INPUTS_JSON=str(manifest), STRATA_BENCH_PACKAGE="gitMinimal")
            try:
                command(["bash", str(harness / "benchmark.sh"), variant, "3"], runner_temp, seconds=1200, env=env)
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
            assert len(rows) == 30 and metadata["trials"] == 3
            assert metadata["base_commit"] == commit
            assert metadata["candidate_diff_sha256"] == hashlib.sha256(b"").hexdigest()
            assert metadata["meter_protocol"] == "http11-keepalive-v1"
            assert metadata["benchmark_script_sha256"] == harness_hashes["benchmark.py"]
            assert metadata["benchmark_launcher_sha256"] == harness_hashes["benchmark.sh"]
            status["phase_identities"][label] = {"commit": commit, "plugin": inputs["plugin"],
                "strata": inputs["strata"], "plugin_sha256": metadata["plugin_sha256"],
                "strata_sha256": metadata["strata_sha256"]}
            phases.append((inputs, metadata, rows))
            # Remove only this helper's own phase, after receipt extraction.
            for directory, _, _ in os.walk(phase_root):
                Path(directory).chmod(0o700)
            shutil.rmtree(phase_root)
        before, after = phases
        for key in ("runtime", "tools", "source", "output", "pin", "package"):
            assert before[0][key] == after[0][key], key
        for key in ("nix_version", "pin", "source", "package_output", "meter_protocol", "benchmark_script_sha256",
                    "benchmark_launcher_sha256", "http_cache_encoded_bytes", "oci_cache_layer_bytes"):
            assert before[1][key] == after[1][key], key
        assert before[1]["plugin_sha256"] != after[1]["plugin_sha256"], "Expected distinct baseline/candidate plugins"
        assert before[1]["strata_sha256"] != after[1]["strata_sha256"], "Expected distinct baseline/candidate CLIs"
        assert before[1]["native_paths"].keys() == after[1]["native_paths"].keys()
        for path, info in before[1]["native_paths"].items():
            for field in ("narHash", "narSize", "references", "deriver", "ca"):
                assert info[field] == after[1]["native_paths"][path][field], (path, field)
        matched_fields = ("trial", "workload", "route", "temperature", "initially_absent_paths",
                          "preseeded_dependency_paths", "initially_missing_raw_nar_bytes", "result")
        assert [tuple(row[key] for key in matched_fields) for row in before[2]] == [
            tuple(row[key] for key in matched_fields) for row in after[2]], "Workload/results differ"
        status["status"] = "passed"
        status["measurements"] = 60
    except Unavailable as error:
        status.update(status="unavailable", reason=str(error))
        print("::notice title=Hosted benchmark unavailable::" + str(error))
    except Exception as error:
        status.update(status="failed", reason=str(error))
        raise
    finally:
        signal.alarm(0)
        (results / "result.json").write_text(json.dumps(status, indent=2) + "\n")
        read_command("git", "checkout", "--detach", original)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            summary.write(f"Hosted benchmark ({variant}): **{status['status']}**. "
                          f"{status.get('reason', 'Three matched trials per phase; 60 measurements.')}\n")


if __name__ == "__main__":
    main()
