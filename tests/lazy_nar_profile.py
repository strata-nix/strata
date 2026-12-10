"""Diagnostics of already-warm source consumers, separate from matched timing."""

import json
import os
from pathlib import Path
import shutil
import signal
import statistics
import subprocess
import time


def measured_process(command, env, directory, label, timeout=180):
    """Reap one child directly so CPU and maximum RSS belong to that process."""
    stdout = directory / (label + ".stdout")
    stderr = directory / (label + ".stderr")
    started = time.monotonic()
    with stdout.open("wb") as out, stderr.open("wb") as err:
        process = subprocess.Popen(command, env=env, stdout=out, stderr=err, start_new_session=True)
        while True:
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid:
                break
            if time.monotonic() - started > timeout:
                os.killpg(process.pid, signal.SIGKILL)
                os.wait4(process.pid, 0)
                process.returncode = -signal.SIGKILL
                raise TimeoutError("profile command exceeded timeout: " + repr(command))
            time.sleep(0.001)
        process.returncode = os.waitstatus_to_exitcode(status)
    return {"command": command, "returncode": process.returncode,
            "wall_seconds": time.monotonic() - started,
            "user_seconds": usage.ru_utime, "system_seconds": usage.ru_stime,
            "max_rss_kib": usage.ru_maxrss, "minor_faults": usage.ru_minflt,
            "major_faults": usage.ru_majflt, "input_blocks": usage.ru_inblock,
            "output_blocks": usage.ru_oublock,
            "stdout": stdout.read_text(), "stderr": stderr.read_text()}


def checked_profile(command, env, directory, label, expected, network_snapshot):
    before = network_snapshot()
    row = measured_process(command, env, directory, label)
    after = network_snapshot()
    row["network_before"] = before
    row["network_after"] = after
    assert before == after, "warm diagnostic contacted a source endpoint"
    assert row["returncode"] == 0, row
    assert json.loads(row["stdout"]) == expected, row
    return row


def tool_diagnostic(tool, prefix, command, env, directory, expected, network_snapshot):
    executable = shutil.which(tool)
    if executable is None:
        return {"status": "unavailable", "reason": tool + " is absent from hosted PATH"}
    before = network_snapshot()
    try:
        row = measured_process([executable, *prefix, *command], env, directory, tool)
    except (OSError, TimeoutError) as error:
        assert before == network_snapshot(), "warm tool diagnostic contacted a source endpoint"
        return {"status": "unavailable", "executable": executable, "reason": str(error)}
    assert before == network_snapshot(), "warm tool diagnostic contacted a source endpoint"
    if row["returncode"] != 0:
        return {"status": "unavailable", "executable": executable, "attempt": row}
    assert json.loads(row["stdout"]) == expected, row
    return {"status": "recorded", "executable": executable, "attempt": row}


def profile_warm(directory, env, fetched, expression, expected, source_hash,
                 network_snapshot, output_dir, repetitions=5, probe=None):
    """Use an existing consumer after its final timed warm evaluation.

    network_snapshot must return endpoint counters that compare equal when no
    request or Git connection occurs. The caller owns endpoint lifetime and the
    matched sample rows. This function never modifies them.
    """
    directory, output_dir = Path(directory), Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=False)
    command = ["nix", "eval", "--option", "pure-eval", "true", "--json", "--store",
               "local?root=" + str(directory / "store"), "--expr"]
    phases = [("startup", "true", True),
              ("fetch_only", "builtins.seq ((" + fetched + ").outPath) true", True),
              ("evaluation", expression, expected),
              ("whole_hash", "(" + fetched + ").narHash", source_hash)]
    rows, summary = [], []
    result = {"status": "incomplete", "repetitions": repetitions,
              "measurements": rows, "summary": summary,
              "phase_order": [name for name, _, _ in phases],
              "limits": "Separate diagnostic processes with warm client and OS caches; wall/CPU/RSS include process startup. Differences between phase medians are observational and are not additive phase instrumentation. Whole-hash diagnostics run after ordinary evaluation repetitions. Perf and strace overhead is excluded from uninstrumented diagnostics."}
    try:
        for phase, source, value in phases:
            for trial in range(repetitions):
                row = checked_profile(command + [source], env, output_dir,
                                      phase + "-" + str(trial), value, network_snapshot)
                row.update({"phase": phase, "trial": trial})
                rows.append(row)
            samples = [r for r in rows if r["phase"] == phase]
            summary.append({"phase": phase, "samples": len(samples),
                            **{"median_" + key: statistics.median(r[key] for r in samples)
                               for key in ("wall_seconds", "user_seconds", "system_seconds", "max_rss_kib",
                                           "minor_faults", "major_faults", "input_blocks", "output_blocks")}})
        # Native CPU sampling can be unavailable on a hosted kernel. Retain the
        # attempted command and error instead of changing kernel permissions.
        perf_data = output_dir / "perf.data"
        result["perf"] = tool_diagnostic("perf", ["record", "-e", "cpu-clock:u", "-F", "499",
                                                "--call-graph", "dwarf,16384", "-o", str(perf_data), "--"],
                                         command + [expression], env, output_dir, expected, network_snapshot)
        if result["perf"]["status"] == "recorded":
            report = measured_process([result["perf"]["executable"], "report", "--stdio", "--no-children",
                                       "--percent-limit", "0.5", "--sort", "dso,symbol", "-i", str(perf_data)],
                                      os.environ.copy(), output_dir, "perf-report")
            result["perf"]["report"] = report
        strace_file = output_dir / "strace-summary.txt"
        result["strace"] = tool_diagnostic("strace", ["-f", "-c", "-o", str(strace_file)],
                                           command + [expression], env, output_dir, expected, network_snapshot)
        if strace_file.exists():
            result["strace"]["summary"] = strace_file.read_text()
        if probe:
            backing = list((directory / "store/nix/store").glob("*-strata-source-nar"))
            assert len(backing) == 1 and backing[0].is_file()
            before = network_snapshot()
            row = measured_process([str(probe), str(backing[0]), source_hash, str(repetitions)],
                                   env, output_dir, "native-phase-probe")
            assert before == network_snapshot()
            assert row["returncode"] == 0, row
            phases = json.loads(row["stdout"])
            assert len(phases["trials"]) == repetitions
            assert all(trial["verified_narHash"] == source_hash for trial in phases["trials"])
            medians = {"median_" + key: statistics.median(trial[key] for trial in phases["trials"])
                       for key in ("open_seconds", "parse_listing_seconds", "construct_accessor_seconds",
                                   "canonical_hash_seconds", "raw_hash_seconds")}
            result["native_phase_probe"] = {"process": row, "result": phases, "summary": medians}
        result["status"] = "PASS"
        return result
    finally:
        (output_dir / "profile.json").write_text(json.dumps(result, indent=2) + "\n")
