"""Paired hosted experiment for verified whole-NAR source accessors."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import socket
import statistics
import subprocess
import time
import urllib.parse
import urllib.request

from benchmark import Meter, RegistryReader, digest, serve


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


def environment(directory, args, plugin):
    env = os.environ.copy()
    for name in list(env):
        if name.startswith("NIX_"):
            env.pop(name)
    for name in ("home", "cache", "conf", "tmp"):
        (directory / name).mkdir(parents=True, mode=0o700)
    env.update({"HOME": str(directory / "home"), "XDG_CACHE_HOME": str(directory / "cache"),
                "TMPDIR": str(directory / "tmp"), "NIX_CONF_DIR": str(directory / "conf"),
                "NIX_USER_CONF_FILES": "/dev/null",
                "PATH": os.pathsep.join(str(Path(p) / "bin") for p in (args.runtime, args.strata, args.tools)),
                "NIX_CONFIG": CONFIG + "plugin-files = " + str(plugin) + "\n"})
    if args.variant == "determinate":
        env["NIX_CONFIG"] += "lazy-trees = true\nlazy-locks = false\n"
    return env


def run(command, env, receipts, expect_success=True):
    start = time.monotonic()
    result = subprocess.run(command, env=env, text=True, capture_output=True, timeout=180)
    record = {"command": list(map(str, command)), "returncode": result.returncode,
              "wall_seconds": time.monotonic() - start,
              "stdout": result.stdout, "stderr": result.stderr}
    receipts.append(record)
    if expect_success != (result.returncode == 0):
        raise RuntimeError(json.dumps(record))
    return result.stdout.strip(), record["wall_seconds"]


def store_uri(directory):
    return "local?root=" + str(directory / "store")


def allocation(directory):
    path = directory / "store/nix/store"
    entries = list(path.rglob("*")) if path.exists() else []
    return {"entries": len(entries), "allocated_bytes": sum(p.lstat().st_blocks * 512 for p in entries)}


def create_source(tree):
    tree.mkdir()
    (tree / "message").write_text("STRATA_LAZY_NAR\n")
    (tree / "value.nix").write_text('"STRATA_LAZY_VALUE"\n')
    (tree / "linked").symlink_to("message")
    executable = tree / "executable"
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)
    (tree / "empty").mkdir()
    (tree / "flake.nix").write_text('''{
  outputs = { self }: {
    value = import ./value.nix;
    message = builtins.readFile ./linked;
    revision = self.rev;
    count = self.revCount;
    modified = self.lastModified;
  };
}
''')
    # Deterministic, incompressible payload with many entries exposes import cost.
    for group in range(16):
        directory = tree / f"payload-{group:02d}"
        directory.mkdir()
        for index in range(64):
            seed = f"strata-lazy-nar-{group}-{index}".encode()
            (directory / f"file-{index:03d}").write_bytes(hashlib.shake_256(seed).digest(16 * 1024))


def expression(reference):
    uri = json.dumps(reference)
    return f'''let
  source = builtins.fetchTree (builtins.parseFlakeRef {uri});
  flake = builtins.getFlake {uri};
in {{
  direct = import (source.outPath + "/value.nix");
  message = builtins.readFile (source.outPath + "/linked");
  types = builtins.readDir source.outPath;
  narHash = source.narHash;
  revision = source.rev;
  count = source.revCount;
  modified = source.lastModified;
  flake = {{ inherit (flake) value message revision count modified; }};
}}'''


def eval_command(directory, reference, offline=False):
    return ["nix", "eval", "--impure", "--json", "--store", store_uri(directory),
            *(["--offline"] if offline else []), "--expr", expression(reference)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "runtime", "strata", "tools", "eager", "lazy"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--variant", choices=("upstream", "determinate"), required=True)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--integrity-probe", action="store_true")
    args = parser.parse_args()
    if args.trials < 3:
        parser.error("at least three paired trials are required")
    root = Path(args.root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        parser.error("--root must be an empty disposable directory")
    receipts, measurements = [], []
    report = {"result": "FAIL", "variant": args.variant,
              "platform": {"system": platform.system(), "machine": platform.machine(), "release": platform.release()},
              "hosted_run": {key: os.environ.get(key) for key in
                             ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS", "RUNNER_ARCH")},
              "measurements": measurements, "commands": receipts}
    registry = None
    try:
        plugins = {name: Path(getattr(args, name)) / "lib/strata/libstrata-nix.so" for name in ("eager", "lazy")}
        producer = root / "producer"
        env = environment(producer, args, plugins["eager"])
        report["identities"] = {"runtime": run(["nix", "--version"], env, receipts)[0],
                                "paths": {key: str(Path(getattr(args, key)).resolve()) for key in
                                          ("runtime", "strata", "tools", "eager", "lazy")},
                                "plugins": {name: digest(path) for name, path in plugins.items()},
                                "strata_sha256": digest(Path(args.strata) / "bin/strata"),
                                "harness_sha256": digest(__file__)}
        assert report["identities"]["plugins"]["eager"] != report["identities"]["plugins"]["lazy"], "paired plugins must differ"
        tree = root / "tree"
        create_source(tree)
        unread_marker = b"STRATA_UNREAD_VERIFICATION_MARKER"
        if args.integrity_probe:
            # Exercise a regular file crossing multiple read-ahead windows.
            (tree / "zz-unused-large").write_bytes(
                hashlib.shake_256(b"strata-large-file").digest(3 * 1024 * 1024) + unread_marker)
            (tree / "zz-empty-file").touch()
            (tree / "zz-Case").write_text("UPPER\n")
            (tree / "zz-case").write_text("lower\n")
        source_hash = run(["nix", "hash", "path", "--sri", str(tree)], env, receipts)[0]
        source_path = run(["nix", "store", "add-path", "--name", "source", "--store", store_uri(producer), str(tree)], env, receipts)[0]
        expected_info = json.loads(run(["nix", "path-info", "--json", "--json-format", "1", "--store", store_uri(producer), source_path], env, receipts)[0])[source_path]
        assert expected_info["narHash"] == source_hash
        report["source"] = {"path": source_path, "narHash": source_hash, "narSize": expected_info["narSize"],
                            "payload_files": 1024, "payload_bytes": 16 * 1024 * 1024}
        if args.integrity_probe:
            report["source"]["extra_payload_bytes"] = (tree / "zz-unused-large").stat().st_size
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
        published = run(["strata", "source", "publish", "--to", f"oci+http://127.0.0.1:{port}/source:fixture", str(tree)], env, receipts)[0]
        meter = Meter()
        contexts = []
        with serve(RegistryReader, meter, upstream_port=port) as proxy_port:
            reference = published.replace(f"127.0.0.1:{port}", f"127.0.0.1:{proxy_port}", 1)
            reference += "?narHash=" + urllib.parse.quote(source_hash, safe="") + "&rev=" + "1" * 40 + "&revCount=7&lastModified=123"
            report["source"]["reference"] = reference
            expected = None
            for trial in range(args.trials):
                routes = ("eager", "lazy") if trial % 2 == 0 else ("lazy", "eager")
                for route in routes:
                    directory = root / f"{route}-{trial}"
                    current = environment(directory, args, plugins[route])
                    physical = directory / "store" / source_path.lstrip("/")
                    assert not physical.exists()
                    for temperature in ("cold", "warm"):
                        start = meter.cursor()
                        output, wall = run(eval_command(directory, reference), current, receipts)
                        actual = json.loads(output)
                        counters = meter.since(start)
                        if expected is None:
                            expected = actual
                        assert actual == expected
                        assert actual["direct"] == actual["flake"]["value"] == "STRATA_LAZY_VALUE"
                        assert actual["message"] == actual["flake"]["message"] == "STRATA_LAZY_NAR\n"
                        assert actual["types"]["linked"] == "symlink"
                        assert actual["narHash"] == source_hash
                        assert actual["revision"] == actual["flake"]["revision"] == "1" * 40
                        assert actual["count"] == actual["flake"]["count"] == 7
                        assert actual["modified"] == actual["flake"]["modified"] == 123
                        assert physical.exists() == (route == "eager"), "unexpected evaluation root materialization"
                        assert (counters["requests"] > 0) == (temperature == "cold")
                        measurements.append({"trial": trial, "route": route, "phase": temperature,
                                             "wall_seconds": wall, "network": counters,
                                             "root_materialized": physical.exists(), "store": allocation(directory)})
                    contexts.append((trial, route, directory, current, physical))
                cold = [row for row in measurements if row["trial"] == trial and row["phase"] == "cold"]
                assert len(cold) == 2
                assert cold[0]["network"]["response_body_bytes"] == cold[1]["network"]["response_body_bytes"], "paired cold transfer bytes differ"
            derivations = {}
            for route in ("eager", "lazy"):
                directory = root / (route + "-derivation")
                current = environment(directory, args, plugins[route])
                physical = directory / "store" / source_path.lstrip("/")
                assert not physical.exists()
                derivation = '''let
  source = builtins.fetchTree (builtins.parseFlakeRef %s);
in (builtins.derivation {
  name = "strata-lazy-input-oracle";
  system = builtins.currentSystem;
  builder = "/bin/sh";
  src = source.outPath;
}).drvPath''' % json.dumps(reference)
                drv_path = run(["nix", "eval", "--impure", "--raw", "--store", store_uri(directory), "--expr", derivation], current, receipts)[0]
                assert physical.is_dir(), "derivation dependency must materialize its input"
                references = run(["nix-store", "--store", store_uri(directory), "--query", "--references", drv_path], current, receipts)[0].splitlines()
                assert references == [source_path]
                physical_drv = directory / "store" / drv_path.lstrip("/")
                derivations[route] = {"path": drv_path, "references": references, "sha256": digest(physical_drv)}
            assert derivations["eager"] == derivations["lazy"], "derivation identities differ"
            report["derivation"] = derivations
            codec_tree = root / "codec-tree"
            codec_tree.mkdir()
            (codec_tree / "message").write_text("STRATA_LAZY_CODEC\n")
            codec_hash = run(["nix", "hash", "path", "--sri", str(codec_tree)], env, receipts)[0]
            report["source_codecs"] = []
            for codec in ("none", "xz"):
                codec_reference = run(["strata", "source", "publish", "--compression", codec, "--to",
                                       f"oci+http://127.0.0.1:{port}/codec:{codec}", str(codec_tree)], env, receipts)[0]
                codec_reference = codec_reference.replace(f"127.0.0.1:{port}", f"127.0.0.1:{proxy_port}", 1)
                directory = root / ("codec-" + codec)
                current = environment(directory, args, plugins["lazy"])
                codec_expression = '''let tree = builtins.fetchTree { type = "oci"; url = %s; narHash = %s; };
in { inherit (tree) narHash; message = builtins.readFile (tree.outPath + "/message"); }''' % (json.dumps(codec_reference), json.dumps(codec_hash))
                value = json.loads(run(["nix", "eval", "--impure", "--json", "--store", store_uri(directory), "--expr", codec_expression], current, receipts)[0])
                assert value == {"narHash": codec_hash, "message": "STRATA_LAZY_CODEC\n"}
                report["source_codecs"].append({"codec": codec, "narHash": codec_hash, "result": "PASS"})
            if args.integrity_probe:
                # Resolve a mutable tag before narHash is known, then reuse
                # the same verified backing through the immutable reference.
                tag_dir = root / "tag-resolution"
                tag_env = environment(tag_dir, args, plugins["lazy"])
                tag_uri = f"oci+http://127.0.0.1:{proxy_port}/source:fixture"
                digest_uri = reference.split("?", 1)[0]

                def read_only_source(uri, offline=False):
                    expr = 'let tree = builtins.fetchTree { type = "oci"; url = ' + json.dumps(uri) + '; }; in { inherit (tree) narHash; message = builtins.readFile (tree.outPath + "/message"); }'
                    return ["nix", "eval", "--impure", "--json", "--store", store_uri(tag_dir),
                            *(["--offline"] if offline else []), "--expr", expr]

                tag_value = json.loads(run(read_only_source(tag_uri), tag_env, receipts)[0])
                assert tag_value == {"narHash": source_hash, "message": "STRATA_LAZY_NAR\n"}
                assert not (tag_dir / "store" / source_path.lstrip("/")).exists()
            registry.terminate()
            registry.wait(timeout=10)
            registry = None
            if args.integrity_probe:
                start = meter.cursor()
                assert json.loads(run(read_only_source(digest_uri, offline=True), tag_env, receipts)[0]) == tag_value
                for case_hack in ("true", "false"):
                    command = read_only_source(digest_uri, offline=True) + ["--option", "use-case-hack", case_hack]
                    assert json.loads(run(command, tag_env, receipts)[0]) == tag_value
                tag_backings = list((tag_dir / "store/nix/store").glob("*-strata-source-nar"))
                assert len(tag_backings) == 1
                backing = tag_backings[0]
                assert backing.is_file() and not backing.is_symlink()
                assert re.fullmatch(r"[0-9abcdfghijklmnpqrsvwxyz]{32}-strata-source-nar", backing.name)
                # Simulate benign storage corruption in this disposable rooted
                # store only. Alter an unread file, retaining the same length.
                raw = backing.read_bytes()
                offset = raw.find(unread_marker)
                assert offset >= 0 and raw.find(unread_marker, offset + 1) == -1
                mode = backing.stat().st_mode & 0o777
                backing.chmod(mode | 0o200)
                try:
                    with backing.open("r+b") as file:
                        file.seek(offset)
                        file.write(b"X")
                    run(read_only_source(digest_uri, offline=True), tag_env, receipts, expect_success=False)
                    assert "do not match their native tree serialization" in receipts[-1]["stderr"]
                finally:
                    with backing.open("r+b") as file:
                        file.seek(offset)
                        file.write(raw[offset:offset + 1])
                    backing.chmod(mode)
                backing.chmod(mode | 0o200)
                try:
                    with backing.open("ab") as file:
                        file.write(b"X")
                    run(read_only_source(digest_uri, offline=True), tag_env, receipts, expect_success=False)
                    assert "trailing bytes after its NAR" in receipts[-1]["stderr"]
                finally:
                    with backing.open("r+b") as file:
                        file.truncate(len(raw))
                    backing.chmod(mode)
                assert json.loads(run(read_only_source(digest_uri, offline=True), tag_env, receipts)[0]) == tag_value
                assert meter.since(start)["requests"] == 0
                report["integrity_probe"] = {"result": "PASS", "tag_resolution": True,
                                             "both_case_hack_modes": True, "trailing_bytes_rejected": True,
                                             "unread_file_corruption_rejected": True,
                                             "offline_reuse_after_restore": True}
            # Every offline operation is a separate Nix process with the backend stopped.
            for trial, route, directory, current, physical in contexts:
                start = meter.cursor()
                output, wall = run(eval_command(directory, reference, offline=True), current, receipts)
                assert json.loads(output) == expected
                counters = meter.since(start)
                assert counters["requests"] == 0
                assert physical.exists() == (route == "eager")
                measurements.append({"trial": trial, "route": route, "phase": "offline",
                                     "wall_seconds": wall, "network": counters,
                                     "root_materialized": physical.exists(), "store": allocation(directory)})
                bad_reference = reference.replace(urllib.parse.quote(source_hash, safe=""),
                                                  urllib.parse.quote("sha256-" + "A" * 43 + "=", safe=""))
                run(eval_command(directory, bad_reference, offline=True), current, receipts, expect_success=False)
                error = receipts[-1]["stderr"].lower()
                assert "nar hash" in error and "mismatch" in error or "nar hash does not match" in error, error
                wrapper = directory / "wrapper"
                wrapper.mkdir()
                (wrapper / "flake.nix").write_text('''{
  inputs.raw = { url = %s; flake = false; };
  outputs = { self, raw }: { value = builtins.readFile (raw.outPath + "/linked"); };
}
''' % json.dumps(reference))
                run(["nix", "flake", "lock", "--offline", "--store", store_uri(directory), str(wrapper)], current, receipts)
                locked = json.loads((wrapper / "flake.lock").read_text())["nodes"]["raw"]
                assert locked["flake"] is False and locked["locked"]["narHash"] == source_hash
                value = run(["nix", "eval", "--offline", "--raw", "--store", store_uri(directory), str(wrapper) + "#value"], current, receipts)[0]
                assert value == "STRATA_LAZY_NAR"
                assert physical.exists() == (route == "eager"), "non-flake evaluation unexpectedly materialized root"
                start = meter.cursor()
                archived, wall = run(["nix", "flake", "archive", "--offline", "--json", "--store", store_uri(directory), reference], current, receipts)
                assert json.loads(archived)["path"] == source_path
                assert physical.is_dir() and (physical / "empty").is_dir()
                assert (physical / "linked").is_symlink() and os.readlink(physical / "linked") == "message"
                assert (physical / "executable").stat().st_mode & 0o111
                info = json.loads(run(["nix", "path-info", "--json", "--json-format", "1", "--store", store_uri(directory), source_path], current, receipts)[0])[source_path]
                for field in ("narHash", "narSize", "references", "ca"):
                    assert info[field] == expected_info[field], field
                actual_hash = run(["nix", "hash", "path", "--sri", str(physical)], current, receipts)[0]
                assert actual_hash == source_hash
                counters = meter.since(start)
                assert counters["requests"] == 0
                measurements.append({"trial": trial, "route": route, "phase": "materialize",
                                     "wall_seconds": wall, "network": counters,
                                     "root_materialized": True, "store": allocation(directory)})
            # Delete only the one discovered experiment object, after timing is complete.
            _, _, directory, current, physical = next(context for context in contexts if context[:2] == (0, "lazy"))
            store_directory = directory / "store/nix/store"
            backing_objects = list(store_directory.glob("*-strata-source-nar"))
            assert len(backing_objects) == 1
            backing = backing_objects[0]
            assert directory.parent == root and backing.parent == store_directory
            assert re.fullmatch(r"[0-9abcdfghijklmnpqrsvwxyz]{32}-strata-source-nar", backing.name)
            assert backing.is_file() and not backing.is_symlink() and physical.is_dir()
            backing_path = "/nix/store/" + backing.name
            backing_info = json.loads(run(["nix", "path-info", "--json", "--json-format", "1", "--store", store_uri(directory), backing_path], current, receipts)[0])[backing_path]
            assert backing_info["ca"] is not None and backing_info["narHash"] != source_hash
            start = meter.cursor()
            run(["nix-store", "--store", store_uri(directory), "--delete", backing_path], current, receipts)
            assert not backing.exists() and physical.is_dir()
            run(["nix-store", "--store", store_uri(directory), "--check-validity", source_path], current, receipts)
            digest_reference = reference.split("?", 1)[0]
            reuse_expression = '''let tree = builtins.fetchTree { type = "oci"; url = %s; };
in { inherit (tree) narHash; message = builtins.readFile (tree.outPath + "/linked"); }''' % json.dumps(digest_reference)
            reused = json.loads(run(["nix", "eval", "--offline", "--impure", "--json", "--store", store_uri(directory), "--expr", reuse_expression], current, receipts)[0])
            assert reused == {"narHash": source_hash, "message": "STRATA_LAZY_NAR\n"}
            counters = meter.since(start)
            assert counters["requests"] == 0 and not backing.exists()
            report["collected_backing_reuse"] = {"result": "PASS", "deleted_path": backing_path,
                                                 "retained_source": source_path, "network": counters}
        summaries = []
        for route in ("eager", "lazy"):
            for phase in ("cold", "warm", "offline", "materialize"):
                rows = [row for row in measurements if row["route"] == route and row["phase"] == phase]
                assert len(rows) == args.trials
                summaries.append({"route": route, "phase": phase, "samples": len(rows),
                                  "median_wall_seconds": statistics.median(row["wall_seconds"] for row in rows),
                                  "median_requests": statistics.median(row["network"]["requests"] for row in rows),
                                  "median_response_body_bytes": statistics.median(row["network"]["response_body_bytes"] for row in rows),
                                  "median_store_allocated_bytes": statistics.median(row["store"]["allocated_bytes"] for row in rows),
                                  "median_store_entries": statistics.median(row["store"]["entries"] for row in rows)})
        report.update({"result": "PASS", "summary": summaries,
                       "limits": "Synthetic 16 MiB loopback rooted-store workload; full NAR download; no WAN, daemon, GC or package-build qualification."})
        print(json.dumps({"result": "PASS", "variant": args.variant, "summary": summaries}), flush=True)
    finally:
        if registry is not None:
            registry.terminate()
            registry.wait(timeout=10)
        (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
