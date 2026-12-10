"""Equivalent, local-replay native Nix cache benchmarks; selected runtime owns codecs."""
import argparse
import contextlib
import functools
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import threading
import time
import urllib.parse
import urllib.request

CONFIG = """experimental-features = nix-command flakes
build-users-group =
substituters =
builders =
flake-registry =
require-sigs = true
max-jobs = 0
netrc-file = /dev/null
"""


def run(*arguments, env=None):
    result = subprocess.run(arguments, env=env, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(json.dumps({"command": arguments, "returncode": result.returncode,
                                       "stdout": result.stdout, "stderr": result.stderr}))
    return result.stdout.strip()


def digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


class Meter:
    def __init__(self):
        self.lock = threading.Condition()
        self.events = []
        self.active = 0
        self.next_connection = 0

    def connection(self):
        with self.lock:
            self.next_connection += 1
            return self.next_connection

    def begin(self):
        with self.lock:
            self.active += 1

    def record(self, method, path, status, count, downstream=None, upstream=None, error=None):
        with self.lock:
            self.events.append({"method": method, "path": path, "status": status,
                                "response_body_bytes": count,
                                "downstream_connection": downstream, "upstream_connection": upstream,
                                "proxy_error": error})
            self.active -= 1
            self.lock.notify_all()

    def cursor(self):
        with self.lock:
            self.lock.wait_for(lambda: self.active == 0)
            return len(self.events)

    def since(self, start):
        with self.lock:
            self.lock.wait_for(lambda: self.active == 0)
            events = self.events[start:]
        errors = [row for row in events if row["proxy_error"] is not None]
        if errors:
            raise RuntimeError("benchmark proxy failed: " + json.dumps(errors))
        return {"requests": len(events), "response_body_bytes": sum(row["response_body_bytes"] for row in events),
                "downstream_connections": len({row["downstream_connection"] for row in events
                                               if row["downstream_connection"] is not None}),
                "upstream_connections": len({row["upstream_connection"] for row in events
                                             if row["upstream_connection"] is not None}),
                "events": events}


class CacheHandler(http.server.SimpleHTTPRequestHandler):
    """Count bytes actually written by the ordinary HTTP binary-cache server."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def send_response(self, code, message=None):
        self.status = code
        super().send_response(code, message)

    def copyfile(self, source, output):
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            output.write(chunk)
            self.byte_count += len(chunk)

    def do_GET(self):
        self.server.meter.begin()
        self.byte_count = 0
        try:
            super().do_GET()
        finally:
            self.server.meter.record("GET", self.path, getattr(self, "status", 500), self.byte_count)

    def do_HEAD(self):
        self.server.meter.begin()
        self.byte_count = 0
        try:
            super().do_HEAD()
        finally:
            self.server.meter.record("HEAD", self.path, getattr(self, "status", 500), 0)


def hop_headers(headers):
    names = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
             "te", "trailer", "transfer-encoding", "upgrade"}
    for key, value in headers:
        if key.lower() == "connection":
            names.update(token.strip().lower() for token in value.split(","))
    return names


class RegistryReader(http.server.BaseHTTPRequestHandler):
    """Read-only streaming meter; one upstream connection per downstream connection."""
    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.downstream_id = self.server.meter.connection()
        self.upstream = None
        self.upstream_id = None
        self.connection.settimeout(60)

    def close_upstream(self):
        if self.upstream is not None:
            self.upstream.close()
            self.upstream = None

    def finish(self):
        try:
            super().finish()
        finally:
            self.close_upstream()

    def log_message(self, *_):
        pass

    def forward(self):
        self.server.meter.begin()
        count = 0
        status = 502
        error = None
        response_started = False
        try:
            # Measured routes are bodyless GET/HEAD. Reject bodies instead of
            # leaving unread bytes to corrupt the next persistent request.
            if self.headers.get("Transfer-Encoding") or any(
                    value.strip() != "0" for value in self.headers.get_all("Content-Length", [])):
                raise ValueError("benchmark read request has a body")
            if self.upstream is None:
                self.upstream = http.client.HTTPConnection("127.0.0.1", self.server.upstream_port, timeout=60)
                self.upstream_id = self.server.meter.connection()
            request_headers = list(self.headers.items())
            excluded = hop_headers(request_headers) | {"host"}
            self.upstream.request(self.command, self.path,
                                  headers={key: value for key, value in request_headers if key.lower() not in excluded})
            response = self.upstream.getresponse()
            status = response.status
            headers = response.getheaders()
            excluded = hop_headers(headers) | {"server", "date", "content-length"}
            no_body = self.command == "HEAD" or status < 200 or status in (204, 304)
            length = response.length
            chunked = not no_body and length is None
            self.send_response(status)
            for key, value in headers:
                if key.lower() not in excluded:
                    self.send_header(key, value)
            if not no_body:
                self.send_header("Transfer-Encoding" if chunked else "Content-Length",
                                 "chunked" if chunked else str(length))
            elif self.command == "HEAD" or status == 304:
                # These responses may advertise the representation length.
                value = response.getheader("Content-Length")
                if value is not None and "content-length" not in hop_headers(headers):
                    self.send_header("Content-Length", value)
            if status < 200:
                # An upgrade is outside the read-only replay protocol.
                raise ValueError("unexpected informational response")
            self.end_headers()
            response_started = True
            if not no_body:
                for chunk in iter(lambda: response.read(1024 * 1024), b""):
                    if chunked:
                        self.wfile.write((format(len(chunk), "x") + "\r\n").encode("ascii"))
                    self.wfile.write(chunk)
                    if chunked:
                        self.wfile.write(b"\r\n")
                    count += len(chunk)
                # HTTPResponse.read(size) can return EOF without raising for a
                # truncated Content-Length response; never certify that sample.
                if response.length not in (None, 0):
                    raise http.client.IncompleteRead(b"", response.length)
                if chunked:
                    self.wfile.write(b"0\r\n\r\n")
            else:
                # Finalize HTTPResponse even for zero-body statuses/HEAD so
                # http.client permits the next request on this connection.
                response.read()
            self.wfile.flush()
            if response.will_close:
                self.close_upstream()
        except Exception as exc:
            error = type(exc).__name__ + ": " + str(exc)
            self.close_connection = True
            self.close_upstream()
            if not response_started:
                # Discard any buffered upstream headers before a local error.
                self._headers_buffer = []
                status = 502
                try:
                    self.send_error(status, "benchmark proxy failed")
                except OSError:
                    pass
        finally:
            self.server.meter.record(self.command, self.path, status, count,
                                     self.downstream_id, self.upstream_id, error)

    do_GET = forward
    do_HEAD = forward


class ReplayServer(http.server.ThreadingHTTPServer):
    # Nix can open many parallel metadata connections; avoid a tiny fixture
    # listen backlog becoming an artificial transport bottleneck.
    request_queue_size = 128


@contextlib.contextmanager
def serve(handler, meter, **attributes):
    server = ReplayServer(("127.0.0.1", 0), handler)
    server.meter = meter
    for name, value in attributes.items():
        setattr(server, name, value)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def evaluation(source_expression):
    return ('let source = ' + source_expression + '; pkgs = import source { system = "x86_64-linux"; }; '
            'in { source = toString source; value = pkgs.hello.name; }')


def worker(args):
    """Run the measured operation inside a store and cache unique to one trial."""
    if args.route == "oci-source":
        expression = evaluation('(builtins.fetchTree (builtins.parseFlakeRef ' + json.dumps(args.uri) + ')).outPath')
        result = run("nix", "eval", "--impure", "--json", "--expr", expression)
    else:
        target = args.source if args.workload == "source-eval" else args.output
        run("nix", "copy", "--from", args.uri, target)
        if args.workload == "source-eval":
            result = run("nix", "eval", "--impure", "--json", "--expr", evaluation(json.dumps(args.source)))
        else:
            result = json.dumps({"output": args.output})
    print(result)


def orchestrate(args):
    root = Path(args.root)
    work = root / "work"
    assert len(Path("/proc/net/route").read_text().splitlines()) == 1
    os.environ["NIX_CONFIG"] = CONFIG + "plugin-files = " + args.plugin + "\n"
    if args.source_tree != "-":
        imported = run("nix", "store", "add-path", "--name", "source", args.source_tree)
        assert imported == args.source, "seeded source differs from expected locked store path"
    metadata = {
        "variant": args.variant, "nix_version": run("nix", "--version"),
        "nix_executable": shutil.which("nix"), "plugin_sha256": digest(args.plugin),
        "strata_sha256": digest(Path(args.strata) / "bin/strata"),
        "pin": json.loads((work / "inputs.json").read_text())["pin"],
        "inputs_manifest_sha256": digest(work / "inputs.json"),
        "package_attribute": json.loads((work / "inputs.json").read_text())["package"],
        "base_commit": (work / "base-commit").read_text().strip(),
        "candidate_diff_sha256": digest(work / "candidate.diff"),
        "meter_protocol": "http11-keepalive-v1",
        "benchmark_script_sha256": digest(work / "benchmark.py"),
        "benchmark_launcher_sha256": digest(work / "benchmark.sh"),
        "source": args.source, "package_output": args.output,
        "trials": args.trials, "compression": "zstd", "machine": list(os.uname()),
        "filesystem": run("stat", "-f", "--format=%T", str(root)),
        "filesystem_available_bytes_at_start": shutil.disk_usage(root).free,
        "limits": ["Cold means fresh Nix store/cache with identical runtime seeds; shared runtime dependencies are preseeded. Kernel page caches are not dropped.",
                   "Response body bytes exclude HTTP headers, requests, TCP and TLS overhead.",
                   "GNU time Linux maximum RSS includes waited children, not concurrent process-tree RSS sum.",
                   "Loopback replay excludes WAN latency, TLS, authentication, CDN behavior and remote server costs.",
                   "OCI source artifacts use NAR identity; signed binary caches use native Nix signature admission.",
                   "Warm rows reuse each trial store and native Nix caches; separate CLI processes are timed."],
    }
    assert run("nix", "hash", "path", "--sri", args.source) == metadata["pin"]["narHash"], "source differs from locked NAR identity"
    package_expression = '(builtins.getAttr ' + json.dumps(metadata["package_attribute"]) + ' (import ' + json.dumps(args.source) + ' { system = "x86_64-linux"; })).outPath'
    resolved_output = run("nix", "eval", "--impure", "--raw", "--expr", package_expression)
    assert resolved_output == args.output, "package output differs from locked source evaluation"
    metadata["package_output_verified_from_locked_source"] = True
    key = work / "signing-secret"
    public = work / "signing-public"
    run("nix-store", "--generate-binary-cache-key", "strata-benchmark", str(key), str(public))
    key.chmod(0o600)
    run("nix", "store", "sign", "--recursive", "--key-file", str(key), args.source, args.output)
    expected = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", args.source, args.output))
    metadata["native_paths"] = expected
    metadata["closure_path_count"] = len(json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", args.output)))
    metadata["raw_nar_bytes"] = sum(row["narSize"] for row in expected.values())
    ordinary = root / "http-cache"
    run("nix", "copy", "--to", "file://" + str(ordinary) + "?compression=zstd", args.source, args.output)
    registry_config = work / "registry.yml"
    registry_config.write_text(f"""version: 0.1
log:
  level: error
storage:
  filesystem:
    rootdirectory: {root}/registry
http:
  addr: 127.0.0.1:15001
""")
    rows = []
    baseline_absent = {}
    registry_log = (work / "registry.log").open("w")
    registry = subprocess.Popen([str(Path(args.tools) / "bin/registry"), "serve", str(registry_config)],
                                stdout=registry_log, stderr=registry_log)
    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen("http://127.0.0.1:15001/v2/", timeout=1) as response:
                    response.read()
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("disposable Distribution registry did not start")
        publish_uri = "oci+http://127.0.0.1:15001/cache"
        run("nix", "copy", "--to", publish_uri, args.source, args.output)
        published_source = run("strata", "source", "publish", "--compression", "zstd", "--to",
                               "oci+http://127.0.0.1:15001/source:nixpkgs", args.source).splitlines()[-1]
        metadata["source_artifact"] = published_source
        cache_metadata = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", "--store", publish_uri, args.source, args.output))
        native_fields = ("narHash", "narSize", "references", "signatures", "deriver", "ca")
        for path, info in expected.items():
            assert info["signatures"], path
            for field in native_fields:
                assert cache_metadata[path][field] == info[field], (path, field)
            narinfo = dict(line.split(": ", 1) for line in (ordinary / (Path(path).name.split("-", 1)[0] + ".narinfo")).read_text().splitlines() if ": " in line)
            assert narinfo["Compression"] == "zstd"
            assert int(narinfo["NarSize"]) == info["narSize"]
        metadata["http_cache_encoded_bytes"] = sum(path.stat().st_size for path in (ordinary / "nar").iterdir())
        metadata["oci_cache_layer_bytes"] = 0
        for path in expected:
            tag = Path(path).name.split("-", 1)[0]
            request = urllib.request.Request("http://127.0.0.1:15001/v2/cache/manifests/" + tag,
                                             headers={"Accept": "application/vnd.oci.image.manifest.v1+json"})
            with urllib.request.urlopen(request) as response:
                manifest = json.load(response)
            layer = manifest["layers"][0]
            assert layer["mediaType"] == "application/vnd.nix.nar+zstd"
            metadata["oci_cache_layer_bytes"] += layer["size"]
        meters = {route: Meter() for route in ("http-cache", "oci-cache", "oci-source")}
        with serve(functools.partial(CacheHandler, directory=str(ordinary)), Meter()) as backend_port, \
             serve(RegistryReader, meters["http-cache"], upstream_port=backend_port) as http_port, \
             serve(RegistryReader, meters["oci-cache"], upstream_port=15001) as oci_port, \
             serve(RegistryReader, meters["oci-source"], upstream_port=15001) as source_port:
            uris = {"http-cache": "http://127.0.0.1:" + str(http_port),
                    "oci-cache": "oci+http://127.0.0.1:" + str(oci_port) + "/cache",
                    "oci-source": published_source.replace("127.0.0.1:15001", "127.0.0.1:" + str(source_port), 1)}
            for trial in range(args.trials):
                # Rotate route order to reduce systematic endpoint/order bias.
                routes = ["http-cache", "oci-cache", "oci-source"]
                routes = routes[trial % 3:] + routes[:trial % 3]
                for workload in ("source-eval", "package-closure"):
                    for route in routes:
                        if route == "oci-source" and workload != "source-eval":
                            continue
                        trial_root = root / f"trial-{trial}-{workload}-{route}"
                        trial_work = trial_root / "work"
                        trial_work.mkdir(parents=True)
                        for directory in ("home", "cache", "conf", "tmp"):
                            (trial_work / directory).mkdir()
                        run("nix", "copy", "--no-check-sigs", "--to", "local?root=" + str(trial_root / "store"),
                            args.runtime, args.strata, str(Path(args.plugin).parents[2]), args.tools)
                        targets = [args.source] if workload == "source-eval" else list(json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--recursive", args.output)))
                        target_root = args.source if workload == "source-eval" else args.output
                        assert not (trial_root / "store" / target_root.lstrip("/")).exists(), "fixture root overlaps runtime seed"
                        absent = [path for path in targets if not (trial_root / "store" / path.lstrip("/")).exists()]
                        seeded = sorted(set(targets) - set(absent))
                        baseline_absent.setdefault(workload, sorted(absent))
                        assert sorted(absent) == baseline_absent[workload], "transport trials have different initial stores"
                        trial_config = os.environ["NIX_CONFIG"] + "trusted-public-keys = " + public.read_text().strip() + "\n"
                        sandbox = [str(Path(args.tools) / "bin/bwrap"), "--die-with-parent", "--unshare-user",
                                   "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/run",
                                   "--ro-bind", str(work), str(work),
                                   "--bind", str(trial_root / "store/nix/store"), "/nix/store",
                                   "--bind", str(trial_root / "store/nix/var/nix"), "/nix/var/nix",
                                   "--bind", str(trial_work), str(trial_work), "--tmpfs", "/tmp", "--clearenv",
                                   "--setenv", "HOME", str(trial_work / "home"), "--setenv", "XDG_CACHE_HOME", str(trial_work / "cache"),
                                   "--setenv", "TMPDIR", str(trial_work / "tmp"), "--setenv", "PATH", os.environ["PATH"],
                                   "--setenv", "NIX_REMOTE", "local", "--setenv", "NIX_CONF_DIR", str(trial_work / "conf"),
                                   "--setenv", "NIX_USER_CONF_FILES", "/dev/null", "--setenv", "NIX_CONFIG", trial_config,
                                   "--chdir", str(trial_work), "--"]
                        command = [str(Path(args.tools) / "bin/python3"), str(work / "benchmark.py"), "worker",
                                   "--route", route, "--workload", workload, "--source", args.source,
                                   "--output", args.output, "--uri", uris[route]]
                        for temperature in ("cold", "warm"):
                            measurement = trial_work / (temperature + ".time")
                            cursor = meters[route].cursor()
                            start = time.monotonic()
                            result = run(str(Path(args.tools) / "bin/time"), "-f", "%e %M", "-o", str(measurement), *sandbox, *command)
                            elapsed = time.monotonic() - start
                            process_seconds, rss = measurement.read_text().split()
                            result = json.loads(result)
                            if workload == "source-eval":
                                assert result == json.loads(run("nix", "eval", "--impure", "--json", "--expr", evaluation(json.dumps(args.source))))
                            counters = meters[route].since(cursor)
                            row = {"trial": trial + 1, "workload": workload, "route": route,
                                   "temperature": temperature, "wall_seconds": elapsed,
                                   "initially_absent_paths": absent, "preseeded_dependency_paths": seeded,
                                   "initially_missing_raw_nar_bytes": sum(expected[path]["narSize"] for path in absent),
                                   "process_elapsed_seconds": float(process_seconds), "peak_rss_kib": int(rss),
                                   "result": result, "network": counters}
                            rows.append(row)
                            (work / "measurements.json").write_text(json.dumps(rows, indent=2) + "\n")
                            print(json.dumps({key: value for key, value in row.items() if key not in ("result", "network", "initially_absent_paths", "preseeded_dependency_paths")} | {"requests": counters["requests"], "response_body_bytes": counters["response_body_bytes"]}), flush=True)
                        # Native signature/content verification is outside the measured region.
                        run(*sandbox, "nix", "store", "verify", "--sigs-needed", "1", *targets) if route != "oci-source" else None
                        # Store directories are read-only; make only this disposable
                        # trial tree removable without touching source store files.
                        for directory, _, _ in os.walk(trial_root):
                            Path(directory).chmod(0o700)
                        shutil.rmtree(trial_root)
    finally:
        registry.terminate()
        registry.wait()
        registry_log.close()
        (work / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
        (work / "measurements.json").write_text(json.dumps(rows, indent=2) + "\n")
    summary = []
    for workload, route, temperature in sorted({(row["workload"], row["route"], row["temperature"]) for row in rows}):
        selected = [row for row in rows if (row["workload"], row["route"], row["temperature"]) == (workload, route, temperature)]
        summary.append({"workload": workload, "route": route, "temperature": temperature, "samples": len(selected),
                        "median_wall_seconds": statistics.median(row["wall_seconds"] for row in selected),
                        "median_peak_rss_kib": statistics.median(row["peak_rss_kib"] for row in selected),
                        "median_response_body_bytes": statistics.median(row["network"]["response_body_bytes"] for row in selected),
                        "median_requests": statistics.median(row["network"]["requests"] for row in selected),
                        "initially_missing_raw_nar_bytes": selected[0]["initially_missing_raw_nar_bytes"]})
    (work / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({"result": "PASS", "measurements": len(rows), "evidence": str(work)}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    outer = subparsers.add_parser("orchestrate")
    for name in ("root", "runtime", "plugin", "strata", "tools", "source", "output", "variant"):
        outer.add_argument("--" + name, required=True)
    outer.add_argument("--trials", type=int, default=3)
    outer.add_argument("--source-tree", default="-")
    inner = subparsers.add_parser("worker")
    inner.add_argument("--route", choices=("http-cache", "oci-cache", "oci-source"), required=True)
    inner.add_argument("--workload", choices=("source-eval", "package-closure"), required=True)
    for name in ("source", "output", "uri"):
        inner.add_argument("--" + name, required=True)
    args = parser.parse_args()
    if args.action == "worker":
        worker(args)
    else:
        if args.trials < 1:
            parser.error("--trials must be positive")
        orchestrate(args)


if __name__ == "__main__":
    main()
