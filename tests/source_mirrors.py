"""Small native OCI source-mirror checks in fresh rooted stores and caches."""

import argparse
import base64
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import threading
import urllib.parse

from registry_compat import private_tls


CONFIG = """experimental-features = nix-command flakes
build-users-group =
substituters =
extra-substituters =
builders =
flake-registry =
require-sigs = true
max-jobs = 0
connect-timeout = 2
download-attempts = 1
"""


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def artifact(nar):
    nar_hash = "sha256-" + base64.b64encode(hashlib.sha256(nar).digest()).decode()
    config = json.dumps({"version": 2, "narHash": nar_hash, "narSize": len(nar)}).encode()

    def descriptor(data, media):
        return {"mediaType": media, "digest": sha256(data), "size": len(data)}

    manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                           "artifactType": "application/vnd.strata.source.v1",
                           "config": descriptor(config, "application/vnd.strata.source.config.v2+json"),
                           "layers": [descriptor(nar, "application/vnd.nix.nar")]}, separators=(",", ":")).encode()
    return {"manifest": manifest, "digest": sha256(manifest), "narHash": nar_hash,
            "blobs": {sha256(config): config, sha256(nar): nar}, "layer": sha256(nar)}


class Registry(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        fixture = self.server.fixture
        authorization = self.headers.get("Authorization")
        fixture["events"].append({"endpoint": fixture["name"], "path": self.path,
                                  "authenticated": authorization == fixture["authorization"]})
        if authorization != fixture["authorization"]:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Strata mirror fixture"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        path = urllib.parse.urlsplit(self.path).path
        payload = None
        media = "application/octet-stream"
        if path == "/v2/":
            payload = b"{}"
        elif path.startswith("/v2/"):
            for operation in ("manifests", "blobs"):
                separator = "/" + operation + "/"
                if separator not in path:
                    continue
                repository, identifier = path[4:].rsplit(separator, 1)
                mode = fixture["repositories"].get(repository)
                source = fixture["artifact"]
                if isinstance(mode, tuple):
                    mode, source = mode
                if mode is None:
                    break
                if operation == "manifests" and identifier in (source["digest"], "latest"):
                    payload = source["manifest"]
                    media = "application/vnd.oci.image.manifest.v1+json"
                    if mode == "bad-manifest":
                        payload += b" "
                elif operation == "blobs":
                    payload = source["blobs"].get(identifier)
                    if mode == "bad-layer" and identifier == source["layer"]:
                        payload = b"X" + payload[1:]
                break
        if payload is None:
            self.send_response(404)
            payload = b"missing fixture artifact"
        else:
            self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
        self.end_headers()
        self.wfile.write(payload)


@contextlib.contextmanager
def serve(name, hostname, source, repositories, events, context):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry)
    server.daemon_threads = True
    credentials = name + ":fixture-" + name
    server.fixture = {"name": name, "artifact": source, "repositories": repositories,
                      "events": events, "authorization": "Basic " + base64.b64encode(credentials.encode()).decode()}
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield hostname + ":" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "runtime", "plugin", "openssl"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    root = Path(args.root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        parser.error("--root must be an empty disposable directory")
    plugin = Path(args.plugin)
    if plugin.is_dir():
        plugin = plugin / "lib/strata/libstrata-nix.so"
    runtime = Path(args.runtime) / "bin"
    commands, events, checks = [], [], []
    report = {"result": "FAIL", "commands": commands, "network": events, "checks": checks,
              "plugin": str(plugin), "plugin_sha256": hashlib.sha256(plugin.read_bytes()).hexdigest(),
              "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}

    def fresh(name, mirrors=None, tls=True):
        directory = root / name
        for child in ("home", "cache", "conf", "tmp"):
            (directory / child).mkdir(parents=True)
        env = {key: value for key, value in os.environ.items() if not key.startswith("NIX_")}
        env.update({"HOME": str(directory / "home"), "XDG_CACHE_HOME": str(directory / "cache"),
                    "TMPDIR": str(directory / "tmp"), "NIX_CONF_DIR": str(directory / "conf"),
                    "NIX_USER_CONF_FILES": "/dev/null", "NIX_REMOTE": "local?root=" + str(directory / "store")})
        configuration = CONFIG + f"plugin-files = {plugin}\nnetrc-file = {netrc}\n"
        if tls:
            configuration += f"ssl-cert-file = {ca}\n"
        if mirrors is not None:
            configuration += "strata-source-mirrors = " + json.dumps(mirrors, separators=(",", ":")) + "\n"
        (directory / "conf" / "nix.conf").write_text(configuration)
        return env

    def run(env, *arguments, success=True):
        result = subprocess.run([str(runtime / "nix"), *arguments], env=env, capture_output=True, text=True, timeout=60)
        commands.append({"command": [str(runtime / "nix"), *arguments], "store": env["NIX_REMOTE"],
                         "returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr})
        assert (result.returncode == 0) == success, commands[-1]
        return result.stdout.strip()

    def repositories_since(start):
        selected = []
        for event in events[start:]:
            if "/manifests/" in event["path"]:
                repository = event["path"].split("/manifests/", 1)[0].removeprefix("/v2/")
                if not selected or selected[-1] != repository:
                    selected.append(repository)
        return selected

    try:
        ca, certificate, key = private_tls(root, args.openssl)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        netrc = root / "registry.netrc"
        netrc.write_text("machine localhost login origin password fixture-origin\n"
                         "machine 127.0.0.1 login mirror password fixture-mirror\n")
        netrc.chmod(0o600)
        tree = root / "tree"
        tree.mkdir()
        (tree / "flake.nix").write_text('{ outputs = { self }: { value = "MIRRORED_SOURCE"; }; }\n')
        (tree / "value.nix").write_text('"MIRRORED_SOURCE"\n')
        (tree / "unique").write_bytes(os.urandom(16))
        nar = subprocess.run([str(runtime / "nix-store"), "--dump", str(tree)], capture_output=True, check=True).stdout
        source = artifact(nar)
        raw_tree = root / "raw-tree"
        raw_tree.mkdir()
        (raw_tree / "value.nix").write_text('"RAW_SOURCE"\n')
        (raw_tree / "unique").write_bytes(os.urandom(16))
        raw_nar = subprocess.run([str(runtime / "nix-store"), "--dump", str(raw_tree)],
                                 capture_output=True, check=True).stdout
        raw_source = artifact(raw_nar)
        report["runtime"] = run(fresh("version"), "--version")
        origin_repos = {"acme/source": "valid", "acme-other/source": "valid", "acme/raw": ("valid", raw_source)}
        mirror_repos = {"copy/source": "valid", "copy/raw": ("valid", raw_source), "broad/acme/source": "valid",
                        "second/source": "valid", "bad-manifest/source": "bad-manifest",
                        "bad-layer/source": "bad-layer"}
        with serve("origin", "localhost", source, origin_repos, events, context) as origin, \
             serve("mirror", "127.0.0.1", source, mirror_repos, events, context) as mirror:
            reference = "oci://" + origin + "/acme/source@" + source["digest"]
            raw_reference = "oci://" + origin + "/acme/raw@" + raw_source["digest"]
            mapping = {origin: [mirror + "/broad"], origin + "/acme": [mirror + "/copy"]}
            configured = run(fresh("setting", mapping), "config", "show", "strata-source-mirrors")
            assert json.loads(configured) == mapping
            checks.append("native plugin setting loaded")
            start = len(events)
            direct = json.loads(run(fresh("direct"), "flake", "metadata", "--json", reference))
            assert repositories_since(start) == ["acme/source"]
            start = len(events)
            mirrored = json.loads(run(fresh("mirrored", mapping), "flake", "metadata", "--json", reference))
            assert mirrored["locked"] == direct["locked"] and mirrored["url"] == direct["url"]
            assert mirrored["locked"]["narHash"] == source["narHash"]
            assert repositories_since(start) == ["copy/source"]
            checks.append("longest prefix, suffix/digest and native lock identity")
            start = len(events)
            assert run(fresh("root-eval", mapping), "eval", "--raw", reference + "#value") == "MIRRORED_SOURCE"
            assert repositories_since(start) == ["copy/source"]
            checks.append("root flake evaluation through mirror")
            for name, targets, expected in (
                ("declared-order", ["missing", "copy", "second"], ["missing/source", "copy/source"]),
                ("origin-fallback", ["missing", "also-missing"], ["missing/source", "also-missing/source", "acme/source"]),
                ("bad-manifest", ["bad-manifest", "copy"], ["bad-manifest/source", "copy/source"]),
                ("bad-layer", ["bad-layer", "copy"], ["bad-layer/source", "copy/source"]),
            ):
                current = fresh(name, {origin + "/acme": [mirror + "/" + target for target in targets]})
                start = len(events)
                assert run(current, "eval", "--raw", reference + "#value") == "MIRRORED_SOURCE"
                assert repositories_since(start) == expected, (name, repositories_since(start))
                checks.append(name)
            boundary = reference.replace("/acme/source@", "/acme-other/source@")
            start = len(events)
            run(fresh("segment-boundary", {origin + "/acme": [mirror + "/copy"]}),
                "flake", "metadata", "--json", boundary)
            assert repositories_since(start) == ["acme-other/source"]
            checks.append("path-segment boundary")
            start = len(events)
            run(fresh("host-prefix", {origin: [mirror + "/broad"]}),
                "flake", "metadata", "--json", reference)
            assert repositories_since(start) == ["broad/acme/source"]
            checks.append("registry-only prefix preserves complete repository path")
            start = len(events)
            run(fresh("empty-mirror-list", {origin: [mirror + "/broad"], origin + "/acme": []}),
                "flake", "metadata", "--json", reference)
            assert repositories_since(start) == ["acme/source"]
            checks.append("longest empty mirror list uses origin")
            current = fresh("mixed-lock", mapping)
            mixed = root / "mixed"
            mixed.mkdir()
            (mixed / "flake.nix").write_text('''{
  inputs.source.url = %s;
  inputs.raw = { url = %s; flake = false; };
  outputs = { self, source, raw }: { value = source.value + ":" + import (raw + "/value.nix"); };
}
''' % (json.dumps(reference), json.dumps(raw_reference)))
            mixed_ref = "path:" + str(mixed)
            run(current, "flake", "lock", mixed_ref)
            lock = (mixed / "flake.lock").read_bytes()
            locked = json.loads(lock)
            for name, expected_source in (("source", source), ("raw", raw_source)):
                node = locked["nodes"][name]["locked"]
                assert node["type"] == "oci" and node["narHash"] == expected_source["narHash"]
                assert node["url"].startswith("oci://" + origin + "/acme/")
                assert expected_source["digest"] in node["url"]
            start = len(events)
            assert run(fresh("mixed-replay", mapping), "eval", "--raw", "--no-update-lock-file", mixed_ref + "#value") == "MIRRORED_SOURCE:RAW_SOURCE"
            assert (mixed / "flake.lock").read_bytes() == lock
            assert set(repositories_since(start)) == {"copy/source", "copy/raw"}
            checks.append("flake input and flake=false fresh replay with byte-stable lock")
            start = len(events)
            run(fresh("tag", mapping), "flake", "metadata", "--json", "oci://" + origin + "/acme/source:latest")
            assert repositories_since(start) == ["acme/source"]
            checks.append("tag resolves through origin")
            start = len(events)
            run(fresh("tag-and-digest", mapping), "flake", "metadata", "--json",
                reference.replace("source@", "source:latest@"))
            assert repositories_since(start) == ["acme/source"]
            checks.append("tag selector with a digest uses origin")
            with serve("origin", "localhost", source, origin_repos, events, None) as plain_origin:
                start = len(events)
                run(fresh("plaintext", {plain_origin + "/acme": [mirror + "/copy"]}),
                    "flake", "metadata", "--json", "oci+http://" + plain_origin + "/acme/source@" + source["digest"])
                assert repositories_since(start) == ["acme/source"]
                checks.append("explicit plaintext source uses its original endpoint")
            start = len(events)
            run(fresh("binary-cache", mapping), "path-info", "--store", "oci://" + origin + "/acme/cache",
                "/nix/store/" + "0" * 32 + "-missing", success=False)
            assert repositories_since(start) == ["acme/cache"]
            checks.append("native binary-cache lookup uses its original endpoint")
            origin_repos["acme/source"] = "bad-layer"
            start = len(events)
            run(fresh("all-corrupt", {origin + "/acme": [mirror + "/bad-manifest", mirror + "/bad-layer"]}),
                "eval", "--raw", reference + "#value", success=False)
            assert repositories_since(start) == ["bad-manifest/source", "bad-layer/source", "acme/source"]
            checks.append("all corrupt content rejected")
            origin_repos["acme/source"] = "valid"
            wrong_hash = "sha256-" + base64.b64encode(bytes(32)).decode()
            run(fresh("wrong-narHash", mapping), "flake", "metadata", "--json",
                reference + "?" + urllib.parse.urlencode({"narHash": wrong_hash}), success=False)
            assert "narHash" in commands[-1]["stderr"]
            checks.append("caller narHash mismatch rejected")
            start = len(events)
            run(fresh("tls-rejected", mapping, tls=False), "flake", "metadata", "--json", reference, success=False)
            assert len(events) == start
            checks.append("untrusted TLS rejected")
            authenticated = [event for event in events if event["authenticated"] and "/manifests/" in event["path"]]
            assert {event["endpoint"] for event in authenticated} == {"mirror", "origin"}
            checks.append("host-scoped netrc credentials on both TLS endpoints")
        report["result"] = "PASS"
        print(json.dumps({"result": "PASS", "checks": len(checks), "receipt": str(root / "result.json")}))
    finally:
        (root / "result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
