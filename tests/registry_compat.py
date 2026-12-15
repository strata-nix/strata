"""Positive Basic and Bearer-challenge interoperability against disposable Distribution."""
import argparse
import base64
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request


def stream_identity(source):
    digest = hashlib.sha256()
    size = 0
    for block in iter(lambda: source.read(1024 * 1024), b""):
        digest.update(block)
        size += len(block)
    return size, digest.hexdigest()


def command_identity(arguments):
    # Inherit stderr so diagnostics cannot fill a pipe while stdout is drained.
    with subprocess.Popen(arguments, stdout=subprocess.PIPE) as child:
        identity = stream_identity(child.stdout)
        if child.wait():
            raise subprocess.CalledProcessError(child.returncode, arguments)
    return identity


def digest(path):
    with Path(path).open("rb") as source:
        return stream_identity(source)[1]


def run(*arguments):
    result = subprocess.run(arguments, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(json.dumps({"command": arguments, "stdout": result.stdout, "stderr": result.stderr}))
    return result.stdout.strip()


def encoded(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


class PublicPing(http.server.BaseHTTPRequestHandler):
    """Public discovery in front of the fixture's Basic-auth Distribution."""
    def log_message(self, *_):
        pass

    def forward(self):
        if self.path == "/v2/" and self.command == "GET":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        assert self.path.startswith("/v2/public-ping-")
        length = int(self.headers.get("Content-Length", 0))
        assert 0 <= length <= 1024 * 1024 and not self.headers.get("Transfer-Encoding")
        upstream = http.client.HTTPConnection("127.0.0.1", 15001, timeout=15)
        try:
            upstream.request(self.command, self.path, self.rfile.read(length), dict(self.headers))
            response = upstream.getresponse()
            if self.command == "POST":
                self.server.initiations.append(response.status)
            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() in ("www-authenticate", "location", "docker-content-digest",
                                     "content-type", "content-length", "range"):
                    self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(response.read(1024 * 1024))
        finally:
            upstream.close()

    do_GET = do_HEAD = do_POST = do_PUT = forward


def public_ping_publication(source, path, identity):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), PublicPing) as server:
        server.initiations = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            uri = f"oci+http://127.0.0.1:{server.server_port}/public-ping"
            ref = run("strata", "source", "publish", "--to", uri + "-source:fixture", str(source))
            assert command_identity(["strata", "source", "fetch", ref]) == identity
            assert server.initiations[:2] == [401, 202], server.initiations
            server.initiations.clear()
            run("nix", "copy", "--to", uri + "-cache", path)
            assert server.initiations[:2] == [401, 202], server.initiations
            assert run("nix", "path-info", "--store", uri + "-cache", path) == path
        finally:
            server.shutdown()
            thread.join()


class TokenFixture(http.server.BaseHTTPRequestHandler):
    """Disposable RS256 token issuer for native Distribution token auth."""
    def log_message(self, *_):
        pass

    def do_GET(self):
        fixture = self.server.fixture
        parsed = urllib.parse.urlsplit(self.path)
        assert parsed.path == "/token"
        assert self.headers.get("Authorization") == fixture["basic"]
        query = urllib.parse.parse_qs(parsed.query)
        assert query.get("service") == ["strata-disposable"]
        scopes = query.get("scope", [])
        access = []
        for scope in scopes:
            resource_type, name, actions = scope.split(":", 2)
            assert resource_type == "repository"
            access.append({"type": resource_type, "name": name, "actions": actions.split(",")})
        now = int(time.time())
        header = {"typ": "JWT", "alg": "RS256", "x5c": [fixture["certificate"]]}
        claims = {"iss": "strata-disposable", "sub": "fixture", "aud": "strata-disposable",
                  "exp": now + 300, "nbf": now - 5, "iat": now, "jti": secrets.token_hex(16), "access": access}
        unsigned = encoded(json.dumps(header, separators=(",", ":")).encode()) + "." + encoded(json.dumps(claims, separators=(",", ":")).encode())
        signature = subprocess.run([fixture["openssl"], "dgst", "-sha256", "-sign", fixture["key"]],
                                   input=unsigned.encode(), capture_output=True, check=True).stdout
        token = unsigned + "." + encoded(signature)
        with fixture["lock"]:
            fixture["grants"].append(scopes)
        body = json.dumps({"token": token, "expires_in": 300}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def private_tls(root, openssl):
    """Issue a loopback server certificate under a fixture-only CA."""
    ca, ca_key = root / "tls-ca.pem", root / "tls-ca.key"
    cert, key, request = root / "server.pem", root / "server.key", root / "server.csr"
    extensions = root / "server.ext"
    extensions.write_text("basicConstraints=critical,CA:FALSE\n"
                          "authorityKeyIdentifier=keyid:always\n"
                          "keyUsage=critical,digitalSignature,keyEncipherment\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    def issue(*args):
        subprocess.run([openssl, *args], check=True, capture_output=True)
    issue("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Strata fixture CA",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
          "-keyout", ca_key, "-out", ca)
    issue("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", key, "-out", request)
    issue("x509", "-req", "-in", request, "-CA", ca, "-CAkey", ca_key, "-set_serial", "2",
          "-days", "1", "-extfile", extensions, "-out", cert)
    return ca, cert, key


CONFIG = """experimental-features = nix-command flakes
build-users-group =
substituters =
builders =
flake-registry =
require-sigs = true
max-jobs = 0
"""


def main(args):
    root = Path(args.root)
    root.mkdir(exist_ok=True)
    for name in ("home", "conf", "tmp", "log"):
        (root / name).mkdir(exist_ok=True)
    os.environ["NIX_LOG_DIR"] = str(root / "log")
    os.environ["NIX_CONFIG"] = CONFIG + f"plugin-files = {args.plugin}/lib/strata/libstrata-nix.so\n"
    assert len(Path("/proc/net/route").read_text().splitlines()) == 1
    password = secrets.token_hex(24)
    basic = "Basic " + base64.b64encode(("fixture:" + password).encode()).decode()
    htpasswd = subprocess.run([args.tools + "/bin/htpasswd", "-Bbn", "fixture", password], capture_output=True, check=True).stdout
    (root / "htpasswd").write_bytes(htpasswd)
    (root / "htpasswd").chmod(0o600)
    netrc = root / "registry.netrc"
    netrc.write_text("machine 127.0.0.1 login fixture password " + password + "\n")
    netrc.chmod(0o600)
    os.environ["NIX_CONFIG"] += "netrc-file = " + str(netrc) + "\n"
    assert run("nix", "config", "show", "netrc-file") == str(netrc)
    source = root / "source"
    source.mkdir()
    (source / "message").write_text("Strata ordinary authenticated registry qualification.\n")
    source_size, source_digest = command_identity(["nix-store", "--dump", str(source)])
    expression = ('let tools = builtins.storePath ' + json.dumps(args.tools) + '; in builtins.derivation { '
                  'name = "strata-registry-input-addressed"; system = builtins.currentSystem; '
                  'builder = tools + "/bin/bash"; args = [ "-c" "printf registry-fixture > $out" ]; }')
    path = run("nix", "build", "--impure", "--no-link", "--print-out-paths", "--option", "max-jobs", "1",
               "--option", "sandbox", "false", "--expr", expression)
    run("nix-store", "--generate-binary-cache-key", "strata-registry", str(root / "signing-secret"), str(root / "signing-public"))
    (root / "signing-secret").chmod(0o600)
    run("nix", "store", "sign", "--key-file", str(root / "signing-secret"), path)
    expected = json.loads(run("nix", "path-info", "--json", "--json-format", "1", path))[path]
    assert expected["ca"] is None and expected["signatures"], "cache fixture must require native signature trust"
    config = root / "registry.yml"
    config.write_text(f"version: 0.1\nlog:\n  level: info\nstorage:\n  filesystem:\n    rootdirectory: {root}/registry\nhttp:\n  addr: 127.0.0.1:15001\nauth:\n  htpasswd:\n    realm: Strata disposable\n    path: {root}/htpasswd\n")
    key = root / "token-key.pem"
    certificate = root / "token-cert.pem"
    subprocess.run([args.openssl, "req", "-new", "-newkey", "rsa:2048", "-x509", "-sha256", "-nodes", "-days", "1",
                    "-subj", "/CN=Strata disposable token fixture", "-keyout", str(key), "-out", str(certificate)],
                   capture_output=True, check=True)
    key.chmod(0o600)
    der = subprocess.run([args.openssl, "x509", "-in", str(certificate), "-outform", "DER"], capture_output=True, check=True).stdout
    fixture = {"basic": basic, "grants": [], "lock": threading.Lock(), "key": str(key),
               "certificate": base64.b64encode(der).decode(), "openssl": args.openssl}
    tls_ca, tls_cert, tls_key = private_tls(root, args.openssl)
    os.environ["NIX_CONFIG"] += f"ssl-cert-file = {tls_ca}\nconnect-timeout = 5\nstalled-download-timeout = 15\n"
    assert run("nix", "config", "show", "ssl-cert-file") == str(tls_ca)
    consumer_config = os.environ["NIX_CONFIG"] + "trusted-public-keys = " + (root / "signing-public").read_text().strip() + "\n"
    tls_client = ssl.create_default_context(cafile=str(tls_ca))
    tls_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_server.load_cert_chain(tls_cert, tls_key)
    token_config = root / "token-registry.yml"
    token_config.write_text(f"version: 0.1\nlog:\n  level: info\nstorage:\n  filesystem:\n    rootdirectory: {root}/token-registry\nhttp:\n  addr: 127.0.0.1:15003\n  tls:\n    certificate: {tls_cert}\n    key: {tls_key}\nauth:\n  token:\n    realm: https://127.0.0.1:15002/token\n    service: strata-disposable\n    issuer: strata-disposable\n    rootcertbundle: {certificate}\n    signingalgorithms: [RS256]\n")
    http.server.ThreadingHTTPServer.request_queue_size = 128
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 15002), TokenFixture)
    server.socket = tls_server.wrap_socket(server.socket, server_side=True)
    server.daemon_threads = True
    server.fixture = fixture
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    rows = []
    with (root / "registry.log").open("w") as log:
        registry = subprocess.Popen([args.tools + "/bin/registry", "serve", str(config)], stdout=log, stderr=log)
        token_log = (root / "token-registry.log").open("w")
        token_registry = subprocess.Popen([args.tools + "/bin/registry", "serve", str(token_config)], stdout=token_log, stderr=token_log)
        try:
            for _ in range(100):
                try:
                    request = urllib.request.Request("http://127.0.0.1:15001/v2/", headers={"Authorization": basic})
                    urllib.request.urlopen(request, timeout=1).read()
                    break
                except OSError:
                    time.sleep(.05)
            else:
                raise RuntimeError("Distribution startup failed")
            for _ in range(100):
                try:
                    urllib.request.urlopen("https://127.0.0.1:15003/v2/", timeout=1, context=tls_client)
                except urllib.error.HTTPError as response:
                    assert response.code == 401 and response.headers["WWW-Authenticate"].startswith("Bearer ")
                    break
                except OSError:
                    time.sleep(.05)
            else:
                raise RuntimeError("Token-authenticated Distribution startup failed")
            public_ping_publication(source, path, (source_size, source_digest))
            for mode, scheme, port in (("basic", "oci+http", 15001), ("bearer-native-distribution", "oci", 15003)):
                uri = f"{scheme}://127.0.0.1:{port}/{mode}"
                reference = run("strata", "source", "publish", "--to", uri + "-source:fixture", str(source))
                assert command_identity(["strata", "source", "fetch", reference]) == (source_size, source_digest)
                run("nix", "copy", "--to", uri + "-cache", path)
                remote = json.loads(run("nix", "path-info", "--store", uri + "-cache", "--json", "--json-format", "1", path))[path]
                for field in ("narHash", "narSize", "references", "signatures", "deriver", "ca"):
                    assert remote[field] == expected[field], field
                metadata_cache = None
                if mode == "basic":
                    metadata_receipt = root / "basic-metadata-cache.json"
                    run(sys.executable, str(Path(__file__).with_name("metadata_cache.py")),
                        "--registry", f"http://127.0.0.1:{port}", "--repository", mode + "-cache",
                        "--store-path", path, "--receipt", str(metadata_receipt))
                    metadata_cache = json.loads(metadata_receipt.read_text())
                    assert metadata_cache["result"] == "PASS" and len(metadata_cache["checks"]) == 4
                consumer = root / (mode + "-consumer")
                for name in ("home", "conf", "tmp", "log"):
                    (consumer / name).mkdir(parents=True, exist_ok=True)
                run("nix", "copy", "--no-check-sigs", "--to", "local?root=" + str(consumer / "store"),
                    args.runtime, args.plugin, args.strata, args.tools)
                assert not (consumer / "store" / path.lstrip("/")).exists()
                sandbox = [args.tools + "/bin/bwrap", "--die-with-parent", "--unshare-user", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                           "--bind", str(root), str(root), "--bind", str(consumer / "store/nix/store"), "/nix/store",
                           "--bind", str(consumer / "store/nix/var/nix"), "/nix/var/nix", "--clearenv",
                           "--setenv", "HOME", str(consumer / "home"), "--setenv", "TMPDIR", str(consumer / "tmp"),
                           "--setenv", "NIX_CONF_DIR", str(consumer / "conf"), "--setenv", "NIX_USER_CONF_FILES", "/dev/null",
                           "--setenv", "NIX_REMOTE", "local", "--setenv", "NIX_CONFIG", consumer_config,
                           "--setenv", "PATH", os.environ["PATH"], "--"]
                run(*sandbox, "nix", "copy", "--from", uri + "-cache", path)
                run(*sandbox, "nix", "store", "verify", "--sigs-needed", "1", path)
                rows.append({"mechanism": mode, "source_reference": reference, "source_nar_sha256": source_digest, "source_nar_bytes": source_size,
                             "cache_path": path, "cache_metadata": remote, "input_addressed_signed_fixture": True, "fresh_consumer_absent_initially": True,
                             "native_content_signature_verify": "PASS", "native_metadata_cache": metadata_cache})
        finally:
            registry.terminate()
            registry.wait()
            token_registry.terminate()
            token_registry.wait()
            token_log.close()
            server.shutdown()
            server.server_close()
    assert any("push" in scope for scopes in fixture["grants"] for scope in scopes)
    assert any("pull" in scope for scopes in fixture["grants"] for scope in scopes)
    receipt = {"result": "PASS", "variant": args.variant, "nix_version": run("nix", "--version"),
               "plugin_sha256": digest(args.plugin + "/lib/strata/libstrata-nix.so"), "strata_sha256": digest(args.strata + "/bin/strata"),
               "script_sha256": digest(__file__), "mechanisms": rows, "public_ping_publication": "PASS",
               "metadata_cache_script_sha256": digest(Path(__file__).with_name("metadata_cache.py")),
               "metadata_meter_script_sha256": digest(Path(__file__).with_name("benchmark.py")),
               "distribution_version": run(args.tools + "/bin/registry", "--version"),
               "distribution_sha256": digest(args.tools + "/bin/registry"),
               "openssl_version": run(args.openssl, "version"), "openssl_sha256": digest(args.openssl),
               "private_ca_sha256": digest(tls_ca), "token_realm_scheme": "https",
               "token_signing_algorithm": "RS256", "token_certificate_sha256": digest(certificate),
               "native_netrc_mode": oct(netrc.stat().st_mode & 0o777), "network": "isolated loopback only",
               "token_grants": fixture["grants"], "token_registry_log_sha256": digest(root / "token-registry.log"),
               "token_registry_completed_requests": sum("response completed" in line for line in (root / "token-registry.log").read_text().splitlines()),
               "basic_backend_authenticated_requests": sum("auth.user.name=fixture" in line for line in (root / "registry.log").read_text().splitlines()),
               "limits": ["Native Distribution validates scoped RS256 JWTs using a disposable issuer certificate; this does not qualify a vendor identity provider.",
                          "Loopback HTTP Basic and private-CA HTTPS Bearer only; no external registry publication or host configuration changes."]}
    (root / "receipts.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({"result": "PASS", "variant": args.variant, "mechanisms": len(rows), "token_grants": len(fixture["grants"]),
                      "evidence": str(root / "receipts.json")}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("root", "runtime", "plugin", "strata", "tools", "variant", "openssl"):
        parser.add_argument("--" + argument, required=True)
    main(parser.parse_args())
