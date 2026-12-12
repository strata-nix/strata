"""Positive native narinfo-cache reuse, expiry and repository-isolation checks.

Run with a matching Nix/plugin on PATH and NIX_CONFIG, against a disposable
Distribution registry already populated with the signed store path.
"""
import argparse
import json
import os
from pathlib import Path
import tempfile
import urllib.parse

from benchmark import Meter, RegistryReader, run, serve


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--repository", default="cache")
    parser.add_argument("--store-path", required=True)
    parser.add_argument("--receipt", required=True)
    args = parser.parse_args()
    registry = urllib.parse.urlsplit(args.registry)
    assert registry.scheme == "http" and registry.hostname == "127.0.0.1"
    assert registry.port and not registry.path
    meter = Meter()
    rows = []
    with tempfile.TemporaryDirectory(prefix="strata-metadata-cache-") as cache_dir, \
         serve(RegistryReader, meter, upstream_port=registry.port) as port:
        env = dict(os.environ, XDG_CACHE_HOME=cache_dir)
        uri = f"oci+http://127.0.0.1:{port}/{args.repository}"

        def query(label, repository=uri, refresh=False):
            start = meter.cursor()
            options = ["--option", "narinfo-cache-positive-ttl", "0"] if refresh else []
            result = json.loads(run("nix", *options, "path-info", "--json", "--json-format", "1",
                                    "--store", repository, args.store_path, env=env))
            row = {"operation": label, "metadata": result, "network": meter.since(start)}
            rows.append(row)
            return row

        initial = query("initial")
        assert initial["network"]["requests"] > 0, initial
        warm = query("warm")
        assert warm["metadata"] == initial["metadata"]
        assert warm["network"]["requests"] == 0, warm
        refreshed = query("native-positive-ttl-zero", refresh=True)
        assert refreshed["metadata"] == initial["metadata"]
        assert refreshed["network"]["requests"] > 0, refreshed
        other = args.repository + "-isolation"
        run("nix", "copy", "--to", f"oci+http://{registry.netloc}/{other}", args.store_path, env=env)
        isolated = query("other-repository", repository=f"oci+http://127.0.0.1:{port}/{other}")
        assert isolated["metadata"] == initial["metadata"]
        assert any(f"/v2/{other}/manifests/" in event["path"] for event in isolated["network"]["events"])
    Path(args.receipt).write_text(json.dumps({"result": "PASS", "checks": rows}, indent=2) + "\n")
    print(json.dumps({"result": "PASS", "checks": len(rows), "receipt": args.receipt}))


if __name__ == "__main__":
    main()
