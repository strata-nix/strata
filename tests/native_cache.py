"""Exercise both pinned Nix SDKs' native binary-cache side files."""
import hashlib
import json
import os
import shlex
import sqlite3
from pathlib import Path
import subprocess
import urllib.parse


def publish_auxiliary(run, root, cache_uri, secret, tools):
    build_id = "bc" + "1234567890abcdef1234567890abcdef123456"
    member = "lib/debug/.build-id/" + build_id[:2] + "/" + build_id[2:] + ".debug"
    build_script = (
        "echo STRATA_BUILD_LOG; "
        + '"$tool" mkdir -p "$out/lib/debug/.build-id/' + build_id[:2] + '"; '
        + 'echo STRATA_DEBUG_MEMBER > "$out/' + member + '"'
    )
    fixture = root / "auxiliary.nix"
    fixture.write_text(
        "let tools = builtins.storePath " + json.dumps(tools) + "; in builtins.derivation {\n"
        'name = "strata-cache-metadata"; system = builtins.currentSystem;\n'
        '__contentAddressed = true; outputHashAlgo = "sha256"; outputHashMode = "recursive";\n'
        'builder = "${tools}/bin/bash"; tool = "${tools}/bin/busybox";\n'
        'args = [ "-c" ' + json.dumps(build_script) + " ]; }\n"
    )
    drv = run("nix-instantiate", str(fixture))
    installable = drv + "^out"
    out = run("nix", "build", "--no-link", "--print-out-paths", "--secret-key-files", str(secret), installable)
    assert Path(out, member).read_text() == "STRATA_DEBUG_MEMBER\n"
    options = "?" + urllib.parse.urlencode({"secret-key": str(secret), "write-nar-listing": "true",
                                            "index-debug-info": "true", "compression": "zstd"})
    # Generate native reference objects independently, using the same SDK and options.
    reference = root / "auxiliary-cache"
    run("nix", "copy", "--to", reference.as_uri() + options, installable)
    listing_key = Path(out).name.split("-", 1)[0] + ".ls"
    debug_key = "debuginfo/" + build_id + ".debug"
    codec_receipts = []
    for codec in ("none", "xz"):
        destination = cache_uri + "-debug-" + codec
        requested = options.replace("compression=zstd", "compression=" + codec)
        start = (root / "registry.log").stat().st_size
        rejected = subprocess.run(["nix", "copy", "--to", destination + requested, out],
                                  text=True, capture_output=True)
        assert rejected.returncode and "requires compression=zstd" in rejected.stderr, rejected.stderr
        log = (root / "registry.log").read_bytes()
        events = [dict(token.split("=", 1) for token in shlex.split(line) if "=" in token)
                  for line in log[start:].decode().splitlines()]
        requests = [{"method": event["http.request.method"], "uri": event["http.request.uri"]}
                    for event in events if "http.request.method" in event and "http.request.uri" in event]
        assert not any("/blobs/" in request["uri"] or request["method"] in ("POST", "PUT", "PATCH")
                       for request in requests), requests
        codec_receipts.append({"codec": codec, "log_start_byte": start, "log_end_byte": len(log),
                               "rejected_requests": requests})
        for key in (listing_key, debug_key):
            absent = subprocess.run(["strata", "cache", "get", destination, key], capture_output=True)
            assert absent.returncode and not absent.stdout, key
        run("nix", "copy", "--to", destination + options, out)
        for key in (listing_key, debug_key):
            assert run("strata", "cache", "get", destination, key) == (reference / key).read_text().strip(), key
        archive = json.loads((reference / debug_key).read_text())["archive"].removeprefix("../")
        assert subprocess.check_output(["strata", "cache", "get", destination, archive]) == (reference / archive).read_bytes()
        # A complete destination still admits the SDK's ordinary valid-path skip.
        run("nix", "copy", "--to", destination + requested, out)
    # Seed only the opaque output, including its native disk-cache entry.
    # Make credential resolution fail during the subsequent mapping upload.
    trace_repo = cache_uri + "-trace-order"
    trace_home = root / "trace-cache"
    trace_home.mkdir()
    env = os.environ | {"NIX_CACHE_HOME": str(trace_home)}
    run("nix", "copy", "--to", trace_repo, out, env=env)
    failed = subprocess.run(["nix", "--option", "netrc-file", str(trace_home),
                             "copy", "--to", trace_repo + "?compression=xz", installable],
                            env=env, text=True, capture_output=True)
    assert failed.returncode > 0 and "Strata OCI upload failed" in failed.stderr, failed.stderr
    assert "unable to read configured Nix netrc file" in failed.stderr, failed.stderr
    database, = trace_home.glob("binary-cache-*.sqlite")
    def trace_rows():
        with sqlite3.connect(database.as_uri() + "?mode=ro", uri=True) as db:
            return db.execute("select outputPath from BuildTrace where drvPath=? and outputName='out' "
                              "and outputPath is not null", (Path(drv).name,)).fetchall()
    assert not trace_rows()
    trace_key = "build-trace-v2/" + Path(drv).name + "/out.doi"
    cold = subprocess.run(["strata", "cache", "get", trace_repo, trace_key], capture_output=True)
    assert cold.returncode > 0 and not cold.stdout
    run("nix", "copy", "--to", trace_repo + "?compression=xz&secret-key=" + str(secret), installable, env=env)
    assert trace_rows() == [(Path(out).name,)]
    assert json.loads(run("strata", "cache", "get", trace_repo, trace_key))["outPath"] == Path(out).name
    run("nix", "copy", "--to", cache_uri + options, installable)
    run("nix", "copy", "--to", cache_uri + "?secret-key=" + str(secret), drv)
    run("nix", "store", "copy-log", "--to", cache_uri, drv)
    log = run("nix", "log", "--store", cache_uri, drv)
    assert "STRATA_BUILD_LOG" in log and log == run("nix", "log", drv)

    for key in (listing_key, debug_key, trace_key):
        actual = run("strata", "cache", "get", cache_uri, key)
        assert actual == (reference / key).read_text().strip(), key
    listing = json.loads((reference / listing_key).read_text())["root"]
    for component in member.split("/"):
        listing = listing["entries"][component]
    assert listing["type"] == "regular" and listing["size"] == Path(out, member).stat().st_size
    trace = json.loads((reference / trace_key).read_text())
    assert trace["outPath"] == Path(out).name and trace["signatures"]
    debug = json.loads((reference / debug_key).read_text())
    assert debug["member"] == member and debug["archive"].startswith("../nar/")
    archive = debug["archive"].removeprefix("../")
    encoded = subprocess.check_output(["strata", "cache", "get", cache_uri, archive])
    assert encoded == (reference / archive).read_bytes()
    assert run("nix", "store", "cat", "--store", cache_uri, out + "/" + member) == "STRATA_DEBUG_MEMBER"
    return {"drv": drv, "output": out, "member": member, "listing_key": listing_key,
            "build_trace_key": trace_key, "debug_key": debug_key, "archive_sha256": hashlib.sha256(encoded).hexdigest(),
            "package_codec_rejection": codec_receipts}
