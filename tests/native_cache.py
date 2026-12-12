"""Exercise both pinned Nix SDKs' native binary-cache side files."""
import hashlib
import json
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
    run("nix", "copy", "--to", cache_uri + options, installable)
    run("nix", "copy", "--to", cache_uri + "?secret-key=" + str(secret), drv)
    run("nix", "store", "copy-log", "--to", cache_uri, drv)
    log = run("nix", "log", "--store", cache_uri, drv)
    assert "STRATA_BUILD_LOG" in log and log == run("nix", "log", drv)

    listing_key = Path(out).name.split("-", 1)[0] + ".ls"
    debug_key = "debuginfo/" + build_id + ".debug"
    trace_key = "build-trace-v2/" + Path(drv).name + "/out.doi"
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
            "build_trace_key": trace_key, "debug_key": debug_key, "archive_sha256": hashlib.sha256(encoded).hexdigest()}
