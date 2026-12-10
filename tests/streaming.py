"""Bounded, benign whole-NAR streaming measurements; no throughput claims."""
import hashlib
import json
import random
import subprocess
from pathlib import Path
import urllib.parse
import urllib.request

MEDIA = {
    "none": "application/vnd.nix.nar",
    "zstd": "application/vnd.nix.nar+zstd",
    "xz": "application/vnd.nix.nar+xz",
}


def file_hash(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def artifact(reference, shared, auth, codec):
    """Inspect ordinary Distribution descriptors and the fixture's stored bytes."""
    parsed = urllib.parse.urlsplit(reference)
    repository, identifier = parsed.path.lstrip("/").split("@", 1)
    base = "http://" + parsed.netloc + "/v2/" + repository
    headers = {"Authorization": "Basic " + auth, "Accept": "application/vnd.oci.image.manifest.v1+json"}
    request = urllib.request.Request(base + "/manifests/" + identifier, headers=headers)
    with urllib.request.urlopen(request) as response:
        raw = response.read()
    assert "sha256:" + hashlib.sha256(raw).hexdigest() == identifier
    manifest = json.loads(raw)
    assert len(manifest["layers"]) == 1
    config = manifest["config"]
    config_digest = config["digest"].removeprefix("sha256:")
    config_blob = shared / "registry/docker/registry/v2/blobs/sha256" / config_digest[:2] / config_digest / "data"
    assert config_blob.stat().st_size == config["size"]
    assert file_hash(config_blob) == config_digest
    extra = {"config_media_type": config["mediaType"]}
    if manifest.get("artifactType") == "application/vnd.strata.source.v1":
        assert config["mediaType"] == "application/vnd.strata.source.config.v2+json"
        source_config = json.loads(config_blob.read_bytes())
        assert source_config["version"] == 2
        extra.update({"raw_nar_hash": source_config["narHash"], "raw_nar_bytes": source_config["narSize"]})
    layer = manifest["layers"][0]
    assert layer["mediaType"] == MEDIA[codec]
    digest = layer["digest"].removeprefix("sha256:")
    blob = shared / "registry/docker/registry/v2/blobs/sha256" / digest[:2] / digest / "data"
    assert blob.stat().st_size == layer["size"]
    assert file_hash(blob) == digest
    if manifest.get("artifactType") == "application/vnd.strata.cache.v1":
        assert config["mediaType"] == "application/vnd.strata.narinfo.v1"
        fields = dict(line.split(": ", 1) for line in config_blob.read_text().splitlines() if ": " in line)
        assert fields["Compression"] == codec
        assert int(fields["FileSize"]) == layer["size"]
        extra.update({"raw_nar_bytes": int(fields["NarSize"]), "native_nar_hash": fields["NarHash"], "native_file_hash": fields["FileHash"]})
    return {"mediaType": layer["mediaType"], "encoded_bytes": layer["size"], "digest": layer["digest"], **extra}


def cache_artifact(repository, store_path, shared, auth, codec):
    key = Path(store_path).name.split("-", 1)[0]
    parsed = urllib.parse.urlsplit(repository)
    request = urllib.request.Request("http://" + parsed.netloc + "/v2" + parsed.path + "/manifests/" + key, headers={"Authorization": "Basic " + auth, "Accept": "application/vnd.oci.image.manifest.v1+json"})
    with urllib.request.urlopen(request) as response:
        raw = response.read()
    reference = repository + "@sha256:" + hashlib.sha256(raw).hexdigest()
    return artifact(reference, shared, auth, codec)


def run_streaming(root, shared, source_repo, registry_host, auth, tool_time, run, receipts):
    measurements = []

    def measured(label, arguments, output=None):
        rss = root / (label + ".rss-kib")
        command = [tool_time, "-f", "%M", "-o", str(rss), *arguments]
        if output is None:
            result = subprocess.run(command, capture_output=True)
            stdout = result.stdout.decode()
        else:
            with output.open("wb") as destination:
                result = subprocess.run(command, stdout=destination, stderr=subprocess.PIPE)
            stdout = ""
        if result.returncode:
            raise RuntimeError(label + ": " + result.stderr.decode())
        row = {"operation": label, "command": arguments, "peak_rss_kib": int(rss.read_text()), "rss_scope": "GNU time Linux max RSS including waited children; not concurrent RSS sum"}
        measurements.append(row)
        return stdout.strip(), row

    for mib in (32, 64):
        fixture = root / ("stream-" + str(mib))
        fixture.mkdir()
        part = mib * 1024 * 1024 // 2
        pattern = (b"Strata benign repeated fixture data.\n" * 32768)[:1024 * 1024]
        with (fixture / "compressible.txt").open("wb") as destination:
            remaining = part
            while remaining:
                block = pattern[:min(remaining, len(pattern))]
                destination.write(block)
                remaining -= len(block)
        random_bytes = random.Random(mib)
        with (fixture / "incompressible.bin").open("wb") as destination:
            for _ in range(part // (1024 * 1024)):
                destination.write(random_bytes.randbytes(1024 * 1024))
        raw_nar = root / ("stream-" + str(mib) + ".nar")
        with raw_nar.open("wb") as destination:
            subprocess.run(["nix-store", "--dump", str(fixture)], stdout=destination, check=True)
        raw_size = raw_nar.stat().st_size
        raw_digest = file_hash(raw_nar)
        reference, publish = measured("source-publish-" + str(mib), ["strata", "source", "publish", "--to", source_repo + ":stream-" + str(mib), str(fixture)])
        encoded = artifact(reference, shared, auth, "zstd")
        assert encoded["encoded_bytes"] < raw_size
        assert encoded["raw_nar_bytes"] == raw_size
        assert encoded["raw_nar_hash"] == run("nix", "hash", "path", "--sri", str(fixture))
        publish.update({"fixture_mib": mib, "raw_nar_bytes": raw_size, **encoded})
        fetched = root / ("stream-fetched-" + str(mib) + ".nar")
        _, fetch = measured("source-fetch-" + str(mib), ["strata", "source", "fetch", reference], fetched)
        assert fetched.stat().st_size == raw_size and file_hash(fetched) == raw_digest
        fetch.update({"fixture_mib": mib, "raw_nar_bytes": raw_size, **encoded})
        store_path = run("nix", "store", "add-path", "--name", "strata-stream-" + str(mib), str(fixture))
        run("nix", "store", "sign", "--key-file", str(root / "signing-secret"), store_path)
        repository = registry_host + "/stream-cache-" + str(mib)
        _, copy = measured("native-copy-" + str(mib), ["nix", "copy", "--to", repository, store_path])
        native_encoded = cache_artifact(repository, store_path, shared, auth, "zstd")
        copy.update({"fixture_mib": mib, "raw_nar_bytes": raw_size, **native_encoded})
        file_cache = root / ("stream-file-cache-" + str(mib))
        run("nix", "copy", "--to", "file://" + str(file_cache) + "?compression=xz", store_path)
        key = Path(store_path).name.split("-", 1)[0]
        fields = dict(line.split(": ", 1) for line in (file_cache / (key + ".narinfo")).read_text().splitlines() if ": " in line)
        assert fields["Compression"] == "xz" and int(fields["NarSize"]) == raw_size
        imported_repo = registry_host + "/stream-import-" + str(mib)
        _, imported = measured("cache-import-" + str(mib), ["strata", "cache", "import", "--to", imported_repo, str(file_cache)])
        imported_encoded = cache_artifact(imported_repo, store_path, shared, auth, "xz")
        assert imported_encoded["encoded_bytes"] == int(fields["FileSize"])
        imported.update({"fixture_mib": mib, "raw_nar_bytes": raw_size, **imported_encoded})
        before = json.loads(run("nix", "path-info", "--json", "--json-format", "1", store_path))[store_path]
        after = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--store", imported_repo, store_path))[store_path]
        for field in ("narHash", "narSize", "references", "signatures", "deriver", "ca"):
            assert before[field] == after[field], field
    receipts.append({"streaming_measurements": measurements, "measurement_limits": "One benign two-size run per exact variant; no throughput, aggregate concurrent RSS, daemon RSS, or performance parity claim. Temporary disk contains raw and encoded NAR spools."})
