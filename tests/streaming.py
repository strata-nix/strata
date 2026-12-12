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


def legacy_cache_fixture(repository, directory, auth):
    """Publish previous-format bytes from a tiny native cache for reader coverage."""
    parsed = urllib.parse.urlsplit(repository)
    assert parsed.scheme == "oci+http" and parsed.hostname in ("127.0.0.1", "localhost")
    base = "http://" + parsed.netloc + "/v2" + parsed.path
    headers = {"Authorization": "Basic " + auth}

    def upload(data, media_type):
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        request = urllib.request.Request(base + "/blobs/uploads/", data=b"", headers=headers, method="POST")
        with urllib.request.urlopen(request) as response:
            location = urllib.parse.urljoin(base + "/", response.headers["Location"])
        assert urllib.parse.urlsplit(location).netloc == parsed.netloc
        location += ("&" if "?" in location else "?") + urllib.parse.urlencode({"digest": digest})
        request = urllib.request.Request(location, data=data, headers={**headers, "Content-Type": "application/octet-stream"}, method="PUT")
        with urllib.request.urlopen(request) as response:
            assert response.status == 201
        return {"mediaType": media_type, "digest": digest, "size": len(data)}

    references = []
    for metadata in sorted(Path(directory).glob("*.narinfo")):
        text = metadata.read_text()
        fields = dict(line.split(": ", 1) for line in text.splitlines())
        assert "Sig" in fields, "legacy reader fixture requires native signed metadata"
        payload = (Path(directory) / fields["URL"]).read_bytes()
        layer = upload(payload, MEDIA[fields["Compression"]])
        key = "nar/" + layer["digest"].removeprefix("sha256:") + "-" + str(layer["size"]) + ".nar"
        config = upload("".join("URL: " + key + "\n" if line.startswith("URL: ") else line + "\n"
                                for line in text.splitlines()).encode(), "application/vnd.strata.narinfo.v1")
        manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                               "artifactType": "application/vnd.strata.cache.v1", "config": config,
                               "layers": [layer]}, separators=(",", ":")).encode()
        request = urllib.request.Request(base + "/manifests/" + metadata.stem, data=manifest,
                                         headers={**headers, "Content-Type": "application/vnd.oci.image.manifest.v1+json"}, method="PUT")
        with urllib.request.urlopen(request) as response:
            assert response.status == 201
        references.append(repository + "@sha256:" + hashlib.sha256(manifest).hexdigest())
    assert references
    return references


def run_streaming(root, shared, source_repo, registry_host, auth, tool_time, run, receipts):
    measurements = []

    def measured(label, arguments, output=None):
        rss = root / (label + ".rss-kib")
        command = [tool_time, "-f", "%e %U %S %M", "-o", str(rss), *arguments]
        if output is None:
            result = subprocess.run(command, capture_output=True)
            stdout = result.stdout.decode()
        else:
            with output.open("wb") as destination:
                result = subprocess.run(command, stdout=destination, stderr=subprocess.PIPE)
            stdout = ""
        if result.returncode:
            raise RuntimeError(label + ": " + result.stderr.decode())
        elapsed, user, system, peak = rss.read_text().split()
        row = {"operation": label, "command": arguments, "wall_seconds": float(elapsed),
               "user_cpu_seconds": float(user), "system_cpu_seconds": float(system),
               "peak_rss_kib": int(peak),
               "rss_scope": "GNU time Linux max RSS including waited children; not concurrent RSS sum"}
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
        native_file = root / ("stream-native-file-" + str(mib))
        _, file_copy = measured("native-file-copy-" + str(mib), ["nix", "copy", "--to", "file://" + str(native_file) + "?compression=zstd", store_path])
        file_key = Path(store_path).name.split("-", 1)[0]
        file_info = dict(line.split(": ", 1) for line in (native_file / (file_key + ".narinfo")).read_text().splitlines() if ": " in line)
        assert file_info["Compression"] == "zstd" and int(file_info["NarSize"]) == raw_size
        file_copy.update({"fixture_mib": mib, "raw_nar_bytes": raw_size,
                          "encoded_bytes": int(file_info["FileSize"]), "native_nar_hash": file_info["NarHash"]})
        assert file_info["NarHash"] == native_encoded["native_nar_hash"]
        file_cache = root / ("stream-file-cache-" + str(mib))
        run("nix", "copy", "--to", "file://" + str(file_cache) + "?compression=xz", store_path)
        key = Path(store_path).name.split("-", 1)[0]
        fields = dict(line.split(": ", 1) for line in (file_cache / (key + ".narinfo")).read_text().splitlines() if ": " in line)
        assert fields["Compression"] == "xz" and int(fields["NarSize"]) == raw_size
        imported_repo = registry_host + "/stream-import-" + str(mib)
        _, imported = measured("cache-import-" + str(mib), ["strata", "cache", "import", "--to", imported_repo, str(file_cache)])
        imported_encoded = cache_artifact(imported_repo, store_path, shared, auth, "zstd")
        assert imported_encoded["raw_nar_bytes"] == raw_size
        assert imported_encoded["native_nar_hash"] == fields["NarHash"]
        imported.update({"fixture_mib": mib, "raw_nar_bytes": raw_size, **imported_encoded})
        before = json.loads(run("nix", "path-info", "--json", "--json-format", "1", store_path))[store_path]
        after = json.loads(run("nix", "path-info", "--json", "--json-format", "1", "--store", imported_repo, store_path))[store_path]
        for field in ("narHash", "narSize", "references", "signatures", "deriver", "ca"):
            assert before[field] == after[field], field
    receipts.append({"streaming_measurements": measurements, "measurement_limits": "One observation per size and route; preparation excluded. OCI registry versus file cache includes different destination I/O; import also transcodes xz to zstd. No aggregate or daemon RSS included. Temporary disk contains raw and encoded spools."})
