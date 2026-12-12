"""Small signed copy test. --plugin runs the real 2.36.0 OCI integration.
Without --plugin, test only the local native consumer using HTTP.
"""
import argparse, base64, hashlib, http.server, json, os, random, sqlite3, struct
import subprocess, tempfile, threading, time
from pathlib import Path

args = argparse.ArgumentParser()
args.add_argument('nix', type=Path)
args.add_argument('--plugin', type=Path)
args = args.parse_args()

def output(*argv, data=None):
    return subprocess.run(argv, check=True, capture_output=True, input=data, timeout=5).stdout

def field(b):
    return struct.pack('<Q', len(b)) + b + b'\x00' * (-len(b) % 8)

def digest(b):
    return 'sha256:' + hashlib.sha256(b).hexdigest()

def native(b):
    v = int.from_bytes(hashlib.sha256(b).digest(), 'little')
    return 'sha256:' + ''.join(('0123456789abcdfghijklmnpqrsvwxyz'[v >> k & 31] for k in range(255, -1, -5)))

def b64(b):
    return base64.b64encode(b).decode()

def compress(b):
    return output('zstd', '-q', '-T1', '-c', data=b)

def descriptor(media, body):
    return {'mediaType': media, 'size': len(body), 'digest': digest(body)}

def signer(base):
    key = base / 'signer'
    output('openssl', 'genpkey', '-algorithm', 'ED25519', '-out', key)
    pub = output('openssl', 'pkey', '-in', key, '-pubout', '-outform', 'DER')[-32:]

    def sign(msg):
        (base / 'to-sign').write_bytes(msg)
        return 'local-test:' + b64(output('openssl', 'pkeyutl', '-sign', '-rawin', '-in', base / 'to-sign', '-inkey', key))
    return ('local-test:' + b64(pub), sign)


content = random.Random(176).randbytes(512 * 1024 + 27)
raw = b''.join(map(field, [b'nix-archive-1', b'(', b'type', b'regular', b'contents', content, b')']))
h = native(raw)[7:39]
path = f'/nix/store/{h}-stage-gate'
manifest_type = 'application/vnd.oci.image.manifest.v1+json'

def test(base, mode, case, pub, sign):
    """Omit the terminal chunk for transfer failure, even though the whole NAR was sent."""
    run_dir = base / (mode + '-' + case)
    run_dir.mkdir()
    dest = run_dir / 'dest'
    final = dest / path.lstrip('/')
    env = dict(HOME=str(run_dir), PATH=os.environ["PATH"], NIX_CONF_DIR=str(run_dir),
               NIX_USER_CONF_FILES="/dev/null", XDG_CACHE_HOME=str(run_dir / "cache"), TMPDIR=str(run_dir),
               NIX_REMOTE="local?root=" + str(dest),
               NIX_CONFIG=f"""experimental-features = nix-command flakes
substituters =
builders =
build-users-group =
flake-registry =
max-jobs = 0
trusted-public-keys = {pub}
require-sigs = true
netrc-file = /dev/null
http-connections = 1
download-attempts = 1
""")
    if mode == 'stage':
        env['STRATA_BENCH_STAGE'] = '1'
    if args.plugin:
        env['NIX_CONFIG'] += 'plugin-files = ' + str(args.plugin) + '\n'
    nrhash = native(b'wrong') if case == 'nar_hash' else native(raw)
    nsize = len(raw) + (case == 'nar_size')
    fp = f'1;{path};{nrhash};{nsize};'.encode()
    sig = sign(fp + (b'wrong' if case == 'signature' else b''))
    decoded = raw
    if case in ('extra', 'extra_bad_digest'):
        decoded += b'x' * (128 * 1024)
    if case == 'no_last_byte':
        decoded = raw[:-1]
    data = compress(decoded)
    layer = descriptor('application/vnd.nix.nar+zstd', data)
    if case in ('descriptor', 'extra_bad_digest'):
        layer['digest'] = digest(b'different')
    if case == 'under':
        layer['size'] += 1
    if case == 'over':
        layer['size'] -= 1
    url = 'nar/' + layer['digest'][7:] + '-' + str(layer['size']) + '.nar'
    info = f"StorePath: {path}\nURL: {url}\nCompression: zstd\nFileSize: {layer['size']}\nNarHash: {nrhash}\nNarSize: {nsize}\nReferences: \nSig: {sig}\n".encode()
    config = descriptor('application/vnd.strata.narinfo.v1', info)
    config['data'] = b64(info)
    manifest = json.dumps({
        'schemaVersion': 2, 'mediaType': manifest_type, 'artifactType': 'application/vnd.strata.cache.v1',
        'config': config, 'layers': [layer],
    }, separators=(',', ':')).encode()
    seen = []
    progress = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *a):
            pass

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            seen.append(self.path)
            payload = False
            if self.path == '/nix-cache-info':
                body = b'StoreDir: /nix/store\nWantMassQuery: 0\nPriority: 40\n'
            elif self.path == '/' + h + '.narinfo':
                body = info
            elif self.path == '/v2/cache/manifests/' + h:
                body = manifest
            elif self.path in ('/' + url, '/v2/cache/blobs/' + layer['digest']):
                body = data
                payload = True
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Connection', 'close')
            if payload:
                self.send_header('Transfer-Encoding', 'chunked')
            else:
                self.send_header('Content-Length', str(len(body)))
            if body is manifest:
                self.send_header('Content-Type', manifest_type)
                self.send_header('Docker-Content-Digest', digest(body))
            if payload and case == 'header':
                self.send_header('Docker-Content-Digest', digest(b'other'))
            self.end_headers()
            if self.command == 'HEAD':
                return
            if payload:
                self.wfile.write(f'{len(body):x}\r\n'.encode() + body + b'\r\n')
                # Sample the private restore while the final HTTP chunk is still withheld.
                time.sleep(0.2)
                staged = False
                for pending in (dest / 'nix/store').glob('*/x'):
                    try:
                        with pending.open('rb') as f:
                            staged |= f.read(64) == content[:64]
                    except FileNotFoundError:
                        pass
                progress.append((staged, final.exists()))
                if case != 'transfer':
                    self.wfile.write(b'0\r\n\r\n')
            else:
                self.wfile.write(body)
    with http.server.HTTPServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=lambda: server.serve_forever(0.02), daemon=True)
        thread.start()
        origin = f'127.0.0.1:{server.server_port}'
        uri = 'http://' + origin if mode == 'http' else 'oci+http://' + origin + '/cache'
        cmd = [args.nix, 'copy', '--from', uri, '--to', env['NIX_REMOTE'], path]
        try:
            result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10)
        finally:
            server.shutdown()
            thread.join()
    db = dest / 'nix/var/nix/db/db.sqlite'
    assert db.is_file(), result.stderr
    with sqlite3.connect(db.as_uri() + '?mode=ro', uri=True) as conn:
        row = conn.execute('select path from ValidPaths where path=?', (path,)).fetchone()
    expected = case == 'success'
    print(mode, case, 'exit', result.returncode, 'final_path_exists', final.exists(),
          'registered', bool(row), 'pre-EOF', progress, 'requests', len(seen),
          result.stderr.strip().splitlines()[-1:], flush=True)
    assert result.returncode == (0 if expected else 1), (result.stderr, seen)
    assert bool(row) == expected, (result.stderr, seen)
    # The HTTP-only diagnostic can run on older Nix without a private restore directory.
    if mode != 'http':
        assert final.exists() == expected, (result.stderr, seen)
        assert not any((published for _, published in progress))
    if case == 'signature':
        assert not progress and 'signature' in result.stderr.lower()
    else:
        assert progress, (result.stderr, seen)
    if expected:
        assert final.read_bytes() == content
        subprocess.run([args.nix, 'store', 'verify', '--sigs-needed', '1', path], env=env, check=True, capture_output=True, timeout=5)
    if mode == 'stage' and case in ('success', 'descriptor', 'header', 'under', 'transfer'):
        assert any((staged for staged, _ in progress)), 'no temporary data before transfer EOF'
    if mode == 'strict':
        assert not any((staged for staged, _ in progress))
    if mode != 'http':
        assert all((x.startswith('/v2/cache/') for x in seen))
        assert not any((dest / 'nix/store').glob('*/x')), 'left a temporary restore behind'
    if case == 'extra':
        assert 'trailing decoded bytes' in result.stderr
    if case == 'extra_bad_digest':
        # The caller can observe either error first, depending on decoder buffering.
        assert 'trailing decoded bytes' in result.stderr or 'Invalid digest' in result.stderr
    if case in ('descriptor', 'header'):
        assert 'Invalid digest' in result.stderr
    if case == 'transfer':
        assert 'body' in result.stderr.lower() or 'eof' in result.stderr.lower()
    if case == 'under':
        assert 'blob identity mismatch' in result.stderr
    if case == 'over':
        assert 'exceeds declared' in result.stderr
    if case == 'nar_hash':
        assert 'hash mismatch' in result.stderr
    if case == 'nar_size':
        assert 'size mismatch' in result.stderr

with tempfile.TemporaryDirectory(prefix='native-stage-') as tmp:
    base = Path(tmp)
    ver = output(args.nix, '--version').decode().strip()
    print(ver, 'plugin', args.plugin, flush=True)
    pub, sign = signer(base)
    if args.plugin:
        assert ver == 'nix (Nix) 2.36.0' and args.plugin.is_file()
        for case in ('success', 'descriptor', 'header', 'transfer'):
            test(base, 'strict', case, pub, sign)
        for case in ('success', 'descriptor', 'header', 'under', 'over', 'transfer', 'extra',
                     'extra_bad_digest', 'signature', 'nar_hash', 'nar_size', 'no_last_byte'):
            test(base, 'stage', case, pub, sign)
    else:
        for case in ('success', 'no_last_byte', 'signature', 'nar_hash', 'nar_size'):
            test(base, 'http', case, pub, sign)
