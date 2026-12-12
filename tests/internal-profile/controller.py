#!/usr/bin/env python3
"""Run the signed combined-prototype internal timing benchmark on its hosted runner."""
import argparse
from contextlib import chdir
from hashlib import file_digest, sha256
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PRODUCT = '6a4fea37ef2a2e02c9fc4056a3b0d4aab16a2ef5'
PRODUCT_TREE = 'bc54e3998abc7b7692018f67a93adc7624e8a436'
ARCHIVE = 'aad20daf70b3b1415464b3203adfe13e24af959d'
ARCHIVED_FILES = {
    'benchmark.py': '41034bc9edcebe27065ad0d94290db57e35f55d75f435af96f4fc53d15d64920',
    'benchmark.sh': 'd29341367263a67e1e510b7d277b7797773355dffd0bc8f9da78915e3af4df52',
    'hosted_benchmark.py': '4c29eb141909f01a16c51a14765598b0a65ba834da7c36c0f5200e95a844fcc8',
    'staged_native.py': 'acd36720d487928365958ff0de32a5d9d5e85ba5aca3e6797af41b927d73cd9c',
}
PLUGIN_HASH = '7d6ab62fd3da8d7bd4089d3b212a323fb6a0660325ead1df01d5f798efa0e1f9'
CLI_HASH = 'cc754f58ca2fadb69dc56c71faffa80d53dffb91894c9ca1da5fc9be363d47d3'
GIB = 1024 ** 3


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args])


def digest(path):
    with path.open('rb') as stream:
        return file_digest(stream, 'sha256').hexdigest()


def read_json(path):
    return json.loads(path.read_text())


def write_json(path, data):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(data, indent=2) + '\n')
    temporary.replace(path)


def prepare(repo, destination):
    require(git(repo, 'rev-parse', PRODUCT + '^{tree}').decode().strip() == PRODUCT_TREE,
            'product tree mismatch')
    destination.mkdir(mode=0o700)
    harness = destination / 'harness'
    harness.mkdir()
    for name, expected in ARCHIVED_FILES.items():
        data = git(repo, 'show', f'{ARCHIVE}:tests/{name}')
        require(sha256(data).hexdigest() == expected, f'archived {name} hash mismatch')
        (harness / name).write_bytes(data)
    subprocess.run(['git', 'apply', '-p2', str(HERE / 'meter.patch')], cwd=harness, check=True)
    traced = destination / 'traced-source'
    traced.mkdir()
    tar_path = destination / 'product.tar'
    git(repo, 'archive', '--format=tar', '-o', str(tar_path), PRODUCT)
    subprocess.run(['tar', '-xf', str(tar_path), '-C', str(traced)], check=True)
    tar_path.unlink()
    subprocess.run(['git', 'apply', str(HERE / 'strata-markers.patch')], cwd=traced, check=True)
    for file in ('flake.nix', 'flake.lock', 'Cargo.toml', 'Cargo.lock', 'nix/plugin.nix', 'nix/transport.nix'):
        require((traced / file).read_bytes() == git(repo, 'show', f'{PRODUCT}:{file}'), f'changed product {file}')
    return harness, traced


def load_hosted_helpers(harness):
    spec = importlib.util.spec_from_file_location('archived_hosted_benchmark', harness / 'hosted_benchmark.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def plugin_file(arm):
    return Path(arm['plugin']) / 'lib/strata/libstrata-nix.so'


def nix_file(arm):
    return Path(arm['runtime']) / 'bin/nix'


def check_inputs(manifests, workload, helpers, status):
    exact = read_json(manifests / 'exact.json')
    modes = read_json(manifests / 'modes.json')
    stores = read_json(manifests / 'nix-store.json')
    require({key: exact[key] for key in ('runtime', 'plugin', 'strata')} == modes['exact'], 'exact manifest mismatch')
    for key in ('pin', 'runtime', 'source', 'output', 'tools'):
        require(exact[key] == workload[key], f'historical {key} mismatch')
    require(digest(plugin_file(exact)) == PLUGIN_HASH, 'wrong exact plugin')
    require(digest(Path(exact['strata']) / 'bin/strata') == CLI_HASH, 'wrong exact publication CLI')
    require(modes['probe']['strata'] == exact['strata'], 'probe publication CLI changed')
    require(modes['probe']['runtime'] != exact['runtime'] and modes['probe']['plugin'] != exact['plugin'],
            'probe did not change runtime and plugin')
    for name, arm in modes.items():
        linked = set(helpers.read_command('nix-store', '--query', '--requisites', arm['runtime']).splitlines())
        other = 'probe' if name == 'exact' else 'exact'
        require(stores[name] in linked and stores[other] not in linked, f'{name}: wrong libnixstore closure')
        require(helpers.read_command(str(nix_file(arm)), '--version') == 'nix (Nix) 2.36.0', f'{name}: unexpected Nix version')
        status.setdefault('binaries', {})[name] = dict(arm, plugin_sha256=digest(plugin_file(arm)),
                                                     launcher_sha256=digest(nix_file(arm)),
                                                     store_sha256=digest(Path(stores[name]) / 'lib/libnixstore.so.2.36.0'))
    status['store_components'] = stores
    return exact, modes


def check_capacity(scratch, exact, probe, helpers, status):
    paths = set(exact[key] for key in ('runtime', 'plugin', 'strata', 'tools', 'source', 'output'))
    paths.update(probe[key] for key in ('runtime', 'plugin'))
    closure = set(helpers.read_command('nix-store', '--query', '--requisites', *sorted(paths)).splitlines())
    allocated = inodes = 0
    for entry in map(Path, closure):
        allocated += entry.lstat().st_blocks * 512
        inodes += 1
        if entry.is_symlink() or not entry.is_dir():
            continue
        for directory, dirs, files in os.walk(entry, followlinks=False):
            for name in dirs + files:
                allocated += (Path(directory) / name).lstat().st_blocks * 512
                inodes += 1
    required_disk = max(6 * GIB, 3 * allocated + 2 * GIB)
    required_inodes = max(200000, 3 * inodes + 50000)
    status['measurement_capacity'] = {'seed_allocated_bytes': allocated, 'seed_inodes': inodes,
                                      'required_disk_bytes': required_disk, 'required_inodes': required_inodes}
    helpers.gate(scratch, disk=required_disk, inodes=required_inodes)


def collect(phase, destination):
    runs = list(phase.glob('upstream.*'))
    if len(runs) != 1:
        return
    for name in ('inputs.json', 'profile-inputs.json', 'metadata.json', 'measurements.json', 'summary.json'):
        source = runs[0] / 'work' / name
        if source.is_file():
            require(source.stat().st_size <= 16 * 1024 ** 2, f'receipt too large: {name}')
            shutil.copyfile(source, destination / name)


def remove_phase(path):
    # Nix makes directories of the disposable store read-only.
    for directory, _, _ in os.walk(path, followlinks=False):
        Path(directory).chmod(0o700)
    shutil.rmtree(path)


def run_hosted(repo, trials, results):
    from analyze import verify, verify_conditions

    require(os.environ.get('GITHUB_ACTIONS') == 'true' and platform.machine() == 'x86_64' and
            sys.platform == 'linux', 'requires an owner-dispatched x86_64 GitHub Actions runner')
    require(not git(repo, 'status', '--porcelain'), 'controller checkout must be clean')
    runner_temp = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    require(str(runner_temp) not in ('/tmp', '/dev/shm'), 'use dedicated runner scratch')
    results.mkdir(mode=0o700)
    owned = Path(tempfile.mkdtemp(prefix='strata-internal-profile-', dir=runner_temp))
    status = dict(status='incomplete', product=PRODUCT, archived_controller=ARCHIVE,
                  controller=git(repo, 'rev-parse', 'HEAD').decode().strip(), trials_per_delay=trials,
                  patches={name: digest(HERE / name) for name in ('meter.patch', 'nix-markers.patch', 'strata-markers.patch')})
    product = owned / 'exact-product'

    def deadline(_signum, _frame):
        raise TimeoutError('profile exceeded its 105-minute controller deadline')

    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(105 * 60)
    try:
        harness, traced = prepare(repo, owned / 'inputs')
        helpers = load_hosted_helpers(harness)
        require(helpers.read_command('stat', '-f', '--format=%T', str(runner_temp)) not in ('tmpfs', 'ramfs'),
                'runner scratch must be disk-backed')
        build = Path(helpers.read_command('nix', 'config', 'show', 'build-dir'))
        require(build.is_absolute() and build.is_dir(), 'create the configured Nix build-dir on the runner disk')
        devices = {str(path): path.stat().st_dev for path in (runner_temp, Path('/nix/store'), Path('/nix/var/nix'), build)}
        require(len(set(devices.values())) == 1, 'runner scratch, Nix store/state and build-dir must share one filesystem')
        status['filesystem_devices'] = devices
        status['capacity_before_build'] = helpers.gate(runner_temp)
        status['patched_harness'] = {name: digest(harness / name) for name in ('benchmark.py', 'benchmark.sh')}
        write_json(results / 'result.json', status)
        git(repo, 'worktree', 'add', '--detach', str(product), PRODUCT)
        environment = dict(os.environ, TMPDIR=str(owned))
        environment.pop('STRATA_INTERNAL_PROFILE', None)
        manifest_log = owned / 'manifest-path'
        helpers.command(['nix', 'build', '--impure', '--no-update-lock-file', '--max-jobs', '1', '--cores', '2',
                         '--option', 'allow-import-from-derivation', 'true', '--out-link', str(owned / 'manifest'),
                         '--print-out-paths', '--file', str(HERE / 'inputs.nix'), '--argstr', 'repo', str(product),
                         '--argstr', 'tracedSource', str(traced), 'manifests'],
                        runner_temp, seconds=4500, env=environment, output=manifest_log)
        manifests = Path(manifest_log.read_text().strip())
        workload = read_json(HERE / 'workload.json')
        exact, modes = check_inputs(manifests, workload, helpers, status)
        check_capacity(runner_temp, exact, modes['probe'], helpers, status)
        keys = owned / 'keys'
        keys.mkdir(mode=0o700)
        helpers.command([str(Path(modes['exact']['runtime']) / 'bin/nix-store'), '--generate-binary-cache-key',
                         'strata-benchmark', str(keys / 'signing-secret'), str(keys / 'signing-public')],
                        runner_temp, seconds=30, env=environment)
        (keys / 'signing-secret').chmod(0o600)
        for name, arm in modes.items():
            helpers.command([sys.executable, '-B', str(harness / 'staged_native.py'), str(nix_file(arm)),
                             '--plugin', str(plugin_file(arm))], runner_temp, seconds=120, env=environment,
                            output=results / f'staged-{name}.log')
            status.setdefault('stage_gate', {})[name] = 'passed'
        summaries = {}
        for delay in (0, 12):
            helpers.gate(runner_temp, disk=status['measurement_capacity']['required_disk_bytes'],
                         inodes=status['measurement_capacity']['required_inodes'])
            destination = results / f'delay-{delay}'
            destination.mkdir()
            phase = owned / f'delay-{delay}'
            phase.mkdir()
            phase_env = dict(environment, STRATA_BENCH_ROOT=str(phase), STRATA_BENCH_STAGE='1',
                             STRATA_BENCH_WORKLOAD='package-closure', STRATA_BENCH_PACKAGE='gitMinimal',
                             STRATA_BENCH_DELAY_MS=str(delay), STRATA_BENCH_SIGNING_KEY_DIR=str(keys),
                             STRATA_BENCH_INPUTS_JSON=str(manifests / 'exact.json'),
                             STRATA_INTERNAL_PROFILE_INPUTS=str(manifests / 'modes.json'))
            try:
                with chdir(product):
                    helpers.command(['bash', str(harness / 'benchmark.sh'), 'upstream', str(trials)],
                                    runner_temp, seconds=1500, env=phase_env)
            finally:
                collect(phase, destination)
            require(read_json(destination / 'profile-inputs.json') == modes, 'trial manifest differs from built modes')
            metadata = read_json(destination / 'metadata.json')
            require(metadata['benchmark_script_sha256'] == status['patched_harness']['benchmark.py'] and
                    metadata['benchmark_launcher_sha256'] == status['patched_harness']['benchmark.sh'], 'meter identity changed')
            require(metadata['base_commit'] == PRODUCT and metadata['candidate_diff_sha256'] == sha256(b'').hexdigest(),
                    'timed fixture did not use the exact product checkout')
            rows = read_json(destination / 'measurements.json')
            summaries[delay] = verify(workload, metadata, rows, trials, delay)
            write_json(destination / 'internal-timing.json', summaries[delay])
            remove_phase(phase)
        verify_conditions(summaries)
        for name, identity in status['binaries'].items():
            require(digest(plugin_file(identity)) == identity['plugin_sha256'] and
                    digest(nix_file(identity)) == identity['launcher_sha256'], f'{name}: binary identity changed')
        require(git(product, 'rev-parse', 'HEAD').decode().strip() == PRODUCT and
                not git(product, 'status', '--porcelain'), 'product checkout changed during measurement')
        status.update(status='passed', delays=list(summaries))
    except Exception as error:
        status.update(status='failed', reason=str(error))
        raise
    finally:
        signal.alarm(0)
        write_json(results / 'result.json', status)
        for key_copy in owned.glob('delay-*/upstream.*/work/signing-secret'):
            key_copy.unlink()
        keys_dir = owned / 'keys'
        if keys_dir.exists():
            shutil.rmtree(keys_dir)
        if product.exists():
            git(repo, 'worktree', 'remove', str(product))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-only', type=Path, help='materialize patches without running Nix or the benchmark')
    parser.add_argument('--results', type=Path, help='unused output directory, defaults under RUNNER_TEMP')
    parser.add_argument('--trials', type=int, choices=range(1, 11), default=10)
    args = parser.parse_args()
    repo = Path(git(HERE, 'rev-parse', '--show-toplevel').decode().strip())
    if args.prepare_only:
        prepare(repo, args.prepare_only.resolve())
    else:
        if 'RUNNER_TEMP' not in os.environ:
            parser.error('hosted execution requires RUNNER_TEMP; use --prepare-only to check sources locally')
        results = args.results or Path(os.environ['RUNNER_TEMP']) / 'strata-combined-internal-profile'
        run_hosted(repo, args.trials, results.resolve())


if __name__ == '__main__':
    main()
