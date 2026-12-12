"""Validate exact signed profile trials and summarize paired observer costs."""
from collections import Counter
from hashlib import sha256
import math
import statistics

MODES = ('exact', 'probe-off', 'probe-on')
ROUTES = ('http-cache', 'oci-cache')
KEY_PATHS = {
    'curl': '/nix/store/2lqi7mplj6pnns70jgc17wlx8smj20zn-curl-8.23.0',
    'gettext': '/nix/store/yyc22pkw4x9mm3dii976naff935669zb-gettext-1.0',
    'root': '/nix/store/yny85c6c9zy1kgyqgzyz1s08dxd9xv7i-git-minimal-2.56.1',
}
COMMON = ('worker.begin', 'worker.end', 'add.begin', 'add.end', 'restore.begin', 'restore.end',
          'register.begin', 'register.end')
HTTP = ('http.nar.begin', 'http.nar.end', 'http.download.end', 'http.decoder.end')
OCI = ('oci.nar.begin', 'oci.nar.end', 'oci.stage.begin', 'oci.stage.end', 'oci.decoder.end',
       'oci.gate.end', 'oci.release.begin', 'oci.release.end', 'oci.pull.begin', 'oci.verified',
       'oci.delivery.first', 'oci.pipe.eof', 'oci.join.end')
ALPHABET = '0123456789abcdfghijklmnpqrsvwxyz'


def require(value, message):
    if not value:
        raise ValueError(message)


def fingerprint(value):
    import json
    return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def nix32(digest):
    raw = bytes.fromhex(digest.removeprefix('sha256:'))
    number = int.from_bytes(raw, 'little')
    return ''.join(ALPHABET[(number >> bit) & 31] for bit in reversed(range(0, len(raw) * 8, 5)))


def stats(values):
    values = sorted(values)
    require(bool(values), 'missing paired values')
    return {'samples': len(values), 'median_ms': statistics.median(values) / 1e6,
            'min_ms': values[0] / 1e6, 'max_ms': values[-1] / 1e6,
            'p95_ms': values[math.ceil(.95 * len(values)) - 1] / 1e6}


def fixture(workload, metadata):
    root = workload['output']
    require(root == KEY_PATHS['root'], 'wrong package output')
    require(metadata['package_output'] == root and metadata['package_output_verified_from_locked_source'],
            'unverified locked package')
    require(metadata['pin'] == workload['pin'] and metadata['source'] == workload['source'], 'wrong source pin')
    require(metadata['package_attribute'] == 'gitMinimal' and metadata['compression'] == 'zstd', 'wrong workload codec')
    require(metadata['nix_version'] == 'nix (Nix) 2.36.0', 'wrong native SDK')
    require(metadata['stage_oci'] is True and metadata['workload_selection'] == 'package-closure', 'wrong stage route')
    require(metadata['meter_protocol'] == 'http11-keepalive-nodelay-trace-v3', 'wrong meter')
    graph = workload['graph']
    require(len(graph) == metadata['closure_path_count'] == 31, 'wrong closure size')
    signatures = {}
    for path, identity in graph.items():
        info = metadata['native_paths'].get(path)
        require(info is not None, 'missing native path ' + path)
        require({field: info[field] for field in identity} == identity, 'changed native identity ' + path)
        require(info['signatures'] and all(isinstance(s, str) and ':' in s for s in info['signatures']),
                'missing native signature ' + path)
        signatures[path] = sorted(info['signatures'])
        require(metadata['package_payloads'][path] == workload['payloads'][path], 'changed compressed identity ' + path)
    found, pending = set(), [root]
    while pending:
        path = pending.pop()
        if path not in found:
            found.add(path)
            pending.extend(graph[path]['references'])
    require(found == set(graph), 'native graph differs from root closure')
    signature_hash = fingerprint(signatures)
    manifest_hash = fingerprint(metadata['oci_manifests'])
    return {'historical_signature_set_sha256': workload['historical_signature_set_sha256'],
            'running_signature_set_sha256': signature_hash,
            'historical_signatures_match': signature_hash == workload['historical_signature_set_sha256'],
            'historical_manifest_set_sha256': workload['historical_manifest_set_sha256'],
            'running_manifest_set_sha256': manifest_hash,
            'historical_manifests_match': manifest_hash == workload['historical_manifest_set_sha256']}


def wire_events(workload, row):
    network = row['network']
    events = network['events']
    route = row['route']
    outer_end = round(row['wall_seconds'] * 1e9)
    require(len(events) == network['requests'] and
            sum(e['response_body_bytes'] for e in events) == network['response_body_bytes'], 'wire totals inconsistent')
    if row['temperature'] == 'warm':
        require(not events and network['response_body_bytes'] == 0, 'warm route made requests')
        return Counter(), {}
    require(len(events) == (45 if route == 'http-cache' else 44), 'cold request count changed')
    targets = {}
    for path in workload['initially_absent_paths']:
        payload = workload['payloads'][path]
        url = ('/nar/' + nix32(payload['digest']) + '.nar.zst' if route == 'http-cache'
               else '/v2/cache/blobs/' + payload['digest'])
        targets[url] = path
    body = {}
    metadata_counts = Counter()
    graph_tags = {path.rsplit('/', 1)[-1][:32] for path in workload['graph']}
    for event in events:
        require(event['proxy_error'] is None and event['status'] == 200, 'wire request failed')
        require(0 <= event['started_ns'] <= event['headers_sent_ns'] <= event['finished_ns'] <= outer_end,
                'wire clock escaped operation')
        if event['path'] in targets:
            path = targets[event['path']]
            require(path not in body and event['method'] == 'GET' and
                    event['response_body_bytes'] == workload['payloads'][path]['size'], 'bad encoded body identity')
            body[path] = event
        else:
            require(not event['path'].startswith(('/nar/', '/v2/cache/blobs/')), 'unexpected NAR body request')
            if route == 'http-cache' and event['path'] == '/nix-cache-info':
                require(event['method'] == 'GET', 'unexpected cache-info method')
                metadata_counts['cache-info'] += 1
            elif route == 'http-cache':
                require(event['path'].startswith('/') and event['path'].endswith('.narinfo') and
                        event['path'][1:-8] in graph_tags and event['method'] in ('GET', 'HEAD'),
                        'unexpected native metadata request')
                metadata_counts[event['method']] += 1
            else:
                require(event['path'].startswith('/v2/cache/manifests/') and
                        event['path'].rsplit('/', 1)[-1] in graph_tags and event['method'] == 'GET',
                        'unexpected OCI metadata request')
                metadata_counts['GET'] += 1
    require(metadata_counts == (Counter({'GET': 31, 'HEAD': 2, 'cache-info': 1}) if route == 'http-cache'
                                else Counter({'GET': 33})), 'metadata request families changed')
    require(set(body) == set(workload['initially_absent_paths']), 'missing encoded NAR body')
    multiset = Counter((e['method'], e['path'], e['status'], e['response_body_bytes']) for e in events)
    return multiset, body


def ordered(events, names, description):
    require(all(events[a] <= events[b] for a, b in zip(names, names[1:])), 'invalid ' + description + ' ordering')


def markers(workload, row):
    profile = row['internal_profile']
    traced = row['mode'] == 'probe-on' and row['temperature'] == 'cold'
    require(profile['trace_enabled'] == traced, 'wrong trace activation')
    start, wait, emit = (profile[name] for name in ('child_start_ns', 'child_wait_ns', 'worker_emit_ns'))
    require(0 <= start <= wait <= emit <= round(row['wall_seconds'] * 1e9), 'child clock escaped outer interval')
    require(all(isinstance(profile[name], int) and profile[name] >= 0 for name in
                ('child_user_cpu_ns', 'child_system_cpu_ns')), 'invalid child CPU durations')
    if not traced:
        require(not profile['events'], 'control or warm route emitted markers')
        return {}
    tokens = {}
    for path in workload['initially_absent_paths']:
        tokens[path.rsplit('/', 1)[-1][:32]] = path
        tokens[workload['payloads'][path]['digest'].removeprefix('sha256:')] = path
    grouped = {}
    allowed = set(COMMON + (HTTP if row['route'] == 'http-cache' else OCI))
    for marker in profile['events']:
        event, token, stamp = marker['event'], marker['token'], marker['ns']
        require(event in allowed and token in tokens, 'unknown marker event or token')
        require(start <= stamp <= wait and isinstance(stamp, int), 'marker escaped child lifetime')
        path = tokens[token]
        entry = grouped.setdefault(path, {})
        require(event not in entry, 'duplicate marker ' + event + ' for ' + path)
        entry[event] = stamp
    require(set(grouped) == set(workload['initially_absent_paths']), 'missing dependency worker markers')
    for path, events in grouped.items():
        require(all(event in events for event in ('worker.begin', 'worker.end')), 'missing worker pair')
        ordered(events, ('worker.begin', 'worker.end'), 'worker')
        require(all(events['worker.begin'] <= time <= events['worker.end'] for time in events.values()),
                'marker escaped worker lifetime')
    for path in KEY_PATHS.values():
        events = grouped[path]
        required = COMMON + (HTTP if row['route'] == 'http-cache' else OCI)
        require(all(name in events for name in required), 'incomplete key path markers ' + path)
        ordered(events, ('worker.begin', 'add.begin', 'restore.begin', 'restore.end',
                         'register.begin', 'register.end', 'add.end', 'worker.end'), 'admission')
        if row['route'] == 'http-cache':
            ordered(events, ('restore.begin', 'http.nar.begin', 'http.download.end', 'http.decoder.end',
                             'http.nar.end', 'worker.end'), 'HTTP source')
        else:
            ordered(events, ('restore.begin', 'oci.nar.begin', 'oci.stage.begin', 'oci.stage.end',
                             'oci.decoder.end', 'oci.gate.end', 'oci.release.begin', 'oci.release.end',
                             'oci.nar.end', 'worker.end'), 'OCI source')
            ordered(events, ('oci.stage.begin', 'oci.pull.begin', 'oci.verified', 'oci.join.end', 'oci.stage.end'),
                    'OCI producer verification')
            ordered(events, ('oci.pull.begin', 'oci.delivery.first', 'oci.pipe.eof', 'oci.join.end'), 'OCI delivery')
            require(events['oci.release.begin'] <= events['restore.end'], 'restore completed before held read release')
    return grouped


def intervals(workload, row, body, grouped):
    root = workload['output']
    direct = set(workload['graph'][root]['references']) & set(workload['initially_absent_paths']) - {root}
    require(len(direct) == 5, 'wrong root predecessor set')
    last = max(direct, key=lambda path: (grouped[path]['worker.end'], path))
    root_marks = grouped[root]
    require(grouped[last]['worker.end'] <= root_marks['worker.begin'], 'root started before dependency completion')
    result = {'last_dependency_worker_path': last,
              'last_dependency_worker_to_root_worker_ns': root_marks['worker.begin'] - grouped[last]['worker.end'],
              'root_worker_to_nar_ns': root_marks[('http' if row['route'] == 'http-cache' else 'oci') + '.nar.begin'] - root_marks['worker.begin'],
              'root_worker_to_request_ns': body[root]['started_ns'] - root_marks['worker.begin'],
              'root_register_to_worker_end_ns': root_marks['worker.end'] - root_marks['register.end'],
              'root_worker_end_to_child_wait_ns': row['internal_profile']['child_wait_ns'] - root_marks['worker.end'],
              'child_wait_to_worker_emit_ns': row['internal_profile']['worker_emit_ns'] - row['internal_profile']['child_wait_ns'],
              'worker_emit_to_outer_exit_ns': round(row['wall_seconds'] * 1e9) - row['internal_profile']['worker_emit_ns'],
              'paths': {}}
    for name, path in KEY_PATHS.items():
        events = grouped[path]
        wire = body[path]
        metric = {'proxy_request_to_headers_ns': wire['headers_sent_ns'] - wire['started_ns'],
                  'proxy_headers_to_write_done_ns': wire['finished_ns'] - wire['headers_sent_ns'],
                  'add_ns': events['add.end'] - events['add.begin'],
                  'restore_inclusive_ns': events['restore.end'] - events['restore.begin'],
                  'restore_end_to_register_ns': events['register.begin'] - events['restore.end'],
                  'register_ns': events['register.end'] - events['register.begin'],
                  'proxy_done_to_restore_end_ns': events['restore.end'] - wire['finished_ns'],
                  'proxy_done_to_register_end_ns': events['register.end'] - wire['finished_ns'],
                  'proxy_done_to_worker_end_ns': events['worker.end'] - wire['finished_ns']}
        if row['route'] == 'oci-cache':
            metric.update(pull_to_verified_ns=events['oci.verified'] - events['oci.pull.begin'],
                          pull_begin_to_proxy_request_ns=wire['started_ns'] - events['oci.pull.begin'],
                          proxy_request_to_verified_ns=events['oci.verified'] - wire['started_ns'],
                          verified_to_held_release_ns=events['oci.release.begin'] - events['oci.verified'],
                          proxy_done_to_verified_ns=events['oci.verified'] - wire['finished_ns'],
                          verified_to_restore_end_ns=events['restore.end'] - events['oci.verified'],
                          stage_inclusive_ns=events['oci.stage.end'] - events['oci.stage.begin'],
                          stage_end_to_gate_end_ns=events['oci.gate.end'] - events['oci.stage.end'],
                          held_sink_inclusive_ns=events['oci.release.end'] - events['oci.release.begin'])
        else:
            metric.update(proxy_done_to_download_end_ns=events['http.download.end'] - wire['finished_ns'],
                          download_end_to_decoder_end_ns=events['http.decoder.end'] - events['http.download.end'])
        result['paths'][name] = metric
    return result


def verify(workload, metadata, rows, trials, delay):
    require(isinstance(trials, int) and 1 <= trials <= 20 and delay in (0, 12), 'unbounded trials or delay')
    require(metadata['trials'] == trials and metadata['fixed_delay_ms'] == delay, 'wrong phase conditions')
    receipts = fixture(workload, metadata)
    absent, seeded = set(workload['initially_absent_paths']), set(workload['preseeded_paths'])
    require(len(absent) == 11 and len(seeded) == 20 and not absent & seeded and
            absent | seeded == set(workload['graph']), 'wrong frozen seed partition')
    require(len(rows) == trials * 12, 'incomplete phase rows')
    indexed, fingerprints, trace_samples = {}, {}, []
    for row in rows:
        key = (row['trial'], row['mode'], row['route'], row['temperature'])
        require(1 <= key[0] <= trials and key[1] in MODES and key[2] in ROUTES and key[3] in ('cold', 'warm'),
                'unexpected trial key')
        require(key not in indexed, 'duplicate trial key')
        require(set(row['initially_absent_paths']) == absent and set(row['preseeded_dependency_paths']) == seeded,
                'changed initial paths')
        require(row['initially_missing_raw_nar_bytes'] == 89704432 and row['workload'] == 'package-closure' and
                row['result'] == {'output': workload['output']}, 'changed native result or missing bytes')
        wire, body = wire_events(workload, row)
        fingerprint_key = (row['route'], row['temperature'])
        require(fingerprints.setdefault(fingerprint_key, wire) == wire, 'wire multiset changed across modes or trials')
        grouped = markers(workload, row)
        if grouped:
            trace_samples.append({'trial': row['trial'], 'route': row['route'], **intervals(workload, row, body, grouped)})
        indexed[key] = row
    # Enforce the executing meter's mode and route rotation and immediate warm follow-up.
    expected_order = []
    for trial in range(1, trials + 1):
        mode_offset = (trial - 1) % len(MODES)
        modes = list(MODES[mode_offset:] + MODES[:mode_offset])
        if (trial - 1) % 2:
            modes.reverse()
        routes = ROUTES if trial % 2 else tuple(reversed(ROUTES))
        expected_order.extend((trial, mode, route, temp) for mode in modes for route in routes for temp in ('cold', 'warm'))
    require(list(indexed) == expected_order, 'mode/route pairing order changed')
    overhead, route_delta = {}, {}
    for route in ROUTES:
        overhead[route] = {}
        for after, before in (('probe-off', 'exact'), ('probe-on', 'probe-off'), ('probe-on', 'exact')):
            values = [(indexed[t, after, route, 'cold']['wall_seconds'] -
                       indexed[t, before, route, 'cold']['wall_seconds']) * 1e9 for t in range(1, trials + 1)]
            cpu_values = [sum(indexed[t, after, route, 'cold']['internal_profile'][key] -
                              indexed[t, before, route, 'cold']['internal_profile'][key]
                              for key in ('child_user_cpu_ns', 'child_system_cpu_ns')) for t in range(1, trials + 1)]
            overhead[route][after + '_minus_' + before] = stats(values) | {
                'paired_delta_ns': values, 'child_cpu': stats(cpu_values), 'paired_child_cpu_delta_ns': cpu_values}
    for mode in MODES:
        values = [(indexed[t, mode, 'oci-cache', 'cold']['wall_seconds'] -
                   indexed[t, mode, 'http-cache', 'cold']['wall_seconds']) * 1e9 for t in range(1, trials + 1)]
        route_delta[mode] = stats(values) | {'paired_delta_ns': values}
    route_gap_shift_ns = [traced - exact for traced, exact in zip(
        route_delta['probe-on']['paired_delta_ns'], route_delta['exact']['paired_delta_ns'])]
    stage_summary = {}
    for route in ROUTES:
        samples = [sample for sample in trace_samples if sample['route'] == route]
        stage_summary[route] = {key: stats([sample[key] for sample in samples])
                                for key in samples[0] if key.endswith('_ns')}
        stage_summary[route]['paths'] = {
            path: {key: stats([sample['paths'][path][key] for sample in samples])
                   for key in samples[0]['paths'][path]} for path in KEY_PATHS}
    wire_hashes = {route + '/' + temperature: fingerprint(sorted(wire.items()))
                   for (route, temperature), wire in fingerprints.items()}
    return {'status': 'passed', 'trials': trials, 'delay_ms': delay, 'fixture_receipts': receipts,
            'wire_sha256': wire_hashes,
            'paired_overhead': overhead, 'paired_oci_minus_http': route_delta,
            'paired_observer_route_gap_shift': stats(route_gap_shift_ns) | {'paired_delta_ns': route_gap_shift_ns},
            'stage_summary': stage_summary, 'trace_samples': trace_samples,
            'limits': ['Proxy write completion is a server observation.',
                       'Restore, decoder and sink spans include nested work and waits.',
                       'Process CPU covers the Nix child. Exclusive codec CPU requires usable samples.',
                       'Per-path nanosecond residuals retain signed proxy/client ordering.']}


def verify_conditions(summaries):
    require(set(summaries) == {0, 12}, 'missing fixed-delay pair')
    for field in ('fixture_receipts', 'wire_sha256'):
        require(summaries[0][field] == summaries[12][field], 'signed fixture or wire changed across delays')
