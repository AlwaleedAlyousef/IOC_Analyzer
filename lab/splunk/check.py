"""Load Zeek/Squid logs into the lab Splunk, export them as Splunk CSV and compare.

For each case the native logs are investigated directly, then indexed in Splunk,
searched with SPL and exported through the Splunk REST export endpoint (the same
engine as the CSV export in Splunk Web). The exports are investigated with the
splunk-cim-csv preset and the two results are compared record by record.

Run from the repository root after lab/splunk/run.ps1 has started Splunk:
  python -m lab.splunk.check --password-file lab/splunk/.env
"""
import argparse
import base64
import collections
import json
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ioc_analyzer.core import extract  # noqa: E402
from ioc_analyzer.email_input import extract_eml  # noqa: E402
from ioc_analyzer.interpretation import build  # noqa: E402
from ioc_analyzer.sources import parse_source  # noqa: E402
from ioc_analyzer.unified import investigate  # noqa: E402

CONTAINER = 'ioc-splunk-lab'
INDEX = 'ioc_lab'
SOURCETYPES = {'dns': 'zeek:dns:json', 'proxy': 'squid:access'}
COLUMNS = {'dns': 'src query record_type reply_code',
           'proxy': 'src http_method url dest status action bytes'}
EARLIEST, LATEST = '0', '+10y'
# Splunk's default CSV _time keeps milliseconds and a zone name; this keeps microseconds and an offset.
PRECISE_TIME = '| eval _time=strftime(_time, "%Y-%m-%dT%H:%M:%S.%6N%:z") '


class Splunk:
    def __init__(self, url, password):
        self.url = url.rstrip('/')
        self.auth = 'Basic ' + base64.b64encode(f'admin:{password}'.encode()).decode()
        # The lab container uses Splunk's self-signed certificate on 127.0.0.1 only.
        self.tls = ssl.create_default_context()
        self.tls.check_hostname = False
        self.tls.verify_mode = ssl.CERT_NONE

    def post(self, path, **fields):
        request = urllib.request.Request(self.url + path, urllib.parse.urlencode(fields).encode(),
                                         headers={'Authorization': self.auth})
        with urllib.request.urlopen(request, context=self.tls, timeout=120) as response:
            return response.read()

    def export(self, spl, output_mode):
        return self.post('/services/search/v2/jobs/export', search=spl, output_mode=output_mode,
                         earliest_time=EARLIEST, latest_time=LATEST)

    def count(self, source):
        body = self.export(f'search index={INDEX} source="{source}" | stats count', 'json')
        for line in body.decode().splitlines():
            result = json.loads(line).get('result') if line.strip() else None
            if result and 'count' in result:
                return int(result['count'])
        return 0


def docker(*args, data=None):
    done = subprocess.run(['docker', *args], input=data, capture_output=True)
    if done.returncode:
        raise RuntimeError(f'docker {args[0]} failed: ' + done.stderr.decode(errors='replace')[-400:])
    return done.stdout


def lines(data):
    return sum(1 for line in data.splitlines() if line.strip())


def ingest(splunk, password, lane, path, source):
    target = '/tmp/ioc-lab-' + uuid.uuid4().hex
    docker('exec', '-i', '-u', 'splunk', CONTAINER, 'sh', '-c', f'cat > {target}', data=path.read_bytes())
    docker('exec', '-u', 'splunk', CONTAINER, '/opt/splunk/bin/splunk', 'add', 'oneshot', target,
           '-index', INDEX, '-sourcetype', SOURCETYPES[lane], '-rename-source', source, '-auth', 'admin:' + password)
    expected, deadline = lines(path.read_bytes()), time.time() + 180
    while splunk.count(source) < expected:
        if time.time() > deadline:
            raise RuntimeError(f'Splunk indexed {splunk.count(source)} of {expected} events from {path.name}')
        time.sleep(2)
    docker('exec', '-u', 'splunk', CONTAINER, 'rm', '-f', target)


def observables(path):
    data = path.read_bytes()
    return extract_eml(data, path.name) if path.suffix.lower() == '.eml' else extract(data.decode('utf-8-sig'), path.name)


def analyze(message, dns, proxy, input_format=None):
    load = lambda lane, data: parse_source(lane, data[1], data[0], input_format) if data else None
    report = investigate(observables(message), load('dns', dns), load('proxy', proxy))
    report['interpretation'] = build(report)
    return report


def match_keys(report):
    """Each match as what it says about the network, with its timestamp kept apart."""
    keys = collections.Counter()
    times = collections.defaultdict(list)
    for match in report['matches']:
        event = report['evidence'][match['source']]['events'][match['event_index']]
        if match['source'] == 'dns':
            key = ('dns', match['rule'], event['client_ip'], event['query'], event.get('rcode_name'))
        else:
            key = ('proxy', match['rule'], event['client_ip'], event['method'], event['target'],
                   event['http_status'], event['observation'])
        keys[key] += 1
        times[key].append(event['timestamp_epoch'])
    return keys, times


def compare(native, exported):
    native_keys, native_times = match_keys(native)
    export_keys, export_times = match_keys(exported)
    drift = 0.0
    for key in native_keys & export_keys:
        pairs = zip(sorted(map(float, native_times[key])), sorted(map(float, export_times[key])))
        drift = max([drift] + [abs(a - b) for a, b in pairs])
    counts = lambda r: {lane: {k: v for k, v in s.items() if k in ('accepted_rows', 'rejected_rows', 'matched_events')}
                        for lane, s in r['summary']['sources'].items()}
    return dict(
        same_matches=native_keys == export_keys,
        only_native=[list(k) for k in (native_keys - export_keys).elements()],
        only_export=[list(k) for k in (export_keys - native_keys).elements()],
        native_counts=counts(native), export_counts=counts(exported),
        max_timestamp_difference_seconds=round(drift, 6),
        export_issues={lane: exported['evidence'][lane]['issues'] for lane in ('dns', 'proxy') if exported['evidence'].get(lane)},
        native_issues={lane: native['evidence'][lane]['issues'] for lane in ('dns', 'proxy') if native['evidence'].get(lane)},
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--url', default='https://127.0.0.1:8089')
    parser.add_argument('--password-file', type=Path, default=ROOT / 'lab/splunk/.env')
    parser.add_argument('--case', action='append', nargs=4, metavar=('NAME', 'MESSAGE', 'DNS', 'PROXY'),
                        help='Add a case; repeatable. Defaults to the bundled examples.')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--precise-time', action='store_true', help='Export _time with microseconds and a numeric offset')
    args = parser.parse_args(argv)
    env = dict(line.split('=', 1) for line in args.password_file.read_text().splitlines() if '=' in line)
    password = env['SPLUNK_PASSWORD'].strip()
    splunk = Splunk(args.url, password)
    cases = args.case or [('bundled', 'examples/message.eml', 'examples/dns-synthetic.jsonl', 'examples/squid-synthetic.log')]
    run = uuid.uuid4().hex[:12]
    out = args.output or ROOT / 'reports' / ('splunk-lab-' + run)
    out.mkdir(parents=True, exist_ok=False)
    failed = False
    for name, message, dns, proxy in cases:
        message, dns, proxy = (Path(p) for p in (message, dns, proxy))
        folder = out / name
        folder.mkdir()
        queries, exports = {}, {}
        for lane, path in (('dns', dns), ('proxy', proxy)):
            source = f'ioc-lab/{run}/{name}/{path.name}'
            ingest(splunk, password, lane, path, source)
            spl = (f'search index={INDEX} sourcetype="{SOURCETYPES[lane]}" source="{source}" '
                   + (PRECISE_TIME if args.precise_time else '') + f'| table _time {COLUMNS[lane]}')
            exports[lane] = splunk.export(spl, 'csv')
            (folder / f'{lane}-splunk.csv').write_bytes(exports[lane])
            queries[lane] = dict(spl=spl, earliest_time=EARLIEST, latest_time=LATEST, index=INDEX,
                                 endpoint='/services/search/v2/jobs/export', output_mode='csv')
        (folder / 'queries.json').write_text(json.dumps(queries, indent=2), encoding='utf-8')
        native = analyze(message, (dns.name, dns.read_bytes()), (proxy.name, proxy.read_bytes()))
        exported = analyze(message, ('dns-splunk.csv', exports['dns']), ('proxy-splunk.csv', exports['proxy']), 'splunk-cim-csv')
        result = compare(native, exported)
        (folder / 'comparison.json').write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
        status = 'SAME' if result['same_matches'] else 'DIFFERENT'
        failed |= not result['same_matches']
        print(f"{status} {name}: matches native {sum(match_keys(native)[0].values())}, "
              f"export {sum(match_keys(exported)[0].values())}; counts native {result['native_counts']} "
              f"export {result['export_counts']}; max time difference {result['max_timestamp_difference_seconds']} s")
    print(f'Exports, SPL and comparisons: {out}')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
