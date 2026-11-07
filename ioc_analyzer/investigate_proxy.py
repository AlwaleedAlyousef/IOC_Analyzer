"""Correlate message observables with Squid native access logs offline."""
import argparse
import hashlib
import json
from pathlib import Path
from .core import extract
from .email_input import extract_eml
from .investigate import read_limited
from .squid import parse_squid

MAX_MATCHES = 100000


def match_proxy(observables, proxy, include_headers=False):
    hosts, urls, excluded = {}, {}, []
    for index, occurrence in enumerate(observables['occurrences']):
        kind = occurrence['kind']
        if occurrence.get('context', '').startswith('header:') and not include_headers:
            excluded.append(dict(occurrence_index=index, reason='Header observable excluded by default'))
            continue
        host = occurrence.get('host') if kind == 'url' else occurrence['normalized'] if kind in ('domain', 'ip') else None
        if not host:
            excluded.append(dict(occurrence_index=index, reason='No supported destination key'))
            continue
        hosts.setdefault(host, []).append(index)
        if kind == 'url':
            urls.setdefault(occurrence['match_key'], []).append(index)
    matches = []
    for index, event in enumerate(proxy['events']):
        candidates = hosts.get(event['host_key'], [])
        if not candidates:
            continue
        exact = set(urls.get(event['url_key'], [])) if event['method'] != 'CONNECT' else set()
        groups = [('proxy_url_exact_v1', [i for i in candidates if i in exact]),
                  ('proxy_connect_host_v1' if event['method'] == 'CONNECT' else 'proxy_host_exact_v1',
                   [i for i in candidates if i not in exact])]
        for rule, indices in groups:
            if not indices:
                continue
            if len(matches) >= MAX_MATCHES:
                raise ValueError('Match limit exceeded (100000)')
            matches.append(dict(event_index=index, occurrence_indices=indices, rule=rule,
                                host=event['host_key']))
    matched_events = {m['event_index'] for m in matches}
    return dict(schema_version='1.0', evidence=dict(observables=observables, proxy=proxy),
        policy=dict(include_headers=include_headers, subdomain_expansion=False),
        matches=matches, excluded_occurrences=excluded,
        summary=dict(matched_events=len(matched_events), match_groups=len(matches),
                     observed_client_ips=sorted({proxy['events'][i]['client_ip'] for i in matched_events}),
                     rejected_proxy_rows=proxy['counts']['rejected_rows']),
        limitations=['Host-only matches do not establish matching URL paths, ports or schemes.',
                     'CONNECT exposes the tunnel destination, not the encrypted request URL.',
                     'A request, status or byte count does not prove user intent, a file download or compromise.',
                     'No time filter or risk score is applied. Duplicate log rows remain separate.',
                     'Client IP and logged username are observations, not verified device or user identity.'])


def main(argv=None):
    parser = argparse.ArgumentParser(description='Match message observables to Squid native logs offline')
    parser.add_argument('input', type=Path)
    parser.add_argument('--proxy', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--include-headers', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.output.resolve() in {args.input.resolve(), args.proxy.resolve()}:
            raise ValueError('Output must differ from inputs')
        data = read_limited(args.input)
        obs = extract_eml(data, args.input.name) if args.input.suffix.lower() == '.eml' else extract(data.decode('utf-8-sig'), args.input.name)
        obs['source_file'] = dict(name=args.input.name, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data))
        report = match_proxy(obs, parse_squid(read_limited(args.proxy), args.proxy.name), args.include_headers)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False)
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(1, f'Input/output error: {exc}\n')
    summary = report['summary']
    print(f"Matched {summary['matched_events']} proxy events; {summary['match_groups']} match groups; {summary['rejected_proxy_rows']} rejected rows.")
    print(f'Report: {args.output}')
    return 2 if summary['rejected_proxy_rows'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
