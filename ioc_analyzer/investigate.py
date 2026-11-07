"""Match text/email domain observables to Zeek DNS queries, with source evidence."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
from .core import extract
from .email_input import extract_eml
from .zeek_dns import parse_dns, MAX_BYTES

MAX_MATCHES = 100000

def match_dns(observables, dns, include_headers=False):
    groups, excluded = {}, []
    for index, occurrence in enumerate(observables['occurrences']):
        key = occurrence.get('host') if occurrence['kind'] == 'url' else occurrence.get('normalized') if occurrence['kind'] == 'domain' else None
        reason = None
        if occurrence.get('context', '').startswith('header:') and not include_headers:
            reason = 'Header observable excluded by default'
        elif not key:
            reason = 'Only domain and URL-host query matching is supported'
        else:
            try:
                ipaddress.ip_address(key)
                reason = 'IP host cannot establish a DNS domain query match'
            except ValueError:
                pass
        if reason:
            excluded.append(dict(occurrence_index=index, reason=reason))
        else:
            groups.setdefault(key, []).append(index)
    matches, seen = [], set()
    for index, event in enumerate(dns['events']):
        key = event.get('query_key')
        if key not in groups:
            continue
        if len(matches) >= MAX_MATCHES:
            raise ValueError('Match limit exceeded (100000); use a smaller log input')
        matches.append(dict(domain=key, rule='dns_query_exact_v1', event_index=index,
                            occurrence_indices=groups[key],
                            explanation='Normalized DNS query equals the domain or URL host. URL path and port are not observable in this DNS record.'))
        seen.add(key)
    return dict(schema_version='1.0', policy=dict(query_match='exact_only', include_headers=include_headers),
                evidence=dict(observables=observables, dns=dns), matches=matches,
                excluded_occurrences=excluded, unmatched_domains=sorted(set(groups)-seen),
                summary=dict(candidate_domains=len(groups), matched_domains=len(seen),
                             matched_events=len(matches), observed_client_ips=sorted({dns['events'][m['event_index']]['client_ip'] for m in matches}),
                             rejected_dns_rows=dns['counts']['rejected_rows']),
                limitations=['A matching query does not establish a site visit, successful resolution, download or compromise.',
                             'Client IP can represent a shared resolver or NAT, not a unique device.',
                             'Repeated source rows remain separate. Counts are not unique transactions.',
                             'No time filtering, subdomain expansion, DNS-answer matching or risk score is applied.'])

def read_limited(path):
    with path.open('rb') as stream:
        data = stream.read(MAX_BYTES+1)
    if len(data) > MAX_BYTES:
        raise ValueError('Input exceeds 10 MiB')
    return data

def main(argv=None):
    parser = argparse.ArgumentParser(description='Match message observables to Zeek DNS queries offline')
    parser.add_argument('input', type=Path, help='UTF-8 text or EML')
    parser.add_argument('--dns', type=Path, required=True, help='Zeek DNS JSONL')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--include-headers', action='store_true', help='Also consider unverified email header observables')
    args=parser.parse_args(argv)
    try:
        if args.output.resolve() in {args.input.resolve(),args.dns.resolve()}:
            raise ValueError('Output must differ from both inputs')
        data=read_limited(args.input)
        obs=extract_eml(data,args.input.name) if args.input.suffix.lower()=='.eml' else extract(data.decode('utf-8-sig'),args.input.name)
        obs['source_file']=dict(name=args.input.name,sha256=hashlib.sha256(data).hexdigest(),size_bytes=len(data))
        report=match_dns(obs,parse_dns(read_limited(args.dns),args.dns.name),args.include_headers)
        args.output.parent.mkdir(parents=True,exist_ok=True)
        with args.output.open('x',encoding='utf-8') as stream:
            json.dump(report,stream,indent=2,ensure_ascii=False)
    except (OSError,ValueError,RecursionError) as exc:
        parser.exit(1,f'Input/output error: {exc}\n')
    s=report['summary']
    print(f"Matched {s['matched_events']} DNS events across {s['matched_domains']} domains; {len(s['observed_client_ips'])} observed client IPs; {s['rejected_dns_rows']} rejected rows.")
    print(f'Report: {args.output}')
    return 2 if s['rejected_dns_rows'] else 0

if __name__=='__main__':
    raise SystemExit(main())
