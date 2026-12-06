"""Build an offline, scoped timeline from message, DNS and proxy evidence."""
import argparse
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import ipaddress
import json
from pathlib import Path
from uuid import uuid4
from .core import extract
from .email_input import extract_eml
from .investigate import read_limited
from .sources import LANES, formats_for, parse_source, validate


def time_bound(value):
    if value is None:
        return None
    stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if stamp.tzinfo is None:
        raise ValueError('Time filters require an explicit timezone, e.g. +03:00 or Z')
    delta = stamp.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds)/1000000


def investigate(observables, dns=None, proxy=None, start=None, end=None, client=None, include_headers=False):
    supplied = {lane: parsed for lane, parsed in (('dns', dns), ('proxy', proxy)) if parsed is not None}
    if not supplied:
        raise ValueError('Supply at least one DNS or proxy log')
    lower, upper = time_bound(start), time_bound(end)
    if lower is not None and upper is not None and lower > upper:
        raise ValueError('Start must not be later than end')
    client = str(ipaddress.ip_address(client)) if client else None
    evidence = dict(observables=observables)
    matches, timeline, counts, exclusions = [], [], {}, {}
    # Lanes run in a fixed order; only the lane contract fields are used below.
    for source, lane in LANES.items():
        parsed = supplied.get(source)
        if parsed is None:
            continue
        validate(source, parsed)
        matcher = lane.match
        evidence[source] = parsed
        original_indices = []
        for index, event in enumerate(parsed['events']):
            epoch = Decimal(event['timestamp_epoch'])
            if lower is not None and epoch < lower or upper is not None and epoch > upper:
                continue
            if client and event['client_ip'] != client:
                continue
            original_indices.append(index)
        scoped = dict(parsed, events=[parsed['events'][i] for i in original_indices])
        result = matcher(observables, scoped, include_headers)
        exclusions[source] = result['excluded_occurrences']
        groups = {}
        for match in result['matches']:
            event_index = original_indices[match['event_index']]
            groups.setdefault(event_index, []).append(len(matches))
            matches.append(dict(match, source=source, event_index=event_index))
        for index, refs in groups.items():
            event = parsed['events'][index]
            timeline.append(dict(source=source, event_index=index, match_indices=refs,
                timestamp_epoch=event['timestamp_epoch'], timestamp_utc=event['timestamp_utc'],
                client_ip=event['client_ip']))
        counts[source] = dict(accepted_rows=parsed['counts']['accepted_rows'],
            rejected_rows=parsed['counts']['rejected_rows'], in_scope_events=len(original_indices),
            filtered_events=len(parsed['events'])-len(original_indices), matched_events=len(groups))
    timeline.sort(key=lambda e: (Decimal(e['timestamp_epoch']), e['source'], e['event_index']))
    return dict(schema_version='1.0', report_type='unified-investigation', report_id=str(uuid4()),
        generated_at=datetime.now(timezone.utc).isoformat(),
        scope=dict(start=start, end=end, client_ip=client, boundaries='inclusive', include_headers=include_headers),
        evidence=evidence, matches=matches, timeline=timeline, excluded_occurrences=exclusions,
        summary=dict(sources=counts, matched_events=len(timeline), match_groups=len(matches),
                     rejected_rows=sum(c['rejected_rows'] for c in counts.values())),
        limitations=['Timeline order does not establish causation or identify a person or device.',
                     'DNS and proxy timestamps describe different observations; clocks may differ.',
                     'Proxy timestamps normally refer to transaction logging near completion.',
                     'Host-only and CONNECT matches do not establish a matching URL path or port.',
                     'All accepted evidence and rejected-row diagnostics are retained, including outside the selected scope.',
                     'Duplicates remain separate; no risk score or compromise verdict is generated.'])


def main(argv=None):
    parser = argparse.ArgumentParser(description='Build a unified offline investigation timeline')
    parser.add_argument('input', type=Path)
    parser.add_argument('--dns', type=Path)
    parser.add_argument('--proxy', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--start')
    parser.add_argument('--end')
    parser.add_argument('--client')
    parser.add_argument('--include-headers', action='store_true')
    for lane in ('dns', 'proxy'):
        parser.add_argument(f'--{lane}-format', help='Input format: ' + ', '.join(a.input_format for a in formats_for(lane)))
        parser.add_argument(f'--{lane}-mapping', type=Path, help='JSON field mapping file for the mapped format')
    args = parser.parse_args(argv)
    try:
        if args.output.resolve() in {p.resolve() for p in (args.input,args.dns,args.proxy) if p}:
            raise ValueError('Output must differ from inputs')
        data = read_limited(args.input)
        obs = extract_eml(data,args.input.name) if args.input.suffix.lower()=='.eml' else extract(data.decode('utf-8-sig'),args.input.name)
        obs['source_file'] = dict(name=args.input.name, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data))
        def load(lane):
            path, mapping = getattr(args, lane), getattr(args, lane + '_mapping')
            if path is None:
                return None
            mapping = json.loads(mapping.read_text(encoding='utf-8')) if mapping else None
            return parse_source(lane, read_limited(path), path.name, getattr(args, lane + '_format'), mapping)
        report = investigate(obs, load('dns'), load('proxy'),
            args.start,args.end,args.client,args.include_headers)
        from .interpretation import build
        report['interpretation']=build(report)
        args.output.parent.mkdir(parents=True,exist_ok=True)
        with args.output.open('x',encoding='utf-8') as stream:
            json.dump(report,stream,indent=2,ensure_ascii=False)
    except (ValueError,OSError,OverflowError,RecursionError) as exc:
        parser.exit(1,f'Input/output error: {exc}\n')
    s=report['summary']
    print(f"Matched {s['matched_events']} events; {s['match_groups']} match groups; {s['rejected_rows']} rejected rows.")
    print(f'Report: {args.output}')
    return 2 if s['rejected_rows'] else 0

if __name__=='__main__':
    raise SystemExit(main())
