"""Offline Zeek dns.log JSONL ingestion; never interprets DNS as compromise."""
import argparse
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import ipaddress
import json
from pathlib import Path
from .core import host_key

MAX_BYTES = 10 * 1024 * 1024
MAX_LINE_BYTES = 1024 * 1024

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key: ' + key)
        result[key] = value
    return result

def reject_constant(value):
    raise ValueError('Non-finite JSON number')

def parse_dns(data, source='dns.log'):
    if len(data) > MAX_BYTES:
        raise ValueError('Input exceeds 10 MiB')
    report = dict(schema_version='1.0', input_type='zeek-dns-jsonl',
                  source_file=dict(name=source, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data)),
                  events=[], issues=[], note='DNS observations do not prove a website visit or compromise. Client IP is not a stable device identity.')
    counts = dict(total_lines=0, blank_lines=0, accepted_rows=0, rejected_rows=0)
    # Split only on LF, preserving CRLF in raw_line; offsets refer to original bytes.
    offset = 0
    for number, raw in enumerate(data.splitlines(keepends=True), 1):
        counts['total_lines'] += 1
        evidence = dict(line=number, byte_start=offset, byte_end=offset+len(raw))
        offset += len(raw)
        try:
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError('Line exceeds 1 MiB')
            text = raw.decode('utf-8-sig' if number == 1 else 'utf-8')
            evidence['raw_line'] = text
            if not text.strip():
                counts['blank_lines'] += 1
                continue
            obj = json.loads(text, parse_float=Decimal, parse_constant=reject_constant, object_pairs_hook=unique_object)
            if not isinstance(obj, dict):
                raise ValueError('Expected a JSON object')
            ts = obj.get('ts')
            if type(ts) not in (int, Decimal):
                raise ValueError('ts must be a finite numeric Unix timestamp')
            ts = Decimal(ts)
            if not ts.is_finite():
                raise ValueError('Non-finite timestamp')
            # UTC display is truncated to microseconds; original decimal remains available.
            stamp = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(ts * 1000000))
            uid = obj.get('uid')
            if not isinstance(uid, str) or not uid.strip():
                raise ValueError('Missing or invalid uid')
            client = obj.get('id.orig_h')
            if not isinstance(client, str) or '%' in client:
                raise ValueError('Missing or invalid id.orig_h')
            client = str(ipaddress.ip_address(client))
            query = obj.get('query')
            if query is not None and (not isinstance(query, str) or not query):
                raise ValueError('query must be a nonempty string when present')
            answers = obj.get('answers')
            if answers is not None and (not isinstance(answers, list) or any(not isinstance(a, str) for a in answers)):
                raise ValueError('answers must be a list of strings when present')
            for field in ('qtype', 'rcode'):
                if field in obj and (type(obj[field]) is not int or obj[field] < 0):
                    raise ValueError(field + ' must be a nonnegative integer')
            for field in ('qtype_name', 'rcode_name'):
                if field in obj and not isinstance(obj[field], str):
                    raise ValueError(field + ' must be a string')
            if 'rejected' in obj and type(obj['rejected']) is not bool:
                raise ValueError('rejected must be boolean')
            warnings = []
            key = None
            if query is None:
                warnings.append('Missing query; event retained without query match key')
            else:
                try:
                    key = host_key(query)
                except ValueError:
                    warnings.append('Query cannot be normalized under current hostname policy; raw query retained')
            event = dict(event_type='dns', timestamp_epoch=str(ts), timestamp_utc=stamp.isoformat(),
                         uid=uid, client_ip=client, query=query, query_key=key, answers=answers,
                         qtype=obj.get('qtype'), qtype_name=obj.get('qtype_name'),
                         rcode=obj.get('rcode'), rcode_name=obj.get('rcode_name'), rejected=obj.get('rejected'),
                         evidence=evidence, warnings=warnings)
            report['events'].append(event)
            counts['accepted_rows'] += 1
        except (ValueError, TypeError, OverflowError, InvalidOperation, RecursionError) as exc:
            counts['rejected_rows'] += 1
            # Bad bytes remain retrievable through offsets plus the original-file digest.
            report['issues'].append(dict(**evidence, reason=str(exc)))
    report['counts'] = counts
    return report

def main(argv=None):
    parser = argparse.ArgumentParser(description='Read Zeek DNS JSONL locally')
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.input.resolve() == args.output.resolve():
            raise ValueError('Output must differ from input')
        with args.input.open('rb') as stream:
            report = parse_dns(stream.read(MAX_BYTES+1), args.input.name)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open('x', encoding='utf-8') as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'Input/output error: {exc}\n')
    c = report['counts']
    print(f"Read {c['accepted_rows']} DNS events; {c['rejected_rows']} rejected rows; {c['blank_lines']} blank lines.")
    print(f'Report: {args.output}')
    # 2 signals partial/invalid input, while still saving all diagnostics.
    return 2 if c['rejected_rows'] else 0

if __name__ == '__main__':
    raise SystemExit(main())
