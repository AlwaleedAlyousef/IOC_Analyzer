"""Read the ten-column Squid native access log without network access."""
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import hashlib
import io
import ipaddress
import re
from urllib.parse import urlsplit
from .core import normalize, host_key
from .zeek_dns import MAX_BYTES, MAX_LINE_BYTES


def target_keys(method, target):
    if method == 'CONNECT':
        if not re.fullmatch(r'(?:\[[0-9a-fA-F:]+\]|[^:/@?#\s]+):[0-9]+', target):
            raise ValueError('CONNECT target must be host:port')
        parts = urlsplit('//' + target)
        if parts.port is None or not 1 <= parts.port <= 65535:
            raise ValueError('Invalid CONNECT port')
        return host_key(parts.hostname), None, parts.port
    if not target.lower().startswith(('http://', 'https://')):
        raise ValueError('Only absolute HTTP(S) targets are matchable')
    item = normalize(target)
    return item['host'], item['match_key'], urlsplit(target).port


def parse_squid(data, source='access.log'):
    if len(data) > MAX_BYTES:
        raise ValueError('Input exceeds 10 MiB')
    report = dict(schema_version='1.0', input_type='squid-native',
                  source_file=dict(name=source, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data)),
                  events=[], issues=[], counts=dict(total_lines=0, blank_lines=0, accepted_rows=0, rejected_rows=0))
    offset = 0
    for number, raw in enumerate(io.BytesIO(data), 1):
        counts = report['counts']
        counts['total_lines'] += 1
        evidence = dict(line=number, byte_start=offset, byte_end=offset + len(raw))
        offset += len(raw)
        try:
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError('Line exceeds 1 MiB')
            text = raw.decode('utf-8')
            evidence['raw_line'] = text
            if not text.strip():
                counts['blank_lines'] += 1
                continue
            fields = text.split()
            if len(fields) != 10:
                raise ValueError('Expected exactly 10 native Squid columns; custom formats unsupported')
            ts, elapsed, client, result, size, method, target, user, hierarchy, content_type = fields
            if not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,9})?', ts):
                raise ValueError('Invalid Unix timestamp')
            stamp = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(Decimal(ts)*1000000))
            if not re.fullmatch(r'[0-9]{1,20}', elapsed) or not re.fullmatch(r'[0-9]{1,20}', size):
                raise ValueError('Duration and byte count must be nonnegative integers')
            if '%' in client:
                raise ValueError('Scoped client addresses unsupported')
            client = str(ipaddress.ip_address(client))
            code = re.fullmatch(r'([A-Z][A-Z0-9_]*)/([0-9]{3})', result)
            if not code or int(code[2]) > 599:
                raise ValueError('Invalid Squid result/status')
            if (method != '-' and not re.fullmatch(r'[A-Z][A-Z0-9_-]*', method)) or '/' not in hierarchy:
                raise ValueError('Invalid method or hierarchy field')
            warnings = []
            if method == '-':
                warnings.append('Missing request method; transaction retained without destination matching')
            try:
                if method == '-':
                    raise ValueError('No complete HTTP request; target retained as raw evidence')
                host, url_key, port = target_keys(method, target)
            except ValueError as exc:
                host, url_key, port = None, None, None
                warnings.append(str(exc))
            status = int(code[2])
            # Keep the native result; HTTP 403 alone is not a proxy denial verdict.
            observation = ('proxy_denied' if 'DENIED' in code[1].split('_') else
                           'tunnel_reported' if method == 'CONNECT' and code[1] == 'TCP_TUNNEL' and 200 <= status < 300 else
                           'status_recorded')
            report['events'].append(dict(event_type='proxy', timestamp_epoch=ts,
                timestamp_utc=stamp.isoformat(), timestamp_meaning='transaction_log_time',
                elapsed_ms=int(elapsed), client_ip=client, squid_result=code[1], http_status=status,
                bytes=int(size), method=method, target=target, host_key=host, url_key=url_key,
                port=port, username=user, hierarchy=hierarchy, content_type=content_type,
                observation=observation, warnings=warnings, evidence=evidence))
            counts['accepted_rows'] += 1
        except (ValueError, OverflowError) as exc:
            counts['rejected_rows'] += 1
            report['issues'].append(dict(**evidence, reason=str(exc)))
    return report
