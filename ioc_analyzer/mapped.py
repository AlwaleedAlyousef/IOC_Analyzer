"""CSV and JSON Lines exports read through an explicit field mapping.

One adapter serves any tool that can export rows: the mapping says which column
or JSON path holds each lane contract field. Each row keeps its line number, byte
range and original text, like the native parsers. Rows that cannot be read are
retained as issues; the mapping itself is saved in the report as provenance.

Mapping:
  {
    "format": "csv" | "jsonl",
    "fields": {"timestamp": "...", "client_ip": "...", ...lane fields},
    "timestamp_format": "auto" | "epoch" | "epoch_ms" | "iso8601",   (default auto)
    "denied_values": ["blocked", ...]                                (proxy only)
  }

Lane fields:
  dns    query (required); rcode, rcode_name (optional)
  proxy  http_status (required); url and/or host (at least one);
         method, action (optional)

JSON paths may be dotted (source.ip). A key that itself contains dots is tried
first, so flattened exports work too. ISO 8601 timestamps must carry a time
zone; local times without an offset are rejected rather than guessed.
"""
import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import io
import ipaddress
import json
import re
from .core import host_key
from .squid import target_keys
from .zeek_dns import MAX_BYTES, MAX_LINE_BYTES, reject_constant, unique_object

FORMATS = ('csv', 'jsonl')
TIMESTAMP_FORMATS = ('auto', 'epoch', 'epoch_ms', 'iso8601')
LANE_FIELDS = {
    'dns': dict(required=('timestamp', 'client_ip', 'query'), optional=('rcode', 'rcode_name'), one_of=()),
    'proxy': dict(required=('timestamp', 'client_ip', 'http_status'), optional=('url', 'host', 'method', 'action'),
                  one_of=('url', 'host')),
}
MAPPING_KEYS = {'format', 'fields', 'timestamp_format', 'denied_values'}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
NUMBER = re.compile(r'-?[0-9]{1,15}(?:\.[0-9]{1,9})?')
METHOD = re.compile(r'[A-Z][A-Z0-9_-]*')
SUFFIXED_TIME = re.compile(r'([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?) ([A-Za-z]{1,6}|[+-][0-9]{2}(?::?[0-9]{2})?)')
OFFSET = re.compile(r'([+-][0-9]{2}):?([0-9]{2})?')
NOTES = {
    'dns': 'DNS observations from an exported record do not prove a website visit or compromise. Client IP is not a stable device identity.',
    'proxy': 'Proxy observations from an exported record do not prove user intent, a download or compromise. Client IP is not a stable device identity.',
}


def validate_mapping(mapping, lane):
    """Return a normalized copy of the mapping or raise ValueError naming the problem."""
    if lane not in LANE_FIELDS:
        raise ValueError('Unknown evidence lane: ' + str(lane))
    if not isinstance(mapping, dict):
        raise ValueError('The field mapping must be a JSON object')
    unknown = sorted(set(mapping) - MAPPING_KEYS)
    if unknown:
        raise ValueError('Unknown mapping keys: ' + ', '.join(unknown))
    if mapping.get('format') not in FORMATS:
        raise ValueError('Mapping format must be csv or jsonl')
    spec = LANE_FIELDS[lane]
    fields = mapping.get('fields')
    if not isinstance(fields, dict):
        raise ValueError('Mapping fields must be an object of contract field to column or path')
    allowed = spec['required'] + spec['optional']
    for field, column in fields.items():
        if field not in allowed:
            raise ValueError(f'{field} is not a {lane} field. Supported: {", ".join(allowed)}')
        if not isinstance(column, str) or not column.strip():
            raise ValueError(f'Mapping for {field} must be a nonempty column name or path')
    missing = [field for field in spec['required'] if field not in fields]
    if missing:
        raise ValueError(f'The {lane} mapping needs: ' + ', '.join(missing))
    if spec['one_of'] and not any(field in fields for field in spec['one_of']):
        raise ValueError(f'The {lane} mapping needs at least one of: ' + ', '.join(spec['one_of']))
    timestamp_format = mapping.get('timestamp_format', 'auto')
    if timestamp_format not in TIMESTAMP_FORMATS:
        raise ValueError('timestamp_format must be one of: ' + ', '.join(TIMESTAMP_FORMATS))
    denied = mapping.get('denied_values', [])
    if lane != 'proxy' and 'denied_values' in mapping:
        raise ValueError('denied_values applies only to proxy mappings')
    if not isinstance(denied, list) or any(not isinstance(v, str) or not v.strip() for v in denied):
        raise ValueError('denied_values must be a list of nonempty strings')
    if denied and 'action' not in fields:
        raise ValueError('denied_values requires an action field mapping')
    result = dict(format=mapping['format'], fields={k: fields[k].strip() for k in allowed if k in fields},
                  timestamp_format=timestamp_format)
    if lane == 'proxy':
        result['denied_values'] = sorted({v.strip().lower() for v in denied})
    return result


def lookup(record, path):
    if path in record:
        return record[path]
    node = record
    for part in path.split('.'):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def text(value, field):
    if value is None:
        return None
    if isinstance(value, bool) or isinstance(value, (list, dict)):
        raise ValueError(f'{field} must be a single text or number value')
    value = str(value).strip()
    return value or None


def zoned_text(raw):
    """Return ISO 8601 text for a timestamp, keeping its zone exactly.

    Besides ISO 8601 this accepts the time zone suffix that Splunk writes in CSV
    exports ("2026-11-07 08:59:59.000 GMT", or "+03" for zones without a common
    abbreviation). Only UTC/GMT/Z and numeric offsets are accepted: abbreviations
    such as EST or AST are ambiguous and are rejected, not guessed.
    """
    suffix = SUFFIXED_TIME.fullmatch(raw)
    if not suffix:
        return raw[:-1] + '+00:00' if raw.endswith(('Z', 'z')) else raw
    moment, zone = suffix.groups()
    if zone.upper() in ('UTC', 'GMT', 'Z'):
        return moment + '+00:00'
    offset = OFFSET.fullmatch(zone)
    if offset:
        return moment + f'{offset.group(1)}:{offset.group(2) or "00"}'
    raise ValueError(f'timestamp zone {zone[:10]} is ambiguous; export times in UTC or with a numeric offset')


def parse_time(value, timestamp_format):
    raw = text(value, 'timestamp')
    if raw is None:
        raise ValueError('Missing timestamp')
    numeric = timestamp_format in ('epoch', 'epoch_ms') or (timestamp_format == 'auto' and NUMBER.fullmatch(raw))
    if numeric:
        if not NUMBER.fullmatch(raw):
            raise ValueError('timestamp must be a Unix epoch number')
        epoch = Decimal(raw)
        if timestamp_format == 'epoch_ms':
            epoch, raw = epoch / 1000, str(epoch / 1000)
    else:
        iso = zoned_text(raw)
        try:
            stamp = datetime.fromisoformat(iso)
        except ValueError:
            raise ValueError('timestamp must be ISO 8601 or a Unix epoch number') from None
        if stamp.tzinfo is None:
            raise ValueError('timestamp has no time zone; export it with an offset such as +03:00 or Z')
        delta = stamp.astimezone(timezone.utc) - EPOCH
        epoch = Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds) / 1000000
        raw = str(epoch)
    utc = EPOCH + timedelta(microseconds=int(epoch * 1000000))
    return raw, utc.isoformat()


def parse_ip(value):
    raw = text(value, 'client_ip')
    if raw is None or '%' in raw:
        raise ValueError('Missing or invalid client IP')
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        raise ValueError('Invalid client IP: ' + raw[:100]) from None


def dns_event(record, mapping):
    fields = mapping['fields']
    get = lambda field: lookup(record, fields[field]) if field in fields else None
    epoch, utc = parse_time(get('timestamp'), mapping['timestamp_format'])
    client = parse_ip(get('client_ip'))
    query = text(get('query'), 'query')
    if query is None:
        raise ValueError('Missing query')
    rcode = text(get('rcode'), 'rcode')
    if rcode is not None:
        if not re.fullmatch(r'[0-9]{1,5}', rcode):
            raise ValueError('rcode must be a nonnegative integer')
        rcode = int(rcode)
    warnings, key = [], None
    try:
        key = host_key(query)
    except ValueError:
        warnings.append('Query cannot be normalized under current hostname policy; raw query retained')
    return dict(event_type='dns', timestamp_epoch=epoch, timestamp_utc=utc, client_ip=client,
                query=query, query_key=key, rcode=rcode, rcode_name=text(get('rcode_name'), 'rcode_name'),
                warnings=warnings)


def proxy_event(record, mapping):
    fields = mapping['fields']
    get = lambda field: lookup(record, fields[field]) if field in fields else None
    epoch, utc = parse_time(get('timestamp'), mapping['timestamp_format'])
    client = parse_ip(get('client_ip'))
    status = text(get('http_status'), 'http_status')
    if status is None or not re.fullmatch(r'[0-9]{1,3}', status) or int(status) > 599:
        raise ValueError('http_status must be an integer from 0 to 599')
    status = int(status)
    warnings = []
    method = text(get('method'), 'method')
    no_request = method == '-'
    if method is None:
        method = '-'
        warnings.append('Request method not supplied by the export')
    elif no_request:
        # The proxy logged a transaction without a request line (Squid writes "-").
        # Keep it as evidence, as the native Squid parser does, but never match it.
        warnings.append('Missing request method; transaction retained without destination matching')
    else:
        method = method.upper()
        if not METHOD.fullmatch(method):
            raise ValueError('Invalid request method')
    url, host = text(get('url'), 'url'), text(get('host'), 'host')
    if url is None and host is None:
        raise ValueError('Missing url and host')
    host_value, url_key, port = None, None, None
    try:
        if no_request:
            target = url if url is not None else host
        elif url is not None:
            target = url
            host_value, url_key, port = target_keys('CONNECT' if method == 'CONNECT' else 'GET', url)
        else:
            target = host
            host_value = host_key(host)
            warnings.append('Host-only record; URL path, query and port are not available')
    except ValueError as exc:
        host_value, url_key, port = None, None, None
        warnings.append(str(exc))
    action = text(get('action'), 'action')
    observation = ('proxy_denied' if action is not None and action.lower() in mapping['denied_values'] else
                   'tunnel_reported' if method == 'CONNECT' and 200 <= status < 300 else
                   'status_recorded')
    return dict(event_type='proxy', timestamp_epoch=epoch, timestamp_utc=utc, client_ip=client,
                method=method, target=target, host_key=host_value, url_key=url_key, port=port,
                http_status=status, action=action, observation=observation, warnings=warnings)


BUILDERS = {'dns': dns_event, 'proxy': proxy_event}


def parse_mapped(data, source, lane, mapping, input_type='mapped'):
    mapping = validate_mapping(mapping, lane)
    if len(data) > MAX_BYTES:
        raise ValueError('Input exceeds 10 MiB')
    report = dict(schema_version='1.0', input_type=input_type,
                  source_file=dict(name=source, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data)),
                  mapping=dict(lane=lane, **mapping), events=[], issues=[], note=NOTES[lane])
    counts = dict(total_lines=0, blank_lines=0, header_lines=0, accepted_rows=0, rejected_rows=0)
    header, offset = None, 0
    for number, raw in enumerate(io.BytesIO(data), 1):
        counts['total_lines'] += 1
        evidence = dict(line=number, byte_start=offset, byte_end=offset + len(raw))
        offset += len(raw)
        try:
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError('Line exceeds 1 MiB')
            line = raw.decode('utf-8-sig' if number == 1 else 'utf-8')
            evidence['raw_line'] = line
            content = line.rstrip('\r\n')
            if not content.strip():
                counts['blank_lines'] += 1
                continue
            if mapping['format'] == 'csv':
                if header is None:
                    try:
                        header = read_header(next(csv.reader([content], strict=True)), mapping)
                    except csv.Error as exc:
                        raise MappingError('The CSV header row cannot be read: ' + str(exc)) from None
                    counts['header_lines'] += 1
                    continue
                values = next(csv.reader([content], strict=True))
                if len(values) != len(header):
                    raise ValueError(f'Expected {len(header)} columns, found {len(values)}; multi-line quoted values are unsupported')
                record = {name: (value if value != '' else None) for name, value in zip(header, values)}
            else:
                record = json.loads(content, parse_float=Decimal, parse_constant=reject_constant, object_pairs_hook=unique_object)
                if not isinstance(record, dict):
                    raise ValueError('Expected a JSON object')
            event = BUILDERS[lane](record, mapping)
            event['evidence'] = evidence
            report['events'].append(event)
            counts['accepted_rows'] += 1
        except MappingError:
            raise
        except (ValueError, TypeError, OverflowError, InvalidOperation, RecursionError, csv.Error) as exc:
            counts['rejected_rows'] += 1
            report['issues'].append(dict(**evidence, reason=str(exc)))
    if mapping['format'] == 'csv' and header is None and data.strip():
        raise ValueError('The CSV export has no readable header row')
    report['counts'] = counts
    return report


def read_header(values, mapping):
    header = [value.strip() for value in values]
    if any(not name for name in header) or len(set(header)) != len(header):
        raise ValueError('CSV header names must be nonempty and unique')
    missing = sorted({column for column in mapping['fields'].values() if column not in header})
    if missing:
        # A wrong mapping affects every row: refuse the file instead of rejecting each row.
        raise MappingError('Mapped columns not found in the CSV header: ' + ', '.join(missing))
    return header


class MappingError(ValueError):
    """The mapping does not fit the file as a whole."""
