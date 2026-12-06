"""Evidence source adapters and the lane contract they must meet.

A lane is a kind of network observation with its own meaning, not a product:

  dns    Name-resolution queries. Matched by exact normalized query name.
  proxy  Web requests seen by a proxy or gateway. Matched by full URL, host or
         CONNECT target.

An adapter reads one input format (a log file today, a SIEM query later) into a
source report for one lane. Native formats serve a single lane; mapped exports
(CSV or JSON Lines) serve either lane through a field mapping or a preset. Matching, the timeline, interpretation, PDF
and the interface depend only on lanes and their contract fields, so a new
source needs a new adapter and nothing else.

Contract (checked by ``validate``):
  report  input_type, source_file{name, sha256, size_bytes}, events, issues,
          counts{accepted_rows, rejected_rows}
  event   the common fields plus the lane fields below. Adapters may add
          source-specific fields; shared code must not rely on them.
  evidence  where the event came from, enough to retrieve the original record.

Limitation: one source per lane in an investigation.
"""
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Callable
from .investigate import match_dns
from .investigate_proxy import match_proxy
from .mapped import parse_mapped
from .squid import parse_squid
from .zeek_dns import parse_dns

_TEXT = (str,)
_OPTIONAL_TEXT = (str, type(None))
_OPTIONAL_INT = (int, type(None))

COMMON_FIELDS = {
    'event_type': _TEXT,
    'timestamp_epoch': _TEXT,
    'timestamp_utc': _TEXT,
    'client_ip': _TEXT,
    'evidence': (dict,),
    'warnings': (list,),
}
PROXY_OBSERVATIONS = ('proxy_denied', 'tunnel_reported', 'status_recorded')


@dataclass(frozen=True)
class Lane:
    name: str
    meaning: str
    fields: dict
    match: Callable


@dataclass(frozen=True)
class Adapter:
    input_format: str
    lanes: tuple
    label: str
    default_name: str
    parse: Callable  # parse(data, name, lane, mapping)
    custom_mapping: bool = False


LANES = {
    'dns': Lane('dns', 'Name-resolution query observations', {
        'query': _OPTIONAL_TEXT,
        'query_key': _OPTIONAL_TEXT,
        'rcode': _OPTIONAL_INT,
        'rcode_name': _OPTIONAL_TEXT,
    }, match_dns),
    'proxy': Lane('proxy', 'Web request observations from a proxy or gateway', {
        'method': _TEXT,
        'target': _TEXT,
        'host_key': _OPTIONAL_TEXT,
        'url_key': _OPTIONAL_TEXT,
        'http_status': (int,),
        'observation': _TEXT,
    }, match_proxy),
}

# Presets for common exports. Each names the column or JSON path of every
# contract field; the effective mapping is saved in the report.
PRESETS = {
    'ecs-jsonl': {
        'dns': dict(format='jsonl', timestamp_format='iso8601', fields={
            'timestamp': '@timestamp', 'client_ip': 'source.ip', 'query': 'dns.question.name',
            'rcode_name': 'dns.response_code'}),
        'proxy': dict(format='jsonl', timestamp_format='iso8601', denied_values=['blocked', 'denied'], fields={
            'timestamp': '@timestamp', 'client_ip': 'source.ip', 'url': 'url.original', 'host': 'url.domain',
            'method': 'http.request.method', 'http_status': 'http.response.status_code', 'action': 'event.action'}),
    },
    # Splunk Common Information Model: Network Resolution (DNS) and Web data models.
    'splunk-cim-csv': {
        'dns': dict(format='csv', fields={
            'timestamp': '_time', 'client_ip': 'src', 'query': 'query', 'rcode_name': 'reply_code'}),
        'proxy': dict(format='csv', denied_values=['blocked'], fields={
            'timestamp': '_time', 'client_ip': 'src', 'url': 'url', 'host': 'dest',
            'method': 'http_method', 'http_status': 'status', 'action': 'action'}),
    },
}


def _native(parser):
    def parse(data, name, lane, mapping):
        if mapping is not None:
            raise ValueError('A field mapping applies only to the custom mapping format')
        return parser(data, name)
    return parse


def _preset(input_format):
    def parse(data, name, lane, mapping):
        if mapping is not None:
            raise ValueError('A field mapping applies only to the custom mapping format')
        return parse_mapped(data, name, lane, PRESETS[input_format][lane], input_format)
    return parse


def _custom(data, name, lane, mapping):
    if mapping is None:
        raise ValueError('The custom format needs a field mapping')
    return parse_mapped(data, name, lane, mapping, 'mapped')


ADAPTERS = {adapter.input_format: adapter for adapter in (
    Adapter('zeek-dns-jsonl', ('dns',), 'Zeek DNS JSON Lines', 'dns.log', _native(parse_dns)),
    Adapter('squid-native', ('proxy',), 'Squid native access log', 'access.log', _native(parse_squid)),
    Adapter('ecs-jsonl', ('dns', 'proxy'), 'ECS JSON Lines export', 'export.jsonl', _preset('ecs-jsonl')),
    Adapter('splunk-cim-csv', ('dns', 'proxy'), 'Splunk CIM CSV export', 'export.csv', _preset('splunk-cim-csv')),
    Adapter('mapped', ('dns', 'proxy'), 'Custom CSV or JSON Lines mapping', 'export', _custom, custom_mapping=True),
)}
DEFAULT_FORMATS = {'dns': 'zeek-dns-jsonl', 'proxy': 'squid-native'}

# Elastic Common Schema names for contract fields, where the meaning fits.
# Normalized keys (query_key, host_key, url_key) are this project's matching keys
# and have no ECS equivalent; SIEM adapters derive them with the same normalizers.
ECS_FIELDS = {
    'common': {'timestamp_utc': '@timestamp', 'client_ip': 'source.ip'},
    'dns': {'query': 'dns.question.name', 'qtype_name': 'dns.question.type',
            'rcode_name': 'dns.response_code', 'answers': 'dns.answers.data'},
    'proxy': {'target': 'url.original', 'method': 'http.request.method',
              'http_status': 'http.response.status_code', 'port': 'url.port',
              'bytes': 'http.response.bytes', 'username': 'user.name',
              'content_type': 'http.response.mime_type'},
}
ECS_CATEGORY = {'dns': 'network', 'proxy': 'web'}


class SourceContractError(ValueError):
    """An adapter produced a report that does not meet its lane contract."""


def _fail(source, message):
    raise SourceContractError(f'{source} does not meet the source contract: {message}')


def validate(lane, report):
    """Check a source report against its lane contract and return it unchanged."""
    if lane not in LANES:
        raise SourceContractError('Unknown evidence lane: ' + str(lane))
    source = report.get('input_type', 'source') if isinstance(report, dict) else 'source'
    if not isinstance(report, dict):
        _fail(source, 'report must be an object')
    for key, kind in (('input_type', str), ('source_file', dict), ('events', list), ('issues', list), ('counts', dict)):
        if not isinstance(report.get(key), kind):
            _fail(source, f'report.{key} must be {kind.__name__}')
    for key, kind in (('name', str), ('sha256', str), ('size_bytes', int)):
        if not isinstance(report['source_file'].get(key), kind):
            _fail(source, f'source_file.{key} must be {kind.__name__}')
    for key in ('accepted_rows', 'rejected_rows'):
        if type(report['counts'].get(key)) is not int:
            _fail(source, f'counts.{key} must be an integer')
    required = {**COMMON_FIELDS, **LANES[lane].fields}
    for index, event in enumerate(report['events']):
        if not isinstance(event, dict):
            _fail(source, f'event {index} must be an object')
        for field, kinds in required.items():
            if field not in event or type(event[field]) not in kinds:
                _fail(source, f'event {index} field {field} is missing or has the wrong type')
        if event['event_type'] != lane:
            _fail(source, f'event {index} belongs to lane {event["event_type"]}, not {lane}')
        try:
            if not Decimal(event['timestamp_epoch']).is_finite():
                raise InvalidOperation
        except InvalidOperation:
            _fail(source, f'event {index} timestamp_epoch is not a finite number')
        if lane == 'proxy' and event['observation'] not in PROXY_OBSERVATIONS:
            _fail(source, f'event {index} observation must be one of {", ".join(PROXY_OBSERVATIONS)}')
    return report


def adapter_for(lane, input_format=None):
    input_format = input_format or DEFAULT_FORMATS.get(lane)
    adapter = ADAPTERS.get(input_format)
    if adapter is None or lane not in adapter.lanes:
        raise ValueError(f'Unsupported {lane} input format: {input_format}')
    return adapter


def formats_for(lane):
    """Input formats available for a lane, native format first."""
    return [adapter for adapter in ADAPTERS.values() if lane in adapter.lanes]


def parse_source(lane, data, name=None, input_format=None, mapping=None):
    """Read one source into a validated report for the given lane."""
    adapter = adapter_for(lane, input_format)
    report = adapter.parse(data, name or adapter.default_name, lane, mapping)
    if report.get('input_type') != adapter.input_format:
        raise SourceContractError(f'{adapter.input_format} adapter reported input_type {report.get("input_type")}')
    return validate(lane, report)


def ecs_view(lane, event):
    """Return the event's contract fields under their ECS names (a view, not stored)."""
    document = {'event': {'category': ECS_CATEGORY[lane]}}
    for field, path in {**ECS_FIELDS['common'], **ECS_FIELDS[lane]}.items():
        value = event.get(field)
        if value is None or value == '-':
            continue
        node = document
        *parents, leaf = path.split('.')
        for part in parents:
            node = node.setdefault(part, {})
        node[leaf] = value
    return document
