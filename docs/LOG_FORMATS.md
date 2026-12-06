# Log formats and field mapping

Every log file belongs to one evidence lane: `dns` or `proxy`. Choose its format
when you create an investigation (web form) or with `--dns-format` /
`--proxy-format` (CLI). All formats produce the same normalized events, so
matching, the timeline, findings and reports do not depend on the format.

| Format | Lane | Use it for |
| --- | --- | --- |
| `zeek-dns-jsonl` (default) | dns | Zeek `dns.log` in JSON Lines |
| `squid-native` (default) | proxy | Squid native `access.log` |
| `ecs-jsonl` | dns, proxy | JSON Lines exported from Elastic or any tool using the Elastic Common Schema |
| `splunk-cim-csv` | dns, proxy | CSV exported from a Splunk search over the CIM **Network Resolution** (dns) or **Web** (proxy) data model |
| `mapped` | dns, proxy | Any other CSV or JSON Lines export, with your own field mapping |

The bundled examples carry the same events as the Zeek/Squid fixtures in each
export format: `examples/dns-ecs.jsonl`, `examples/proxy-ecs.jsonl`,
`examples/dns-splunk-cim.csv` and `examples/proxy-splunk-cim.csv`.

## Presets

| Lane field | `ecs-jsonl` | `splunk-cim-csv` |
| --- | --- | --- |
| dns: timestamp | `@timestamp` | `_time` |
| dns: client_ip | `source.ip` | `src` |
| dns: query | `dns.question.name` | `query` |
| dns: response code | `dns.response_code` (name) | `reply_code` (name) |
| proxy: timestamp | `@timestamp` | `_time` |
| proxy: client_ip | `source.ip` | `src` |
| proxy: url | `url.original` | `url` |
| proxy: host | `url.domain` | `dest` |
| proxy: method | `http.request.method` | `http_method` |
| proxy: http_status | `http.response.status_code` | `status` |
| proxy: action | `event.action` | `action` |
| proxy: denied when action is | `blocked`, `denied` | `blocked` |

For Splunk, export the search results as CSV and keep the `_time` column. Splunk
writes it as ISO 8601 with a time zone offset, which is what the preset expects.
Rename fields in the search (`| rename ...`) if your data uses other names, or use
a custom mapping.

## Custom mapping

The mapping is a JSON object. Each lane field names a CSV column or a JSON path:

```json
{
  "format": "csv",
  "fields": {
    "timestamp": "time",
    "client_ip": "src_ip",
    "url": "request_url",
    "host": "dest_host",
    "method": "verb",
    "http_status": "status",
    "action": "disposition"
  },
  "timestamp_format": "auto",
  "denied_values": ["blocked", "denied"]
}
```

| Key | Meaning |
| --- | --- |
| `format` | `csv` (first row is the header) or `jsonl` (one JSON object per line). |
| `fields` | Lane field to column name or JSON path. |
| `timestamp_format` | `auto` (default), `epoch`, `epoch_ms` or `iso8601`. |
| `denied_values` | Proxy only. Values of `action` that mean the proxy denied the request. Case is ignored. Needs an `action` mapping. |

Lane fields:

| Lane | Required | Optional |
| --- | --- | --- |
| dns | `timestamp`, `client_ip`, `query` | `rcode` (number), `rcode_name` |
| proxy | `timestamp`, `client_ip`, `http_status`, and `url` or `host` (at least one) | `method`, `action` |

JSON paths may be dotted (`source.ip`). A key that itself contains dots is tried
first, so flattened exports also work.

## Rules that protect the evidence

- **Time zones are required.** ISO 8601 timestamps without an offset are rejected,
  not guessed. Export them with `Z` or an offset such as `+03:00`.
- **Rows that cannot be read are kept as issues** with their line number, like the
  native parsers. They are counted as rejected rows and never silently dropped.
- **A mapping that does not fit the file stops the upload.** A missing column in the
  CSV header, invalid JSON or a missing required field is reported before the
  investigation is queued.
- **The mapping is saved in the report** next to the file's SHA-256, so the reader
  can see how each record was interpreted.
- **Host-only proxy records** (no URL) can support host matches only. They are
  marked with a warning, and a full-URL match is not claimed.
- **Missing request method** is recorded as `-` with a warning. CONNECT records with
  a 2xx status are reported as tunnels, as in Squid.
- Multi-line quoted CSV values are not supported. The file limit is 10 MiB and the
  line limit 1 MiB, as for native logs.

## CLI

```powershell
python -m ioc_analyzer.unified examples/message.eml --dns examples/dns-ecs.jsonl --dns-format ecs-jsonl --output result.json
python -m ioc_analyzer.unified examples/message.eml --proxy export.csv --proxy-format mapped --proxy-mapping proxy-map.json --output result.json
```
