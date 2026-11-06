"""Conservative normalization and text extraction with original character spans."""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit
import idna

POLICY = "normalization-v1"
# Text candidates only. MIME and HTML parsing are intentionally a later milestone.
CANDIDATE = re.compile(
    r"(?:https?|hxxps?)://[^\s<>\"']+"
    r"|(?<![\w])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![\w])"
    r"|(?<![\w])(?:\d{1,3}(?:\[\.\]|\.)){3}\d{1,3}(?![\w.])"
    r"|(?<![\w])(?:[\w-]+(?:\[\.\]|\.))+[\w-]{2,63}(?![\w])",
    re.IGNORECASE,
)

def refang(value):
    value = re.sub(r"^hxxps:", "https:", value, flags=re.I)
    value = re.sub(r"^hxxp:", "http:", value, flags=re.I)
    return value.replace("[.]", ".")

def host_key(value):
    value = value.removesuffix(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if re.fullmatch(r"[0-9.]+", value):
            raise ValueError("Invalid IPv4 address")
    try:
        result = idna.encode(value, uts46=True, transitional=False,
                             std3_rules=True).decode("ascii").lower()
    except idna.IDNAError as exc:
        raise ValueError("Invalid IDN/domain") from exc
    if "." not in result:
        raise ValueError("Single-label hosts unsupported in v0.1")
    return result

def normalize(value):
    raw = value
    value = refang(value)
    if any(ord(c) < 32 or c.isspace() for c in value):
        raise ValueError("Whitespace/control character in observable")
    transformations = ["refang"] if value != raw else []
    if re.match(r"^[a-z][a-z0-9+.-]*://", value, re.I):
        if "\\" in value or re.search(r"%(?![0-9a-fA-F]{2})", value):
            raise ValueError("Ambiguous backslash or invalid percent escape")
        try:
            parts = urlsplit(value)
            port = parts.port
            hostname = parts.hostname
        except ValueError as exc:
            raise ValueError("Invalid URL authority") from exc
        if parts.scheme.lower() not in {"http", "https"} or not hostname:
            raise ValueError("Only absolute HTTP(S) URLs are supported")
        if parts.netloc.endswith(":"):
            raise ValueError("Empty port")
        host = host_key(hostname)
        # Preserve userinfo; never mistake it for the destination host.
        userinfo = parts.netloc.rsplit("@", 1)[0] + "@" if "@" in parts.netloc else ""
        authority = userinfo + (f"[{host}]" if ":" in host else host)
        if port is not None:
            authority += f":{port}"
        normalized = urlunsplit((parts.scheme.lower(), authority,
                                 parts.path, parts.query, parts.fragment))
        # Conservative key: preserve explicit port, path/query casing and order.
        match_key = urlunsplit((parts.scheme.lower(), authority,
                                parts.path, parts.query, ""))
        kind = "url"
    elif re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value):
        kind = {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]
        normalized = match_key = value.lower()
        host = None
    else:
        try:
            normalized = str(ipaddress.ip_address(value))
            kind = "ip"
        except ValueError:
            normalized = host_key(value)
            kind = "domain"
        match_key = normalized
        host = normalized if kind == "domain" else None
    if normalized != value:
        transformations.append("canonicalize")
    return dict(kind=kind, normalized=normalized, match_key=match_key,
                host=host, transformations=transformations, policy=POLICY)

def extract(text, source="text"):
    occurrences, issues = [], []
    for candidate in CANDIDATE.finditer(text):
        raw = candidate.group()
        # Do not silently strip URL punctuation: it may be meaningful.
        try:
            item = normalize(raw)
        except ValueError as exc:
            issues.append(dict(raw=raw, start=candidate.start(), reason=str(exc)))
            continue
        item.update(raw=raw, source=source, start=candidate.start(),
                    end=candidate.end(), line=text.count("\n", 0, candidate.start()) + 1)
        if item["kind"] == "url" and raw[-1] in ".,;!?)":
            item["warning"] = "Trailing punctuation retained; review the source."
        occurrences.append(item)
    return dict(schema_version="0.1", policy=POLICY, occurrences=occurrences,
                issues=issues, note="Extracted observables are not verdicts of maliciousness.")
