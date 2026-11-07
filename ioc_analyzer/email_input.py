"""Offline MIME input. Positions refer to decoded sections, never raw byte offsets."""
import hashlib
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from .core import extract

MAX_BYTES = 10 * 1024 * 1024
MAX_PARTS = 200
SELECTED_HEADERS = {"from", "to", "reply-to", "return-path", "subject", "received",
                    "authentication-results", "message-id", "date"}

class HTMLSections(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.segments = []
        self.hidden = []
        self.index = 0
    def handle_starttag(self, tag, attrs):
        self.index += 1
        if tag in {"script", "style"}:
            self.hidden.append(tag)
        if not self.hidden and tag == "a":
            for name, value in attrs:
                if name == "href" and value:
                    self.segments.append((f"href-{self.index}", value))
    def handle_endtag(self, tag):
        if self.hidden and tag == self.hidden[-1]:
            self.hidden.pop()
    def handle_data(self, data):
        self.index += 1
        if not self.hidden and data.strip():
            self.segments.append((f"text-{self.index}", data))

def extract_eml(data, source="message.eml"):
    if len(data) > MAX_BYTES:
        raise ValueError("EML exceeds 10 MiB limit")
    message = BytesParser(policy=policy.default).parsebytes(data)
    report = dict(schema_version="0.2", input_type="eml", source=source,
                  artifact_sha256=hashlib.sha256(data).hexdigest(),
                  headers=[], sections=[], occurrences=[], issues=[],
                  note="Observables are not maliciousness verdicts. Header authentication claims are unverified.")
    def section(section_id, text, context):
        report["sections"].append(dict(id=section_id, text=text, context=context))
        result = extract(text, source)
        for item in result["occurrences"]:
            item.update(section_id=section_id, context=context,
                        offset_basis="decoded_section_characters")
            report["occurrences"].append(item)
        for issue in result["issues"]:
            issue["section_id"] = section_id
            report["issues"].append(issue)
    for index, (name, value) in enumerate(message.items()):
        if name.lower() in SELECTED_HEADERS:
            decoded = str(value)
            report["headers"].append(dict(name=name, value=decoded,
                                           trust="unverified_message_content"))
            section(f"header-{index}", decoded, "header:" + name.lower())
    parts = list(message.walk())
    if len(parts) > MAX_PARTS:
        raise ValueError("EML exceeds 200 MIME parts limit")
    for index, part in enumerate(parts):
        for defect in part.defects:
            report["issues"].append(dict(part=index, reason=type(defect).__name__))
        # Attached messages/binary files are not silently treated as the parent body.
        if part.get_content_disposition() == "attachment" or part.get_content_type() == "message/rfc822":
            report["issues"].append(dict(part=index, reason="Attachment not analyzed"))
            continue
        if part.is_multipart():
            continue
        if part.get_content_type() not in {"text/plain", "text/html"}:
            report["issues"].append(dict(part=index, reason="Unsupported MIME type"))
            continue
        # Skip descendants of attached/nested messages as well.
        def is_body_descendant(root, target):
            if root.get_content_disposition() == "attachment" or root.get_content_type() == "message/rfc822":
                return False
            if root is target:
                return True
            return root.is_multipart() and any(is_body_descendant(p, target) for p in root.iter_parts())
        if not is_body_descendant(message, part):
            continue
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "ascii"
        try:
            text = payload.decode(charset, errors="strict")
        except (LookupError, UnicodeError):
            text = payload.decode("utf-8", errors="replace")
            report["issues"].append(dict(part=index, reason="Charset decode fallback; text may be lossy"))
        if part.get_content_type() == "text/plain":
            section(f"part-{index}-plain", text, "body:plain")
        else:
            parser = HTMLSections()
            parser.feed(text)
            parser.close()
            for segment_id, value in parser.segments:
                section(f"part-{index}-{segment_id}", value,
                        "body:html:" + segment_id.split("-")[0])
        # Transfer-decoding defects can be added when get_payload is called.
        existing = {(x.get("part"), x["reason"]) for x in report["issues"]}
        for defect in part.defects:
            if (index, type(defect).__name__) not in existing:
                report["issues"].append(dict(part=index, reason=type(defect).__name__))
    return report
