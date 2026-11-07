"""Offline UTF-8 text extraction CLI; no enrichment imports or requests."""
import argparse
import hashlib
import json
from pathlib import Path
from .core import extract
from .email_input import extract_eml

MAX_BYTES = 10 * 1024 * 1024

def main(argv=None):
    parser = argparse.ArgumentParser(description='Extract observables locally from UTF-8 text or EML')
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.input.resolve() == args.output.resolve():
            raise ValueError('Output must differ from input')
        with args.input.open('rb') as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError('Input exceeds 10 MiB limit')
        is_email = args.input.suffix.lower() == '.eml'
        report = extract_eml(data, args.input.name) if is_email else extract(data.decode('utf-8-sig'), args.input.name)
        report['source_file'] = {
            'name': args.input.name, 'sha256': hashlib.sha256(data).hexdigest(),
            'size_bytes': len(data), 'encoding': 'MIME per-part charset' if is_email else 'utf-8-sig',
            'offset_unit': ('Unicode characters in decoded section' if is_email else 'Unicode characters in decoded text') + ', zero-based, end-exclusive',
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        # Exclusive creation prevents silently replacing existing evidence/reports.
        with args.output.open('x', encoding='utf-8') as stream:
            json.dump(report, stream, indent=2, ensure_ascii=False)
    except (OSError, UnicodeError, ValueError) as exc:
        parser.exit(1, f'Input/output error: {exc}\n')
    print(f"Extracted {len(report['occurrences'])} occurrences; {len(report['issues'])} issues.")
    print(f'Report: {args.output}')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
