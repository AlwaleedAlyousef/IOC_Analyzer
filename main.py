import argparse
import json
import os
import re
import sys

from datetime import datetime, timezone
from pathlib import Path

import requests


# VirusTotal API endpoint for querying file reports.
VIRUSTOTAL_FILES_URL = "https://www.virustotal.com/api/v3/files"


def is_valid_sha256(value):
    """Return True if the input is a valid SHA-256 hexadecimal string."""
    return re.fullmatch(r"[a-fA-F0-9]{64}", value) is not None


def timestamp_to_utc(value):
    """Convert a Unix timestamp to an ISO 8601 UTC string."""
    if value is None:
        return None

    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def get_file_report(file_hash, api_key):
    """Retrieve an existing VirusTotal report for a file hash."""
    url = f"{VIRUSTOTAL_FILES_URL}/{file_hash}"

    headers = {
        "x-apikey": api_key,
    }

    return requests.get(url, headers=headers, timeout=15, allow_redirects=False)


def save_report(report, file_hash, output_dir="reports"):
    """Save the report as a JSON file."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output_path = output_dir / f"{file_hash}_{timestamp}.json"

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)

    return output_path


def main():
    parser = argparse.ArgumentParser(
        description="Look up a SHA-256 hash on VirusTotal."
    )

    parser.add_argument(
        "--hash",
        required=True,
        help="The SHA-256 hash to look up.",
    )

    parser.add_argument("--output-dir", default="reports", help="Report directory.")

    args = parser.parse_args()
    file_hash = args.hash.strip().lower()

    # 1. Validate the input.
    if not is_valid_sha256(file_hash):
        print(
            "Error: Please provide a valid SHA-256 hash "
            "(64 hexadecimal characters)."
        )
        return 1

    # 2. Read the API key from the environment.
    api_key = os.getenv("VT_API_KEY", "").strip()

    if not api_key:
        print("Error: VT_API_KEY environment variable is not set.")
        return 1

    print("Looking up the hash on VirusTotal...")

    # 3. Send the request.
    try:
        response = get_file_report(file_hash, api_key)

    except requests.exceptions.Timeout:
        print("Error: The request timed out. Please try again.")
        return 1

    except requests.exceptions.RequestException:
        print("Error: Could not connect to VirusTotal.")
        return 1

    # 4. Handle common HTTP responses.
    if response.status_code == 404:
        print("No existing report was found for this hash.")
        print("This does not mean the file is safe.")
        report = {
            "schema_version": "1.0",
            "indicator_type": "sha256",
            "indicator": file_hash,
            "source": "VirusTotal",
            "lookup_status": "not_found",
            "lookup_time_utc": datetime.now(timezone.utc).isoformat(),
            "note": "No existing report; this does not mean the file is safe.",
        }
        try:
            output_path = save_report(report, file_hash, args.output_dir)
        except OSError:
            print("Error: Could not save the report.")
            return 1
        print(f"Report saved to: {output_path}")
        return 0

    if response.status_code == 401:
        print("Error: Authentication failed. Check your API key.")
        return 1

    if response.status_code == 403:
        print("Error: Your account is not allowed to make this request.")
        return 1

    if response.status_code == 429:
        print("Error: API request limit reached. Try again later.")
        return 1

    if response.status_code != 200:
        print(f"Error: VirusTotal returned HTTP {response.status_code}.")
        return 1

    # 5. Read the JSON response.
    try:
        data = response.json()
        resource = data["data"]
        if resource.get("type") != "file" or resource.get("id") != file_hash:
            raise ValueError("Report identity does not match the requested SHA-256.")
        attributes = resource["attributes"]
        if "sha256" in attributes and attributes["sha256"] != file_hash:
            raise ValueError("Conflicting SHA-256 in report attributes.")

        if not isinstance(attributes, dict):
            raise TypeError("Unexpected attributes format.")

    except (ValueError, KeyError, TypeError, AttributeError):
        print("Error: VirusTotal returned an unexpected response.")
        return 1

    stats = attributes.get("last_analysis_stats")

    if stats is not None and (
        not isinstance(stats, dict)
        or any(type(value) is not int or value < 0 for value in stats.values())
    ):
        print("Error: VirusTotal returned invalid analysis statistics.")
        return 1

    # 6. Build our own report from the returned data.
    report = {
        "schema_version": "1.0",
        "source_report_id": resource["id"],
        "indicator_type": "sha256",
        "indicator": file_hash,
        "source": "VirusTotal",
        "lookup_status": "found",
        "lookup_time_utc": datetime.now(timezone.utc).isoformat(),
        "last_analysis_time_utc": timestamp_to_utc(
            attributes.get("last_analysis_date")
        ),
        "file_name": attributes.get("meaningful_name"),
        "analysis_stats": stats,
        "note": (
            "Detection results are evidence for review, "
            "not a final determination of file safety."
        ),
    }

    # 7. Save the report.
    try:
        output_path = save_report(report, file_hash, args.output_dir)

    except OSError:
        print("Error: Could not save the report.")
        return 1

    # 8. Show a short summary.
    print("\n--- VirusTotal Report ---")
    print(f"SHA-256: {report['indicator']}")
    print(f"File name: {report['file_name'] or 'Not available'}")
    print(
        "Last analysis (UTC): "
        f"{report['last_analysis_time_utc'] or 'Not available'}"
    )

    if stats is None:
        print("Analysis statistics: Not available")
    else:
        print(f"Malicious: {stats.get('malicious', 'Not available')}")
        print(f"Suspicious: {stats.get('suspicious', 'Not available')}")
        print(f"Undetected: {stats.get('undetected', 'Not available')}")
        print(f"Harmless: {stats.get('harmless', 'Not available')}")

    print(f"\nReport saved to: {output_path}")
    print("Note: Review the evidence; this is not a final safety verdict.")

    return 0


if __name__ == "__main__":
    sys.exit(main())