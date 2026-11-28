"""Check MIME file attachments with the VirusTotal API."""

from collections.abc import Mapping
import os
import time
from typing import Any

import requests


VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3"
MAX_DIRECT_UPLOAD_SIZE = 32 * 1024 * 1024
POLL_INTERVAL_SECONDS = 15
MAX_POLL_ATTEMPTS = 20


def check_attachment_safety(mime_part: Mapping[str, Any]) -> bool | str:
    """Return whether the file payload in *mime_part* is safe.

    ``mime_part`` should be a dictionary returned by
    :func:`app.email.mime_parser.parse_eml`.  The decoded file bytes must be
    in its ``payload`` field and the optional ``filename`` field is used for
    the upload name.  A file is considered unsafe when VirusTotal reports at
    least one malicious or suspicious engine result.  Invalid input, missing
    configuration, incomplete analyses, and API errors return an explanation.

    The file is uploaded to VirusTotal for analysis.  Do not use this helper
    for attachments containing confidential or sensitive information.
    """

    if not isinstance(mime_part, Mapping):
        return "MIME part must be a mapping."

    payload = mime_part.get("payload")
    if isinstance(payload, bytearray):
        payload = bytes(payload)
    if not isinstance(payload, bytes) or not payload:
        return "MIME part does not contain a non-empty decoded file payload."

    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return "VIRUSTOTAL_API_KEY is not set."

    filename = mime_part.get("filename")
    if not isinstance(filename, str) or not filename.strip():
        filename = "attachment"

    headers = {"x-apikey": api_key, "accept": "application/json"}

    try:
        upload_url = f"{VIRUSTOTAL_API_URL}/files"
        if len(payload) > MAX_DIRECT_UPLOAD_SIZE:
            response = requests.get(
                f"{VIRUSTOTAL_API_URL}/files/upload_url",
                headers=headers,
                timeout=30,
            )
            response.raise_for_status()
            upload_url = response.json()["data"]

        response = requests.post(
            upload_url,
            headers=headers,
            files={"file": (filename, payload)},
            timeout=60,
        )
        response.raise_for_status()
        analysis_id = response.json()["data"]["id"]

        return _analysis_is_safe(analysis_id, headers)
    except (KeyError, TypeError, ValueError, requests.exceptions.RequestException) as error:
        return f"VirusTotal check failed: {error}"


def _analysis_is_safe(analysis_id: str, headers: Mapping[str, str]) -> bool | str:
    """Poll a VirusTotal analysis and return its completed safety result."""

    if not isinstance(analysis_id, str) or not analysis_id:
        return "VirusTotal did not return a valid analysis ID."

    for attempt in range(MAX_POLL_ATTEMPTS):
        response = requests.get(
            f"{VIRUSTOTAL_API_URL}/analyses/{analysis_id}",
            headers=headers,
            timeout=30,
        )
        response.raise_for_status()
        data = response.json()["data"]
        attributes = data["attributes"]
        status = attributes.get("status")

        if status == "completed":
            stats = attributes.get("stats", {})
            if not isinstance(stats, Mapping):
                return "VirusTotal completed the analysis without returning detection statistics."
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            if malicious or suspicious:
                return f"VirusTotal detected threats: {malicious} malicious and {suspicious} suspicious result(s)."
            return True
        if status in {"failed", "cancelled"}:
            return f"VirusTotal analysis {status}."

        if attempt < MAX_POLL_ATTEMPTS - 1:
            time.sleep(POLL_INTERVAL_SECONDS)

    return "VirusTotal analysis did not complete before the polling limit."
