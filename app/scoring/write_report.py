"""Create and display a safety report for a parsed email."""

from __future__ import annotations

from typing import Any


def _is_safe_result(result: Any) -> bool:
    """Return whether a safety result represents a safe item."""

    return result is True or (isinstance(result, str) and result.strip().lower() == "safe")


def _format_probability(probability: float | str) -> str:
    """Format a probability supplied as either a decimal or percentage."""

    if isinstance(probability, str):
        return probability

    percentage = probability * 100 if 0 <= probability <= 1 else probability
    return f"{percentage:.1f}%"


def write_report(
    linked_text_count: int,
    qr_code_count: int,
    url_check_result: dict[str, Any],
    attachment_count: int,
    attachment_safety_results: list[tuple[str, bool | str]],
    phishing_probability: float | str,
    
) -> str:
    """Build and return a safety report for an email.

    ``url_check_result`` is the response from ``check_url_safety``. URLs not
    present in its ``threats`` list are reported as safe. Attachment results
    are the ``(filename, result)`` pairs returned by the attachment scanner.
    """

    threats = url_check_result.get("threats", []) if isinstance(url_check_result, dict) else []
    threat_count = len(threats) if isinstance(threats, list) else 0
    safe_url_count = max(linked_text_count + qr_code_count - threat_count, 0)
    threat_lines = [
        f"  - {threat.get('url', 'Unknown URL')}: {', '.join(threat.get('threatTypes', [])) or 'threat detected'}"
        for threat in threats
        if isinstance(threat, dict)
    ]

    attachment_lines = []
    for filename, result in attachment_safety_results:
        status = "SAFE" if _is_safe_result(result) else f"UNSAFE / NOT VERIFIED ({result})"
        attachment_lines.append(f"  - {filename}: {status}")

    report = "\n".join(
        [
            "EMAIL SAFETY REPORT",
            "=" * 20,
            "",
            "LINKS AND QR CODES",
            f"Linked text links: {linked_text_count}",
            f"Images containing QR codes: {qr_code_count}",
            f"Safe links/QR codes: {safe_url_count}",
            f"Unsafe links/QR codes: {threat_count}",
            *(threat_lines or ["  - No unsafe links or QR codes reported"]),
            "",
            "FILE ATTACHMENTS",
            f"Number of attachments: {attachment_count}",
            *(attachment_lines or ["  - None"]),
            "",
            "PHISHING ASSESSMENT",
            f"Probability email is phishing: {_format_probability(phishing_probability)}",
            f"Probability email is legitimate: {_format_probability(100 - float(phishing_probability) if isinstance(phishing_probability, (int, float)) and phishing_probability > 1 else 1 - float(phishing_probability) if isinstance(phishing_probability, (int, float)) else 'not provided')}",
            "",
        ]
    )

    return report
