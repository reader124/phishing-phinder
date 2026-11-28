"""Tests for checking MIME file attachments with VirusTotal."""

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.attachments.check_attachment_safety import (  # noqa: E402
    check_attachment_safety,
)


class FakeResponse:
    def __init__(self, body: dict) -> None:
        self.body = body

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self.body


def upload_response() -> FakeResponse:
    return FakeResponse({"data": {"id": "analysis-id"}})


def analysis_response(status: str, malicious: int = 0, suspicious: int = 0) -> FakeResponse:
    return FakeResponse(
        {
            "data": {
                "attributes": {
                    "status": status,
                    "stats": {
                        "malicious": malicious,
                        "suspicious": suspicious,
                    },
                }
            }
        }
    )


class TestCheckAttachmentSafety(unittest.TestCase):
    MIME_PART = {"filename": "document.pdf", "payload": b"file contents"}

    def test_safe_attachment_returns_true(self) -> None:
        with (
            patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-key"}),
            patch(
                "app.attachments.check_attachment_safety.requests.post",
                return_value=upload_response(),
            ) as post,
            patch(
                "app.attachments.check_attachment_safety.requests.get",
                return_value=analysis_response("completed"),
            ) as get,
        ):
            result = check_attachment_safety(self.MIME_PART)

        self.assertTrue(result)
        post.assert_called_once()
        get.assert_called_once()

    def test_malicious_attachment_returns_false(self) -> None:
        with (
            patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-key"}),
            patch(
                "app.attachments.check_attachment_safety.requests.post",
                return_value=upload_response(),
            ),
            patch(
                "app.attachments.check_attachment_safety.requests.get",
                return_value=analysis_response("completed", malicious=1),
            ),
        ):
            result = check_attachment_safety(self.MIME_PART)

        self.assertIsInstance(result, str)
        self.assertIn("malicious", result)

    def test_pending_analysis_is_polled_until_completed(self) -> None:
        with (
            patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-key"}),
            patch(
                "app.attachments.check_attachment_safety.requests.post",
                return_value=upload_response(),
            ),
            patch(
                "app.attachments.check_attachment_safety.requests.get",
                side_effect=[analysis_response("queued"), analysis_response("completed")],
            ) as get,
            patch("app.attachments.check_attachment_safety.time.sleep") as sleep,
        ):
            self.assertTrue(check_attachment_safety(self.MIME_PART))

        self.assertEqual(get.call_count, 2)
        sleep.assert_called_once()

    def test_missing_api_key_returns_false_without_uploading(self) -> None:
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("app.attachments.check_attachment_safety.requests.post") as post,
        ):
            result = check_attachment_safety(self.MIME_PART)

        self.assertIsInstance(result, str)
        self.assertIn("VIRUSTOTAL_API_KEY", result)

        post.assert_not_called()

    def test_missing_payload_returns_false_without_uploading(self) -> None:
        with (
            patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-key"}),
            patch("app.attachments.check_attachment_safety.requests.post") as post,
        ):
            result = check_attachment_safety({"filename": "empty.bin"})

        self.assertIsInstance(result, str)
        self.assertIn("payload", result)

        post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
