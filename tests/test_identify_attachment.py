"""Tests for identifying file attachments in MIME parts."""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.attachments.identify_attachment import identify_attachment  # noqa: E402


class TestIdentifyAttachment(unittest.TestCase):
    def test_attachment_disposition_is_identified(self) -> None:
        mime_part = {
            "content_disposition": "attachment",
            "filename": "report.pdf",
            "is_multipart": False,
        }

        self.assertTrue(identify_attachment(mime_part))

    def test_filename_identifies_leaf_part_without_attachment_disposition(self) -> None:
        mime_part = {
            "content_disposition": "inline",
            "filename": "logo.png",
            "is_multipart": False,
        }

        self.assertTrue(identify_attachment(mime_part))

    def test_multipart_container_is_not_an_attachment(self) -> None:
        mime_part = {
            "content_disposition": "attachment",
            "filename": "archive.zip",
            "is_multipart": True,
        }

        self.assertFalse(identify_attachment(mime_part))

    def test_part_without_filename_or_attachment_disposition_is_not_attachment(self) -> None:
        mime_part = {
            "content_disposition": "inline",
            "filename": None,
            "is_multipart": False,
        }

        self.assertFalse(identify_attachment(mime_part))

    def test_invalid_input_is_not_an_attachment(self) -> None:
        self.assertFalse(identify_attachment(None))


if __name__ == "__main__":
    unittest.main()
