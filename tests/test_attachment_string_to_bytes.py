"""Tests for converting string attachment payloads to bytes."""

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.attachments.attachment_string_to_bytes import (  # noqa: E402
    attachment_string_to_bytes,
)


class TestAttachmentStringToBytes(unittest.TestCase):
    def test_string_is_encoded_as_utf8_bytes(self) -> None:
        self.assertEqual(attachment_string_to_bytes("print('hello')"), b"print('hello')")

    def test_unicode_string_is_encoded_as_utf8_bytes(self) -> None:
        value = "print('こんにちは')"

        result = attachment_string_to_bytes(value)

        self.assertEqual(result, value.encode("utf-8"))
        self.assertIsInstance(result, bytes)

    def test_non_string_payload_raises_type_error(self) -> None:
        with self.assertRaises(TypeError):
            attachment_string_to_bytes(b"already bytes")


if __name__ == "__main__":
    unittest.main()
