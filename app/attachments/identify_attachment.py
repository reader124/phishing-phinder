"""Identify file attachments in parsed MIME parts."""

from collections.abc import Mapping
from typing import Any


def identify_attachment(mime_part: Mapping[str, Any]) -> bool:
    """Return whether *mime_part* contains a file attachment.

    ``mime_part`` is expected to be one of the dictionaries returned by
    :func:`app.email.mime_parser.parse_eml`.  Multipart container parts are
    not attachments.  A leaf part is considered an attachment when it is
    explicitly marked with ``Content-Disposition: attachment`` or has a
    filename parameter.
    """

    if not isinstance(mime_part, Mapping):
        return False

    if mime_part.get("is_multipart") is True:
        return False

    disposition = mime_part.get("content_disposition")
    if isinstance(disposition, str) and disposition.strip().lower() == "attachment":
        return True

    filename = mime_part.get("filename")
    return isinstance(filename, str) and bool(filename.strip())
