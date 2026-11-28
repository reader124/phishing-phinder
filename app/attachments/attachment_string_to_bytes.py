"""Convert text attachment payloads to bytes for file scanning."""


def attachment_string_to_bytes(attachment: str) -> bytes:
    """Return the UTF-8 encoded bytes for a string attachment.

    Raise ``TypeError`` when *attachment* is not a string so callers do not
    accidentally convert unrelated values into file content.
    """

    if not isinstance(attachment, str):
        raise TypeError("Attachment payload must be a string.")

    return attachment.encode("utf-8")
