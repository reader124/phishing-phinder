# Phishing Phinder Main
# Sean Reading

import sys
import tkinter as tk
from tkinter import filedialog
from pathlib import Path


# Support both ``python -m app.main`` from the project root and
# ``python app/main.py``.
try:
    from app.attachments.attachment_string_to_bytes import attachment_string_to_bytes
    from app.attachments.check_attachment_safety import check_attachment_safety
    from app.attachments.identify_attachment import identify_attachment
    from app.email.mime_parser import parse_eml
    from app.images.identify_qr_code import identify_qr_code
    from app.images.image_parser import extract_image
    from app.images.qr_to_url import qr_to_url
    from app.urls.check_url_safety import check_url_safety
    from app.urls.url_parser import extract_url
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from app.attachments.attachment_string_to_bytes import attachment_string_to_bytes
    from app.attachments.check_attachment_safety import check_attachment_safety
    from app.attachments.identify_attachment import identify_attachment
    from app.email.mime_parser import parse_eml
    from app.images.identify_qr_code import identify_qr_code
    from app.images.image_parser import extract_image
    from app.images.qr_to_url import qr_to_url
    from app.urls.check_url_safety import check_url_safety
    from app.urls.url_parser import extract_url


def select_eml_file() -> Path | None:
    """Open a file picker and return the selected .eml path, if any."""

    root = tk.Tk()
    root.withdraw()
    try:
        selected_file = filedialog.askopenfilename(
            title="Select an email file",
            filetypes=[("Email files", "*.eml"), ("All files", "*.*")],
        )
    finally:
        root.destroy()

    return Path(selected_file) if selected_file else None


def main() -> None:
    eml_path = select_eml_file()
    if eml_path is None:
        print("No .eml file selected.")
        return

    try:
        mime_parts = parse_eml(eml_path)
    except (FileNotFoundError, ValueError, OSError) as error:
        print(f"Could not parse {eml_path}: {error}")
        return

    # print(f"MIME parts: {len(mime_parts)}")

    urls: list[str] = []
    attachment_safety_results: list[tuple[str, bool | str]] = []
    for part in mime_parts:
        part_name = part["content_type"].lower()

        # print(part["content_type"])

        if part_name == "text/html":
            url = extract_url(part)
            if url is not None:
                urls.append(url)

        elif part_name.startswith("image/"):
            image = extract_image(part)
            if image is not None:
                is_qr_code = identify_qr_code(image)
                if is_qr_code:
                    url = qr_to_url(image)
                    if url is not None:
                        urls.append(url)

        elif identify_attachment(part):
            filename = part.get("filename") or "attachment"
            attachment_for_scan = dict(part)
            if isinstance(attachment_for_scan.get("payload"), str):
                attachment_for_scan["payload"] = attachment_string_to_bytes(
                    attachment_for_scan["payload"]
                )
            is_safe = check_attachment_safety(attachment_for_scan)
            attachment_safety_results.append((filename, is_safe))

    print(urls)

    url_check_result = check_url_safety(urls)
    
    print(url_check_result)

    print(attachment_safety_results)


if __name__ == "__main__":
    main()
