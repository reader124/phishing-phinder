# Phishing Phinder Main
# Sean Reading

import sys
import tkinter as tk
from tkinter import filedialog, messagebox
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
    from app.scoring.write_report import write_report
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
    from app.scoring.write_report import write_report


def select_eml_file(parent: tk.Misc) -> Path | None:
    """Open a file picker and return the selected .eml path, if any."""

    selected_file = filedialog.askopenfilename(
        parent=parent,
        title="Select an email file",
        filetypes=[("Email files", "*.eml"), ("All files", "*.*")],
    )

    return Path(selected_file) if selected_file else None


def create_report(eml_path: Path) -> str:
    """Run the email analysis pipeline and return its safety report."""

    if eml_path is None:
        return "No .eml file selected."

    try:
        mime_parts = parse_eml(eml_path)
    except (FileNotFoundError, ValueError, OSError) as error:
        return f"Could not parse {eml_path}: {error}"

    # print(f"MIME parts: {len(mime_parts)}")

    urls: list[str] = []
    linked_text_count = 0
    qr_code_count = 0
    attachment_safety_results: list[tuple[str, bool | str]] = []
    for part in mime_parts:
        part_name = part["content_type"].lower()

        # print(part["content_type"])

        if part_name == "text/html":
            url = extract_url(part)
            if url is not None:
                urls.append(url)
                linked_text_count += 1

        elif part_name.startswith("image/"):
            image = extract_image(part)
            if image is not None:
                is_qr_code = identify_qr_code(image)
                if is_qr_code:
                    qr_code_count += 1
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

    # print(urls)

    url_check_result = check_url_safety(urls)
    attachment_count = len(attachment_safety_results)
    unsafe_url_count = len(url_check_result.get("threats", []))
    unsafe_attachment_count = sum(
        result is not True and str(result).strip().lower() != "safe"
        for _, result in attachment_safety_results
    )
    indicator_count = unsafe_url_count + unsafe_attachment_count
    item_count = len(urls) + attachment_count
    phishing_probability = indicator_count / item_count if item_count else 0.0

    return write_report(
        linked_text_count,
        qr_code_count,
        url_check_result,
        attachment_count,
        attachment_safety_results,
        phishing_probability,
    )


def main() -> None:
    """Display the GUI used to select an email and show its safety report."""

    root = tk.Tk()
    root.title("Phishing Phinder")
    root.geometry("800x650")

    button_frame = tk.Frame(root)
    button_frame.pack(fill=tk.X, padx=12, pady=(12, 8))

    choose_button = tk.Button(button_frame, text="Choose Email", command=lambda: choose_email())
    choose_button.pack(side=tk.LEFT, padx=5)

    save_button = tk.Button(
        button_frame,
        text="Save Report",
        state=tk.DISABLED,
        command=lambda: save_report(),
    )
    save_button.pack(side=tk.LEFT, padx=5)

    report_display = tk.Text(root, wrap=tk.WORD, state=tk.DISABLED)
    report_display.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(12, 0), pady=(0, 12))

    scrollbar = tk.Scrollbar(root, command=report_display.yview)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 12), pady=(0, 12))
    report_display.configure(yscrollcommand=scrollbar.set)

    report_text = {"value": ""}

    def show_report(report: str, saveable: bool = False) -> None:
        report_display.configure(state=tk.NORMAL)
        report_display.delete("1.0", tk.END)
        report_display.insert(tk.END, report)
        report_display.configure(state=tk.DISABLED)
        if saveable:
            report_text["value"] = report
            save_button.configure(state=tk.NORMAL)

    def save_report() -> None:
        report = report_text["value"]
        if not report:
            return

        selected_file = filedialog.asksaveasfilename(
            parent=root,
            title="Save Safety Report",
            initialfile="email_safety_report",
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )
        if not selected_file:
            return

        try:
            Path(selected_file).write_text(report, encoding="utf-8")
        except OSError as error:
            messagebox.showerror("Save Report", f"Could not save the report:\n{error}", parent=root)
        else:
            messagebox.showinfo("Save Report", "Report saved successfully.", parent=root)

    def choose_email() -> None:
        eml_path = select_eml_file(root)
        if eml_path is not None:
            choose_button.configure(state=tk.DISABLED)
            save_button.configure(state=tk.DISABLED)
            show_report(f"Analyzing {eml_path}...\n")
            root.update_idletasks()
            try:
                show_report(create_report(eml_path), saveable=True)
            finally:
                choose_button.configure(state=tk.NORMAL)

    root.mainloop()


if __name__ == "__main__":
    main()
