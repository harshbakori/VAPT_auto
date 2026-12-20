from __future__ import annotations

import html
import re
import shutil
import subprocess
from pathlib import Path


CSS = """
body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; margin: 32px; color: #1a1a1a; line-height: 1.5; }
h1 { border-bottom: 3px solid #2563eb; padding-bottom: 8px; }
h2 { margin-top: 32px; border-bottom: 1px solid #ddd; padding-bottom: 4px; }
h3 { margin-top: 24px; }
table { border-collapse: collapse; width: 100%; margin: 16px 0; font-size: 14px; }
th, td { border: 1px solid #ccc; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f3f4f6; }
pre { background: #f6f8fa; border: 1px solid #ddd; padding: 12px; white-space: pre-wrap; word-break: break-word; font-size: 12px; }
code { background: #f3f4f6; padding: 1px 4px; border-radius: 3px; font-size: 12px; }
blockquote { border-left: 4px solid #f59e0b; background: #fffbeb; padding: 8px 12px; margin: 12px 0; }
hr { border: 0; border-top: 1px solid #ddd; margin: 24px 0; }
ul, ol { padding-left: 24px; }
li { margin: 2px 0; }
footer { margin-top: 40px; font-size: 11px; color: #666; }
@media print { body { margin: 12mm; } h2 { page-break-after: avoid; } pre { white-space: pre-wrap; } }
"""


def _inline(text: str) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", escaped)
    return escaped


def markdown_to_html(md_text: str, title: str = "VAPT Report") -> str:
    lines = md_text.splitlines()
    out: list[str] = []
    i = 0
    in_code = False
    code_lines: list[str] = []
    list_type: str | None = None
    paragraph: list[str] = []

    def close_list():
        nonlocal list_type
        if list_type:
            out.append(f"</{list_type}>")
            list_type = None

    def flush_paragraph():
        if paragraph:
            out.append("<p>" + _inline(" ".join(paragraph)) + "</p>")
            paragraph.clear()

    while i < len(lines):
        line = lines[i]

        if line.strip().startswith("```"):
            if in_code:
                out.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")
                code_lines = []
                in_code = False
            else:
                flush_paragraph()
                close_list()
                in_code = True
            i += 1
            continue
        if in_code:
            code_lines.append(line)
            i += 1
            continue

        # Tables
        if line.strip().startswith("|"):
            flush_paragraph()
            close_list()
            table_lines = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                table_lines.append(lines[i].strip())
                i += 1
            rows = []
            for tline in table_lines:
                cells = [c.strip() for c in tline.strip("|").split("|")]
                if all(re.fullmatch(r":?-{2,}:?", c.replace(" ", "")) for c in cells):
                    continue
                rows.append(cells)
            if rows:
                out.append("<table>")
                out.append("<thead><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in rows[0]) + "</tr></thead>")
                if len(rows) > 1:
                    out.append("<tbody>")
                    for row in rows[1:]:
                        out.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in row) + "</tr>")
                    out.append("</tbody>")
                out.append("</table>")
            continue

        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if heading:
            flush_paragraph()
            close_list()
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
            i += 1
            continue

        if line.startswith("> "):
            flush_paragraph()
            close_list()
            out.append("<blockquote>" + _inline(line[2:]) + "</blockquote>")
            i += 1
            continue

        ul = re.match(r"^[-*]\s+(.*)$", line)
        ol = re.match(r"^\d+\.\s+(.*)$", line)
        if ul or ol:
            flush_paragraph()
            wanted = "ul" if ul else "ol"
            if list_type != wanted:
                close_list()
                out.append(f"<{wanted}>")
                list_type = wanted
            out.append("<li>" + _inline((ul or ol).group(1)) + "</li>")
            i += 1
            continue

        if re.fullmatch(r"\s*---+\s*", line):
            flush_paragraph()
            close_list()
            out.append("<hr>")
            i += 1
            continue

        if not line.strip():
            flush_paragraph()
            close_list()
            i += 1
            continue

        paragraph.append(line.strip())
        i += 1

    flush_paragraph()
    close_list()
    if in_code and code_lines:
        out.append("<pre><code>" + html.escape("\n".join(code_lines)) + "</code></pre>")

    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{html.escape(title)}</title><style>{CSS}</style></head><body>"
        + "\n".join(out)
        + "<footer>Generated by VAPT Auto — preliminary automated report. Manual validation required.</footer>"
        "</body></html>\n"
    )


def export_html(md_path: Path, html_path: Path, title: str = "VAPT Report") -> dict:
    html_path.write_text(markdown_to_html(md_path.read_text(encoding="utf-8"), title), encoding="utf-8")
    return {"status": "ok", "path": str(html_path)}


def export_pdf(html_path: Path, pdf_path: Path) -> dict:
    if shutil.which("weasyprint"):
        cmd = ["weasyprint", str(html_path), str(pdf_path)]
    elif shutil.which("chromium"):
        cmd = [
            "chromium", "--headless", "--no-sandbox", "--disable-gpu",
            f"--print-to-pdf={pdf_path}", html_path.resolve().as_uri(),
        ]
    else:
        return {"status": "skipped", "reason": "no weasyprint or chromium available"}
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if pdf_path.exists() and pdf_path.stat().st_size > 0:
            return {"status": "ok", "path": str(pdf_path), "tool": cmd[0]}
        return {"status": "error", "reason": (proc.stderr or proc.stdout or "unknown error")[:1000]}
    except Exception as e:
        return {"status": "error", "reason": str(e)}
