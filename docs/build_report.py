#!/usr/bin/env python3
"""Compile docs/REPORT.md into publication-grade PDF (via QtWebEngine/Chromium) and self-contained DOCX."""

import base64
import os
import re
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from markdown_it import MarkdownIt
from PyQt6.QtCore import QEventLoop, QMarginsF, QUrl
from PyQt6.QtGui import QPageLayout, QPageSize
from PyQt6.QtWebEngineCore import QWebEnginePage
from PyQt6.QtWidgets import QApplication

DOCS_DIR = Path(__file__).resolve().parent
REPORT_MD = DOCS_DIR / "REPORT.md"
REPORT_HTML = DOCS_DIR / "_report_print.html"
REPORT_ODT = DOCS_DIR / "_report_print.odt"
OUT_PDF = DOCS_DIR / "CorpOps_AppSec_Project_Report.pdf"
OUT_DOCX = DOCS_DIR / "CorpOps_AppSec_Project_Report.docx"

CSS = """
@page {
  size: A4;
  margin: 15mm 15mm 16mm 15mm;
}
* {
  box-sizing: border-box;
}
body {
  font-family: "DejaVu Sans", "Liberation Sans", -apple-system, BlinkMacSystemFont, Arial, sans-serif;
  font-size: 9.8pt;
  line-height: 1.48;
  color: #1e293b;
  margin: 0;
  padding: 0;
}
h1 {
  font-size: 16.5pt;
  color: #0f172a;
  border-bottom: 2.5px solid #2563eb;
  padding-bottom: 6px;
  margin: 0 0 8px 0;
}
h2 {
  font-size: 12.6pt;
  color: #1e3a8a;
  border-bottom: 1.5px solid #cbd5e1;
  padding-bottom: 4px;
  margin: 18px 0 8px 0;
  break-after: avoid;
}
h3 {
  font-size: 10.6pt;
  color: #0f172a;
  margin: 12px 0 5px 0;
  break-after: avoid;
}
h4 {
  font-size: 9.8pt;
  color: #334155;
  margin: 10px 0 4px 0;
  break-after: avoid;
}
p, li {
  margin: 3px 0 6px 0;
}
ul, ol {
  padding-left: 20px;
  margin: 4px 0 8px 0;
}
blockquote {
  border-left: 4px solid #2563eb;
  background: #eff6ff;
  margin: 8px 0 12px 0;
  padding: 8px 12px;
  border-radius: 0 6px 6px 0;
  color: #1e3a8a;
  font-size: 9pt;
  break-inside: avoid;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin: 8px 0 12px 0;
  font-size: 8.5pt;
}
tr {
  break-inside: avoid;
}
th, td {
  border: 1px solid #cbd5e1;
  padding: 5px 7px;
  text-align: left;
  vertical-align: top;
}
th {
  background: #0f172a;
  color: #ffffff;
  font-weight: 700;
}
tr:nth-child(even) td {
  background: #f8fafc;
}
code {
  font-family: "DejaVu Sans Mono", "Liberation Mono", monospace;
  font-size: 8.3pt;
  background: #f1f5f9;
  padding: 1px 4px;
  border-radius: 3px;
  color: #0f172a;
}
pre {
  background: #0f172a;
  color: #e2e8f0;
  padding: 9px 11px;
  border-radius: 6px;
  font-size: 7.9pt;
  line-height: 1.38;
  white-space: pre-wrap;
  word-break: break-word;
  break-inside: avoid;
  margin: 6px 0 10px 0;
}
pre code {
  background: transparent;
  color: #e2e8f0;
  padding: 0;
  font-size: inherit;
}
img {
  display: block;
  max-width: 100%;
  width: 100%;
  height: auto;
  margin: 10px auto;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  break-inside: avoid;
}
hr {
  border: 0;
  border-top: 1px solid #cbd5e1;
  margin: 12px 0;
}
"""


def inline_images(html_text: str, for_docx: bool = False) -> str:
    """Replace relative diagram src paths with base64 data URIs (and fixed width for DOCX)."""
    def repl(match: re.Match[str]) -> str:
        rel_path = match.group(1)
        img_path = DOCS_DIR / rel_path
        if not img_path.is_file():
            return match.group(0)
        b64 = base64.b64encode(img_path.read_bytes()).decode("ascii")
        extra = ' width="620"' if for_docx else ""
        return f'<img src="data:image/png;base64,{b64}"{extra}'

    return re.sub(r'<img src="(diagrams/[^"]+)"', repl, html_text)


def render_pdf_chromium(html_content: str, out_pdf: Path) -> None:
    """Render styled HTML to crisp A4 PDF using PyQt6 WebEngine (Chromium)."""
    app = QApplication(sys.argv)
    page = QWebEnginePage()
    loop = QEventLoop()

    def on_load_finished(ok: bool) -> None:
        if not ok:
            loop.quit()
            raise RuntimeError("Failed to load HTML into QWebEnginePage")
        layout = QPageLayout(
            QPageSize(QPageSize.PageSizeId.A4),
            QPageLayout.Orientation.Portrait,
            QMarginsF(14, 14, 14, 14),
            QPageLayout.Unit.Millimeter,
        )
        page.printToPdf(str(out_pdf), layout)

    def on_pdf_finished(file_path: str, success: bool) -> None:
        loop.quit()
        if not success:
            raise RuntimeError(f"printToPdf failed for {file_path}")

    page.loadFinished.connect(on_load_finished)
    page.pdfPrintingFinished.connect(on_pdf_finished)
    page.setHtml(html_content, QUrl.fromLocalFile(str(DOCS_DIR) + "/"))
    loop.exec()
    app.quit()


def build() -> None:
    md_text = REPORT_MD.read_text(encoding="utf-8")
    md = MarkdownIt("commonmark", {"html": True}).enable("table")
    body_html = md.render(md_text)

    pdf_html = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/>"
        "<title>CorpOps AppSec Project Report</title>"
        f"<style>{CSS}</style></head><body>{inline_images(body_html, for_docx=False)}</body></html>"
    )
    render_pdf_chromium(pdf_html, OUT_PDF)

    # Build DOCX using clean light code blocks and embedded base64 images
    docx_css = CSS.replace("width: 100%;", "").replace(
        "background: #0f172a;\n  color: #e2e8f0;",
        "background: #f1f5f9;\n  color: #0f172a;",
    )
    docx_html = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'/>"
        "<title>CorpOps AppSec Project Report</title>"
        f"<style>{docx_css}</style></head><body>{inline_images(body_html, for_docx=True)}</body></html>"
    )
    REPORT_HTML.write_text(docx_html, encoding="utf-8")
    subprocess.run(
        ["libreoffice", "--headless", "--convert-to", "odt", "--outdir", str(DOCS_DIR), str(REPORT_HTML)],
        check=True,
    )
    if REPORT_ODT.exists():
        subprocess.run(
            ["libreoffice", "--headless", "--convert-to", "docx", "--outdir", str(DOCS_DIR), str(REPORT_ODT)],
            check=True,
        )
        generated_docx = DOCS_DIR / "_report_print.docx"
        if generated_docx.exists():
            generated_docx.replace(OUT_DOCX)
        REPORT_ODT.unlink(missing_ok=True)
    REPORT_HTML.unlink(missing_ok=True)

    print(f"Built PDF:  {OUT_PDF} ({OUT_PDF.stat().st_size} bytes)")
    print(f"Built DOCX: {OUT_DOCX} ({OUT_DOCX.stat().st_size} bytes)")


if __name__ == "__main__":
    build()
