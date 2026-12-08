"""Render a Markdown submission document to an A4 PDF (tickets #18, #20).

    uv run --with markdown python scripts/md_to_pdf.py docs/submission/proposal.md

Writes the PDF next to the Markdown file. Markdown -> HTML with Python-Markdown, then HTML -> PDF by printing it with
a headless Chrome or Edge (set CHROME=/path/to/browser if neither is found). The Markdown file stays the source.
The problem statement asks for A4 and a minimum 11 pt font, so no text below is set smaller (tests/test_md_to_pdf.py).
Raw HTML in the Markdown (e.g. an inline SVG diagram) is passed through.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# The smallest text size. 11.1pt, not 11pt: Chrome prints a nominal 11pt as 10.96pt in the PDF; 11.1pt comes out
# at 11pt or more.
TEXT = "11.1pt"
CSS = """
@page { size: A4; margin: 12mm 13mm 12mm 13mm; }
body { font-family: Arial, sans-serif; font-size: TEXT; line-height: 1.2; color: #111; }
h1 { font-size: 16pt; margin: 0 0 3pt; }
h2 { font-size: 13pt; margin: 8pt 0 2pt; border-bottom: 1px solid #bbb; }
h3 { font-size: TEXT; margin: 6pt 0 2pt; }
p, li { margin: 2pt 0; }
ul, ol { padding-left: 14pt; margin: 2pt 0; }
table { border-collapse: collapse; margin: 3pt 0 4pt; font-size: TEXT; width: 100%; }
tr { page-break-inside: avoid; }
th, td { border: 1px solid #bbb; padding: 1pt 3pt; text-align: left; vertical-align: top; }
th { background: #eee; }
code { font-family: Consolas, monospace; font-size: TEXT; }
pre { background: #f4f4f4; padding: 3pt 5pt; font-size: TEXT; white-space: pre-wrap; }
svg text { font-size: TEXT; }
""".replace("TEXT", TEXT)

BROWSERS = [
    "chrome",
    "google-chrome",
    "chromium",
    "msedge",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def find_browser() -> str:
    candidates = [os.environ["CHROME"]] if "CHROME" in os.environ else BROWSERS
    for name in candidates:
        found = shutil.which(name) or (name if Path(name).is_file() else None)
        if found:
            return found
    sys.exit("no Chrome or Edge found; set CHROME=/path/to/browser")


def main(source: Path) -> None:
    import markdown  # only needed to render (uv run --with markdown); the tests read CSS without it

    body = markdown.markdown(source.read_text(encoding="utf-8"), extensions=["tables", "fenced_code"])
    html = f'<!doctype html><html><head><meta charset="utf-8"><style>{CSS}</style></head><body>{body}</body></html>'
    target = source.with_suffix(".pdf").resolve()
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "page.html"
        page.write_text(html, encoding="utf-8")
        subprocess.run(
            [
                find_browser(),
                "--headless",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--user-data-dir={Path(tmp) / 'profile'}",
                f"--print-to-pdf={target}",
                page.as_uri(),
            ],
            check=True,
            capture_output=True,
        )
    print(target)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
