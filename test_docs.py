#!/usr/bin/env python3
"""Tests for document mode (docs.py): SOC 2 / pen-test reports as .txt, .docx and .pdf.

Run: python test_docs.py

Claims under test:
  - a .docx SOC 2 report is read as text, so its controls are detected (before
    2026-12-04 the zip bytes were decoded as UTF-8 and nothing matched);
  - the sealed blob is the original file byte for byte, and the item records how
    the text was extracted;
  - a .txt report still works the old way;
  - a .pdf without pypdf is refused with a message, never sealed as an empty report.
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import beaconlib as bl
import ingestlib

fails = []


def check(name, cond):
    print(("  ok   " if cond else "  FAIL ") + name)
    if not cond:
        fails.append(name)


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
PARAS = ["Section 4: Testing of controls",
         "CC6.1 Logical access is restricted to authorized users. No exceptions noted.",
         "CC7.2 The entity monitors system components for anomalies. No exceptions noted.",
         "CC8.1 Changes are authorized, tested and approved. No exceptions noted."]


def make_docx(path):
    body = "".join('<w:p><w:r><w:t>%s</w:t></w:r></w:p>' % p for p in PARAS)
    xml = '<?xml version="1.0" encoding="UTF-8"?><w:document %s><w:body>%s</w:body></w:document>' % (W, body)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:  # real .docx files are compressed
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", xml)
    with open(path, "wb") as f:
        f.write(buf.getvalue())


def collect(doc, out):
    return subprocess.run([sys.executable, os.path.join(HERE, "docs.py"), "collect", "--doc", doc,
                           "--doc-type", "soc2", "--subject", "t", "--out-dir", out, "--no-anchor"],
                          capture_output=True, text=True)


def main():
    tmp = tempfile.mkdtemp(prefix="beacon-docs-test-")
    try:
        print("docx report")
        d = os.path.join(tmp, "soc2.docx")
        make_docx(d)
        out = os.path.join(tmp, "out-docx")
        r = collect(d, out)
        if r.returncode != 0 and "--no-anchor" in (r.stderr or ""):
            r = subprocess.run([a for a in r.args if a != "--no-anchor"], capture_output=True, text=True)
        check("docs.py collect succeeds on a .docx", r.returncode == 0)
        pkg = json.load(open(os.path.join(out, "package.json")))
        slots = {it["subcriterion"] for it in pkg["items"]}
        check("CC6.1, CC7.2 and CC8.1 detected from the .docx text",
              {"people-v1:mfa", "technology-v1:6.6a", "process-v1:change-management"} <= slots)
        src = pkg["items"][0]["source"]
        raw = open(d, "rb").read()
        check("the sealed blob is the original .docx, byte for byte",
              open(os.path.join(out, "blobs", "sha256-" + src["raw_sha256"] + ".json"), "rb").read() == raw)
        check("the item records how the text was extracted", "WordprocessingML" in src.get("text_extraction", ""))
        check("the package verifies", bl.verify_package(pkg, blob_dir=os.path.join(out, "blobs")))

        print("txt report")
        t = os.path.join(tmp, "soc2.txt")
        with open(t, "w") as f:
            f.write("\n\n".join(PARAS))
        out = os.path.join(tmp, "out-txt")
        r = collect(t, out)
        if r.returncode != 0 and "--no-anchor" in (r.stderr or ""):
            r = subprocess.run([a for a in r.args if a != "--no-anchor"], capture_output=True, text=True)
        pkg = json.load(open(os.path.join(out, "package.json")))
        check(".txt still detects the same controls",
              "people-v1:mfa" in {it["subcriterion"] for it in pkg["items"]})

        print("pdf report")
        p = os.path.join(tmp, "soc2.pdf")
        with open(p, "wb") as f:
            f.write(b"%PDF-1.4\n% not a real report\n")
        out = os.path.join(tmp, "out-pdf")
        r = collect(p, out)
        if r.returncode != 0 and "--no-anchor" in (r.stderr or ""):
            r = subprocess.run([a for a in r.args if a != "--no-anchor"], capture_output=True, text=True)
        if ingestlib.have_pypdf():
            check("an unreadable .pdf is refused, not sealed as empty",
                  r.returncode != 0 and not os.path.exists(os.path.join(out, "package.json")))
        else:
            check("without pypdf a .pdf is refused with a message saying how to fix it",
                  r.returncode != 0 and "pypdf" in (r.stderr + r.stdout)
                  and not os.path.exists(os.path.join(out, "package.json")))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n%d failure(s)" % len(fails))
    raise SystemExit(1 if fails else 0)


if __name__ == "__main__":
    main()
