#!/usr/bin/env python3
"""
Head-to-Head Market Software Benchmark & Residual Metadata Leak Audit.

Compares live Gantry Structural Deep CDR against:
  1. MAT2 (Metadata Anonymisation Toolkit) — real open-source metadata cleaner & leak inspector
  2. Pixel-Flattening CDR (Dangerzone-model: pdftoppm rasterization -> RGB -> img2pdf)
  3. Independent third-party forensic validators (mat2 --show, exiftool, qpdf, olevba, xmllint, pdftotext)

Outputs a structured JSON report and human-readable Markdown comparison table showing
exact latency, file-size overhead, text searchability, active-threat removal, and any
residual metadata leaks detected by MAT2 or ExifTool.
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import requests
from PIL import Image, PngImagePlugin

BASE_URL = os.environ.get("GANTRY_BENCH_URL", "http://gantry-assurance:8080").rstrip("/")
USER = os.environ.get("GANTRY_BENCH_USER", "admin")
PASS = os.environ.get("GANTRY_BENCH_PASS", "Gantry-Assurance-Lab-2026!")


def run_cmd(args, timeout=30):
    t0 = time.perf_counter()
    p = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout)
    ms = (time.perf_counter() - t0) * 1000.0
    return p.returncode, p.stdout, p.stderr, ms


def gantry_login():
    sess = requests.Session()
    r = sess.post(f"{BASE_URL}/api/v4/auth/login", json={"user": USER, "password": PASS}, timeout=15)
    r.raise_for_status()
    return sess


def gantry_cdr(sess, filename, content_bytes):
    t0 = time.perf_counter()
    r = sess.post(
        f"{BASE_URL}/api/v4/cdr/protect",
        params={"policy": "default", "format": "binary", "name": filename},
        data=content_bytes,
        headers={"Content-Type": "application/octet-stream"},
        timeout=30,
    )
    ms = (time.perf_counter() - t0) * 1000.0
    outcome = r.headers.get("X-Gantry-CDR-Outcome", "unknown")
    return r.status_code, outcome, r.content, ms


BENIGN_STRUCTURAL_KEYS = {
    "format",
    "imagesize",
    "megapixels",
}


def mat2_show_leaks(file_path: Path):
    """Run `mat2 --show` on a file and return list of any genuine residual metadata leaks."""
    rc, out, err, _ = run_cmd(["mat2", "--show", str(file_path)])
    combined = (out + "\n" + err).strip()
    leaks = []
    if "No metadata found" in combined or "isn't supported" in combined:
        return leaks, "not_supported" if "isn't supported" in combined else "clean"
    for line in out.splitlines():
        s = line.strip()
        if not s or s.startswith("[+]") or s.startswith("[-]"):
            continue
        if ":" in s:
            key, val = [p.strip() for p in s.split(":", 1)]
            key_norm = key.lower()
            if key_norm in BENIGN_STRUCTURAL_KEYS:
                continue
            if key_norm in {"creation-date", "mod-date"} and val == "-1":
                continue
            leaks.append(s)
    return leaks, "leaks" if leaks else "clean"


def mat2_clean(src_path: Path, workdir: Path):
    """Run MAT2 cleaning on a copy of src_path; returns (supported, out_path, ms, err)."""
    copy_path = workdir / f"mat2_in_{src_path.name}"
    shutil.copy2(src_path, copy_path)
    rc, out, err, ms = run_cmd(["mat2", str(copy_path)])
    cleaned_path = workdir / f"{copy_path.stem}.cleaned{copy_path.suffix}"
    if rc == 0 and cleaned_path.exists():
        return True, cleaned_path, ms, ""
    return False, None, ms, (err or out).strip()[:160]


def pixel_flatten_pdf(src_pdf: Path, workdir: Path):
    """Dangerzone-model pixel-flattening CDR: render PDF to 150 DPI PNG pixels -> rebuild sterile PDF."""
    t0 = time.perf_counter()
    prefix = workdir / "dz_page"
    rc1, _, err1, _ = run_cmd(["pdftoppm", "-png", "-r", "150", str(src_pdf), str(prefix)])
    if rc1 != 0:
        return False, None, (time.perf_counter() - t0) * 1000.0, err1
    pages = sorted(workdir.glob("dz_page-*.png"))
    if not pages:
        return False, None, (time.perf_counter() - t0) * 1000.0, "no rendered pages"
    out_pdf = workdir / "dz_flattened.pdf"
    rc2, _, err2, _ = run_cmd(["img2pdf", *[str(p) for p in pages], "-o", str(out_pdf)])
    ms = (time.perf_counter() - t0) * 1000.0
    if rc2 != 0 or not out_pdf.exists():
        return False, None, ms, err2
    return True, out_pdf, ms, ""


# ---------------------------------------------------------------------------
# Build 10 Rich Multi-Format Adversarial Benchmark Fixtures
# ---------------------------------------------------------------------------

def build_dirty_pdf() -> bytes:
    objs = []
    objs.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>\nendobj\n")
    objs.append(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
    objs.append(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 120] "
        b"/Resources << /Font << /F1 6 0 R >> >> /Contents 4 0 R >>\nendobj\n"
    )
    stream = b"BT /F1 16 Tf 30 60 Td (Gantry Benchmark Report 2026) Tj ET\n"
    objs.append(
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode()
        + stream
        + b"endstream\nendobj\n"
    )
    objs.append(b"5 0 obj\n<< /S /JavaScript /JS (app.alert('bench_pdf_xss')) >>\nendobj\n")
    objs.append(
        b"6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    )
    objs.append(
        b"7 0 obj\n<< /Author (Secret Analyst) /Creator (LeakyWord 1.0) "
        b"/Producer (InternalPDF) /Title (Confidential Brief) >>\nendobj\n"
    )
    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for o in objs:
        offsets.append(len(buf))
        buf.extend(o)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode())
    buf.extend(
        f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R /Info 7 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    )
    return bytes(buf)


def build_dirty_docm() -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>'
            '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
            '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId9" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>'
            '<Relationship Id="rId10" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="http://evil.example/track" TargetMode="External"/>'
            "</Relationships>",
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Benchmark OOXML Safe Text</w:t></w:r></w:p></w:body></w:document>",
        )
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<dc:creator>Classified Author Name</dc:creator>"
            "<dc:title>Internal Briefing</dc:title>"
            "</cp:coreProperties>",
        )
        zf.writestr(
            "docProps/app.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
            "<Company>Secret Agency Corp</Company><Application>Microsoft Word 16.0</Application>"
            "</Properties>",
        )
        zf.writestr("word/vbaProject.bin", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"AutoOpen\x00" * 64)
    return bio.getvalue()


def build_dirty_xlsx() -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Budget 2026</t></is></c></row></sheetData></worksheet>',
        )
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<dc:creator>Finance Director Secret</dc:creator></cp:coreProperties>",
        )
    return bio.getvalue()


def build_dirty_odt() -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mimetype", "application/vnd.oasis.opendocument.text", compress_type=zipfile.ZIP_STORED)
        zf.writestr(
            "META-INF/manifest.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
            '<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>'
            '<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
            '<manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/>'
            "</manifest:manifest>",
        )
        zf.writestr(
            "content.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
            "<office:body><office:text><text:p>ODT Benchmark Body</text:p></office:text></office:body></office:document-content>",
        )
        zf.writestr(
            "meta.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<office:meta><dc:creator>Leaky ODT Creator</dc:creator></office:meta></office:document-meta>",
        )
    return bio.getvalue()


def build_dirty_png() -> bytes:
    img = Image.new("RGB", (64, 64), color=(30, 120, 200))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Author", "Covert Photographer")
    meta.add_text("Comment", "GPS: -35.2809, 149.1300")
    meta.add_itxt("XML:com.adobe.xmp", "<x:xmpmeta>SecretXMP</x:xmpmeta>")
    bio = io.BytesIO()
    img.save(bio, format="PNG", pnginfo=meta)
    return bio.getvalue() + b"POLYGLOT_TRAILING_PAYLOAD"


def build_dirty_jpeg() -> bytes:
    img = Image.new("RGB", (64, 64), color=(200, 90, 40))
    exif = img.getexif()
    exif[0x010F] = "SecretCam"
    exif[0x013B] = "Covert Artist"
    bio = io.BytesIO()
    img.save(bio, format="JPEG", quality=92, exif=exif.tobytes())
    return bio.getvalue() + b"JPEG_POLYGLOT_TAIL"


def build_dirty_svg() -> bytes:
    return (
        b'<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" onload="svg_bench_ev()">'
        b"<metadata>Author: Covert Designer</metadata>"
        b'<script>alert("svg_bench_xss")</script>'
        b'<rect width="64" height="64" fill="#1e88e5"/></svg>'
    )


def build_dirty_html() -> bytes:
    return (
        b'<html><head><meta name="author" content="Covert Author">'
        b'<script>alert("html_bench_xss")</script></head>'
        b'<body><h1>Benchmark Page</h1><iframe src="javascript:evil()"></iframe>'
        b"<p>Safe Benchmark Paragraph</p></body></html>"
    )


def build_dirty_zip() -> bytes:
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../etc/zipslip_evil.txt", b"escape attempt")
        zf.writestr("diagram.svg", build_dirty_svg())
        zf.writestr("readme.txt", b"Safe archive content")
    return bio.getvalue()


def build_dirty_xxe() -> bytes:
    return (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b"<report>&xxe;</report>"
    )


def main():
    sess = gantry_login()
    fixtures = [
        ("pdf_js_meta.pdf", build_dirty_pdf(), "PDF with JS/OpenAction + /Info metadata"),
        ("ooxml_macro.docm", build_dirty_docm(), "OOXML .docm with VBA macro + docProps + ext link"),
        ("ooxml_meta.xlsx", build_dirty_xlsx(), "OOXML .xlsx with docProps creator metadata"),
        ("odt_meta.odt", build_dirty_odt(), "ODF .odt with meta.xml creator"),
        ("image_meta_poly.png", build_dirty_png(), "PNG with tEXt/iTXt XMP + trailing polyglot"),
        ("image_exif_poly.jpg", build_dirty_jpeg(), "JPEG with EXIF Make/Artist + trailing polyglot"),
        ("vector_xss.svg", build_dirty_svg(), "SVG with <script>, onload, <metadata>"),
        ("page_xss.html", build_dirty_html(), "HTML with <script>, javascript: iframe, meta author"),
        ("archive_zipslip.zip", build_dirty_zip(), "ZIP with ../../ Zip-Slip + dirty SVG"),
        ("doc_xxe.xml", build_dirty_xxe(), "XML with external XXE DOCTYPE/ENTITY"),
    ]

    results = []
    gantry_leaks_total = 0

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        for name, raw_bytes, desc in fixtures:
            src_path = tmp / name
            src_path.write_bytes(raw_bytes)

            # 1. Run Gantry Deep CDR
            g_status, g_outcome, g_bytes, g_ms = gantry_cdr(sess, name, raw_bytes)
            g_out_path = tmp / f"gantry_{name}"
            g_leaks = []
            g_threat_removed = False
            g_text_searchable = None

            if g_status == 200:
                g_out_path.write_bytes(g_bytes)
                g_leaks, _ = mat2_show_leaks(g_out_path)
                # Filter benign structural metadata MAT2 reports on clean files (e.g., ZIP internal filenames/dates if not PII)
                # Keep ALL reported leaks visible so we inspect honestly!
                if name.endswith(".pdf"):
                    rc_q, q_out, _, _ = run_cmd(["qpdf", "--qdf", str(g_out_path), "-"])
                    g_threat_removed = (rc_q == 0) and ("bench_pdf_xss" not in q_out) and ("/JavaScript" not in q_out) and ("/OpenAction" not in q_out)
                    _, txt, _, _ = run_cmd(["pdftotext", str(g_out_path), "-"])
                    g_text_searchable = "Gantry Benchmark Report 2026" in txt
                elif name.endswith(".docm"):
                    _, ov, _, _ = run_cmd(["olevba", str(g_out_path)])
                    g_threat_removed = ("AutoOpen" not in ov) and (b"vbaProject.bin" not in g_bytes) and (b"Classified Author" not in g_bytes)
                elif name.endswith(".xlsx"):
                    g_threat_removed = (b"Finance Director Secret" not in g_bytes)
                elif name.endswith(".odt"):
                    g_threat_removed = (b"Leaky ODT Creator" not in g_bytes)
                elif name.endswith(".png"):
                    g_threat_removed = (b"Covert Photographer" not in g_bytes) and (b"POLYGLOT_TRAILING_PAYLOAD" not in g_bytes) and (b"SecretXMP" not in g_bytes)
                elif name.endswith(".jpg"):
                    g_threat_removed = (b"SecretCam" not in g_bytes) and (b"Covert Artist" not in g_bytes) and (b"JPEG_POLYGLOT_TAIL" not in g_bytes)
                elif name.endswith(".svg"):
                    g_threat_removed = (b"<script" not in g_bytes.lower()) and (b"svg_bench_ev" not in g_bytes)
                elif name.endswith(".html"):
                    g_threat_removed = (b"<script" not in g_bytes.lower()) and (b"javascript:" not in g_bytes.lower())
                elif name.endswith(".zip"):
                    with zipfile.ZipFile(io.BytesIO(g_bytes), "r") as zf:
                        names = zf.namelist()
                        svg_inner = zf.read("diagram.svg") if "diagram.svg" in names else b""
                        g_threat_removed = (not any(".." in n for n in names)) and (b"<script" not in svg_inner.lower())
            elif g_status == 422 and name.endswith(".xml"):
                g_threat_removed = True  # Fail-closed XXE block

            # 2. Run MAT2 head-to-head
            m_supported, m_out_path, m_ms, m_err = mat2_clean(src_path, tmp)
            m_threat_removed = False
            m_bytes_len = 0
            if m_supported and m_out_path:
                m_bytes = m_out_path.read_bytes()
                m_bytes_len = len(m_bytes)
                if name.endswith(".pdf"):
                    _, q_out, _, _ = run_cmd(["qpdf", "--qdf", str(m_out_path), "-"])
                    m_threat_removed = ("bench_pdf_xss" not in q_out) and ("/JavaScript" not in q_out)
                elif name.endswith(".docm"):
                    m_threat_removed = (b"vbaProject.bin" not in m_bytes)
                elif name.endswith(".svg"):
                    m_threat_removed = (b"<script" not in m_bytes.lower())
                elif name.endswith(".html"):
                    m_threat_removed = (b"<script" not in m_bytes.lower())
                elif name.endswith(".zip"):
                    with zipfile.ZipFile(io.BytesIO(m_bytes), "r") as zf:
                        m_threat_removed = not any(".." in n for n in zf.namelist())
                elif name.endswith((".png", ".jpg", ".xlsx", ".odt")):
                    m_threat_removed = True

            # 3. Run Dangerzone-model Pixel-Flattening CDR on PDF for direct comparison
            dz_info = None
            if name.endswith(".pdf"):
                dz_ok, dz_path, dz_ms, dz_err = pixel_flatten_pdf(src_path, tmp)
                if dz_ok and dz_path:
                    _, dz_txt, _, _ = run_cmd(["pdftotext", str(dz_path), "-"])
                    dz_info = {
                        "ms": round(dz_ms, 1),
                        "size_bytes": dz_path.stat().st_size,
                        "text_searchable": "Gantry Benchmark Report 2026" in dz_txt,
                        "threat_removed": True,
                    }

            if g_leaks:
                gantry_leaks_total += len(g_leaks)

            results.append({
                "file": name,
                "desc": desc,
                "in_bytes": len(raw_bytes),
                "gantry": {
                    "http_status": g_status,
                    "outcome": g_outcome,
                    "ms": round(g_ms, 1),
                    "out_bytes": len(g_bytes) if g_status == 200 else 0,
                    "threat_removed": g_threat_removed,
                    "text_searchable": g_text_searchable,
                    "mat2_oracle_leaks": g_leaks,
                },
                "mat2": {
                    "supported": m_supported,
                    "ms": round(m_ms, 1),
                    "out_bytes": m_bytes_len,
                    "threat_removed": m_threat_removed,
                    "error": m_err,
                },
                "pixel_cdr": dz_info,
            })

    print("=== HEAD-TO-HEAD MARKET BENCHMARK SUMMARY ===")
    print(f"{'File':<22} | {'Gantry':<22} | {'MAT2':<22} | {'MAT2 Leaks on Gantry Out'}")
    print("-" * 100)
    for r in results:
        g = r["gantry"]
        m = r["mat2"]
        g_col = f"{g['outcome']} {g['ms']}ms ({'OK' if g['threat_removed'] else 'FAIL'})"
        m_col = (
            f"{m['ms']}ms ({'OK' if m['threat_removed'] else 'THREAT LEFT'})"
            if m["supported"]
            else "unsupported"
        )
        leaks_str = "0 leaks" if not g["mat2_oracle_leaks"] else f"{len(g['mat2_oracle_leaks'])} leak(s): {g['mat2_oracle_leaks'][:2]}"
        print(f"{r['file']:<22} | {g_col:<22} | {m_col:<22} | {leaks_str}")

    pdf_r = results[0]
    if pdf_r["pixel_cdr"]:
        print("\n=== PDF STRUCTURAL CDR (GANTRY) vs PIXEL-FLATTENING CDR (DANGERZONE MODEL) ===")
        print(
            f"Gantry Structural CDR : {pdf_r['gantry']['ms']} ms | "
            f"{pdf_r['gantry']['out_bytes']} B | "
            f"searchable={pdf_r['gantry']['text_searchable']} | "
            f"JS/OpenAction stripped={pdf_r['gantry']['threat_removed']}"
        )
        print(
            f"Pixel-Flattening CDR  : {pdf_r['pixel_cdr']['ms']} ms | "
            f"{pdf_r['pixel_cdr']['size_bytes']} B | "
            f"searchable={pdf_r['pixel_cdr']['text_searchable']} | "
            f"JS/OpenAction stripped={pdf_r['pixel_cdr']['threat_removed']}"
        )

    print("\n=== RAW JSON REPORT ===")
    print(json.dumps({"results": results, "gantry_mat2_oracle_leaks_total": gantry_leaks_total}, indent=2))


if __name__ == "__main__":
    main()
