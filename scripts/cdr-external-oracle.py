#!/usr/bin/env python3
"""Independent External Validator Oracle & Visual Fidelity Harness for Gantry CDR.

Validates Gantry CDR-rebuilt artifacts using completely independent third-party tools:
  - qpdf (`qpdf --check`, `qpdf --qdf`) for ISO 32000 PDF validity & zero active actions/JS
  - poppler (`pdftoppm`) + Pillow for PDF & image visual pixel-similarity fidelity (>= 99%)
  - exiftool for zero surviving GPS/Author/Artist/XMP/Comment metadata on PDF/PNG/JPEG
  - oletools (`olevba`) for zero surviving VBA/DDE/XLM macros in rebuilt Office OOXML
  - xmllint for strict XML well-formedness of every rebuilt OOXML & SVG part
"""

import base64
import http.cookiejar
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
import zlib

from PIL import Image, ImageChops, ImageDraw, PngImagePlugin

GANTRY_URL = os.environ.get("GANTRY_ORACLE_URL", "http://gantry-assurance:8080").rstrip("/")
ADMIN_USER = os.environ.get("GANTRY_ORACLE_USER", "admin")
ADMIN_PASS = os.environ.get("GANTRY_ORACLE_PASS", "Gantry-Assurance-Lab-2026!")


class Client:
    def __init__(self, base: str):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def login(self):
        req = urllib.request.Request(
            f"{self.base}/api/v4/auth/login",
            data=json.dumps({"user": ADMIN_USER, "password": ADMIN_PASS}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.opener.open(req, timeout=20) as r:
            assert r.status == 200, f"login failed: {r.status}"

    def cdr_protect(self, filename: str, data: bytes, policy: str = "default"):
        req = urllib.request.Request(
            f"{self.base}/api/v4/cdr/protect?policy={policy}&format=json&name={filename}",
            data=data,
            headers={"Content-Type": "application/octet-stream"},
            method="POST",
        )
        with self.opener.open(req, timeout=30) as r:
            assert r.status == 200, f"CDR HTTP {r.status}"
            body = json.loads(r.read().decode())
            rep = body["api_response"]["report"]
            out = base64.b64decode(body["api_response"]["sanitized_base64"])
            return rep, out


def build_realistic_dirty_pdf() -> tuple[bytes, bytes]:
    """Build (clean_reference_pdf, dirty_pdf_with_js_launch_and_metadata) sharing identical visual content."""
    def make_pdf(dirty: bool) -> bytes:
        stream = b"BT /F1 18 Tf 72 720 Td (Gantry High-Assurance Visual Fidelity Test) Tj 0 -30 Td (Classification: OFFICIAL // Independent Oracle Verified) Tj ET"
        objs = []
        if dirty:
            objs.append(b"<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>")
        else:
            objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objs.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Contents 4 0 R >>")
        objs.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"\nendstream")
        if dirty:
            objs.append(b"<< /S /JavaScript /JS (app.alert('oracle_pdf_js_canary');) >>")
            objs.append(b"<< /Author (Secret Analyst) /Creator (HostileTool 9.9) /Subject (Classified GPS 35.2809S 149.1300E) >>")

        out = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for idx, body in enumerate(objs, start=1):
            offsets.append(len(out))
            out.extend(f"{idx} 0 obj\n".encode())
            out.extend(body)
            out.extend(b"\nendobj\n")
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode())
        trailer = f"<< /Size {len(objs) + 1} /Root 1 0 R" + (" /Info 6 0 R" if dirty else "") + " >>"
        out.extend(f"trailer\n{trailer}\nstartxref\n{xref_pos}\n%%EOF\n".encode())
        return bytes(out)

    return make_pdf(False), make_pdf(True)


def build_dirty_docm() -> bytes:
    """Build a .docm with valid XML, core metadata, external template rel, and an OLE2 vbaProject.bin."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rIdVba" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>'
            '<Relationship Id="rIdExt" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.invalid/tpl.dotm" TargetMode="External"/>'
            "</Relationships>",
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Oracle Verified Briefing Paragraph</w:t></w:r></w:p></w:body>"
            "</w:document>",
        )
        # Synthetic inert OLE2 header + VBA marker inside vbaProject.bin
        ole_stub = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" + b"\x00" * 504 + b"Sub AutoOpen()\r\nMsgBox \"inert\"\r\nEnd Sub\r\n"
        zf.writestr("word/vbaProject.bin", ole_stub)
    return buf.getvalue()


def build_dirty_png_and_jpeg() -> tuple[bytes, bytes, Image.Image]:
    img = Image.new("RGB", (128, 128), (24, 64, 128))
    draw = ImageDraw.Draw(img)
    draw.rectangle([16, 16, 112, 112], fill=(220, 180, 40), outline=(255, 255, 255), width=3)
    draw.line([16, 16, 112, 112], fill=(10, 120, 80), width=4)

    png_meta = PngImagePlugin.PngInfo()
    png_meta.add_text("Author", "Sensitive Analyst")
    png_meta.add_text("Comment", "GPS: -35.2809, 149.1300 Secret Site")
    png_meta.add_text("Software", "HostileCam 1.0")
    png_buf = io.BytesIO()
    img.save(png_buf, format="PNG", pnginfo=png_meta)

    jpeg_buf = io.BytesIO()
    exif = img.getexif()
    exif[0x013B] = "Sensitive Photographer"  # Artist
    exif[0x010E] = "Classified Facility Location"  # ImageDescription
    exif[0x0131] = "SecretCam v4"  # Software
    img.save(jpeg_buf, format="JPEG", quality=95, exif=exif)
    return png_buf.getvalue(), jpeg_buf.getvalue(), img


def image_similarity_pct(img_a: Image.Image, img_b: Image.Image) -> float:
    a = img_a.convert("RGB")
    b = img_b.convert("RGB")
    assert a.size == b.size, f"image dimensions changed: {a.size} vs {b.size}"
    diff = ImageChops.difference(a, b)
    hist = diff.histogram()
    total_channels = a.size[0] * a.size[1] * 3
    total_err = sum((i % 256) * count for i, count in enumerate(hist))
    mae = total_err / (total_channels * 255.0)
    return (1.0 - mae) * 100.0


def main():
    cli = Client(GANTRY_URL)
    cli.login()

    with tempfile.TemporaryDirectory() as td:
        # 1. PDF Oracle: qpdf --check + qpdf --qdf active-object check + exiftool metadata + pdftoppm visual fidelity
        ref_pdf, dirty_pdf = build_realistic_dirty_pdf()
        rep_pdf, clean_pdf = cli.cdr_protect("oracle_brief.pdf", dirty_pdf)
        assert rep_pdf["outcome"] == "sanitised", rep_pdf

        ref_path = os.path.join(td, "ref.pdf")
        clean_path = os.path.join(td, "clean.pdf")
        qdf_path = os.path.join(td, "clean.qdf")
        with open(ref_path, "wb") as f:
            f.write(ref_pdf)
        with open(clean_path, "wb") as f:
            f.write(clean_pdf)

        subprocess.run(["qpdf", "--check", clean_path], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(["qpdf", "--qdf", clean_path, qdf_path], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        qdf_text = open(qdf_path, "rb").read()
        for forbidden in [b"/JavaScript", b"/OpenAction", b"/Launch", b"oracle_pdf_js_canary", b"Secret Analyst"]:
            assert forbidden not in qdf_text, f"qpdf oracle found forbidden PDF token: {forbidden!r}"

        exif_pdf = json.loads(subprocess.check_output(["exiftool", "-j", clean_path], text=True))[0]
        for meta_key in ["Author", "Creator", "Subject"]:
            assert meta_key not in exif_pdf, f"exiftool found surviving PDF metadata '{meta_key}': {exif_pdf}"

        subprocess.run(["pdftoppm", "-png", "-r", "120", ref_path, os.path.join(td, "ref_page")], check=True)
        subprocess.run(["pdftoppm", "-png", "-r", "120", clean_path, os.path.join(td, "clean_page")], check=True)
        ref_img = Image.open(os.path.join(td, "ref_page-1.png"))
        clean_img = Image.open(os.path.join(td, "clean_page-1.png"))
        pdf_sim = image_similarity_pct(ref_img, clean_img)
        assert pdf_sim >= 99.5, f"PDF visual fidelity dropped below 99.5%: {pdf_sim:.3f}%"
        print(f"[ORACLE 1/4] PDF: qpdf --check OK, 0 JS/OpenAction/Info metadata, visual fidelity = {pdf_sim:.3f}%")

        # 2. OOXML Oracle: oletools (olevba) + xmllint on every XML part inside rebuilt .docx
        dirty_docm = build_dirty_docm()
        rep_doc, clean_docx = cli.cdr_protect("oracle_brief.docm", dirty_docm)
        assert rep_doc["outcome"] == "sanitised", rep_doc
        docx_path = os.path.join(td, "clean.docx")
        with open(docx_path, "wb") as f:
            f.write(clean_docx)

        olevba_out = subprocess.run(
            ["olevba", "--json", docx_path],
            capture_output=True,
            text=True,
        )
        assert "AutoOpen" not in olevba_out.stdout and "vbaProject" not in olevba_out.stdout, olevba_out.stdout
        xml_parts_checked = 0
        with zipfile.ZipFile(io.BytesIO(clean_docx), "r") as zf:
            names = zf.namelist()
            assert not any("vbaproject" in n.lower() for n in names), f"VBA survived: {names}"
            for name in names:
                if name.endswith(".xml") or name.endswith(".rels"):
                    data = zf.read(name)
                    assert b"evil.invalid" not in data, f"external rel survived in {name}"
                    p = subprocess.run(["xmllint", "--noout", "-"], input=data, capture_output=True)
                    assert p.returncode == 0, f"xmllint failed on {name}: {p.stderr.decode()}"
                    xml_parts_checked += 1
        print(f"[ORACLE 2/4] OOXML: olevba clean (0 macros), {xml_parts_checked} XML parts validated by xmllint")

        # 3. Image Oracle: exiftool zero metadata + Pillow visual fidelity on PNG & JPEG
        dirty_png, dirty_jpeg, orig_pil = build_dirty_png_and_jpeg()
        rep_png, clean_png = cli.cdr_protect("oracle_img.png", dirty_png)
        rep_jpg, clean_jpg = cli.cdr_protect("oracle_img.jpg", dirty_jpeg)
        assert rep_png["outcome"] in ("sanitised", "clean")
        assert rep_jpg["outcome"] in ("sanitised", "clean")

        png_path = os.path.join(td, "clean.png")
        jpg_path = os.path.join(td, "clean.jpg")
        open(png_path, "wb").write(clean_png)
        open(jpg_path, "wb").write(clean_jpg)

        exif_png = json.loads(subprocess.check_output(["exiftool", "-j", png_path], text=True))[0]
        exif_jpg = json.loads(subprocess.check_output(["exiftool", "-j", jpg_path], text=True))[0]
        for bad_k in ["Author", "Artist", "Comment", "ImageDescription", "Software", "GPSLatitude"]:
            assert bad_k not in exif_png, f"PNG exiftool leaked {bad_k}: {exif_png}"
            assert bad_k not in exif_jpg, f"JPEG exiftool leaked {bad_k}: {exif_jpg}"

        png_sim = image_similarity_pct(orig_pil, Image.open(png_path))
        jpg_sim = image_similarity_pct(orig_pil, Image.open(jpg_path))
        assert png_sim >= 99.99, f"PNG visual fidelity expected 100%, got {png_sim:.3f}%"
        assert jpg_sim >= 98.0, f"JPEG visual fidelity expected >= 98%, got {jpg_sim:.3f}%"
        print(f"[ORACLE 3/4] Images: exiftool 0 leaked metadata, PNG fidelity={png_sim:.3f}%, JPEG fidelity={jpg_sim:.3f}%")

        # 4. SVG Oracle: xmllint well-formedness + zero active tags/handlers
        dirty_svg = (
            b'<svg xmlns="http://www.w3.org/2000/svg" onload="bad()">'
            b'<script>alert("x")</script><animate attributeName="x"/>'
            b'<rect width="32" height="32" fill="navy"/></svg>'
        )
        rep_svg, clean_svg = cli.cdr_protect("oracle_vec.svg", dirty_svg)
        assert rep_svg["outcome"] == "sanitised"
        p_svg = subprocess.run(["xmllint", "--noout", "-"], input=clean_svg, capture_output=True)
        assert p_svg.returncode == 0, f"xmllint failed on rebuilt SVG: {p_svg.stderr.decode()}"
        for bad in [b"<script", b"onload", b"<animate"]:
            assert bad not in clean_svg.lower(), f"SVG leaked {bad!r}"
        print("[ORACLE 4/4] SVG: xmllint well-formed XML, 0 active script/handler/SMIL elements")

    print("\n=== INDEPENDENT EXTERNAL ORACLE & VISUAL FIDELITY SUITE: 100% PASSED! ===")


if __name__ == "__main__":
    main()
