#!/usr/bin/env python3
"""Write small, valid starting files for the fuzz targets into fuzz/seeds/<target>/."""
import base64, io, pathlib, re, struct, zipfile, zlib

HERE = pathlib.Path(__file__).parent
NAMES = re.findall(r'"a\.(\w+)"', (HERE / "src/lib.rs").read_text())


def pack(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in entries:
            stored = zipfile.ZIP_STORED if name == "mimetype" else zipfile.ZIP_DEFLATED
            z.writestr(zipfile.ZipInfo(name), content, stored)
    return out.getvalue()


def ooxml(main, content_type, body, extra=()):
    types = (
        '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/><Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
        f'<Override PartName="/{main}" ContentType="{content_type}"/></Types>'
    )
    rels = (
        '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{main}"/></Relationships>'
    )
    return pack([("[Content_Types].xml", types), ("_rels/.rels", rels), (main, body), *extra])


def pdf(objects):
    out, offsets = b"%PDF-1.5\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    start = len(out)
    table = b"".join(b"%010d 00000 n \n" % o for o in offsets)
    return out + b"xref\n0 %d\n0000000000 65535 f \n%strailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1, table, len(objects) + 1, start)


def png():
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
            + chunk(b"tEXt", b"Comment\0PROTECTED") + chunk(b"IDAT", zlib.compress(b"\0" + b"\x7f" * 6 + b"\0" + b"\x10" * 6)) + chunk(b"IEND", b""))


def lnk():
    """A shortcut to `cmd /c echo hi` with every part that has a length in front of it."""
    text = lambda t: struct.pack("<H", len(t)) + t.encode("utf-16-le")
    path = b"C:\\Windows\\cmd.exe\0"
    info = struct.pack("<7I", 28 + len(path) + 1, 28, 1, 0, 28, 0, 28 + len(path)) + path + b"\0"
    items = struct.pack("<H", 5) + b"\x2fC\0" + b"\0\0"
    blocks = struct.pack("<4I", 0x60, 0xA0000003, 0x58, 0) + b"pc".ljust(80, b"\0") + b"\0" * 4
    head = struct.pack("<I", 76) + bytes.fromhex("0114020000000000c000000000000046") + struct.pack("<I", 0x80 | 0x7F)
    return (head.ljust(76, b"\0") + struct.pack("<H", len(items)) + items + info
            + text("a") + text(".\\cmd.exe") + text("C:\\") + text("/c echo hi") + text("a.ico") + blocks)


def iso():
    """A disk image with one file, which a Joliet list names too."""
    def entry(sector, size, flags, name):
        body = struct.pack("<BI", 0, sector) + struct.pack(">I", sector) + struct.pack("<I", size) + struct.pack(">I", size)
        body += bytes(7) + bytes([flags, 0, 0, 1, 0, 0, 1, len(name)]) + name + b"\0" * (1 - len(name) % 2)
        return bytes([len(body) + 1]) + body
    def volume(kind, escape, root):
        return (bytes([kind]) + b"CD001\1").ljust(88, b"\0") + escape.ljust(68, b"\0") + entry(root, 2048, 2, b"\0")
    sectors = {16: volume(1, b"", 20), 17: volume(2, b"%/E", 21), 18: b"\xffCD001\1", 22: b"MZ hi",
               20: entry(20, 2048, 2, b"\0") + entry(20, 2048, 2, b"\1") + entry(22, 5, 0, b"A.EXE;1"),
               21: entry(21, 2048, 2, b"\0") + entry(21, 2048, 2, b"\1") + entry(22, 5, 0, "a b.exe".encode("utf-16-be"))}
    return b"".join(sectors.get(n, b"").ljust(2048, b"\0") for n in range(23))


CARD = "Card 4111 1111 1111 1111"
W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
WORD = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
doc = f'<?xml version="1.0"?><w:document {W}><w:body><w:p><w:r><w:t>{CARD}</w:t></w:r></w:p></w:body></w:document>'
page = f"<!DOCTYPE html><html><head><script>alert(1)</script></head><body onload=x()><p>{CARD}</p><a href='javascript:x'>a</a></body></html>".encode()
content = f"BT /F1 12 Tf 72 720 Td ({CARD}) Tj ET".encode()
b64 = base64.encodebytes(page).replace(b"\n", b"\r\n")
eml = (b"From: a@example.com\r\nTo: b@example.com\r\nSubject: =?utf-8?B?UFJPVEVDVEVE?=\r\nMIME-Version: 1.0\r\n"
       b"Content-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n--OUT\r\n\r\nHello\r\n--OUT\r\nContent-Type: multipart/related; boundary=IN\r\n\r\n"
       b"--IN\r\nContent-Type: text/html; name=\"a.html\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64 + b"--IN--\r\n"
       b"--OUT\r\nContent-Disposition: attachment; filename*=UTF-8''r%C3%A9.csv\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\na=3Db\r\n"
       b"--OUT\r\nContent-Type: message/rfc822\r\n\r\nFrom: c@example.com\r\nSubject: inner\r\n\r\nPROTECTED\r\n--OUT--\r\n")
FILES = {
    "docx": ooxml("word/document.xml", WORD, doc),
    "docm": ooxml("word/document.xml", "application/vnd.ms-word.document.macroEnabled.main+xml", doc, [("word/vbaProject.bin", b"\xd0\xcf\x11\xe0" + b"\0" * 60)]),
    "xlsx": ooxml("xl/workbook.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml", '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets/></workbook>'),
    "pptx": ooxml("ppt/presentation.xml", "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml", '<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"/>'),
    "odt": pack([("mimetype", "application/vnd.oasis.opendocument.text"),
                 ("META-INF/manifest.xml", '<?xml version="1.0"?><manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/></manifest:manifest>'),
                 ("content.xml", f'<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:p>{CARD}</text:p></office:text></office:body></office:document-content>')]),
    "pdf": pdf([b"<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>", b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content)]),
    "rtf": rb"{\rtf1\ansi{\fonttbl{\f0 Arial;}}{\*\generator x;}{\object\objemb{\*\objdata 0105}}\f0 Card 4111 1111 1111 1111\par}",
    "eml": eml,
    "csv": f'id,note\n1,"{CARD}"\n2,=cmd|x\n'.encode(),
    "html": page,
    "svg": b'<svg xmlns="http://www.w3.org/2000/svg" onload="x()"><script>x()</script><rect width="1" height="1"/></svg>',
    "zip": pack([("a.html", page), ("b/c.csv", "a,b\n1,2\n"), ("in.zip", pack([("d.html", page)]))]),
    "png": png(),
    "gif": b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xfe\x03abc\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;",
    "bmp": b"BM" + struct.pack("<IHHIIiiHHIIiiII", 58, 0, 0, 54, 40, 1, 1, 1, 24, 0, 4, 0, 0, 0, 0) + b"\x10\x20\x30\x00",
    "lnk": lnk(),
    "url": b"[InternetShortcut]\r\nURL=file://a.example/b\r\nIconFile=\\\\b.example\\c.ico\r\n",
    "iso": iso(),
    "one": bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3") + bytes(64) + bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
    + struct.pack("<Q", 5) + bytes(12) + b"MZ hi",
    "bin": b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + b"PE\0\0" + b"\0" * 100,
}
icap = (b"REQMOD icap://x/check?policy=default&outbound=true ICAP/1.0\r\nHost: x\r\nAllow: 204\r\nPreview: 0\r\nEncapsulated: req-hdr=0, req-body=%d\r\n\r\n")
http = b"POST /a.html HTTP/1.1\r\nHost: x\r\nContent-Type: multipart/form-data; boundary=F\r\n\r\n"
form = b"--F\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nhi\r\n--F\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.html\"\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--F--\r\n"

json = b'{"text":"hi","file":"JVBERi0xLjQKJWVvZg==","html":"<b>x</b>"}'
json_http = b"POST /api HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n"

REAL = HERE.parent / "crates/gantry-core/tests/fixtures/real_documents"
seeds = HERE / "seeds"
for target in ("cdr", "scan", "markings", "dlp", "unpack"):
    (seeds / target).mkdir(parents=True, exist_ok=True)
    for kind, data in FILES.items():
        (seeds / target / kind).write_bytes(bytes([NAMES.index(kind)]) + data)
    for real in REAL.iterdir():
        kind = real.suffix[1:]
        if kind in NAMES:
            (seeds / target / f"real-{real.name}").write_bytes(bytes([NAMES.index(kind)]) + real.read_bytes())
(seeds / "email").mkdir(parents=True, exist_ok=True)
(seeds / "email/nested").write_bytes(eml)
(seeds / "email/single").write_bytes(b"Content-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\naGk=\r\n")
(seeds / "icap").mkdir(parents=True, exist_ok=True)
(seeds / "icap/form").write_bytes(icap % len(http) + http + b"%x\r\n%s\r\n0; ieof\r\n\r\n" % (len(form), form))
(seeds / "icap/json").write_bytes(icap % len(json_http) + json_http + b"%x\r\n%s\r\n0; ieof\r\n\r\n" % (len(json), json))
print("wrote", sum(1 for f in seeds.rglob("*") if f.is_file()), "seeds")
(seeds / "ai_models").mkdir(parents=True, exist_ok=True)
for model in (HERE / "../crates/gantry-services/tests/fixtures/ai_models").iterdir():
    if model.suffix != ".py":
        (seeds / "ai_models" / model.name).write_bytes(model.read_bytes())
