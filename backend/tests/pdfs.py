"""PDF fixtures generated in code (no binary files in the repo)."""

import uuid
from io import BytesIO

from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject, NumberObject

CERT_TEXT = "Example University certifies that Ada Lovelace completed BSc Mathematics"


def _font() -> DictionaryObject:
    return DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )


def build_pdf(
    text: str | None = CERT_TEXT,
    *,
    image: bool = False,
    metadata: dict[str, str] | None = None,
) -> bytes:
    """One-page PDF with optional text layer and/or image. Unique per call."""
    writer = PdfWriter()
    page = writer.add_blank_page(width=400, height=300)
    resources = DictionaryObject()
    content = b""
    if text is not None:
        resources[NameObject("/Font")] = DictionaryObject({NameObject("/F1"): _font()})
        safe = text.replace("(", "").replace(")", "").encode()
        content += b"BT /F1 12 Tf 20 150 Td (" + safe + b") Tj ET\n"
    if image:
        img = DecodedStreamObject()
        img.update(
            {
                NameObject("/Type"): NameObject("/XObject"),
                NameObject("/Subtype"): NameObject("/Image"),
                NameObject("/Width"): NumberObject(1),
                NameObject("/Height"): NumberObject(1),
                NameObject("/ColorSpace"): NameObject("/DeviceGray"),
                NameObject("/BitsPerComponent"): NumberObject(8),
            }
        )
        img.set_data(b"\x80")
        resources[NameObject("/XObject")] = DictionaryObject(
            {NameObject("/Im1"): writer._add_object(img)}
        )
        content += b"q 400 0 0 300 0 0 cm /Im1 Do Q\n"
    page[NameObject("/Resources")] = resources
    stream = DecodedStreamObject()
    stream.set_data(content)
    page.replace_contents(stream)
    writer.add_metadata({"/Subject": uuid.uuid4().hex, **(metadata or {})})
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


def incrementally_saved(data: bytes) -> bytes:
    """Append a genuine incremental update (second %%EOF), as editors do."""
    writer = PdfWriter(BytesIO(data), incremental=True)
    writer.add_metadata({"/Title": "edited"})
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()
