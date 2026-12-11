"""Validated PDF uploads: size cap, content type and %PDF- magic bytes."""

from fastapi import HTTPException, UploadFile, status

from app.config import get_settings

PDF_TYPES = {"application/pdf", "application/x-pdf"}
CHUNK = 64 * 1024
TOO_LARGE = "Upload exceeds NF_MAX_UPLOAD_MB"


async def read_pdf(upload: UploadFile | None) -> bytes:
    if upload is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Choose a PDF file.")
    limit = get_settings().max_upload_bytes
    chunks: list[bytes] = []
    size = 0
    while chunk := await upload.read(CHUNK):
        size += len(chunk)
        if size > limit:
            raise HTTPException(
                status.HTTP_413_CONTENT_TOO_LARGE, "Upload exceeds NF_MAX_UPLOAD_MB"
            )
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Empty file")
    content_type = (upload.content_type or "").split(";")[0].strip().lower()
    if content_type not in PDF_TYPES or not data.startswith(b"%PDF-"):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Only PDF files are accepted")
    return data
