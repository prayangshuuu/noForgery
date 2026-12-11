"""Rule-based PDF tampering signals. Rules alone decide the risk level; AI is advisory only."""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from io import BytesIO
from typing import Any, Literal

from pypdf import PdfReader
from pypdf.generic import DictionaryObject

from app.config import get_settings

Severity = Literal["low", "medium", "high"]
MOD_TOLERANCE_SECONDS = 60
AI_TEXT_LIMIT = 6000

log = logging.getLogger(__name__)
logging.getLogger("pypdf").setLevel(logging.ERROR)


@dataclass(frozen=True)
class Finding:
    id: str
    severity: Severity
    detail: str


@dataclass
class ForensicsResult:
    findings: list[Finding]
    text: str = ""  # extracted text, used for the AI review only; never persisted
    ai: dict[str, Any] | None = None
    risk: Severity = field(init=False)

    def __post_init__(self) -> None:
        self.risk = risk_level(self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk": self.risk,
            "findings": [f.__dict__ for f in self.findings],
            "ai": self.ai,
        }


def risk_level(findings: list[Finding]) -> Severity:
    medium = sum(f.severity == "medium" for f in findings)
    if any(f.severity == "high" for f in findings) or medium >= 2:
        return "high"
    if medium == 1:
        return "medium"
    return "low"


def edit_tools() -> list[str]:
    raw = get_settings().forensics_edit_tools
    return [t.strip().lower() for t in raw.split(",") if t.strip()]


def _date(getter: Any) -> datetime | None:
    try:
        return getter()
    except Exception:  # malformed date strings must never break analysis
        return None


def _seconds_between(start: datetime, end: datetime) -> float | None:
    if (start.tzinfo is None) != (end.tzinfo is None):
        start, end = start.replace(tzinfo=None), end.replace(tzinfo=None)
    return (end - start).total_seconds()


def _has_image(page: DictionaryObject) -> bool:
    resources = page.get("/Resources")
    xobjects = resources.get_object().get("/XObject") if resources else None
    if not xobjects:
        return False
    return any(x.get_object().get("/Subtype") == "/Image" for x in xobjects.get_object().values())


def analyse(data: bytes) -> ForensicsResult:
    findings: list[Finding] = []

    # Count %%EOF on raw bytes BEFORE parsing: tampered files often fail to parse.
    eof = data.count(b"%%EOF")
    if eof > 1:
        findings.append(
            Finding(
                "incremental_saves",
                "medium",
                f"{eof} %%EOF markers: the file was modified and re-saved {eof - 1} time(s) "
                "after it was first written",
            )
        )

    try:
        reader = PdfReader(BytesIO(data), strict=False)
        meta = reader.metadata
        pages = list(reader.pages)
    except Exception as exc:
        findings.append(
            Finding("parse_failure", "high", f"PDF could not be parsed ({type(exc).__name__})")
        )
        return ForensicsResult(findings)

    if meta is not None:
        created = _date(lambda: meta.creation_date)
        modified = _date(lambda: meta.modification_date)
        if created and modified:
            delta = _seconds_between(created, modified)
            if delta is not None and delta > MOD_TOLERANCE_SECONDS:
                findings.append(
                    Finding(
                        "mod_after_create",
                        "low",
                        f"ModDate {modified.isoformat()} is after CreationDate "
                        f"{created.isoformat()}",
                    )
                )
        tools = edit_tools()
        for key in ("/Producer", "/Creator"):
            value = str(meta.get(key) or "")
            hit = next((t for t in tools if t in value.lower()), None)
            if hit:
                findings.append(
                    Finding(
                        "editing_producer",
                        "medium",
                        f"{key[1:]} '{value}' is a PDF/image editing tool",
                    )
                )
                break

    texts: list[str] = []
    image_only: list[int] = []
    for number, page in enumerate(pages, start=1):
        try:
            text = (page.extract_text() or "").strip()
            if not text and _has_image(page):
                image_only.append(number)
            texts.append(text)
        except Exception:  # a broken page must not hide the other findings
            log.warning("forensics: could not analyse page %s", number)
    if image_only:
        findings.append(
            Finding(
                "image_only_pages",
                "low",
                f"Page(s) {', '.join(map(str, image_only))} contain images but no text layer",
            )
        )

    return ForensicsResult(findings, text="\n".join(texts)[:AI_TEXT_LIMIT])
