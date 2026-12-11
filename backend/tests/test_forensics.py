import pytest

from app.services.forensics import Finding, analyse, risk_level
from tests.conftest import clear_caches
from tests.pdfs import build_pdf, incrementally_saved


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.delenv("NF_FORENSICS_EDIT_TOOLS", raising=False)
    clear_caches()
    yield
    clear_caches()


def ids(data: bytes) -> set[str]:
    return {f.id for f in analyse(data).findings}


def test_clean_pdf_has_no_findings_and_extracts_text():
    result = analyse(build_pdf())
    assert result.findings == [] and result.risk == "low"
    assert "Ada Lovelace" in result.text


# incremental_saves ---------------------------------------------------------


def test_incremental_save_detected():
    result = analyse(incrementally_saved(build_pdf()))
    assert ids(incrementally_saved(build_pdf())) == {"incremental_saves"}
    assert result.risk == "medium"
    assert "2 %%EOF" in result.findings[0].detail


def test_single_eof_not_flagged():
    assert "incremental_saves" not in ids(build_pdf())


# parse_failure ---------------------------------------------------------------


@pytest.mark.parametrize("data", [b"not a pdf at all", b"%PDF-1.4\n1 0 obj\n<<"])
def test_garbage_is_parse_failure(data):
    result = analyse(data)
    assert ids(data) == {"parse_failure"} and result.risk == "high"


def test_truncated_pdf_is_parse_failure():
    data = build_pdf()
    assert "parse_failure" in ids(data[: len(data) // 2])


def test_eof_counted_before_parsing():
    """A broken file with two %%EOF markers must report both findings."""
    data = b"%PDF-1.4\njunk %%EOF\nmore junk %%EOF"
    result = analyse(data)
    assert {f.id for f in result.findings} == {"incremental_saves", "parse_failure"}
    assert result.risk == "high"


def test_valid_pdf_is_not_parse_failure():
    assert "parse_failure" not in ids(build_pdf())


# mod_after_create ------------------------------------------------------------


def test_mod_after_create_detected():
    data = build_pdf(
        metadata={"/CreationDate": "D:20260101000000Z", "/ModDate": "D:20260301120000Z"}
    )
    result = analyse(data)
    assert ids(data) == {"mod_after_create"} and result.risk == "low"


def test_mod_within_tolerance_not_flagged():
    data = build_pdf(
        metadata={"/CreationDate": "D:20260101000000Z", "/ModDate": "D:20260101000030Z"}
    )
    assert "mod_after_create" not in ids(data)


def test_malformed_dates_do_not_raise():
    data = build_pdf(metadata={"/CreationDate": "yesterday", "/ModDate": "D:garbage"})
    assert "mod_after_create" not in ids(data)


def test_mixed_timezone_dates_compare():
    data = build_pdf(
        metadata={"/CreationDate": "D:20260101000000", "/ModDate": "D:20260201000000+02'00'"}
    )
    assert "mod_after_create" in ids(data)


# editing_producer ------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("/Producer", "Adobe Photoshop 25.0"),
        ("/Creator", "Sejda PDF Desktop"),
        ("/Producer", "iLovePDF"),
    ],
)
def test_editing_producer_detected(key, value):
    data = build_pdf(metadata={key: value})
    result = analyse(data)
    assert ids(data) == {"editing_producer"} and result.risk == "medium"


@pytest.mark.parametrize(
    "value", ["Adobe Acrobat Pro 2024", "Microsoft® Word for Microsoft 365", "LaTeX with hyperref"]
)
def test_genuine_pipelines_not_flagged(value):
    assert "editing_producer" not in ids(build_pdf(metadata={"/Producer": value}))


def test_edit_tool_list_is_configurable(monkeypatch):
    monkeypatch.setenv("NF_FORENSICS_EDIT_TOOLS", "acrobat")
    clear_caches()
    assert "editing_producer" in ids(build_pdf(metadata={"/Producer": "Adobe Acrobat"}))


# image_only_pages ------------------------------------------------------------


def test_image_only_page_detected():
    data = build_pdf(text=None, image=True)
    result = analyse(data)
    assert ids(data) == {"image_only_pages"} and result.risk == "low"
    assert "Page(s) 1" in result.findings[0].detail


def test_image_with_text_not_flagged():
    assert "image_only_pages" not in ids(build_pdf(image=True))


def test_blank_page_without_images_not_flagged():
    assert "image_only_pages" not in ids(build_pdf(text=None))


# risk aggregation -------------------------------------------------------------


def f(severity: str) -> Finding:
    return Finding("x", severity, "")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("severities", "risk"),
    [
        ([], "low"),
        (["low", "low"], "low"),
        (["medium"], "medium"),
        (["medium", "low"], "medium"),
        (["medium", "medium"], "high"),
        (["high"], "high"),
        (["low", "high"], "high"),
    ],
)
def test_risk_level(severities, risk):
    assert risk_level([f(s) for s in severities]) == risk


def test_two_mediums_are_high():
    data = incrementally_saved(build_pdf(metadata={"/Producer": "PDFescape Online"}))
    result = analyse(data)
    assert ids(data) == {"incremental_saves", "editing_producer"} and result.risk == "high"


def test_to_dict_excludes_text():
    d = analyse(build_pdf()).to_dict()
    assert set(d) == {"risk", "findings", "ai"} and "Lovelace" not in str(d)
