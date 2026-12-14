import io

from pypdf import PdfReader, PdfWriter
from fastapi.testclient import TestClient
from forensic_engine import run_deterministic_audit
from main import app
from sample_pdf import build_nigerian_statement_pdf

client = TestClient(app)

def test_authentic_statement_passes_reconciliation():
    clean_pdf = build_nigerian_statement_pdf(tampered=False)
    res = run_deterministic_audit(clean_pdf)
    assert res["reconciliation"]["breaks_detected"] == 0
    assert res["verdict"] == "VERIFIED AUTHENTIC"
    assert res["integrity_score"] >= 85

def test_tampered_statement_caught_to_exact_kobo():
    dirty_pdf = build_nigerian_statement_pdf(tampered=True)
    res = run_deterministic_audit(dirty_pdf)
    assert res["reconciliation"]["breaks_detected"] == 1
    first_break = res["reconciliation"]["breaks"][0]
    assert abs(first_break["discrepancy"] - 1500000.00) < 0.01
    assert res["verdict"] == "TAMPERED / REJECT"
    assert any("ilovepdf" in flag.lower() for flag in res["metadata"]["metadata_tamper_flags"])

def test_api_upload_endpoint():
    dirty_pdf = build_nigerian_statement_pdf(tampered=True)
    response = client.post(
        "/audit-pdf",
        files={"file": ("statement.pdf", dirty_pdf, "application/pdf")},
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "TAMPERED / REJECT"

def _encrypt_pdf(pdf_bytes: bytes, password: str) -> bytes:
    reader = PdfReader(io.BytesIO(pdf_bytes))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.encrypt(password)
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()

def test_password_protected_statement_uses_supplied_password():
    encrypted_pdf = _encrypt_pdf(build_nigerian_statement_pdf(tampered=False), "test123")
    res = run_deterministic_audit(encrypted_pdf, password="test123")
    assert res["verdict"] == "VERIFIED AUTHENTIC"

def test_password_protected_statement_reports_missing_or_invalid_password():
    encrypted_pdf = _encrypt_pdf(build_nigerian_statement_pdf(tampered=False), "test123")

    try:
        run_deterministic_audit(encrypted_pdf)
        assert False, "Missing password should raise"
    except PermissionError as exc:
        assert str(exc) == "PDF_PASSWORD_REQUIRED"

    try:
        run_deterministic_audit(encrypted_pdf, password="wrong")
        assert False, "Wrong password should raise"
    except PermissionError as exc:
        assert str(exc) == "PDF_INVALID_PASSWORD"
