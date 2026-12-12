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
