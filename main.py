from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from forensic_engine import run_deterministic_audit
from sample_pdf import build_nigerian_statement_pdf

app = FastAPI(title="LedgerProof Deterministic Bank Statement Forensics", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
@app.get("/health")
def health():
    return {"status": "ok", "engine": "Deterministic Kobo-Level Ledger & PDF Metadata Forensics"}

@app.get("/sample-pdf")
def download_sample_pdf(tampered: bool = False):
    pdf_bytes = build_nigerian_statement_pdf(tampered=tampered)
    filename = "tampered_sme_statement.pdf" if tampered else "authentic_sme_statement.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )

@app.post("/audit-sample")
def audit_built_in_sample(tampered: bool = False):
    pdf_bytes = build_nigerian_statement_pdf(tampered=tampered)
    return run_deterministic_audit(pdf_bytes)

@app.post("/audit-pdf")
async def audit_uploaded_pdf(
    file: UploadFile = File(...),
    password: str | None = Form(default=None),
):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Please upload a valid .pdf bank statement.")

    file_bytes = await file.read()
    if len(file_bytes) == 0:
        raise HTTPException(status_code=400, detail="Uploaded PDF file is empty.")

    try:
        return run_deterministic_audit(file_bytes, password=password)
    except PermissionError as pe:
        code = str(pe)
        if code == "PDF_INVALID_PASSWORD":
            raise HTTPException(status_code=401, detail="Incorrect PDF password. Try your account number or BVN.")
        raise HTTPException(status_code=401, detail="This bank statement is password-protected. Enter the PDF password below.")
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Forensic audit failed: {str(e)}")
