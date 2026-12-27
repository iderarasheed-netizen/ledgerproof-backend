import io
import math
import re
from datetime import datetime
import numpy as np
import pdfplumber
from pypdf import PdfReader

SUSPICIOUS_PRODUCERS = (
    "ilovepdf",
    "sejda",
    "smallpdf",
    "pdfescape",
    "foxit phantom",
    "adobe acrobat",
    "canva",
    "photoshop",
    "libreoffice",
    "microsoft word",
    "wps",
)

BENFORD_EXPECTED = np.array([math.log10(1.0 + 1.0 / d) for d in range(1, 10)], dtype=np.float64)

def inspect_pdf_metadata(file_bytes: bytes, password: str | None = None) -> dict:
    """Inspects internal PDF trailer metadata for post-issuance editing tools and timestamp drift."""
    reader = PdfReader(io.BytesIO(file_bytes))
    if reader.is_encrypted:
        if not password:
            raise PermissionError("PDF_PASSWORD_REQUIRED")
        decrypt_status = reader.decrypt(password)
        if decrypt_status == 0:
            raise PermissionError("PDF_INVALID_PASSWORD")

    meta = reader.metadata or {}

    creator = str(meta.get("/Creator", "")).strip()
    producer = str(meta.get("/Producer", "")).strip()
    creation_date = str(meta.get("/CreationDate", "")).strip()
    mod_date = str(meta.get("/ModDate", "")).strip()

    flags = []
    combined_software = f"{creator} {producer}".lower()
    for tool in SUSPICIOUS_PRODUCERS:
        if tool in combined_software:
            flags.append(f"PDF modified or re-exported using third-party editor ({tool})")

    if creation_date and mod_date and creation_date != mod_date:
        flags.append("Modification timestamp differs from original CreationDate")

    return {
        "page_count": len(reader.pages),
        "creator": creator or "Unknown",
        "producer": producer or "Unknown",
        "creation_date": creation_date or "N/A",
        "mod_date": mod_date or "N/A",
        "metadata_tamper_flags": flags,
    }

MONEY_TOKEN_RE = re.compile(
    r"^[+-]\s*(?:₦|NGN)?\s*\d{1,3}(?:,\d{3})*(?:\.\d{2})?$|^(?:₦|NGN)?\s*\d{1,3}(?:,\d{3})*\.\d{2}(?:\s*(?:CR|DR))?$",
    re.IGNORECASE,
)
DATE_START_RE = re.compile(
    r"^(?:\d{1,2}[-/\s](?:[A-Za-z]{3}|\d{1,2})[-/\s]\d{2,4}|\d{4}-\d{2}-\d{2})"
)

def _is_empty_amount_cell(cell: str) -> bool:
    return cell.strip() in ("-", "--", "---", "—", "–", "nil", "n/a", "N/A")


def _parse_money(val: str | None) -> float:
    if not val:
        return 0.0
    s = str(val).strip().upper()
    is_neg = s.startswith("-") or s.endswith("-") or s.endswith("DR")
    cleaned = re.sub(r"[^\d.]", "", s)
    if not cleaned or cleaned == ".":
        return 0.0
    # Ignore long transaction reference IDs (> 12 digits without decimal)
    if "." not in cleaned and len(cleaned) >= 12:
        return 0.0
    try:
        num = round(float(cleaned), 2)
        return -num if is_neg else num
    except ValueError:
        return 0.0


def _parse_row_date(d_str: str) -> datetime | None:
    parts = d_str.strip().split()
    clean_d = " ".join(parts[:3]) if len(parts) > 1 else (parts[0] if parts else "")
    for fmt in ("%d %b %Y", "%d-%b-%Y", "%d/%m/%Y", "%d-%m-%Y", "%Y-%m-%d", "%d %B %Y"):
        try:
            return datetime.strptime(clean_d, fmt)
        except ValueError:
            continue
    return None


def _parse_row_tokens(date_str: str, middle_tokens: list[str], numeric_tokens: list[str], page_num: int) -> dict | None:
    """Interprets numeric columns across Nigerian banks & fintechs (GTB, Access, Zenith, OPay, Moniepoint)."""
    if len(numeric_tokens) < 2:
        return None

    narration = " ".join(t for t in middle_tokens if t and not _is_empty_amount_cell(t)).strip() or "Bank Transaction"
    balance = _parse_money(numeric_tokens[-1])

    if len(numeric_tokens) >= 3:
        raw_a = numeric_tokens[-3].strip()
        raw_b = numeric_tokens[-2].strip()
        if not _is_empty_amount_cell(raw_b) and (
            raw_b.startswith(("+", "-")) or raw_b.upper().endswith(("CR", "DR"))
        ):
            signed_amt = _parse_money(raw_b)
            debit = abs(signed_amt) if signed_amt < 0 else 0.0
            credit = abs(signed_amt) if signed_amt > 0 else 0.0
        else:
            debit = abs(_parse_money(raw_a))
            credit = abs(_parse_money(raw_b))
    else:
        raw_amt = numeric_tokens[-2].strip().upper()
        signed_amt = _parse_money(raw_amt)
        if signed_amt < 0 or raw_amt.endswith("DR"):
            debit, credit = abs(signed_amt), 0.0
        else:
            debit, credit = 0.0, abs(signed_amt)

    if "owealth" in narration.lower() and balance == 0.0 and debit > 0:
        debit = 0.0

    return {
        "page": page_num,
        "date": date_str,
        "narration": narration[:120],
        "debit": round(debit, 2),
        "credit": round(credit, 2),
        "reported_balance": round(balance, 2),
    }

EMBEDDED_OPAY_LINE_RE = re.compile(
    r"(\d{2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(\d{2}\s+[A-Za-z]{3}\s+\d{4})\s+"
    r"([\d,]+\.\d{2}|--)\s+"
    r"([\d,]+\.\d{2}|--)\s+"
    r"([\d,]+\.\d{2})"
)

def extract_transactions_from_pdf(file_bytes: bytes, password: str | None = None) -> list[dict]:
    """Extracts structured transaction rows across bordered tables, merged multi-line OPay rows, and borderless PDFs."""
    rows_out: list[dict] = []

    with pdfplumber.open(io.BytesIO(file_bytes), password=password or "") as pdf:
        for page_num, page in enumerate(pdf.pages, start=1):
            page_rows: list[dict] = []
            page_text_upper = (page.extract_text() or "").upper()
            if page_num > 1 and ("OWEALTH STATEMENT" in page_text_upper or "OWEALTH ACCOUNT" in page_text_upper):
                break


            tables = page.extract_tables() or []
            for table in tables:
                for raw_row in table:
                    cells = [c.strip() if c else "" for c in raw_row]
                    non_empty = [c for c in cells if c]
                    if not non_empty:
                        continue

                    # Case A: Multi-line merged row where pdfplumber collapsed all columns into cells[0]
                    if len(non_empty) == 1 and "\n" in non_empty[0]:
                        blob = non_empty[0]
                        m = EMBEDDED_OPAY_LINE_RE.search(blob)
                        if m:
                            trans_time, _, deb_str, cred_str, bal_str = m.groups()
                            before = blob[:m.start()].strip()
                            after_lines = blob[m.end():].splitlines()
                            extra_desc = after_lines[1].strip() if len(after_lines) > 1 else ""
                            narration = f"{before} {extra_desc}".strip() or "Bank Transfer"
                            page_rows.append({
                                "page": page_num,
                                "date": trans_time,
                                "narration": narration[:120],
                                "debit": 0.0 if _is_empty_amount_cell(deb_str) else abs(_parse_money(deb_str)),
                                "credit": 0.0 if _is_empty_amount_cell(cred_str) else abs(_parse_money(cred_str)),
                                "reported_balance": abs(_parse_money(bal_str)),
                            })
                        continue

                    # Case B: Standard multi-column row (e.g., 8-column OPay row or 5-column bank row)
                    cleaned_cells = [c.replace("\n", " ") for c in non_empty]
                    if len(cleaned_cells) < 3 or not DATE_START_RE.match(cleaned_cells[0]):
                        continue

                    # Exact 8-column OPay layout: [TransTime, ValueDate, Desc, Debit, Credit, Balance, Channel, Ref]
                    if len(cleaned_cells) >= 6 and (
                        MONEY_TOKEN_RE.match(cleaned_cells[5])
                    ) and (
                        MONEY_TOKEN_RE.match(cleaned_cells[3]) or _is_empty_amount_cell(cleaned_cells[3])
                    ) and (
                        MONEY_TOKEN_RE.match(cleaned_cells[4]) or _is_empty_amount_cell(cleaned_cells[4])
                    ):
                        page_rows.append({
                            "page": page_num,
                            "date": cleaned_cells[0],
                            "narration": cleaned_cells[2][:120] or "Bank Transaction",
                            "debit": 0.0 if _is_empty_amount_cell(cleaned_cells[3]) else abs(_parse_money(cleaned_cells[3])),
                            "credit": 0.0 if _is_empty_amount_cell(cleaned_cells[4]) else abs(_parse_money(cleaned_cells[4])),
                            "reported_balance": abs(_parse_money(cleaned_cells[5])),
                        })
                        continue

                    # Generic bank table fallback (walk right-to-left for [Debit, Credit, Balance])
                    date_str = cleaned_cells[0]
                    numeric_cells: list[str] = []
                    text_cells: list[str] = []
                    for cell in reversed(cleaned_cells[1:]):
                        if len(numeric_cells) < 3 and (MONEY_TOKEN_RE.match(cell) or _is_empty_amount_cell(cell)):
                            numeric_cells.insert(0, cell)
                        else:
                            text_cells.insert(0, cell)

                    parsed = _parse_row_tokens(date_str, text_cells, numeric_cells, page_num)
                    if parsed:
                        page_rows.append(parsed)

            # Pass 2: Line-by-line text extraction fallback for borderless PDFs
            if not page_rows:
                text = page.extract_text(layout=True) or page.extract_text() or ""
                for line in text.splitlines():
                    stripped = line.strip()
                    date_match = DATE_START_RE.match(stripped)
                    if not date_match:
                        continue

                    date_str = date_match.group(0)
                    remainder = stripped[len(date_str):].strip()
                    chunks = [c.strip() for c in re.split(r"\s{2,}", remainder) if c.strip()]
                    if len(chunks) < 2:
                        chunks = remainder.split()

                    numeric_tokens: list[str] = []
                    text_tokens: list[str] = []
                    for tok in reversed(chunks):
                        if len(numeric_tokens) < 3 and (MONEY_TOKEN_RE.match(tok) or _is_empty_amount_cell(tok)):
                            numeric_tokens.insert(0, tok)
                        else:
                            text_tokens.insert(0, tok)

                    parsed = _parse_row_tokens(date_str, text_tokens, numeric_tokens, page_num)
                    if parsed:
                        page_rows.append(parsed)

            rows_out.extend(page_rows)
            if page_rows and len(rows_out) > len(page_rows):
                prev_page_dt = _parse_row_date(rows_out[-len(page_rows) - 1]["date"])
                curr_page_dt = _parse_row_date(page_rows[0]["date"])
                if prev_page_dt and curr_page_dt and (prev_page_dt - curr_page_dt).days > 30:
                    # Remove the newly appended sub-account section and stop
                    rows_out = rows_out[:-len(page_rows)]
                    break

    return rows_out

def run_deterministic_audit(file_bytes: bytes, password: str | None = None) -> dict:
    """Runs deterministic kobo-level ledger reconciliation, metadata check, and cash-flow underwriting."""
    metadata_report = inspect_pdf_metadata(file_bytes, password=password)
    txs = extract_transactions_from_pdf(file_bytes, password=password)

    if len(txs) < 2:
        raise ValueError(
            "Could not extract at least 2 structured transaction rows. Ensure the PDF contains selectable text/tables (not a scanned camera photo)."
        )
    if len(txs) >= 2:
        fwd = abs(round(txs[0]["reported_balance"] + txs[1]["credit"] - txs[1]["debit"], 2) - txs[1]["reported_balance"])
        rev_txs = list(reversed(txs))
        rev = abs(round(rev_txs[0]["reported_balance"] + rev_txs[1]["credit"] - rev_txs[1]["debit"], 2) - rev_txs[1]["reported_balance"])
        if fwd > 0.01 and rev <= 0.01:
            txs = rev_txs

        # Auto-detect (Credit, Debit, Balance) vs (Debit, Credit, Balance) and Ascending vs Descending order
    def _count_matches(rows: list[dict], swap_dc: bool) -> int:
        matches = 0
        for i in range(1, len(rows)):
            prev_b = rows[i - 1]["reported_balance"]
            narr_lower = rows[i]["narration"].lower()
            if "owealth" in narr_lower and rows[i]["reported_balance"] == 0.0:
                continue
            deb = rows[i]["credit"] if swap_dc else rows[i]["debit"]
            cred = rows[i]["debit"] if swap_dc else rows[i]["credit"]
            if abs(round(prev_b + cred - deb, 2) - rows[i]["reported_balance"]) <= 0.01:
                matches += 1
        return matches


    first_dt = _parse_row_date(txs[0]["date"])
    last_dt = _parse_row_date(txs[-1]["date"])
    if first_dt and last_dt and first_dt > last_dt:
        txs = list(reversed(txs))

    # Only swap Debit/Credit if swapped orientation yields strictly more exact balance matches
    if _count_matches(txs, True) > _count_matches(txs, False) + 5:
        for r in txs:
            r["debit"], r["credit"] = r["credit"], r["debit"]

    reconciliation_breaks = []
    audited_rows = []
    total_credit = 0.0
    total_debit = 0.0
    round_credit_count = 0
    credit_amounts = []

    # First row establishes opening running balance anchor
    prev_balance = txs[0]["reported_balance"]
    total_credit += txs[0]["credit"]
    total_debit += txs[0]["debit"]
    if txs[0]["credit"] > 0:
        credit_amounts.append(txs[0]["credit"])
        if txs[0]["credit"] >= 10000 and txs[0]["credit"] % 5000 == 0:
            round_credit_count += 1

    audited_rows.append({
        **txs[0],
        "expected_balance": prev_balance,
        "discrepancy": 0.0,
        "tampered": False,
    })

    is_dual_wallet_fintech = any(
        "owealth" in r["narration"].lower() or "opay" in r["narration"].lower()
        for r in txs[:30]
    )

    for idx in range(1, len(txs)):
        row = txs[idx]
        narr_lower = row["narration"].lower()

        if "owealth" in narr_lower:
            if abs(row["reported_balance"] - prev_balance) <= 0.01:
                row["debit"] = 0.0
                row["credit"] = 0.0
            elif row["reported_balance"] == 0.0 and prev_balance > 0:
                row["debit"] = prev_balance
                row["credit"] = 0.0
        elif is_dual_wallet_fintech:
            if prev_balance > 0 and row["credit"] > 0 and abs(row["reported_balance"] - row["credit"]) <= 0.01:
                prev_balance = 0.0
            elif row["debit"] > 0 and prev_balance >= row["debit"] and row["reported_balance"] == 0.0:
                row["debit"] = prev_balance
            elif row["debit"] > 0 and prev_balance < row["debit"] and row["reported_balance"] >= 0.0:
                prev_balance = row["debit"] + row["reported_balance"]

        expected_bal = round(prev_balance + row["credit"] - row["debit"], 2)
        diff = round(row["reported_balance"] - expected_bal, 2)
        is_tampered = abs(diff) > 0.01  # Tolerance of 1 kobo / cent

        if is_tampered:
            reconciliation_breaks.append({
                "row_index": idx + 1,
                "page": row["page"],
                "date": row["date"],
                "narration": row["narration"],
                "expected_balance": expected_bal,
                "reported_balance": row["reported_balance"],
                "discrepancy": diff,
            })

        total_credit += row["credit"]
        total_debit += row["debit"]
        if row["credit"] > 0:
            credit_amounts.append(row["credit"])
            if row["credit"] >= 10000 and row["credit"] % 5000 == 0:
                round_credit_count += 1

        audited_rows.append({
            **row,
            "expected_balance": expected_bal,
            "discrepancy": diff,
            "tampered": is_tampered,
        })
        prev_balance = row["reported_balance"]

    # Benford's Law Chi-Square test on inflows & outflows
    nonzero_amts = [t["credit"] for t in txs if t["credit"] > 0] + [t["debit"] for t in txs if t["debit"] > 0]
    digits = []
    for a in nonzero_amts:
        s = f"{abs(a):.4f}".lstrip("0").lstrip(".")
        if s and s[0].isdigit() and s[0] != "0":
            digits.append(int(s[0]))

    total_d = max(len(digits), 1)
    obs_counts = np.array([digits.count(d) for d in range(1, 10)], dtype=np.float64)
    exp_counts = BENFORD_EXPECTED * total_d
    chi_sq = float(np.sum(((obs_counts - exp_counts) ** 2) / np.maximum(exp_counts, 1e-6)))

    # Circular / Wash Transfer Detection (same exact amount credited and debited within 2 rows)
    wash_pairs = 0
    for i in range(len(txs) - 1):
        for j in range(i + 1, min(i + 4, len(txs))):
            if txs[i]["credit"] > 5000 and abs(txs[i]["credit"] - txs[j]["debit"]) < 0.01:
                wash_pairs += 1
            elif txs[i]["debit"] > 5000 and abs(txs[i]["debit"] - txs[j]["credit"]) < 0.01:
                wash_pairs += 1

    # Composite Integrity Score (100 = 100% mathematically authentic, 0 = heavily altered)
    integrity_score = 100
    integrity_score -= len(reconciliation_breaks) * 35
    integrity_score -= len(metadata_report["metadata_tamper_flags"]) * 15
    if wash_pairs >= 2:
        integrity_score -= min(20, wash_pairs * 5)
    if chi_sq > 18.0 and len(nonzero_amts) >= 25:
        integrity_score -= 10
    integrity_score = max(0, min(100, integrity_score))

    verdict = (
        "TAMPERED / REJECT"
        if len(reconciliation_breaks) > 0 or integrity_score < 60
        else "REVIEW REQUIRED"
        if integrity_score < 85
        else "VERIFIED AUTHENTIC"
    )

    net_cashflow = round(total_credit - total_debit, 2)
    avg_balance = round(float(np.mean([r["reported_balance"] for r in txs])), 2)
    # Conservative 30% net inflow debt-service capacity
    safe_monthly_repayment = round(max(0.0, (total_credit * 0.25) if net_cashflow > 0 else (total_credit * 0.10)), 2)

    return {
        "verdict": verdict,
        "integrity_score": integrity_score,
        "metadata": metadata_report,
        "reconciliation": {
            "total_rows_audited": len(txs),
            "breaks_detected": len(reconciliation_breaks),
            "breaks": reconciliation_breaks,
        },
        "underwriting": {
            "opening_balance": txs[0]["reported_balance"],
            "closing_balance": txs[-1]["reported_balance"],
            "total_inflows": round(total_credit, 2),
            "total_outflows": round(total_debit, 2),
            "net_cashflow": net_cashflow,
            "average_balance": avg_balance,
            "safe_repayment_capacity": safe_monthly_repayment,
        },
        "forensics": {
            "benford_chi_square": round(chi_sq, 2),
            "wash_transfer_pairs": wash_pairs,
            "round_credit_ratio_pct": round((round_credit_count / max(len(credit_amounts), 1)) * 100.0, 1),
        },
        "transactions": audited_rows,
    }
