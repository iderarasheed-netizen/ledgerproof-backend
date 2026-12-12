import io
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

def build_nigerian_statement_pdf(tampered: bool = False) -> bytes:
    """Generates a realistic multi-row Nigerian SME Naira bank statement PDF (clean or doctored)."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title="Commercial Bank Statement - Adewale Logistics & Trading Ltd",
        author="Core Banking Statement Generator",
        creator="iLovePDF Web Editor v4.2" if tampered else "Finacle Core Banking Engine",
    )

    styles = getSampleStyleSheet()
    elements = [
        Paragraph("<b>ZENITH / GTB COMMERCIAL ACCOUNT STATEMENT (NGN)</b>", styles["Heading2"]),
        Paragraph("Account Name: ADEWALE LOGISTICS & TRADING LTD | Account No: 0128493021", styles["Normal"]),
        Spacer(1, 12),
    ]

    entries = [
        ("01/11/2026", "OPENING BALANCE B/F", 0.00, 0.00, 420500.00),
        ("03/11/2026", "NIP TRANSFER - DANGOTE DISTRIBUTORS", 0.00, 385400.00, 805900.00),
        ("05/11/2026", "POS SETTLEMENT - IKEJA HUB", 0.00, 142750.00, 948650.00),
        ("07/11/2026", "DIESEL & FLEET MAINTENANCE", 168200.00, 0.00, 780450.00),
        ("10/11/2026", "NIP INFLOW - JUMIA MERCHANT PAYOUT", 0.00, 294800.00, 1075250.00),
        ("12/11/2026", "STAFF PAYROLL TRANSFER", 310000.00, 0.00, 765250.00),
        ("15/11/2026", "WAREHOUSE RENT Q4", 250000.00, 0.00, 515250.00),
        ("18/11/2026", "NIP INFLOW - SHOPRITE SUPPLY INVOICE", 0.00, 612300.00, 1127550.00),
        ("21/11/2026", "INTERBANK TRANSFER - VENDOR SETTLEMENT", 195400.00, 0.00, 932150.00),
        ("24/11/2026", "CARD SETTLEMENT - LEKKI OUTLET", 0.00, 218900.00, 1151050.00),
        ("27/11/2026", "UTILITY & PHCN PREPAID TOKEN", 48500.00, 0.00, 1102550.00),
        ("29/11/2026", "NIP INFLOW - CORPORATE CLIENT", 0.00, 475000.00, 1577550.00),
    ]

    if tampered:
        # Simulate borrower editing closing balances upward by +N1,500,000 without adding real credits
        entries[7] = ("18/11/2026", "NIP INFLOW - SHOPRITE SUPPLY INVOICE", 0.00, 612300.00, 2627550.00)
        entries[8] = ("21/11/2026", "INTERBANK TRANSFER - VENDOR SETTLEMENT", 195400.00, 0.00, 2432150.00)
        entries[9] = ("24/11/2026", "CARD SETTLEMENT - LEKKI OUTLET", 0.00, 218900.00, 2651050.00)
        entries[10] = ("27/11/2026", "UTILITY & PHCN PREPAID TOKEN", 48500.00, 0.00, 2602550.00)
        entries[11] = ("29/11/2026", "NIP INFLOW - CORPORATE CLIENT", 0.00, 475000.00, 3077550.00)

    table_data = [["Date", "Transaction Narration", "Debit (NGN)", "Credit (NGN)", "Balance (NGN)"]]
    for dt, narr, deb, cred, bal in entries:
        table_data.append([
            dt,
            narr,
            f"{deb:,.2f}" if deb > 0 else "-",
            f"{cred:,.2f}" if cred > 0 else "-",
            f"{bal:,.2f}",
        ])

    tbl = Table(table_data, colWidths=[72, 220, 75, 75, 85])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("ALIGN", (2, 1), (-1, -1), "RIGHT"),
    ]))
    elements.append(tbl)
    doc.build(elements)
    return buffer.getvalue()
