from datetime import datetime, timezone
from pathlib import Path
from colorama import Fore, Style, init

init(autoreset=True)

OUTPUT_DIR = Path("reports")

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
    )
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


STATUS_COLOR = {
    "PASS":    colors.HexColor("#2ECC71") if REPORTLAB_AVAILABLE else None,
    "FAIL":    colors.HexColor("#E74C3C") if REPORTLAB_AVAILABLE else None,
    "WARNING": colors.HexColor("#F39C12") if REPORTLAB_AVAILABLE else None,
    "ERROR":   colors.HexColor("#95A5A6") if REPORTLAB_AVAILABLE else None,
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _compliance_score(results: list) -> int:
    if not results:
        return 0
    passing = sum(1 for r in results if r.get("status") == "PASS")
    return int((passing / len(results)) * 100)


def generate_pdf(all_results: list, output_path: str = None) -> str:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = str(OUTPUT_DIR / f"cloudguard_report_{timestamp}.pdf")

    if not REPORTLAB_AVAILABLE:
        _generate_text_fallback(all_results, output_path.replace(".pdf", ".txt"))
        return output_path.replace(".pdf", ".txt")

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "Title",
        parent=styles["Title"],
        fontSize=22,
        textColor=colors.HexColor("#1A252F"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        fontSize=11,
        textColor=colors.HexColor("#5D6D7E"),
        spaceAfter=2,
    )
    heading_style = ParagraphStyle(
        "Heading",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#1A252F"),
        spaceBefore=12,
        spaceAfter=4,
    )
    body_style = styles["Normal"]
    body_style.fontSize = 9

    score = _compliance_score(all_results)
    score_color = colors.HexColor("#2ECC71") if score >= 80 else (
        colors.HexColor("#F39C12") if score >= 50 else colors.HexColor("#E74C3C")
    )

    story = []

    # ── Title Block ──
    story.append(Paragraph("CloudGuard AI", title_style))
    story.append(Paragraph("Intelligent Cloud Security Integrity Platform", subtitle_style))
    story.append(Paragraph(
        f"NIST SP 800-53 System & Information Integrity Report",
        subtitle_style,
    ))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#1A252F"), thickness=1))
    story.append(Spacer(1, 0.4 * cm))
    story.append(Paragraph(
        f"Generated: {datetime.now(timezone.utc).strftime('%B %d, %Y at %H:%M UTC')}",
        subtitle_style,
    ))
    story.append(Spacer(1, 0.6 * cm))

    # ── Executive Summary Table ──
    story.append(Paragraph("Executive Summary", heading_style))

    summary_data = [["Control", "Name", "Status", "Findings"]]
    for r in all_results:
        stat = r.get("status", "N/A")
        stat_color = STATUS_COLOR.get(stat, colors.grey)
        summary_data.append([
            r.get("control", ""),
            r.get("name", ""),
            stat,
            str(len(r.get("findings", []))),
        ])

    summary_table = Table(summary_data, colWidths=[2.5 * cm, 8 * cm, 2.5 * cm, 2.5 * cm])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND",  (0, 0), (-1, 0), colors.HexColor("#1A252F")),
        ("TEXTCOLOR",   (0, 0), (-1, 0), colors.white),
        ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F2F3F4")]),
        ("GRID",        (0, 0), (-1, -1), 0.5, colors.HexColor("#BDC3C7")),
        ("ALIGN",       (2, 0), (-1, -1), "CENTER"),
        ("VALIGN",      (0, 0), (-1, -1), "MIDDLE"),
        ("PADDING",     (0, 0), (-1, -1), 5),
    ]))

    # Color-code status cells
    for row_idx, r in enumerate(all_results, start=1):
        stat = r.get("status", "N/A")
        cell_color = STATUS_COLOR.get(stat, colors.grey)
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (2, row_idx), (2, row_idx), cell_color),
            ("TEXTCOLOR",  (2, row_idx), (2, row_idx), colors.white),
            ("FONTNAME",   (2, row_idx), (2, row_idx), "Helvetica-Bold"),
        ]))

    story.append(summary_table)
    story.append(Spacer(1, 0.3 * cm))

    # Compliance score
    score_style = ParagraphStyle("Score", parent=styles["Normal"], fontSize=13, textColor=score_color)
    story.append(Paragraph(f"<b>Overall Compliance Score: {score}%</b>", score_style))
    story.append(Spacer(1, 0.6 * cm))

    # ── Per-Control Detail ──
    story.append(Paragraph("Detailed Findings", heading_style))

    for r in all_results:
        control = r.get("control", "")
        name = r.get("name", "")
        status = r.get("status", "N/A")
        summary = r.get("summary", "")
        findings = r.get("findings", [])

        story.append(Paragraph(f"{control} — {name}", heading_style))
        story.append(Paragraph(f"<b>Status:</b> {status} | <b>Summary:</b> {summary}", body_style))
        story.append(Spacer(1, 0.2 * cm))

        if findings:
            findings_data = [["Severity", "Type", "Detail"]]
            for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x["severity"], 9)):
                findings_data.append([f["severity"], f["type"], f["detail"][:80]])

            findings_table = Table(findings_data, colWidths=[2.2 * cm, 4 * cm, 9.3 * cm])
            findings_table.setStyle(TableStyle([
                ("BACKGROUND",  (0, 0), (-1, 0), colors.HexColor("#2C3E50")),
                ("TEXTCOLOR",   (0, 0), (-1, 0), colors.white),
                ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE",    (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8F9FA")]),
                ("GRID",        (0, 0), (-1, -1), 0.3, colors.HexColor("#BDC3C7")),
                ("VALIGN",      (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING",     (0, 0), (-1, -1), 4),
            ]))
            story.append(findings_table)
        else:
            story.append(Paragraph("No findings — control passed.", body_style))

        story.append(Spacer(1, 0.4 * cm))

    doc.build(story)
    return output_path


def _generate_text_fallback(all_results: list, output_path: str) -> str:
    score = _compliance_score(all_results)
    lines = [
        "=" * 70,
        "CloudGuard AI — NIST SP 800-53 Compliance Report",
        f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        f"Compliance Score: {score}%",
        "=" * 70, "",
    ]
    for r in all_results:
        lines += [
            f"[{r.get('control')}] {r.get('name')} — {r.get('status')}",
            f"  {r.get('summary', '')}",
        ]
        for f in r.get("findings", []):
            lines.append(f"  [{f['severity']}] {f['detail']}")
        lines.append("")

    with open(output_path, "w") as f:
        f.write("\n".join(lines))
    return output_path


def run(all_results: list) -> str:
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  Generating NIST SP 800-53 Compliance Report")
    print(f"{'='*60}{Style.RESET_ALL}")

    output = generate_pdf(all_results)
    score = _compliance_score(all_results)
    color = Fore.GREEN if score >= 80 else (Fore.YELLOW if score >= 50 else Fore.RED)

    engine = "PDF" if REPORTLAB_AVAILABLE else "Text (install reportlab for PDF)"
    print(f"  Engine: {engine}")
    print(f"  {color}Compliance Score: {score}%{Style.RESET_ALL}")
    print(f"  {Fore.GREEN}Report saved: {output}{Style.RESET_ALL}")

    return output
