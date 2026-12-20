"""Enterprise security report generator supporting PDF (ReportLab), CSV, and JSON."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import get_settings

_CSV_FORMULA_RE = re.compile(r"^[=+\-@\t\r]")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (OWASP CSV Injection defense)."""
    text = "" if value is None else str(value)
    if _CSV_FORMULA_RE.match(text):
        return "'" + text
    return text


def _ensure_reports_dir() -> Path:
    settings = get_settings()
    path = Path(settings.reports_dir).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_report_filename(report_id: str, report_format: str) -> Path:
    safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", report_id)
    ext = report_format.lower()
    if ext not in ("pdf", "csv", "json"):
        raise ValueError(f"Unsupported report format: {report_format}")
    return _ensure_reports_dir() / f"cloud-iam-report-{safe_id}.{ext}"


def generate_security_report(
    *,
    report_id: str,
    title: str,
    report_format: str,
    organization_name: str,
    account_info: dict[str, Any] | None,
    metrics: dict[str, Any],
    findings: list[dict[str, Any]],
    recommendations: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate a downloadable PDF, CSV, or JSON security report and return metadata."""
    fmt = report_format.upper()
    out_path = build_report_filename(report_id, fmt)
    generated_at = datetime.now(timezone.utc).isoformat()

    payload = {
        "report_id": report_id,
        "title": title,
        "organization": organization_name,
        "generated_at": generated_at,
        "aws_account": account_info,
        "summary": metrics,
        "findings": findings,
        "recommendations": recommendations,
    }

    if fmt == "JSON":
        out_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    elif fmt == "CSV":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Finding ID",
            "AWS Account ID",
            "IAM Principal",
            "Policy Name",
            "Rule Code",
            "Risk Category",
            "Severity",
            "Risk Score",
            "Status",
            "Affected Actions",
            "Affected Resources",
            "Recommended Remediation",
            "Detected At",
        ])
        for f in findings:
            writer.writerow([
                sanitize_csv_cell(f.get("id")),
                sanitize_csv_cell(f.get("aws_account_id")),
                sanitize_csv_cell(f.get("iam_principal")),
                sanitize_csv_cell(f.get("policy_name")),
                sanitize_csv_cell(f.get("rule_code")),
                sanitize_csv_cell(f.get("risk_category")),
                sanitize_csv_cell(f.get("severity")),
                sanitize_csv_cell(f.get("risk_score")),
                sanitize_csv_cell(f.get("status")),
                sanitize_csv_cell("; ".join(f.get("affected_actions", []))),
                sanitize_csv_cell("; ".join(f.get("affected_resources", []))),
                sanitize_csv_cell(f.get("recommended_remediation")),
                sanitize_csv_cell(f.get("detected_at")),
            ])
        out_path.write_text(buf.getvalue(), encoding="utf-8")
    elif fmt == "PDF":
        _write_pdf_report(out_path, payload)
    else:
        raise ValueError(f"Unsupported report format: {fmt}")

    size_bytes = os.path.getsize(out_path)
    checksum = _sha256_file(out_path)
    return {
        "file_path": str(out_path),
        "file_size_bytes": size_bytes,
        "sha256_checksum": checksum,
        "summary": metrics,
    }


def _write_pdf_report(out_path: Path, payload: dict[str, Any]) -> None:
    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleDark",
        parent=styles["Title"],
        textColor=colors.HexColor("#0f172a"),
        fontSize=22,
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "HeadingDark",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle("BodyDark", parent=styles["Normal"], fontSize=9, leading=13)

    story: list[Any] = []
    story.append(Paragraph("CLOUD IAM PERMISSION ANALYZER", styles["Normal"]))
    story.append(Paragraph(payload["title"], title_style))
    story.append(Spacer(1, 8))

    acct = payload.get("aws_account") or {}
    meta_rows = [
        ["Organization", payload["organization"]],
        ["Generated At (UTC)", payload["generated_at"]],
        ["AWS Account Scope", f"{acct.get('account_name', 'All Accounts')} ({acct.get('aws_account_id', 'Multi-Account')})"],
        ["Region", acct.get("region", "All Configured Regions")],
    ]
    meta_table = Table(meta_rows, colWidths=[2.0 * inch, 5.2 * inch])
    meta_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("PADDING", (0, 0), (-1, -1), 6),
        ])
    )
    story.append(meta_table)
    story.append(Spacer(1, 14))

    summary = payload["summary"]
    story.append(Paragraph("Executive Security Summary", h2_style))
    summary_rows = [
        ["Metric", "Value", "Metric", "Value"],
        ["IAM Principals Scanned", str(summary.get("principals_scanned", 0)), "Critical Findings", str(summary.get("critical", 0))],
        ["Policies Scanned", str(summary.get("policies_scanned", 0)), "High Findings", str(summary.get("high", 0))],
        ["Open Findings", str(summary.get("open_findings", 0)), "Medium Findings", str(summary.get("medium", 0))],
        ["Recommendations", str(len(payload["recommendations"])), "Low / Info Findings", f"{summary.get('low', 0)} / {summary.get('informational', 0)}"],
    ]
    sum_table = Table(summary_rows, colWidths=[2.1 * inch, 1.5 * inch, 2.1 * inch, 1.5 * inch])
    sum_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("PADDING", (0, 0), (-1, -1), 6),
        ])
    )
    story.append(sum_table)
    story.append(Spacer(1, 16))

    # Severity Distribution Bar Chart
    drawing = Drawing(480, 175)
    drawing.add(String(10, 155, "Findings Distribution by Severity", fontSize=11, fillColor=colors.HexColor("#0f172a")))
    bc = VerticalBarChart()
    bc.x = 50
    bc.y = 28
    bc.height = 110
    bc.width = 390
    counts = [
        int(summary.get("critical", 0)),
        int(summary.get("high", 0)),
        int(summary.get("medium", 0)),
        int(summary.get("low", 0)),
        int(summary.get("informational", 0)),
    ]
    bc.data = [counts]
    bc.categoryAxis.categoryNames = ["Critical", "High", "Medium", "Low", "Info"]
    bc.valueAxis.valueMin = 0
    bc.valueAxis.valueMax = max(5, max(counts) + 1)
    bc.bars[0].fillColor = colors.HexColor("#0ea5e9")
    drawing.add(bc)
    story.append(drawing)

    story.append(PageBreak())
    story.append(Paragraph("Detailed Security Findings", h2_style))
    findings = payload["findings"]
    if not findings:
        story.append(Paragraph("No policy findings were recorded for the selected scope.", body_style))
    else:
        f_rows = [["Severity", "Score", "Policy / Principal", "Category", "Status"]]
        for f in findings[:60]:
            f_rows.append([
                f.get("severity", ""),
                str(f.get("risk_score", 0)),
                f"{f.get('policy_name', '')}\n({f.get('iam_principal', '')})",
                f.get("risk_category", ""),
                f.get("status", ""),
            ])
        f_table = Table(f_rows, colWidths=[0.85 * inch, 0.55 * inch, 2.75 * inch, 1.95 * inch, 1.1 * inch], repeatRows=1)
        f_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ])
        )
        story.append(f_table)

    story.append(Spacer(1, 14))
    story.append(Paragraph("Least-Privilege Recommendations", h2_style))
    recs = payload["recommendations"]
    if not recs:
        story.append(Paragraph("No least-privilege recommendations recorded yet.", body_style))
    else:
        for r in recs[:15]:
            story.append(
                Paragraph(
                    f"<b>{r.get('policy_name', '')}</b> — Status: {r.get('review_status', 'PENDING_REVIEW')} | Est. Risk Reduction: {r.get('risk_reduction_estimate', 0)} pts",
                    body_style,
                )
            )
            story.append(Spacer(1, 4))

    story.append(Spacer(1, 14))
    story.append(
        Paragraph(
            "<i>Disclaimer: Findings reflect static IAM policy analysis and recorded inventory. "
            "AWS runtime evaluation depends on SCPs, permissions boundaries, session policies, and resource-based policies. "
            "Validate recommended policies with AWS IAM Access Analyzer before production deployment.</i>",
            body_style,
        )
    )
    doc.build(story)
