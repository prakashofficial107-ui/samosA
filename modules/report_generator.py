
import os
from xml.sax.saxutils import escape
from datetime import datetime
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.barcharts import VerticalBarChart
from annotated_types import doc
from annotated_types import doc
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)

def add_page_design(canvas, doc):
    canvas.saveState()

    page_width, page_height = A4

    # Header
    canvas.setFillColor(colors.HexColor("#17365D"))
    canvas.rect(
        0,
        page_height - 1.2 * cm,
        page_width,
        1.2 * cm,
        fill=1,
        stroke=0
    )

    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawString(
        2 * cm,
        page_height - 0.75 * cm,
        "PENTESTAI | SECURITY ASSESSMENT"
    )

    # Footer
    canvas.setStrokeColor(colors.lightgrey)
    canvas.line(
        2 * cm,
        1.5 * cm,
        page_width - 2 * cm,
        1.5 * cm
    )

    canvas.setFillColor(colors.grey)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(
        2 * cm,
        1 * cm,
        "Confidential - Authorized Security Assessment"
    )

    canvas.drawRightString(
        page_width - 2 * cm,
        1 * cm,
        f"Page {doc.page}"
    )

    canvas.restoreState()


def create_severity_chart(severity_counts):
    drawing = Drawing(450, 220)

    chart = VerticalBarChart()
    chart.x = 55
    chart.y = 35
    chart.width = 350
    chart.height = 150

    labels = ["High", "Medium", "Low", "Informational"]

    values = [
        severity_counts.get("High", 0),
        severity_counts.get("Medium", 0),
        severity_counts.get("Low", 0),
        severity_counts.get("Informational", 0)
    ]

    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontSize = 8
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(values + [1]) + 1
    chart.valueAxis.valueStep = 1

    chart.bars[0].fillColor = colors.HexColor("#3478B8")

    drawing.add(chart)

    return drawing


def add_ai_analysis(story, explanation, styles):
    heading_style = ParagraphStyle(
        "AIHeading",
        parent=styles["Heading3"],
        textColor=colors.HexColor("#2563EB"),
        spaceBefore=8,
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        "AIText",
        parent=styles["BodyText"],
        fontSize=9,
        leading=14,
        spaceAfter=7
    )

    story.append(Paragraph(
        "Gemini AI Security Analysis",
        heading_style
    ))

    for line in explanation.splitlines():
        line = line.strip()

        if not line:
            continue

        # Format numbered sections and headings
        if (
            line.startswith("#")
            or (line[:1].isdigit() and ". " in line[:5])
        ):
            clean_heading = line.lstrip("#").strip()
            clean_heading = escape(clean_heading)

            story.append(Paragraph(
                f"<b>{clean_heading}</b>",
                body_style
            ))
        else:
            clean_text = escape(line)
            story.append(Paragraph(clean_text, body_style))

    story.append(Spacer(1, 10))


def generate_pdf_report(scan, ai_explanations=None):

    os.makedirs("reports", exist_ok=True)

    scan_id = scan["id"]
    target_url = scan["target_url"]
    results = scan["results"]

    filename = f"PentestAI_Report_{scan_id}.pdf"
    output_path = os.path.join("reports", filename)

    findings = results.get("vulnerabilities", [])
    ai_explanations = ai_explanations or []

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#17365D"),
        fontSize=24,
        spaceAfter=15
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#17365D"),
        spaceBefore=15,
        spaceAfter=8
    )

    body_style = styles["BodyText"]

        
    story = []

    # Professional Cover Page

    story.append(Spacer(1, 4 * cm))

    story.append(Paragraph(
        "PENTESTAI",
        ParagraphStyle(
            "CoverTitle",
            parent=styles["Title"],
            fontSize=34,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#17365D"),
            spaceAfter=20
        )
    ))

    story.append(Paragraph(
        "WEB APPLICATION",
        ParagraphStyle(
            "CoverSubtitle1",
            parent=body_style,
            fontSize=18,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#3478B8")
        )
    ))

    story.append(Paragraph(
        "SECURITY ASSESSMENT REPORT",
        ParagraphStyle(
            "CoverSubtitle2",
            parent=body_style,
            fontSize=16,
            alignment=TA_CENTER,
            spaceAfter=35
        )
    ))

    story.append(Paragraph(
        f"<b>Target:</b> {target_url}",
        ParagraphStyle(
            "CoverTarget",
            parent=body_style,
            fontSize=12,
            alignment=TA_CENTER
        )
    ))

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        f"<b>Report ID:</b> PT-{scan_id:04d}",
        ParagraphStyle(
            "CoverID",
            parent=body_style,
            alignment=TA_CENTER
        )
    ))

    story.append(Paragraph(
        f"<b>Generated:</b> {datetime.now().strftime('%d %B %Y, %I:%M %p')}",
        ParagraphStyle(
            "CoverDate",
            parent=body_style,
            alignment=TA_CENTER
        )
    ))

    story.append(Spacer(1, 5 * cm))

    story.append(Paragraph(
        "CONFIDENTIAL DOCUMENT",
        ParagraphStyle(
            "CoverConfidential",
            parent=body_style,
            fontSize=11,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#B22222")
        )
    ))

    story.append(PageBreak())

    # Continue with Scan Information
    story.append(Paragraph("1. Scan Information", heading_style))


    # Report title
    story.append(Paragraph("PENTESTAI", title_style))
    story.append(Paragraph(
        "Web Application Security Assessment Report",
        ParagraphStyle(
            "Subtitle",
            parent=body_style,
            alignment=TA_CENTER
        )
    ))
    story.append(Spacer(1, 25))

    # Scan information
    story.append(Paragraph("1. Scan Information", heading_style))

    scan_date = scan.get("created_at", "Not available")

    scan_data = [
        ["Scan ID", str(scan_id)],
        ["Target", target_url],
        ["Scan Type", scan.get("scan_type", "Not available")],
        ["Scan Date", str(scan_date)]
    ]

    info_table = Table(scan_data, colWidths=[4 * cm, 12 * cm])
    info_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#DCE6F1")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(info_table)

    # Executive summary
    story.append(Paragraph("2. Executive Summary", heading_style))

    severity_counts = {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0
    }

    for finding in findings:
        severity = finding.get("severity", "Informational")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    summary = (
        f"This assessment identified {len(findings)} potential "
        f"security findings. These findings are configuration "
        f"observations and require further validation."
    )

    story.append(Paragraph(summary, body_style))
    story.append(Spacer(1, 10))

    summary_data = [
        ["Severity", "Number of Findings"],
        ["High", str(severity_counts["High"])],
        ["Medium", str(severity_counts["Medium"])],
        ["Low", str(severity_counts["Low"])],
        ["Informational", str(severity_counts["Informational"])]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[7 * cm, 7 * cm]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8)
    ]))

    story.append(summary_table)

    story.append(Spacer(1, 15))

    story.append(Paragraph(
        "Vulnerability Severity Distribution",
        heading_style
    ))

    story.append(create_severity_chart(severity_counts))

    story.append(Spacer(1, 15))

    # Vulnerability details
    story.append(Paragraph("3. Vulnerability Findings", heading_style))

    if not findings:
        story.append(Paragraph(
            "No findings were recorded for this scan.",
            body_style
        ))

    for index, finding in enumerate(findings):
        story.append(Paragraph(
            f"{index + 1}. {finding.get('title', 'Untitled Finding')}",
            styles["Heading3"]
        ))

        
        severity = finding.get("severity", "Unknown")

        severity_colors = {
                "High": "#DC2626",
                "Medium": "#EA580C",
                "Low": "#2563EB",
                "Informational": "#64748B"
            }

        severity_color = severity_colors.get(severity, "#64748B")

        severity_style = ParagraphStyle(
                "SeverityStyle",
                parent=body_style,
                textColor=colors.HexColor(severity_color),
                fontSize=11,
                spaceAfter=6
            )

        story.append(Paragraph(
            f"<b>Severity: {severity}</b>",
            severity_style
        ))


        story.append(Paragraph(
                    f"<b>Description:</b> {finding.get('description', 'Not available')}",
                    body_style
                ))

        story.append(Paragraph(
                    f"<b>Recommendation:</b> {finding.get('recommendation', 'Not available')}",
                    body_style
                ))

        if index < len(ai_explanations) and ai_explanations[index]:
            add_ai_analysis(
             story,
            ai_explanations[index],
            styles
    )

        story.append(Spacer(1, 12))

            # Technical observations
        story.append(Paragraph("4. Technical Observations", heading_style))

        http_info = results.get("http", {})
        tls_info = results.get("tls", {})

        story.append(Paragraph(
                f"<b>HTTP Status:</b> {http_info.get('status', 'Not available')}",
                body_style
            ))

        story.append(Paragraph(
                f"<b>TLS Version:</b> {tls_info.get('version', 'Not available')}",
                body_style
            ))

        story.append(Spacer(1, 20))

        story.append(Paragraph("5. Assessment Limitations", heading_style))

        story.append(Paragraph(
                "This report contains results from PentestAI's current "
                "non-destructive reconnaissance and passive security checks. "
                "It is not a complete penetration test and does not prove "
                "that a system is exploitable or secure.",
                body_style
            ))

        doc.build(story, onFirstPage=add_page_design, onLaterPages=add_page_design)
        return output_path
