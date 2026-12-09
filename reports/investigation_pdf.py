from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def generate_investigation_pdf(threat, notes, mitigations, analyst):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()
    story = []

    def safe(value):
        return escape(str(value if value is not None else "N/A"))

    # HEADER
    story.append(Paragraph("DARKTRACE X", styles["Title"]))
    story.append(
        Paragraph("Digital Investigation Report", styles["Heading2"])
    )
    story.append(Spacer(1, 12))

    story.append(Paragraph(
        "<b>Generated:</b> " + safe(datetime.now().strftime("%d-%m-%Y %H:%M:%S")),
        styles["Normal"]
    ))

    story.append(
        Paragraph("<b>Analyst:</b> " + safe(analyst), styles["Normal"])
    )

    story.append(Spacer(1, 18))

    # THREAT DETAILS
    story.append(Paragraph("Threat Details", styles["Heading2"]))

    threat_data = [
        ["Field", "Details"],
        ["Threat ID", safe(threat.get("id"))],
        ["Threat Type", safe(threat.get("threat_type"))],
        ["Source IP", safe(threat.get("source_ip"))],
        ["Destination IP", safe(threat.get("destination_ip"))],
        ["Protocol", safe(threat.get("protocol"))],
        ["Severity", safe(threat.get("severity"))],
        ["Status", safe(threat.get("status"))],
        ["Detection Time", safe(threat.get("time_detected"))]
    ]

    table = Table(threat_data, colWidths=[45 * mm, 115 * mm])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(table)
    story.append(Spacer(1, 18))

    # INVESTIGATION NOTES
    story.append(Paragraph("Investigation Notes", styles["Heading2"]))

    if notes:
        for note in notes:
            story.append(Paragraph(
                "<b>Analyst:</b> " + safe(note.get("analyst_name")),
                styles["Normal"]
            ))
            story.append(Paragraph(
                "<b>Date:</b> " + safe(note.get("created_at")),
                styles["Normal"]
            ))
            story.append(Paragraph(
                safe(note.get("investigation_notes")),
                styles["BodyText"]
            ))
            story.append(Spacer(1, 10))
    else:
        story.append(Paragraph(
            "No investigation notes recorded.",
            styles["Normal"]
        ))

    story.append(Spacer(1, 18))

    # MITIGATION HISTORY
    story.append(Paragraph("Mitigation History", styles["Heading2"]))

    if mitigations:
        mitigation_data = [
            ["Action", "Mode", "Severity", "Time"]
        ]

        for item in mitigations:
            mitigation_data.append([
                safe(item.get("action")),
                safe(item.get("mode")),
                safe(item.get("severity")),
                safe(item.get("time_executed"))
            ])

        mitigation_table = Table(
            mitigation_data,
            colWidths=[45 * mm, 30 * mm, 30 * mm, 55 * mm],
            repeatRows=1
        )

        mitigation_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 6),
            ("VALIGN", (0, 0), (-1, -1), "TOP")
        ]))

        story.append(mitigation_table)

    else:
        story.append(Paragraph(
            "No matching mitigation records found.",
            styles["Normal"]
        ))

    story.append(Spacer(1, 25))

    story.append(Paragraph(
        "DarkTrace X - Intelligent Cyber Threat Monitoring System",
        styles["Normal"]
    ))

    document.build(story)

    buffer.seek(0)

    return buffer