"""Professional PDF investigation report (reportlab Platypus).

Sections: cover header + generation time, executive summary, flagged
findings (with reasons), MITRE ATT&CK technique summary, IOC matches,
analyst notes/bookmarks, chronological timeline table, and artifact
inventory by source type. Page numbers in the footer.
"""

from __future__ import annotations

import io
from collections import Counter
from datetime import datetime, timezone

from .attack import summarise_techniques
from .common import isoformat_utc
from .models import ArtifactRecord

_TYPE_LABELS = {
    "prefetch": "Prefetch",
    "lnk": "Shortcut (LNK)",
    "evtx": "Event Log",
    "browser": "Browser History",
    "jumplist": "Jump List",
    "registry": "Registry",
    "recyclebin": "Recycle Bin ($I)",
    "shimcache": "ShimCache",
    "amcache": "Amcache",
    "shellbags": "ShellBags",
    "mft": "$MFT",
    "win_timeline": "Windows Timeline",
}


def _fmt_ts(record: ArtifactRecord) -> str:
    return record.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")


def build_pdf_report(
    records: list[ArtifactRecord],
    generated_at: datetime | None = None,
    case_name: str | None = None,
    iocs: list[dict] | None = None,
) -> bytes:
    """Build the PDF report for *records* (chronological order)."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:  # pragma: no cover - dependency present
        raise RuntimeError(
            "reportlab is not installed; PDF report unavailable"
        ) from exc

    generated_at = generated_at or datetime.now(timezone.utc)
    flagged = [r for r in records if r.effective_flagged]
    bookmarked = [r for r in records if r.bookmarked]
    noted = [r for r in records if r.note.strip()]
    ioc_matched = [r for r in records if r.ioc_matches]
    techniques = summarise_techniques(records)
    by_type = Counter(r.source_type for r in records)
    flagged_by_type = Counter(r.source_type for r in flagged)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle", parent=styles["Title"], fontSize=20, leading=24,
        textColor=colors.HexColor("#0f172a"),
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle", parent=styles["Normal"], fontSize=10, leading=14,
        textColor=colors.HexColor("#475569"), alignment=1,
    )
    heading_style = ParagraphStyle(
        "ReportHeading", parent=styles["Heading2"], fontSize=13, leading=16,
        textColor=colors.HexColor("#0f172a"), spaceBefore=14, spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "ReportBody", parent=styles["Normal"], fontSize=10, leading=14,
    )
    cell_style = ParagraphStyle(
        "ReportCell", parent=styles["Normal"], fontSize=8.5, leading=11,
    )
    header_cell_style = ParagraphStyle(
        "ReportHeaderCell", parent=cell_style, textColor=colors.white,
        fontName="Helvetica-Bold",
    )

    def styled_table(data: list[list], col_widths: list[float]) -> Table:
        table = Table(data, colWidths=col_widths, repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                     [colors.white, colors.HexColor("#f1f5f9")]),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        return table

    def header_row(labels: list[str]) -> list:
        return [Paragraph(label, header_cell_style) for label in labels]

    story: list = [
        Paragraph("Endpoint Artifact Intelligence Report", title_style),
        Paragraph(
            "Digital forensics artifact analysis"
            + (f" — case: {_escape(case_name)}" if case_name else "")
            + f" — generated {isoformat_utc(generated_at)}",
            subtitle_style,
        ),
        Spacer(1, 6 * mm),
    ]

    # -- Executive summary ------------------------------------------------
    story.append(Paragraph("Executive Summary", heading_style))
    if records:
        time_range = (
            f"{_fmt_ts(records[0])} to {_fmt_ts(records[-1])}"
        )
    else:
        time_range = "no artifacts ingested"
    story.append(
        Paragraph(
            f"This report covers <b>{len(records)}</b> normalised endpoint "
            f"artifacts spanning <b>{time_range}</b>. "
            f"<b>{len(flagged)}</b> artifacts were flagged by the "
            "explainable detection rules (suspicious execution paths, "
            "removable-media activity, file-sharing/paste domains, "
            "failed-logon bursts, autostart persistence and USB "
            "mass-storage connections) or matched a case IOC. Flag "
            "reasons carry MITRE ATT&amp;CK technique tags. Flagged "
            "findings are listed first, followed by the ATT&amp;CK "
            "summary, IOC matches, analyst notes and the full "
            "chronological timeline.",
            body_style,
        )
    )
    summary_data = [header_row(["Metric", "Value"])]
    summary_data += [
        [Paragraph("Total artifacts", cell_style),
         Paragraph(str(len(records)), cell_style)],
        [Paragraph("Flagged artifacts", cell_style),
         Paragraph(str(len(flagged)), cell_style)],
        [Paragraph("IOC-matched artifacts", cell_style),
         Paragraph(str(len(ioc_matched)), cell_style)],
        [Paragraph("Bookmarked artifacts", cell_style),
         Paragraph(str(len(bookmarked)), cell_style)],
        [Paragraph("Artifacts with analyst notes", cell_style),
         Paragraph(str(len(noted)), cell_style)],
        [Paragraph("Earliest activity", cell_style),
         Paragraph(_fmt_ts(records[0]) if records else "—", cell_style)],
        [Paragraph("Latest activity", cell_style),
         Paragraph(_fmt_ts(records[-1]) if records else "—", cell_style)],
        [Paragraph("Source types present", cell_style),
         Paragraph(
             ", ".join(
                 _TYPE_LABELS.get(t, t) for t in sorted(by_type)
             ) or "—",
             cell_style,
         )],
    ]
    story.append(Spacer(1, 3 * mm))
    story.append(styled_table(summary_data, [55 * mm, 115 * mm]))

    # -- Flagged findings --------------------------------------------------
    story.append(Paragraph("Flagged Findings", heading_style))
    if not flagged:
        story.append(
            Paragraph("No artifacts were flagged by the detection rules.", body_style)
        )
    else:
        findings_data = [
            header_row(["Timestamp (UTC)", "Type", "Finding", "Why it was flagged"])
        ]
        for record in flagged:
            findings_data.append(
                [
                    Paragraph(_fmt_ts(record), cell_style),
                    Paragraph(
                        _TYPE_LABELS.get(record.source_type, record.source_type),
                        cell_style,
                    ),
                    Paragraph(_escape(record.title), cell_style),
                    Paragraph(
                        "<br/>".join(
                            _escape(r) for r in record.all_flag_reasons
                        ),
                        cell_style,
                    ),
                ]
            )
        story.append(
            styled_table(
                findings_data, [32 * mm, 24 * mm, 52 * mm, 62 * mm]
            )
        )

    # -- MITRE ATT&CK summary ---------------------------------------------
    story.append(Paragraph("MITRE ATT&amp;CK Techniques Observed", heading_style))
    if not techniques:
        story.append(
            Paragraph(
                "No ATT&amp;CK techniques were mapped from the flag rules.",
                body_style,
            )
        )
    else:
        attack_data = [
            header_row(["Technique", "Name", "Tactic", "Artifacts"])
        ]
        for technique in techniques:
            attack_data.append(
                [
                    Paragraph(technique["id"], cell_style),
                    Paragraph(_escape(technique["name"]), cell_style),
                    Paragraph(_escape(technique["tactic"]), cell_style),
                    Paragraph(str(technique["count"]), cell_style),
                ]
            )
        story.append(styled_table(attack_data, [28 * mm, 82 * mm, 35 * mm, 25 * mm]))

    # -- IOC matches --------------------------------------------------------
    story.append(Paragraph("Indicators of Compromise (IOCs)", heading_style))
    if not iocs:
        story.append(
            Paragraph("No IOCs are defined for this case.", body_style)
        )
    else:
        ioc_data = [header_row(["Type", "Indicator", "Label", "Matches"])]
        for ioc in iocs:
            ioc_data.append(
                [
                    Paragraph(_escape(ioc["type"].upper()), cell_style),
                    Paragraph(_escape(ioc["value"]), cell_style),
                    Paragraph(_escape(ioc.get("label") or "—"), cell_style),
                    Paragraph(str(ioc.get("match_count", 0)), cell_style),
                ]
            )
        story.append(styled_table(ioc_data, [22 * mm, 62 * mm, 61 * mm, 25 * mm]))

    # -- Analyst notes & bookmarks ------------------------------------------
    story.append(Paragraph("Analyst Notes &amp; Bookmarks", heading_style))
    annotated = [r for r in records if r.bookmarked or r.note.strip()]
    if not annotated:
        story.append(
            Paragraph(
                "No artifacts are bookmarked or carry analyst notes.",
                body_style,
            )
        )
    else:
        notes_data = [
            header_row(["Timestamp (UTC)", "Artifact", "Bookmarked", "Analyst note"])
        ]
        for record in annotated:
            notes_data.append(
                [
                    Paragraph(_fmt_ts(record), cell_style),
                    Paragraph(_escape(record.title), cell_style),
                    Paragraph("Yes" if record.bookmarked else "—", cell_style),
                    Paragraph(_escape(record.note.strip() or "—"), cell_style),
                ]
            )
        story.append(
            styled_table(notes_data, [32 * mm, 58 * mm, 22 * mm, 58 * mm])
        )

    # -- Chronological timeline -------------------------------------------
    story.append(Paragraph("Chronological Timeline", heading_style))
    if not records:
        story.append(Paragraph("No artifacts to display.", body_style))
    else:
        timeline_data = [
            header_row(["Timestamp (UTC)", "Type", "Artifact", "Flagged"])
        ]
        for record in records:
            timeline_data.append(
                [
                    Paragraph(_fmt_ts(record), cell_style),
                    Paragraph(
                        _TYPE_LABELS.get(record.source_type, record.source_type),
                        cell_style,
                    ),
                    Paragraph(_escape(record.title), cell_style),
                    Paragraph(
                        "Yes" if record.effective_flagged else "—", cell_style
                    ),
                ]
            )
        story.append(
            styled_table(timeline_data, [32 * mm, 28 * mm, 95 * mm, 15 * mm])
        )

    # -- Inventory by source type -----------------------------------------
    story.append(Paragraph("Artifact Inventory by Source Type", heading_style))
    inventory_data = [header_row(["Source type", "Artifacts", "Flagged"])]
    for source_type in sorted(by_type):
        inventory_data.append(
            [
                Paragraph(_TYPE_LABELS.get(source_type, source_type), cell_style),
                Paragraph(str(by_type[source_type]), cell_style),
                Paragraph(str(flagged_by_type.get(source_type, 0)), cell_style),
            ]
        )
    story.append(styled_table(inventory_data, [70 * mm, 50 * mm, 50 * mm]))
    story.append(Spacer(1, 6 * mm))
    story.append(
        Paragraph(
            "Generated by the Endpoint Artifact Intelligence Dashboard. "
            "Timestamps are UTC. Flag reasons are produced by explainable "
            "rules and should be corroborated against the underlying "
            "evidence before being treated as conclusions.",
            ParagraphStyle(
                "ReportFooter", parent=body_style, fontSize=8.5,
                textColor=colors.HexColor("#64748b"),
            ),
        )
    )

    buffer = io.BytesIO()

    def _footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(
            15 * mm, 12 * mm, "Endpoint Artifact Intelligence Dashboard"
        )
        canvas.drawRightString(
            A4[0] - 15 * mm, 12 * mm, f"Page {doc.page}"
        )
        canvas.restoreState()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="Endpoint Artifact Intelligence Report",
        author="Endpoint Artifact Intelligence Dashboard",
    )
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


def _escape(text: str) -> str:
    # Helvetica (WinAnsi) has no arrow glyph; titles use "→".
    text = text.replace("→", "->")
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
