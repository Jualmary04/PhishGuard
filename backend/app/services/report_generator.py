import json
import csv
from io import BytesIO, StringIO
from typing import Dict, Any, List
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

def _get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)

class ReportGeneratorService:
    @staticmethod
    def generate_json_report(email_data: Any, case_data: Any = None) -> str:
        # Resolve related collections
        iocs = _get(email_data, "iocs", [])
        urls = _get(email_data, "url_analyses", [])
        attachments = _get(email_data, "attachments", [])
        recs_str = _get(email_data, "recommendations")
        
        report = {
            "email_metadata": {
                "subject": _get(email_data, "subject"),
                "sender": _get(email_data, "sender"),
                "sender_email": _get(email_data, "sender_email"),
                "reply_to": _get(email_data, "reply_to"),
                "return_path": _get(email_data, "return_path"),
                "date": _get(email_data, "date"),
                "message_id": _get(email_data, "message_id"),
                "client": _get(email_data, "client"),
                "encoding": _get(email_data, "encoding")
            },
            "threat_analysis": {
                "risk_score": _get(email_data, "risk_score"),
                "classification": _get(email_data, "risk_classification"),
                "confidence": _get(email_data, "confidence"),
                "summary": _get(email_data, "summary"),
                "reasoning": _get(email_data, "reasoning"),
                "recommendations": recs_str.split(",") if recs_str else []
            },
            "extracted_iocs": [
                {"type": _get(ioc, "ioc_type"), "value": _get(ioc, "value"), "verdict": _get(ioc, "verdict")}
                for ioc in iocs
            ],
            "urls": [
                {"url": _get(u, "url"), "domain": _get(u, "domain"), "verdict": _get(u, "verdict"), "is_https": _get(u, "is_https")}
                for u in urls
            ],
            "attachments": [
                {"filename": _get(a, "filename"), "size_bytes": _get(a, "file_size"), "sha256": _get(a, "sha256"), "malware_likelihood": _get(a, "malware_likelihood")}
                for a in attachments
            ]
        }
        if case_data:
            report["case_info"] = {
                "case_id": _get(case_data, "id"),
                "title": _get(case_data, "title"),
                "status": _get(case_data, "status"),
                "severity": _get(case_data, "severity"),
                "created_at": str(_get(case_data, "created_at"))
            }
        return json.dumps(report, indent=2)

    @staticmethod
    def generate_iocs_csv(iocs: List[Any]) -> str:
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(["IOC Type", "Value", "Verdict", "Description"])
        for ioc in iocs:
            writer.writerow([_get(ioc, "ioc_type"), _get(ioc, "value"), _get(ioc, "verdict"), _get(ioc, "description") or ""])
        return output.getvalue()

    @staticmethod
    def generate_pdf_report(email_data: Any, case_data: Any = None) -> bytes:
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=54, leftMargin=54, topMargin=54, bottomMargin=54)
        story = []

        styles = getSampleStyleSheet()
        
        # Color definitions
        primary_color = colors.HexColor("#2563EB") # SOC blue
        dark_neutral = colors.HexColor("#111827")
        
        # Custom Typography
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontSize=24,
            leading=28,
            textColor=primary_color,
            spaceAfter=15
        )
        
        section_style = ParagraphStyle(
            'ReportSection',
            parent=styles['Heading2'],
            fontSize=16,
            leading=20,
            textColor=dark_neutral,
            spaceBefore=15,
            spaceAfter=8,
            keepWithNext=True
        )
        
        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['BodyText'],
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#374151")
        )
        
        bold_body = ParagraphStyle(
            'ReportBoldBody',
            parent=body_style,
            fontName='Helvetica-Bold'
        )

        # Header Block
        story.append(Paragraph("PhishGuard AI - Investigation Report", title_style))
        created_at_dt = _get(email_data, 'created_at')
        created_at_str = created_at_dt.strftime('%Y-%m-%d %H:%M:%S UTC') if created_at_dt else "N/A"
        story.append(Paragraph(f"Generated Date: {created_at_str}", body_style))
        story.append(Spacer(1, 10))

        # Risk Classification Banner
        score = _get(email_data, "risk_score", 0)
        classification = _get(email_data, "risk_classification", "Safe")
        
        if score >= 80: banner_bg = colors.HexColor("#FEE2E2"); banner_fg = colors.HexColor("#991B1B") # Critical/Red
        elif score >= 60: banner_bg = colors.HexColor("#FEF3C7"); banner_fg = colors.HexColor("#92400E") # Suspicious/Orange
        else: banner_bg = colors.HexColor("#D1FAE5"); banner_fg = colors.HexColor("#065F46") # Safe/Green
        
        banner_data = [
            [Paragraph(f"<b>THREAT LEVEL: {classification.upper()} ({score}/100)</b>", ParagraphStyle('BannerText', parent=body_style, fontSize=12, leading=14, textColor=banner_fg, alignment=1))]
        ]
        
        banner_table = Table(banner_data, colWidths=[500])
        banner_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), banner_bg),
            ('ALIGN', (0,0), (-1,-1), 'CENTER'),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('TOPPADDING', (0,0), (-1,-1), 10),
            ('BOTTOMPADDING', (0,0), (-1,-1), 10),
            ('LEFTPADDING', (0,0), (-1,-1), 10),
            ('RIGHTPADDING', (0,0), (-1,-1), 10),
            ('BOX', (0,0), (-1,-1), 1, banner_fg)
        ]))
        story.append(banner_table)
        story.append(Spacer(1, 15))

        # Executive Summary
        story.append(Paragraph("Executive Summary", section_style))
        story.append(Paragraph(_get(email_data, "summary", "No threat summary available."), body_style))
        story.append(Spacer(1, 10))

        # Email Metadata Table
        story.append(Paragraph("Email Telemetry Details", section_style))
        headers_obj = _get(email_data, "headers")
        metadata_data = [
            [Paragraph("<b>Subject:</b>", bold_body), Paragraph(_get(email_data, "subject", ""), body_style)],
            [Paragraph("<b>Sender:</b>", bold_body), Paragraph(_get(email_data, "sender", ""), body_style)],
            [Paragraph("<b>Date:</b>", bold_body), Paragraph(_get(email_data, "date", ""), body_style)],
            [Paragraph("<b>Message ID:</b>", bold_body), Paragraph(_get(email_data, "message_id", ""), body_style)],
            [Paragraph("<b>Originating IP:</b>", bold_body), Paragraph(_get(headers_obj, "originating_ip", "Unknown") if headers_obj else "Unknown", body_style)],
            [Paragraph("<b>Authentication:</b>", bold_body), Paragraph(
                f"SPF: {_get(headers_obj, 'spf', 'N/A') if headers_obj else 'N/A'} | "
                f"DKIM: {_get(headers_obj, 'dkim', 'N/A') if headers_obj else 'N/A'} | "
                f"DMARC: {_get(headers_obj, 'dmarc', 'N/A') if headers_obj else 'N/A'}", body_style)]
        ]
        
        meta_table = Table(metadata_data, colWidths=[120, 380])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (0,-1), colors.HexColor("#F9FAFB")),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E5E7EB")),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('TOPPADDING', (0,0), (-1,-1), 6),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 15))

        # Extracted URLs
        urls = _get(email_data, "url_analyses", [])
        if urls:
            story.append(Paragraph("Extracted Links & Verification", section_style))
            url_rows = [["Link / URL", "Verdict", "HTTPS", "Domain Age"]]
            for url_an in urls[:10]:  # Limit output to top 10 URLs in PDF
                url_truncated = _get(url_an, "url")
                if url_truncated and len(url_truncated) > 50:
                    url_truncated = f"{url_truncated[:47]}..."
                url_rows.append([
                    Paragraph(url_truncated or "", body_style),
                    Paragraph(f"<b>{_get(url_an, 'verdict')}</b>", ParagraphStyle('UrlV', parent=body_style, textColor=colors.HexColor("#DC2626") if _get(url_an, 'verdict') == "Malicious" else colors.HexColor("#D97706") if _get(url_an, 'verdict') == "Suspicious" else colors.HexColor("#059669"))),
                    Paragraph("Yes" if _get(url_an, "is_https") else "No", body_style),
                    Paragraph(f"{_get(url_an, 'domain_age_days') or 'N/A'} days", body_style)
                ])
                
            url_table = Table(url_rows, colWidths=[240, 90, 70, 100])
            url_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F3F4F6")),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E5E7EB")),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('TOPPADDING', (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ]))
            story.append(url_table)
            story.append(Spacer(1, 15))

        # Extracted Attachments
        attachments = _get(email_data, "attachments", [])
        if attachments:
            story.append(Paragraph("Email Attachments", section_style))
            att_rows = [["Filename", "File Size", "SHA-256 Hash", "Threat Level"]]
            for att in attachments:
                file_size = _get(att, "file_size")
                size_kb = f"{round(file_size / 1024, 1)} KB" if file_size else "0 KB"
                att_rows.append([
                    Paragraph(_get(att, "filename", ""), body_style),
                    Paragraph(size_kb, body_style),
                    Paragraph((_get(att, "sha256") or "")[:20] + "...", body_style),
                    Paragraph(f"<b>{_get(att, 'malware_likelihood')}</b>", ParagraphStyle('AttV', parent=body_style, textColor=colors.HexColor("#DC2626") if _get(att, 'malware_likelihood') in ["High", "Critical"] else colors.HexColor("#374151")))
                ])
            att_table = Table(att_rows, colWidths=[150, 80, 170, 100])
            att_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#F3F4F6")),
                ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor("#E5E7EB")),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('TOPPADDING', (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ]))
            story.append(att_table)
            story.append(Spacer(1, 15))

        # Recommendations
        story.append(Paragraph("Mitigation & Recommendations", section_style))
        recs_val = _get(email_data, "recommendations", "")
        recs = recs_val.split(",") if recs_val else []
        if recs:
            for rec in recs:
                if rec.strip():
                    story.append(Paragraph(f"• {rec.strip()}", body_style))
        else:
            story.append(Paragraph("No immediate mitigation responses required.", body_style))

        # Build document
        doc.build(story)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes
