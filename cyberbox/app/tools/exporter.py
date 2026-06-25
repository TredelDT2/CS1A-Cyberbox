"""
tools/exporter.py — Exports CyberBox (CSV, XLSX, PDF)

Génère un rapport structuré par projet avec les blocs :
  - Résumé projet
  - Résultats nmap (ports ouverts)
  - Résultats DNSDumpster (enregistrements DNS)
  - Résultats SpiderFoot (OSINT)
  - Résultats OpenCTI (Threat Intelligence)
  - Alertes
"""

import io
import csv
from datetime import datetime
from typing import Any

# ── CSV ───────────────────────────────────────────────────────────────────────

def export_csv(data: dict) -> bytes:
    """Génère un CSV multi-sections séparées par des en-têtes."""
    output = io.StringIO()
    w = csv.writer(output, quoting=csv.QUOTE_ALL)

    project = data["project"]
    now     = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    # En-tête global
    w.writerow(["CYBERBOX — RAPPORT D'ANALYSE"])
    w.writerow(["Projet",     project.get("name", "")])
    w.writerow(["Domaine",    project.get("domain", "")])
    w.writerow(["Généré le",  now])
    w.writerow([])

    # Alertes
    w.writerow(["── ALERTES ──"])
    w.writerow(["Sévérité", "Titre", "Hôte", "Port", "Date"])
    for a in data.get("alerts", []):
        w.writerow([a.get("severity",""), a.get("title",""),
                    a.get("host",""), a.get("port",""),
                    (a.get("created_at") or "")[:16]])
    w.writerow([])

    # nmap
    w.writerow(["── NMAP — PORTS OUVERTS ──"])
    w.writerow(["Hôte", "IP", "Port", "Protocole", "Service", "Produit", "Version", "Catégorie"])
    for p in data.get("ports", []):
        w.writerow([p.get("host",""), p.get("ip",""), p.get("port",""),
                    p.get("protocol",""), p.get("service_name",""),
                    p.get("product",""), p.get("version",""), p.get("category","")])
    w.writerow([])

    # DNS
    w.writerow(["── DNSDUMPSTER — ENREGISTREMENTS DNS ──"])
    w.writerow(["Type", "Hostname", "IP", "ASN", "Hébergeur", "Catégorie"])
    for r in data.get("dns", []):
        w.writerow([r.get("record_type",""), r.get("hostname",""), r.get("ip",""),
                    r.get("asn",""), r.get("asn_name",""), r.get("auto_category","")])
    w.writerow([])

    # Tous les résultats OSINT (tous outils confondus)
    w.writerow(["── RÉSULTATS OSINT & THREAT INTEL (tous outils) ──"])
    w.writerow(["Source", "Catégorie", "Type", "Valeur", "Sévérité"])
    for m in data.get("all_mappings", []):
        label = m.get("label","")
        val = label[label.find(":")+2:] if ":" in label else label
        w.writerow([m.get("source_type",""), m.get("category",""),
                    m.get("source_key",""), val[:200], m.get("severity","")])
    w.writerow([])

    return output.getvalue().encode("utf-8-sig")  # BOM pour Excel


# ── XLSX ──────────────────────────────────────────────────────────────────────

def export_xlsx(data: dict) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import (PatternFill, Font, Alignment,
                                  Border, Side, numbers)
    from openpyxl.utils import get_column_letter

    wb  = Workbook()
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    project = data["project"]

    # Palette couleurs
    C_BG_DARK   = "0D1018"
    C_ACCENT    = "00D9A3"
    C_DANGER    = "FF3E5E"
    C_WARN      = "FFB020"
    C_INFO      = "0A7AFF"
    C_HEADER_BG = "131720"
    C_HEADER_FG = "B8CCDE"
    C_SECTION   = "1E2535"
    C_WHITE     = "FFFFFF"

    SEV_COLORS = {
        "critical": ("FF3E5E", "FFFFFF"),
        "CRITICAL": ("FF3E5E", "FFFFFF"),
        "high":     ("FF5F3A", "FFFFFF"),
        "HIGH":     ("FF5F3A", "FFFFFF"),
        "medium":   ("FFB020", "0D1018"),
        "MEDIUM":   ("FFB020", "0D1018"),
        "low":      ("4DA6FF", "0D1018"),
        "LOW":      ("4DA6FF", "0D1018"),
        "info":     ("344A60", "B8CCDE"),
        "INFO":     ("344A60", "B8CCDE"),
    }

    def thin_border():
        s = Side(style="thin", color="1A2535")
        return Border(left=s, right=s, top=s, bottom=s)

    def make_sheet(title):
        ws = wb.active if wb.active.title == "Sheet" else wb.create_sheet(title)
        ws.title = title
        ws.sheet_properties.tabColor = C_ACCENT
        ws.sheet_view.showGridLines = False
        return ws

    def section_header(ws, row, text, color=C_SECTION):
        cell = ws.cell(row=row, column=1, value=text)
        cell.font      = Font(bold=True, color=C_ACCENT, size=11, name="Consolas")
        cell.fill      = PatternFill("solid", fgColor=color)
        cell.alignment = Alignment(indent=1, vertical="center")
        ws.row_dimensions[row].height = 22
        return row + 1

    def col_header(ws, row, cols, bg=C_HEADER_BG):
        for i, col in enumerate(cols, 1):
            c = ws.cell(row=row, column=i, value=col)
            c.font      = Font(bold=True, color=C_HEADER_FG, size=9, name="Consolas")
            c.fill      = PatternFill("solid", fgColor=bg)
            c.alignment = Alignment(horizontal="center", vertical="center")
            c.border    = thin_border()
        ws.row_dimensions[row].height = 18
        return row + 1

    def data_row(ws, row, values, bg="131720"):
        for i, val in enumerate(values, 1):
            c = ws.cell(row=row, column=i, value=str(val) if val is not None else "")
            c.font      = Font(color=C_HEADER_FG, size=9, name="Consolas")
            c.fill      = PatternFill("solid", fgColor="0F1117" if row % 2 == 0 else "131720")
            c.alignment = Alignment(vertical="center", wrap_text=False)
            c.border    = thin_border()
        ws.row_dimensions[row].height = 16

    def sev_cell(ws, row, col, severity):
        bg, fg = SEV_COLORS.get(str(severity).lower(), ("344A60", "B8CCDE"))
        c = ws.cell(row=row, column=col, value=str(severity).upper())
        c.font      = Font(bold=True, color=fg, size=9, name="Consolas")
        c.fill      = PatternFill("solid", fgColor=bg)
        c.alignment = Alignment(horizontal="center", vertical="center")
        c.border    = thin_border()

    # ── Feuille 1 : Résumé ────────────────────────────────────────────────────
    ws1 = wb.active
    ws1.title = "Résumé"
    ws1.sheet_view.showGridLines = False

    # Titre principal
    ws1.merge_cells("A1:F1")
    t = ws1["A1"]
    t.value     = f"CyberBox — Rapport d'analyse : {project.get('name','')}"
    t.font      = Font(bold=True, color=C_ACCENT, size=14, name="Consolas")
    t.fill      = PatternFill("solid", fgColor=C_BG_DARK)
    t.alignment = Alignment(horizontal="center", vertical="center")
    ws1.row_dimensions[1].height = 32

    infos = [
        ("Projet",        project.get("name", "")),
        ("Domaine",       project.get("domain", "") or "—"),
        ("Généré le",     now),
        ("Sous-domaines", len(data.get("dns", []))),
        ("Ports ouverts", len(data.get("ports", []))),
        ("Alertes",       len(data.get("alerts", []))),
        ("OSINT (SF)",    len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="spiderfoot"])),
        ("theHarvester",  len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="theharvester"])),
        ("Amass",         len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="amass"])),
        ("WHOIS",         len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="whois"])),
        ("Shodan",        len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="shodan"])),
        ("CTI (OpenCTI)", len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="opencti"])),
    ]
    for i, (k, v) in enumerate(infos, 3):
        ws1.cell(row=i, column=1, value=k).font  = Font(bold=True, color=C_HEADER_FG, size=10, name="Consolas")
        ws1.cell(row=i, column=1).fill            = PatternFill("solid", fgColor=C_SECTION)
        ws1.cell(row=i, column=2, value=str(v)).font = Font(color=C_ACCENT, size=10, name="Consolas")
        ws1.cell(row=i, column=2).fill            = PatternFill("solid", fgColor="0F1117")
        ws1.row_dimensions[i].height = 18

    ws1.column_dimensions["A"].width = 20
    ws1.column_dimensions["B"].width = 40

    # ── Feuille 2 : Alertes ───────────────────────────────────────────────────
    ws2 = make_sheet("Alertes")
    row = section_header(ws2, 1, "ALERTES")
    row = col_header(ws2, row, ["Sévérité", "Titre", "Hôte", "Port", "Date"])
    for a in data.get("alerts", []):
        data_row(ws2, row, ["", a.get("title",""), a.get("host",""), a.get("port",""), (a.get("created_at") or "")[:16]])
        sev_cell(ws2, row, 1, a.get("severity","info"))
        row += 1
    for col, w in enumerate([12,50,25,8,16], 1):
        ws2.column_dimensions[get_column_letter(col)].width = w

    # ── Feuille 3 : nmap ──────────────────────────────────────────────────────
    ws3 = make_sheet("nmap")
    row = section_header(ws3, 1, "NMAP — PORTS OUVERTS")
    row = col_header(ws3, row, ["Hôte", "IP", "Port", "Proto", "Service", "Produit", "Version", "Catégorie"])
    for p in data.get("ports", []):
        data_row(ws3, row, [p.get("host",""), p.get("ip",""), p.get("port",""),
                             p.get("protocol",""), p.get("service_name",""),
                             p.get("product",""), p.get("version",""), p.get("category","")])
        row += 1
    for col, w in enumerate([25,16,7,6,14,20,14,18], 1):
        ws3.column_dimensions[get_column_letter(col)].width = w

    # ── Feuille 4 : DNS ───────────────────────────────────────────────────────
    ws4 = make_sheet("DNS")
    row = section_header(ws4, 1, "DNSDUMPSTER — ENREGISTREMENTS DNS")
    row = col_header(ws4, row, ["Type", "Hostname", "IP", "ASN", "Hébergeur", "Pays", "Catégorie"])
    for r in data.get("dns", []):
        data_row(ws4, row, [r.get("record_type",""), r.get("hostname",""), r.get("ip",""),
                             r.get("asn",""), r.get("asn_name",""),
                             r.get("country",""), r.get("auto_category","")])
        row += 1
    for col, w in enumerate([7,35,16,12,25,6,18], 1):
        ws4.column_dimensions[get_column_letter(col)].width = w

    # ── Feuille 5 : Tous les résultats OSINT (SpiderFoot, theHarvester, Amass, WHOIS, OpenCTI, Shodan)
    ws5 = make_sheet("Tous résultats OSINT")
    row = section_header(ws5, 1, "OSINT & THREAT INTELLIGENCE — TOUS OUTILS")
    row = col_header(ws5, row, ["Source", "Type", "Catégorie", "Valeur", "Sévérité"])
    for m in data.get("all_mappings", []):
        label = m.get("label","")
        val   = label[label.find(":")+2:] if ":" in label else label
        data_row(ws5, row, [m.get("source_type",""), m.get("source_key",""),
                             m.get("category",""), val[:300], ""])
        sev_cell(ws5, row, 5, m.get("severity","info"))
        row += 1
    for col, w in enumerate([14,28,22,65,12], 1):
        ws5.column_dimensions[get_column_letter(col)].width = w

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ── PDF ───────────────────────────────────────────────────────────────────────

def export_pdf(data: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import mm
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                     Table, TableStyle, HRFlowable, PageBreak)
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_LEFT, TA_CENTER

    project = data["project"]
    now     = datetime.utcnow().strftime("%d/%m/%Y %H:%M UTC")

    # Couleurs
    BG        = colors.HexColor("#08090d")
    SURFACE   = colors.HexColor("#0d1018")
    ACCENT    = colors.HexColor("#00d9a3")
    TEXT      = colors.HexColor("#b8ccde")
    TEXT_DIM  = colors.HexColor("#344a60")
    DANGER    = colors.HexColor("#ff3e5e")
    WARN      = colors.HexColor("#ffb020")
    INFO_COL  = colors.HexColor("#0a7aff")
    BORDER    = colors.HexColor("#1a2535")
    WHITE     = colors.white

    SEV_MAP = {
        "critical": DANGER,
        "high":     colors.HexColor("#ff5f3a"),
        "medium":   WARN,
        "low":      INFO_COL,
        "info":     TEXT_DIM,
    }

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=15*mm, rightMargin=15*mm,
        topMargin=15*mm, bottomMargin=15*mm,
    )

    styles = getSampleStyleSheet()

    s_title = ParagraphStyle("title", fontName="Helvetica-Bold",
                              fontSize=20, textColor=ACCENT, spaceAfter=4,
                              alignment=TA_LEFT)
    s_sub   = ParagraphStyle("sub", fontName="Helvetica",
                              fontSize=9, textColor=TEXT_DIM, spaceAfter=12)
    s_h2    = ParagraphStyle("h2", fontName="Helvetica-Bold",
                              fontSize=12, textColor=ACCENT, spaceBefore=14, spaceAfter=6)
    s_small = ParagraphStyle("small", fontName="Helvetica",
                              fontSize=8, textColor=TEXT, leading=11)
    s_mono  = ParagraphStyle("mono", fontName="Courier",
                              fontSize=7.5, textColor=TEXT, leading=10)

    def tbl_style(header_rows=1):
        return TableStyle([
            # En-têtes
            ("BACKGROUND",   (0,0), (-1,header_rows-1), colors.HexColor("#131720")),
            ("TEXTCOLOR",    (0,0), (-1,header_rows-1), ACCENT),
            ("FONTNAME",     (0,0), (-1,header_rows-1), "Helvetica-Bold"),
            ("FONTSIZE",     (0,0), (-1,header_rows-1), 7),
            ("ALIGN",        (0,0), (-1,header_rows-1), "CENTER"),
            # Corps
            ("BACKGROUND",   (0,header_rows), (-1,-1), colors.HexColor("#0d1018")),
            ("TEXTCOLOR",    (0,header_rows), (-1,-1), TEXT),
            ("FONTNAME",     (0,header_rows), (-1,-1), "Courier"),
            ("FONTSIZE",     (0,header_rows), (-1,-1), 7),
            ("ROWBACKGROUNDS",(0,header_rows), (-1,-1),
             [colors.HexColor("#0d1018"), colors.HexColor("#0f1117")]),
            # Grille
            ("GRID",         (0,0), (-1,-1), 0.3, BORDER),
            ("VALIGN",       (0,0), (-1,-1), "MIDDLE"),
            ("LEFTPADDING",  (0,0), (-1,-1), 4),
            ("RIGHTPADDING", (0,0), (-1,-1), 4),
            ("TOPPADDING",   (0,0), (-1,-1), 2),
            ("BOTTOMPADDING",(0,0), (-1,-1), 2),
        ])

    def sev_color(sev: str) -> colors.Color:
        return SEV_MAP.get(str(sev).lower(), TEXT_DIM)

    story = []

    # ── PAGE DE GARDE ─────────────────────────────────────────────────────────
    story.append(Spacer(1, 20*mm))
    story.append(Paragraph("CyberBox", s_title))
    story.append(Paragraph(f"Rapport d'analyse — {project.get('name','')}", s_sub))
    story.append(HRFlowable(width="100%", thickness=0.5, color=ACCENT, spaceAfter=8))

    # Tableau résumé
    summary = [
        ["Projet",        project.get("name","")],
        ["Domaine",       project.get("domain","") or "—"],
        ["Généré le",     now],
        ["Sous-domaines", str(len(data.get("dns",[])))],
        ["Ports ouverts", str(len(data.get("ports",[])))],
        ["Alertes",       str(len(data.get("alerts",[])))],
        ["Tous résultats", str(len(data.get("all_mappings",[])))],
        ["SpiderFoot",    str(len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="spiderfoot"]))],
        ["theHarvester",  str(len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="theharvester"]))],
        ["WHOIS",         str(len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="whois"]))],
        ["Amass",         str(len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="amass"]))],
        ["OpenCTI",       str(len([m for m in data.get("all_mappings",[]) if m.get("source_type")=="opencti"]))],
    ]
    t = Table(summary, colWidths=[45*mm, 120*mm])
    t.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (0,-1), colors.HexColor("#131720")),
        ("BACKGROUND",  (1,0), (1,-1), colors.HexColor("#0d1018")),
        ("TEXTCOLOR",   (0,0), (0,-1), ACCENT),
        ("TEXTCOLOR",   (1,0), (1,-1), TEXT),
        ("FONTNAME",    (0,0), (-1,-1), "Helvetica"),
        ("FONTSIZE",    (0,0), (-1,-1), 9),
        ("GRID",        (0,0), (-1,-1), 0.3, BORDER),
        ("TOPPADDING",  (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",(0,0),(-1,-1), 4),
    ]))
    story.append(t)
    story.append(PageBreak())

    # ── ALERTES ───────────────────────────────────────────────────────────────
    story.append(Paragraph("Alertes", s_h2))
    alerts = data.get("alerts", [])
    if alerts:
        rows = [["Sév.", "Titre", "Hôte", "Port"]]
        for a in alerts[:50]:
            sev = str(a.get("severity","")).upper()
            rows.append([
                Paragraph(f'<font color="#{SEV_MAP.get(a.get("severity","info").lower(), TEXT_DIM).hexval()[2:]}"><b>{sev}</b></font>', s_small),
                Paragraph(a.get("title","")[:80], s_small),
                Paragraph(str(a.get("host",""))[:30], s_mono),
                str(a.get("port","") or "—"),
            ])
        t = Table(rows, colWidths=[18*mm, 90*mm, 45*mm, 14*mm])
        t.setStyle(tbl_style())
        story.append(t)
    else:
        story.append(Paragraph("Aucune alerte.", s_small))
    story.append(Spacer(1, 8))

    # ── NMAP ──────────────────────────────────────────────────────────────────
    story.append(Paragraph("nmap — Ports ouverts", s_h2))
    ports = data.get("ports", [])
    if ports:
        rows = [["Hôte", "Port", "Proto", "Service", "Produit / Version", "Catégorie"]]
        for p in ports[:100]:
            product = f"{p.get('product','')} {p.get('version','')}".strip()
            rows.append([
                Paragraph(str(p.get("host",""))[:25], s_mono),
                str(p.get("port","")),
                str(p.get("protocol","")),
                str(p.get("service_name","")),
                Paragraph(product[:40], s_mono),
                str(p.get("category","")),
            ])
        t = Table(rows, colWidths=[35*mm, 12*mm, 10*mm, 18*mm, 50*mm, 25*mm])
        t.setStyle(tbl_style())
        story.append(t)
    else:
        story.append(Paragraph("Aucun port scanné.", s_small))
    story.append(Spacer(1, 8))

    # ── DNS ───────────────────────────────────────────────────────────────────
    story.append(Paragraph("DNSDumpster — Enregistrements DNS", s_h2))
    dns = data.get("dns", [])
    if dns:
        rows = [["Type", "Hostname", "IP", "Hébergeur", "Catégorie"]]
        for r in dns[:100]:
            rows.append([
                str(r.get("record_type","")),
                Paragraph(str(r.get("hostname",""))[:35], s_mono),
                Paragraph(str(r.get("ip",""))[:16], s_mono),
                Paragraph(str(r.get("asn_name",""))[:25], s_small),
                str(r.get("auto_category","")),
            ])
        t = Table(rows, colWidths=[12*mm, 55*mm, 28*mm, 38*mm, 30*mm])
        t.setStyle(tbl_style())
        story.append(t)
    else:
        story.append(Paragraph("Aucun enregistrement DNS.", s_small))
    story.append(PageBreak())

    # ── OSINT & THREAT INTEL (tous outils) ──────────────────────────────────
    story.append(Paragraph("OSINT & Threat Intelligence — Tous outils", s_h2))
    all_m = data.get("all_mappings", [])
    if all_m:
        sev_colors = {
            "critical": colors.HexColor("#DC2626"),
            "high":     colors.HexColor("#F59E0B"),
            "medium":   colors.HexColor("#EAB308"),
            "low":      colors.HexColor("#3B82F6"),
            "info":     colors.HexColor("#6B7280"),
        }
        tbl_data = [[
            Paragraph("<b>Source</b>",   s_small),
            Paragraph("<b>Type</b>",     s_small),
            Paragraph("<b>Catégorie</b>",s_small),
            Paragraph("<b>Valeur</b>",   s_small),
            Paragraph("<b>Sév.</b>",     s_small),
        ]]
        for m in all_m[:300]:
            label = m.get("label","")
            val   = label[label.find(":")+2:] if ":" in label else label
            sev   = str(m.get("severity","info")).lower()
            tbl_data.append([
                Paragraph(m.get("source_type","")[:14], s_small),
                Paragraph(m.get("source_key","")[:20],  s_small),
                Paragraph(m.get("category","")[:22],    s_small),
                Paragraph(val[:80],                      s_small),
                Paragraph(sev,                           ParagraphStyle(
                    "sev", parent=s_small,
                    textColor=sev_colors.get(sev, colors.HexColor("#6B7280"))
                )),
            ])
        ts = TableStyle([
            ("BACKGROUND",  (0,0), (-1,0), colors.HexColor("#1A1A2E")),
            ("TEXTCOLOR",   (0,0), (-1,0), colors.white),
            ("FONTNAME",    (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",    (0,0), (-1,-1), 7),
            ("ROWBACKGROUNDS", (0,1), (-1,-1),
             [colors.HexColor("#F8F9FA"), colors.white]),
            ("GRID",        (0,0), (-1,-1), 0.3, colors.HexColor("#DDDDDD")),
            ("TOPPADDING",  (0,0), (-1,-1), 3),
            ("BOTTOMPADDING",(0,0),(-1,-1), 3),
            ("LEFTPADDING", (0,0), (-1,-1), 4),
            ("RIGHTPADDING",(0,0), (-1,-1), 4),
        ])
        t = Table(tbl_data,
                  colWidths=[70, 99, 99, 227, 51],  # points (1cm~=28.35pt)
                  repeatRows=1)
        t.setStyle(ts)
        story.append(t)
    else:
        story.append(Paragraph("Aucun résultat OSINT.", s_small))

    doc.build(story)
    return buf.getvalue()
