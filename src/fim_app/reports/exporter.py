"""HMAC bilan tekshirilgan monitoring ma’lumotlarini atomik CSV/JSON hisobotlarga eksport qilish."""
from __future__ import annotations

import csv
import html
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from fim_app.storage.database import Database
from fim_app.core.risk import classify_event_risk
from fim_app.core.hash_engine import has_reparse_component


def _safe_spreadsheet_cell(value):
    """Excel/LibreOffice formula injection'ni oldini olish uchun xavfli matnni neytrallaydi."""
    if not isinstance(value, str):
        return value
    stripped = value.lstrip()
    if stripped.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _risk_label(event_type: str) -> str:
    """Hisobotlarda xavf darajasini yagona o‘zbekcha yozuvda ko‘rsatadi."""
    risk = classify_event_risk(event_type)
    return {"KRITIK": "JIDDIY", "O'RTA": "O‘RTA", "NOMA'LUM": "ANIQLANMAGAN"}.get(risk, risk)


EVENT_LABELS = {
    "CREATED": "Yangi fayl yaratildi",
    "MODIFIED": "Fayl o‘zgartirildi",
    "DELETED": "Fayl o‘chirildi",
    "MOVED": "Fayl joyi o‘zgartirildi",
    "DIRECTORY_CREATED": "Yangi ichki jild yaratildi",
    "DIRECTORY_DELETED": "Ichki jild o‘chirildi",
    "DIRECTORY_MOVED": "Jild joyi o‘zgartirildi",
    "RESTORED": "Fayl qayta tiklandi",
    "BACKUP_EXPORTED": "Himoyalangan zaxira arxivi saqlandi",
    "BACKUP_VERIFIED": "Himoyalangan zaxira arxivi tekshirildi",
    "BACKUP_RESTORED": "To‘liq zaxira tiklandi",
    "BASELINE_CREATED": "Etalon yaratildi",
    "MONITOR_STARTED": "Oyna kuzatuvi boshlandi",
    "MONITOR_STOPPED": "Oyna kuzatuvi to‘xtatildi",
    "BACKGROUND_START_REQUESTED": "Fon kuzatuvini boshlash so‘raldi",
    "BACKGROUND_STARTED": "Fon kuzatuvi boshlandi",
    "BACKGROUND_STOPPED": "Fon kuzatuvi to‘xtatildi",
    "BACKGROUND_STOP_REQUESTED": "Fon kuzatuvini to‘xtatish so‘raldi",
    "AUTOSTART_ENABLED": "Avtomatik boshlash yoqildi",
    "AUTOSTART_DISABLED": "Avtomatik boshlash o‘chirildi",
    "ERROR": "Dastur xatoligi",
    "RETRY": "Qayta urinish",
    "MOVED_PENDING": "Ko‘chirish tekshirilmoqda",
    "SECURITY_ERROR": "Xavfsizlik qoidasi buzildi",
    "BASELINE_TAMPERED": "Etalon ma'lumotlari buzilgan",
    "FILE_INTEGRITY_MISMATCH": "Fayl yaxlitligi etalonga mos emas",
    "JOURNAL_INTEGRITY_ERROR": "Nazorat jurnali yaxlitligi buzilgan",
    "JOURNAL_WRITE_ERROR": "Nazorat jurnaliga yozish xatosi",
    "DATABASE_TAMPERED": "Ma'lumotlar bazasi o‘zgartirilgan",
    "EVENT_GUARD_ERROR": "Jurnal himoyasi xatoligi",
    "RANSOMWARE_SUSPECTED": "To‘lov dasturi hujumi alomati",
    "EXCLUSIONS_UPDATED": "Kuzatuv istisnolari yangilandi",
    "REPORT_EXPORTED": "Hisobot eksport qilindi",
    "FULL_SCAN_COMPLETED": "Fayllarni to‘liq solishtirish yakunlandi",
}


class ReportExporter:
    def __init__(self, database: Database) -> None:
        self.database = database

    def _prepare_target(self, destination: str | Path) -> Path:
        target = Path(os.path.abspath(os.path.expanduser(os.fspath(destination))))
        if target.exists() and target.is_dir():
            raise IsADirectoryError(f"Hisobot manzili katalog: {target}")
        if has_reparse_component(target) or has_reparse_component(target.parent):
            raise PermissionError("Hisobot manzili ramziy havola yoki maxsus yo‘naltirilgan jild orqali o‘tmasligi kerak.")
        protected_files = (
            self.database.database_path,
            self.database.integrity.key_path,
            self.database._event_guard_path,
            self.database.signature_path,
            self.database.remote_audit_cursor_path,
            self.database.remote_audit_device_path,
            self.database.exclusions_path,
        )
        normalized_target = os.path.normcase(os.path.abspath(str(target)))
        for protected in protected_files:
            if normalized_target == os.path.normcase(os.path.abspath(str(protected))):
                raise ValueError("Hisobotni INTEGRIX himoyalangan ma’lumot fayli ustiga yozib bo‘lmaydi.")
        target.parent.mkdir(parents=True, exist_ok=True)
        if has_reparse_component(target.parent):
            raise PermissionError("Hisobot saqlanadigan jild yaratish vaqtida maxsus yo‘naltirilgan manzilga aylandi.")
        return target

    @staticmethod
    def _check_target_parent(target: Path) -> None:
        if has_reparse_component(target.parent) or has_reparse_component(target):
            raise PermissionError("Hisobot saqlash manzili yozish vaqtida maxsus yo‘naltirilgan manzil bilan almashtirildi.")

    def export_json(self, destination: str | Path) -> None:
        """HMAC bilan tekshirilgan hodisalar jurnalini mashina o‘qiydigan JSONga eksport qiladi."""
        target = self._prepare_target(destination)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
                stream.write('{"format":"INTEGRIX-AUDIT-1","generated_at":')
                json.dump(datetime.now(timezone.utc).isoformat(timespec="seconds"), stream, ensure_ascii=False)
                stream.write(',"events":[\n')
                first = True
                for row in self.database.iter_events(batch_size=512):
                    event_type = str(row.get("event_type") or "")
                    item = {
                        "id": row.get("id"),
                        "created_at": row.get("created_at"),
                        "event_type": event_type,
                        "event_type_label": EVENT_LABELS.get(event_type, "BOSHQA HODISA"),
                        "risk_level": _risk_label(event_type),
                        "path": row.get("path"),
                        "old_sha256": row.get("old_sha256"),
                        "new_sha256": row.get("new_sha256"),
                        "details": row.get("details"),
                        "integrity_status": row.get("integrity_status"),
                        "previous_hmac": row.get("previous_hmac"),
                        "event_hmac": row.get("event_hmac"),
                    }
                    if not first:
                        stream.write(",\n")
                    json.dump(item, stream, ensure_ascii=False, separators=(",", ":"))
                    first = False
                stream.write("\n]}\n")
                stream.flush()
                os.fsync(stream.fileno())
            self._check_target_parent(target)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)

    def export_csv(self, destination: str | Path) -> None:
        """Hisobotni vaqtinchalik faylga yozib, muvaffaqiyatli bo‘lgach atomik almashtiradi."""
        target = self._prepare_target(destination)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", newline="", encoding="utf-8-sig") as stream:
                columns = [
                    ("Hodisa raqami", "id"),
                    ("Sana va vaqt", "created_at"),
                    ("Hodisa turi", "event_type"),
                    ("Xavf darajasi", "risk_level"),
                    ("Fayl manzili", "path"),
                    ("Oldingi SHA-256 xeshi", "old_sha256"),
                    ("Yangi SHA-256 xeshi", "new_sha256"),
                    ("Izoh", "details"),
                ]
                writer = csv.DictWriter(
                    stream,
                    fieldnames=[label for label, _key in columns],
                    extrasaction="ignore",
                    lineterminator="\r\n",
                )
                writer.writeheader()
                event_labels = EVENT_LABELS
                for row in self.database.iter_events(batch_size=512):
                    event_type = str(row.get("event_type") or "")
                    risk = classify_event_risk(event_type)
                    values = {
                        "id": row.get("id"),
                        "created_at": row.get("created_at"),
                        "event_type": event_labels.get(event_type, "BOSHQA HODISA"),
                        "risk_level": _risk_label(event_type),
                        "path": row.get("path"),
                        "old_sha256": row.get("old_sha256"),
                        "new_sha256": row.get("new_sha256"),
                        "details": row.get("details"),
                    }
                    writer.writerow({
                        label: _safe_spreadsheet_cell(values.get(key))
                        for label, key in columns
                    })
                stream.flush()
                os.fsync(stream.fileno())
            self._check_target_parent(target)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)


    def export_html(self, destination: str | Path) -> None:
        """Himoyalangan jurnalni brauzerda ochiladigan, o'zbekcha HTML hisobotga chiqaradi."""
        target = self._prepare_target(destination)
        total = critical = medium = 0
        event_counts: dict[str, int] = {}
        # Avval jurnal to'liq tekshiriladi; xato bo'lsa vaqtinchalik fayl ochilmaydi.
        for row in self.database.iter_events(batch_size=512):
            event_type = str(row.get("event_type") or "")
            event_counts[event_type] = event_counts.get(event_type, 0) + 1
            total += 1
            risk = classify_event_risk(event_type)
            if risk == "KRITIK":
                critical += 1
            elif risk == "O'RTA":
                medium += 1

        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
                stream.write("""<!doctype html>
<html lang="uz"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>INTEGRIX — Xavfsizlik hisoboti</title>
<style>
:root{color-scheme:dark;--bg:#0a0f1c;--panel:#111a2e;--line:#263650;--text:#f2f5fc;--muted:#91a0b8;--blue:#5b8def;--red:#ff7373;--amber:#f3bd62}
*{box-sizing:border-box}body{margin:0;padding:32px;background:var(--bg);color:var(--text);font:14px/1.55 Segoe UI,Arial,sans-serif}
main{max-width:1200px;margin:auto}.top{display:flex;justify-content:space-between;gap:20px;align-items:flex-start;margin-bottom:24px}
h1{font-size:28px;margin:0 0 6px}.muted{color:var(--muted)}.tag{color:var(--blue);font-weight:700;letter-spacing:.12em}
.filters{display:flex;flex-wrap:wrap;align-items:end;gap:10px;margin:12px 0 16px;padding:14px;background:var(--panel);border:1px solid var(--line);border-radius:12px}
.filters label{display:grid;gap:5px;color:var(--muted);font-size:11px}.filters input,.filters select,.filters button{min-height:34px;padding:7px 9px;background:#0d1628;border:1px solid var(--line);border-radius:7px;color:var(--text)}
.filters button{cursor:pointer;background:#17243b}.filters span{color:var(--muted);font-size:11px}
.actions{display:flex;justify-content:flex-end;margin:12px 0}.actions button{background:var(--blue);color:#fff;border:0;border-radius:8px;padding:9px 14px;font-weight:700;cursor:pointer}
.bar{height:8px;background:#263650;border-radius:9px;overflow:hidden;min-width:90px}.bar span{display:block;height:100%;background:var(--blue)}
.cards{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin:22px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}.number{font-size:26px;font-weight:700}
.wrap{overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--panel)}
table{width:100%;border-collapse:collapse;min-width:850px}th,td{text-align:left;padding:11px 13px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;background:#17243b}td.path{max-width:360px;overflow-wrap:anywhere}
.risk{font-weight:700}.critical{color:var(--red)}.medium{color:var(--amber)}footer{margin-top:22px;color:var(--muted)}
@media(max-width:700px){body{padding:16px}.cards{grid-template-columns:1fr}.top{display:block}}
@media print{body{background:#fff;color:#111;padding:0}.card,.wrap{background:#fff;border-color:#ccc}th{background:#eee;color:#333}td,th{border-color:#ddd}.muted,footer{color:#555}.actions{display:none}}
</style></head><body><main>
<div class="top"><div><div class="tag">INTEGRIX / AUDIT</div><h1>Xavfsizlik hisoboti</h1>
<div class="muted">Fayl yaxlitligi monitoringi va nazorat jurnali</div></div>
<div class="muted">Yaratilgan vaqt: """)
                stream.write(html.escape(datetime.now(timezone.utc).isoformat(timespec="seconds"), quote=True))
                stream.write(f"""</div></div><section class="cards">
<div class="card"><div class="muted">Jami hodisalar</div><div class="number">{total}</div></div>
<div class="card"><div class="muted">Jiddiy xavf</div><div class="number critical">{critical}</div></div>
<div class="card"><div class="muted">O‘rta xavf</div><div class="number medium">{medium}</div></div>
</section><h2>Hodisalar tarkibi</h2><div class="wrap"><table><thead><tr>
<th>Hodisa turi</th><th>Soni</th><th>Ulushi</th>
</tr></thead><tbody>
""")
                maximum_count = max(event_counts.values(), default=1)
                for event_type, count in sorted(event_counts.items(), key=lambda item: (-item[1], item[0])):
                    label = html.escape(EVENT_LABELS.get(event_type, "BOSHQA HODISA"), quote=True)
                    percentage = count / max(1, total) * 100
                    width = max(1, round(count / maximum_count * 100))
                    stream.write(
                        f"<tr><td>{label}</td><td>{count}</td>"
                        f'<td><div class="bar"><span style="width:{width}%"></span></div> '
                        f"{percentage:.1f}%</td></tr>\\n"
                    )
                if not event_counts:
                    stream.write('<tr><td colspan="3">Hozircha hodisa mavjud emas</td></tr>')
                stream.write("""</tbody></table></div>
<div class="actions"><button type="button" onclick="window.print()">Chop etish / PDF saqlash</button></div>
<h2>Hodisalarning batafsil ro‘yxati</h2>
<div class="filters" aria-label="Hisobot filtrlari">
<label>Qidiruv <input id="reportSearch" type="search" placeholder="Fayl manzili yoki izoh"></label>
<label>Xavf darajasi <select id="reportRisk"><option value="">Barcha darajalar</option><option value="JIDDIY">Jiddiy</option><option value="O‘RTA">O‘rta</option><option value="PAST">Past</option><option value="ANIQLANMAGAN">Aniqlanmagan</option></select></label>
<label>Boshlanish sanasi <input id="reportFrom" type="date"></label>
<label>Tugash sanasi <input id="reportTo" type="date"></label>
<button type="button" id="reportReset">Filtrlarni tozalash</button>
<span id="reportVisible" aria-live="polite"></span>
</div>
<div class="wrap"><table id="eventTable"><thead><tr>
<th>№</th><th>Sana va vaqt</th><th>Hodisa</th><th>Xavf</th><th>Manzil</th><th>Izoh</th>
</tr></thead><tbody>
""")
                for row in self.database.iter_events(batch_size=512):
                    event_type = str(row.get("event_type") or "")
                    risk = classify_event_risk(event_type)
                    risk_class = "critical" if risk == "KRITIK" else "medium" if risk == "O'RTA" else ""
                    values = (
                        row.get("id"), row.get("created_at"),
                        EVENT_LABELS.get(event_type, "BOSHQA HODISA"),
                        _risk_label(event_type), row.get("path"), row.get("details"),
                    )
                    row_date = html.escape(str(row.get("created_at") or ""), quote=True)
                    row_risk = html.escape(_risk_label(event_type), quote=True)
                    stream.write(f'<tr data-date="{row_date}" data-risk="{row_risk}">')
                    for index, value in enumerate(values):
                        cell = html.escape("" if value is None else str(value), quote=True)
                        css = ' class="path"' if index == 4 else f' class="risk {risk_class}"' if index == 3 else ""
                        stream.write(f"<td{css}>{cell}</td>")
                    stream.write("</tr>\\n")
                stream.write(f"""</tbody></table></div>
<footer>Hisobot INTEGRIX tomonidan yaratildi. Jami: {total}; jiddiy: {critical}; o‘rta: {medium}.
<br>Hisobotdagi ma’lumotlar HMAC bilan tekshiriladigan nazorat jurnalidan olindi.</footer>
</main><script>
(()=>{{const table=document.getElementById("eventTable");if(!table)return;
const controls=["reportSearch","reportRisk","reportFrom","reportTo"].map(id=>document.getElementById(id));
const rows=[...table.tBodies[0].rows];const visible=document.getElementById("reportVisible");
function apply(){{const [q,risk,from,to]=controls.map(x=>x.value.trim().toLocaleLowerCase());
let count=0;for(const row of rows){{const text=row.textContent.toLocaleLowerCase();
const date=(row.dataset.date||"").slice(0,10);const level=(row.dataset.risk||"").toLocaleLowerCase();
const ok=(!q||text.includes(q))&&(!risk||level===risk)&&(!from||date>=from)&&(!to||date<=to);
row.hidden=!ok;if(ok)count++;}}visible.textContent="Ko‘rsatilmoqda: "+count+" / "+rows.length;}}
controls.forEach(x=>x.addEventListener("input",apply));
document.getElementById("reportReset").addEventListener("click",()=>{{controls.forEach(x=>x.value="");apply();}});
apply();}})();
</script></body></html>""")
                stream.flush()
                os.fsync(stream.fileno())
            self._check_target_parent(target)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)


    def export_pdf(self, destination: str | Path) -> None:
        """HMAC bilan tekshirilgan jurnalni mustaqil, sahifalanuvchi PDF hisobotga chiqaradi."""
        from xml.sax.saxutils import escape as xml_escape

        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import (
            LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
            TableStyle,
        )
        import reportlab

        def pdf_safe(value: object) -> str:
            text = str("" if value is None else value)
            text = text.replace("‘", "'").replace("’", "'").replace("ʻ", "'").replace("ʼ", "'")
            return xml_escape(text)

        target = self._prepare_target(destination)
        font_path = Path(reportlab.__file__).resolve().parent / "fonts" / "Vera.ttf"
        if not font_path.is_file():
            raise RuntimeError("PDF uchun Unicode shrift topilmadi: reportlab/fonts/Vera.ttf")
        font_name = "INTEGRIX-Vera"
        if font_name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(font_name, str(font_path)))

        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        os.close(fd)
        temporary = Path(temporary_name)
        try:
            # Jurnal iteratori har bir yozuvni HMAC zanjiri bo‘yicha tekshiradi.
            rows = []
            total = critical = medium = 0
            counts: dict[str, int] = {}
            for row in self.database.iter_events(batch_size=512):
                event_type = str(row.get("event_type") or "")
                label = EVENT_LABELS.get(event_type, "BOSHQA HODISA")
                risk = _risk_label(event_type)
                classification = classify_event_risk(event_type)
                total += 1
                counts[event_type] = counts.get(event_type, 0) + 1
                if classification == "KRITIK":
                    critical += 1
                elif classification == "O'RTA":
                    medium += 1
                rows.append((
                    str(row.get("id") or ""),
                    str(row.get("created_at") or ""),
                    label,
                    risk,
                    str(row.get("path") or ""),
                    str(row.get("details") or ""),
                ))

            styles = getSampleStyleSheet()
            title_style = ParagraphStyle(
                "IntegrixTitle", parent=styles["Title"], fontName=font_name,
                fontSize=20, leading=25, textColor=colors.HexColor("#17243B"),
                alignment=TA_LEFT, spaceAfter=4,
            )
            normal_style = ParagraphStyle(
                "IntegrixNormal", parent=styles["BodyText"], fontName=font_name,
                fontSize=8, leading=11, textColor=colors.HexColor("#263650"),
            )
            small_style = ParagraphStyle(
                "IntegrixSmall", parent=normal_style, fontSize=7, leading=9,
            )
            header_style = ParagraphStyle(
                "IntegrixHeader", parent=small_style, textColor=colors.white,
                fontName=font_name,
            )
            story = [
                Paragraph("INTEGRIX — XAVFSIZLIK HISOBOTI", title_style),
                Paragraph(
                    "Fayl yaxlitligi monitoringi va HMAC bilan tekshirilgan nazorat jurnali",
                    normal_style,
                ),
                Paragraph(
                    "Yaratilgan vaqt: " + pdf_safe(datetime.now(timezone.utc).isoformat(timespec="seconds")),
                    small_style,
                ),
                Spacer(1, 7 * mm),
            ]
            summary = [
                [Paragraph("<b>Jami hodisalar</b>", normal_style),
                 Paragraph("<b>Jiddiy xavf</b>", normal_style),
                 Paragraph("<b>O'rta xavf</b>", normal_style)],
                [str(total), str(critical), str(medium)],
            ]
            summary_table = Table(summary, colWidths=[55 * mm, 55 * mm, 55 * mm])
            summary_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#EEF3FA")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#C9D5E6")),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#C9D5E6")),
                ("FONTNAME", (0, 0), (-1, -1), font_name),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]))
            story.extend([summary_table, Spacer(1, 7 * mm),
                          Paragraph("HODISALAR TARKIBI", styles["Heading2"])])
            breakdown = [[
                Paragraph("Hodisa turi", header_style),
                Paragraph("Soni", header_style),
                Paragraph("Ulushi", header_style),
            ]]
            for event_type, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
                label = pdf_safe(EVENT_LABELS.get(event_type, "BOSHQA HODISA"))
                breakdown.append([
                    Paragraph(label, small_style), str(count),
                    f"{count / max(1, total) * 100:.1f}%",
                ])
            if len(breakdown) == 1:
                breakdown.append([Paragraph("Hozircha hodisa mavjud emas", small_style), "0", "0.0%"])
            breakdown_table = Table(breakdown, colWidths=[105 * mm, 25 * mm, 35 * mm], repeatRows=1)
            breakdown_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263650")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F2F5FA")]),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D5DEEA")),
                ("FONTNAME", (0, 0), (-1, -1), font_name),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ALIGN", (1, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            story.extend([breakdown_table, PageBreak(),
                          Paragraph("HODISALARNING BATAFSIL RO'YXATI", styles["Heading2"])])
            detail_data = [[
                Paragraph("№", header_style), Paragraph("Sana va vaqt", header_style),
                Paragraph("Hodisa", header_style), Paragraph("Xavf", header_style),
                Paragraph("Fayl manzili", header_style), Paragraph("Izoh", header_style),
            ]]
            for event_id, created_at, label, risk, path, details in rows:
                detail_data.append([
                    Paragraph(pdf_safe(event_id), small_style),
                    Paragraph(pdf_safe(created_at), small_style),
                    Paragraph(pdf_safe(label), small_style),
                    Paragraph(pdf_safe(risk), small_style),
                    Paragraph(pdf_safe(path), small_style),
                    Paragraph(pdf_safe(details), small_style),
                ])
            if len(detail_data) == 1:
                detail_data.append([Paragraph("Hozircha hodisa mavjud emas", small_style), "", "", "", "", ""])
            detail_table = LongTable(
                detail_data,
                colWidths=[10 * mm, 27 * mm, 32 * mm, 20 * mm, 48 * mm, 28 * mm],
                repeatRows=1, splitByRow=1,
            )
            detail_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263650")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F2F5FA")]),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#D5DEEA")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(detail_table)

            def draw_page(canvas, document):
                canvas.saveState()
                canvas.setFont(font_name, 7)
                canvas.setFillColor(colors.HexColor("#66748D"))
                canvas.drawString(16 * mm, 10 * mm, "INTEGRIX · HMAC bilan tekshirilgan hisobot")
                canvas.drawRightString(A4[0] - 16 * mm, 10 * mm, f"{document.page}-sahifa")
                canvas.restoreState()

            document = SimpleDocTemplate(
                str(temporary), pagesize=A4,
                rightMargin=16 * mm, leftMargin=16 * mm,
                topMargin=15 * mm, bottomMargin=18 * mm,
                title="INTEGRIX — Xavfsizlik hisoboti",
                author="INTEGRIX",
            )
            document.build(story, onFirstPage=draw_page, onLaterPages=draw_page)
            with temporary.open("rb+") as stream:
                os.fsync(stream.fileno())
            self._check_target_parent(target)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)

    def export_baseline_csv(self, destination: str | Path) -> None:
        """HMAC bilan tasdiqlangan etalon fayllarini xavfsiz CSV ko‘rinishida eksport qiladi."""
        target = self._prepare_target(destination)
        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", newline="", encoding="utf-8-sig") as stream:
                columns = (
                    "Fayl manzili", "Hajmi (bayt)", "SHA-256 xeshi", "Yangilangan vaqt",
                )
                writer = csv.DictWriter(
                    stream, fieldnames=columns, lineterminator="\r\n",
                )
                writer.writeheader()
                # get_all_baseline() eksportdan oldin HMAC imzosini tekshiradi.
                # Foydalanuvchiga mutlaq ichki yo'l o'rniga rootga nisbiy manzil ko'rsatiladi.
                baseline_root = self.database.get_baseline_root()
                for row in self.database.get_all_baseline():
                    display_path = row.get("path")
                    if baseline_root and isinstance(display_path, str):
                        try:
                            display_path = os.path.relpath(display_path, baseline_root)
                        except ValueError:
                            # Rootdan tashqaridagi yozuv imzolangan baseline tekshiruvida
                            # rad etilishi kerak; eksportda yo'lni yashirmaymiz.
                            pass
                    values = (
                        display_path, row.get("size"), row.get("sha256"),
                        row.get("updated_at"),
                    )
                    writer.writerow({
                        label: _safe_spreadsheet_cell(value)
                        for label, value in zip(columns, values)
                    })
                stream.flush()
                os.fsync(stream.fileno())
            self._check_target_parent(target)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
