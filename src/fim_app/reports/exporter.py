"""HMAC bilan tekshirilgan monitoring ma’lumotlarini atomik CSV/JSON hisobotlarga eksport qilish."""
from __future__ import annotations

import csv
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
                for row in self.database.get_all_baseline():
                    values = (
                        row.get("path"), row.get("size"), row.get("sha256"),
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
