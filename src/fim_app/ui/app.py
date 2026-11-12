"""Zamonaviy, o'zbekcha FIM boshqaruv paneli — Tkinter/ttk."""
from __future__ import annotations

import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path

from fim_app.core.monitor import FileMonitor
from fim_app.core.scanner import scan_directory_detailed
from fim_app.core.hash_engine import calculate_sha256
from fim_app.core.risk import classify_event_risk
from fim_app.reports.exporter import ReportExporter
from fim_app.storage.database import Database
from fim_app.security.windows import check_directory_access, protected_path_warning
from fim_app.background import start_background_worker, stop_background_worker, WORKER_LOG
from fim_app.security.scheduler import install_logon_task, remove_logon_task


class FIMDashboard:
    BG = "#0b1220"
    PANEL = "#111c2e"
    PANEL_ALT = "#16243a"
    BORDER = "#26364d"
    TEXT = "#e5edf7"
    MUTED = "#8fa3bd"
    ACCENT = "#36c7a0"
    RED = "#ff657a"

    def __init__(self, database: Database) -> None:
        self.database = database
        self.root = tk.Tk()
        self.root.title("FIM | Fayl yaxlitligi monitoringi")
        self.root.geometry("1180x760")
        self.root.minsize(940, 620)
        self.root.configure(bg=self.BG)
        self.folder = tk.StringVar(value="")
        self.status = tk.StringVar(value="Tayyor — kuzatish uchun papka tanlang")
        self.monitor: FileMonitor | None = None
        self._build_styles()
        self._build_layout()
        self._refresh_events()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10), background=self.BG, foreground=self.TEXT)
        style.configure("Treeview", background=self.PANEL, fieldbackground=self.PANEL,
                        foreground=self.TEXT, rowheight=30, borderwidth=0)
        style.configure("Treeview.Heading", background=self.PANEL_ALT, foreground=self.MUTED,
                        font=("Segoe UI Semibold", 9), relief="flat")
        style.map("Treeview", background=[("selected", "#24476a")])
        style.configure("TButton", padding=(13, 9), background=self.PANEL_ALT,
                        foreground=self.TEXT, borderwidth=0)
        style.map("TButton", background=[("active", "#263b58")])
        style.configure("Accent.TButton", background=self.ACCENT, foreground="#071711",
                        font=("Segoe UI Semibold", 10))
        style.map("Accent.TButton", background=[("active", "#55d9b5")])
        style.configure("TEntry", fieldbackground=self.PANEL_ALT, foreground=self.TEXT,
                        insertcolor=self.TEXT, padding=9)

    def _build_layout(self) -> None:
        header = tk.Frame(self.root, bg=self.BG)
        header.pack(fill="x", padx=28, pady=(24, 18))
        tk.Label(header, text="FIM", bg=self.BG, fg=self.ACCENT,
                 font=("Segoe UI Semibold", 25)).pack(side="left")
        tk.Label(header, text="  FILE INTEGRITY MONITOR", bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI Semibold", 10)).pack(side="left", pady=(9, 0))
        tk.Label(header, text="WINDOWS 11  •  SHA-256", bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 9)).pack(side="right", pady=(12, 0))

        cards = tk.Frame(self.root, bg=self.BG)
        cards.pack(fill="x", padx=28)
        self.metric_files = self._metric(cards, "ETALON FAYLLAR", "0")
        self.metric_events = self._metric(cards, "HODISALAR", "0")
        self.metric_integrity = self._metric(cards, "BAZA YAXLITLIGI", "Tekshirilmagan")
        self.metric_state = self._metric(cards, "MONITORING", "O'chiq")

        controls = tk.Frame(self.root, bg=self.PANEL, highlightbackground=self.BORDER,
                            highlightthickness=1)
        controls.pack(fill="x", padx=28, pady=18)
        tk.Label(controls, text="MONITORING MANZILI", bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 9)).pack(anchor="w", padx=16, pady=(13, 6))
        line = tk.Frame(controls, bg=self.PANEL)
        line.pack(fill="x", padx=16, pady=(0, 14))
        ttk.Entry(line, textvariable=self.folder).pack(side="left", fill="x", expand=True)
        ttk.Button(line, text="Papka tanlash", command=self._choose_folder).pack(side="left", padx=8)
        ttk.Button(line, text="Boshlang'ich xeshlarni saqlash", style="Accent.TButton",
                   command=self._scan_baseline).pack(side="left", padx=4)
        ttk.Button(line, text="Monitoringni yoqish", command=self._start_monitor).pack(side="left", padx=4)
        ttk.Button(line, text="To'xtatish", command=self._stop_monitor).pack(side="left", padx=4)
        background_line = tk.Frame(controls, bg=self.PANEL)
        background_line.pack(fill="x", padx=16, pady=(0, 12))
        ttk.Button(background_line, text="Fon monitoringini yoqish", command=self._start_background).pack(side="left", padx=(0, 8))
        ttk.Button(background_line, text="Fon monitoringini to'xtatish", command=self._stop_background).pack(side="left", padx=8)
        ttk.Button(background_line, text="Windows bilan avtomatik ishga tushirish", command=self._install_autostart).pack(side="left", padx=8)
        ttk.Button(background_line, text="Avtomatik ishga tushishni o'chirish", command=self._remove_autostart).pack(side="left", padx=8)
        ttk.Button(background_line, text="Fon logini ochish", command=self._open_worker_log).pack(side="left", padx=8)

        section = tk.Frame(self.root, bg=self.BG)
        section.pack(fill="both", expand=True, padx=28, pady=(0, 10))
        top = tk.Frame(section, bg=self.BG)
        top.pack(fill="x", pady=(0, 9))
        tk.Label(top, text="OXIRGI HODISALAR", bg=self.BG, fg=self.TEXT,
                 font=("Segoe UI Semibold", 11)).pack(side="left")
        ttk.Button(top, text="CSV hisobot", command=self._export).pack(side="right")
        self.table = ttk.Treeview(section, columns=("time", "type", "risk", "path", "hash"), show="headings")
        for col, title, width in [
            ("time", "VAQT", 145), ("type", "HODISA", 115),
            ("risk", "XAVF", 90), ("path", "FAYL MANZILI", 520),
            ("hash", "YANGI SHA-256", 240)
        ]:
            self.table.heading(col, text=title)
            self.table.column(col, width=width, anchor="w")
        self.table.pack(fill="both", expand=True)
        self.table.tag_configure("critical", foreground="#ff4d6d")
        self.table.tag_configure("high", foreground="#ff8a5b")
        self.table.tag_configure("medium", foreground="#e8bd62")
        self.table.tag_configure("low", foreground=self.ACCENT)
        self.table.tag_configure("unknown", foreground=self.MUTED)

        footer = tk.Frame(self.root, bg=self.BG)
        footer.pack(fill="x", padx=28, pady=(0, 17))
        tk.Label(footer, textvariable=self.status, bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 9)).pack(side="left")
        tk.Label(footer, text="FIM • Mahalliy monitoring", bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 9)).pack(side="right")
        self._update_metrics()

    def _metric(self, parent: tk.Widget, title: str, value: str) -> tk.Label:
        card = tk.Frame(parent, bg=self.PANEL, highlightbackground=self.BORDER,
                        highlightthickness=1)
        card.pack(side="left", fill="x", expand=True, padx=(0, 10))
        tk.Label(card, text=title, bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(anchor="w", padx=15, pady=(13, 4))
        label = tk.Label(card, text=value, bg=self.PANEL, fg=self.TEXT,
                         font=("Segoe UI Semibold", 18))
        label.pack(anchor="w", padx=15, pady=(0, 13))
        return label

    def _choose_folder(self) -> None:
        selected = filedialog.askdirectory(title="Kuzatiladigan papkani tanlang")
        if selected:
            self.folder.set(selected)

    def _scan_baseline(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Papka tanlanmagan", "Avval kuzatiladigan papkani tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator huquqi kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Katalogga kirish imkoni yo'q", access_error or "Katalogni o'qib bo'lmadi.")
            return
        self.status.set("Skanerlash bajarilmoqda…")
        def worker() -> None:
            try:
                hashes, errors = scan_directory_detailed(folder)
                if errors:
                    details = "\\n".join(f"{item.path}: {item.error}" for item in errors[:20])
                    extra = f"\\n... yana {len(errors) - 20} ta xato" if len(errors) > 20 else ""
                    raise RuntimeError(
                        f"Skanerlash to'liq bajarilmadi ({len(errors)} ta xato). "
                        "Eski baseline saqlab qolindi; qisman natija yozilmadi.\\n\\n"
                        + details + extra
                    )
                records = []
                for path, digest in hashes.items():
                    target = Path(path)
                    before = target.stat()
                    confirmed_digest = calculate_sha256(target)
                    after = target.stat()
                    before_state = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                    after_state = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                    if before_state != after_state or confirmed_digest != digest:
                        raise RuntimeError(f"Fayl baseline yozilishidan oldin o'zgardi: {path}. Qayta skan qiling.")
                    records.append({"path": path, "sha256": digest,
                                    "size": after.st_size, "mtime_ns": after.st_mtime_ns})
                self.database.replace_baseline(records, root=folder)
                self.root.after(0, lambda: self._scan_done(len(records), len(errors)))
            except Exception as exc:
                self.root.after(0, lambda error=str(exc): self._show_error(error))
        threading.Thread(target=worker, daemon=True).start()

    def _scan_done(self, count: int, errors: int) -> None:
        self.status.set(f"Skanerlash tugadi: {count} ta fayl; xatolar yo'q")
        self._update_metrics()
        self._refresh_events()
        messagebox.showinfo("Skanerlash yakunlandi",
                            f"{count} ta fayl etalon bazaga xavfsiz yozildi. Xatolar: 0.")

    def _start_monitor(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Papka tanlanmagan", "Avval kuzatiladigan papkani tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator huquqi kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Katalogga kirish imkoni yo'q", access_error or "Katalogni o'qib bo'lmadi.")
            return
        try:
            if self.monitor:
                self.monitor.stop()
            self.monitor = FileMonitor(folder, self.database,
                                       callback=lambda event: self.root.after(0, self._on_event, event))
            self.monitor.start()
            self.metric_state.config(text="Faol", fg=self.ACCENT)
            self.status.set("Real vaqt monitoringi faol. Oyna ochiq turganida ishlaydi.")
        except Exception as exc:
            self._show_error(str(exc))

    def _stop_monitor(self) -> None:
        if self.monitor:
            self.monitor.stop()
            self.monitor = None
        self.metric_state.config(text="O'chiq", fg=self.TEXT)
        self.status.set("Monitoring to'xtatildi")

    def _on_event(self, event: dict[str, str | None]) -> None:
        self._refresh_events()
        self._update_metrics()
        self.status.set(f"Hodisa aniqlandi: {event.get('event_type')} — {event.get('path')}")

    def _refresh_events(self) -> None:
        for item in self.table.get_children():
            self.table.delete(item)
        try:
            events = self.database.get_events(150)
        except Exception as exc:
            self.table.insert("", "end", values=("", "JURNAL XATOSI", "KRITIK", str(exc), "—"), tags=("critical",))
            return
        for event in events:
            digest = event.get("new_sha256") or "—"
            event_type = event.get("event_type", "")
            risk = classify_event_risk(event_type)
            if event.get("integrity_status") == "Eski yozuv — imzosiz":
                event_type += " [ESKI, IMZOSIZ]"
            risk_tag = {
                "KRITIK": "critical", "YUQORI": "high",
                "O'RTA": "medium", "PAST": "low",
            }.get(risk, "unknown")
            self.table.insert("", "end", values=(
                event.get("created_at", ""), event_type, risk,
                event.get("path", ""), digest
            ), tags=(risk_tag,))

    def _update_metrics(self) -> None:
        valid = self.database.verify_baseline_integrity()
        try:
            count = len(self.database.get_all_baseline()) if valid else "—"
        except Exception:
            count, valid = "—", False
        self.metric_files.config(text=str(count))
        try:
            self.metric_events.config(text=str(len(self.database.get_events(100000))))
        except Exception:
            self.metric_events.config(text="XATO", fg=self.RED)
        self.metric_integrity.config(text="Ishonchli" if valid else "XATO",
                                     fg=self.ACCENT if valid else self.RED)

    def _export(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Hisobotni saqlash", defaultextension=".csv",
            filetypes=[("CSV fayl", "*.csv")], initialfile="fim_hisobot.csv")
        if destination:
            try:
                ReportExporter(self.database).export_csv(destination)
                messagebox.showinfo("Tayyor", f"Hisobot saqlandi:\n{destination}")
            except Exception as exc:
                self._show_error(str(exc))

    def _show_error(self, error: str) -> None:
        self.status.set("Xatolik yuz berdi")
        messagebox.showerror("FIM xatoligi", error)

    def _start_background(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Papka tanlanmagan", "Avval kuzatiladigan papkani tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator huquqi kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Katalogga kirish imkoni yo'q", access_error or "Katalogni o'qib bo'lmadi.")
            return
        ok, message = start_background_worker(folder)
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Fon monitoringi", message)

    def _stop_background(self) -> None:
        ok, message = stop_background_worker()
        self.status.set(message)
        messagebox.showinfo("Fon monitoringi", message)

    def _install_autostart(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Papka tanlanmagan", "Avval kuzatiladigan papkani tanlang.")
            return
        if not self.database.verify_baseline_integrity() or not self.database.verify_baseline_root(folder):
            messagebox.showwarning("Baseline mos emas", "Avval aynan shu katalog uchun to'liq baseline yarating.")
            return
        ok, message = install_logon_task(folder)
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik ishga tushirish", message)

    def _remove_autostart(self) -> None:
        ok, message = remove_logon_task()
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik ishga tushirish", message)

    def _open_worker_log(self) -> None:
        if not WORKER_LOG.is_file():
            messagebox.showinfo("Fon logi", "Hozircha fon monitoringi log fayli yaratilmagan.")
            return
        try:
            os.startfile(str(WORKER_LOG))
        except OSError as exc:
            self._show_error(f"Fon logini ochib bo'lmadi: {exc}")

    def _on_close(self) -> None:
        self._stop_monitor()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()
