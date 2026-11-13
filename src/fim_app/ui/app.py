"""Zamonaviy, özbekcha INTEGRIX boshqaruv paneli — Tkinter/ttk."""
from __future__ import annotations

import ctypes
from collections import deque
import getpass
import os
import socket
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path

from fim_app.core.monitor import FileMonitor
from fim_app.core.exclusions import ExclusionPolicy
from fim_app.core.scanner import scan_directory_detailed
from fim_app.core.hash_engine import calculate_sha256
from fim_app.core.risk import classify_event_risk
from fim_app.core.alerts import AlertManager
from fim_app.core.backups import BackupStore
from fim_app.reports.exporter import ReportExporter
from fim_app.storage.database import Database
from fim_app.security.windows import check_directory_access, protected_path_warning
from fim_app.background import (
    start_background_worker, stop_background_worker,
    background_worker_status, WORKER_LOG,
)
from fim_app.security.scheduler import install_logon_task, remove_logon_task
from fim_app.config.settings import APP_NAME, APP_VERSION, EXCLUSIONS_PATH


def _enable_windows_dpi_awareness() -> None:
    """Avoid blurry Tk rendering on scaled/high-DPI Windows displays."""
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except (AttributeError, OSError):
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except (AttributeError, OSError):
            pass


class FIMDashboard:
    BG = "#080b14"
    PANEL = "#101625"
    PANEL_ALT = "#131d30"
    BORDER = "#29354b"
    TEXT = "#eef3ff"
    MUTED = "#8d9bb5"
    ACCENT = "#43d6a0"
    RED = "#ff7188"
    YELLOW = "#f5c66a"

    def __init__(self, database: Database) -> None:
        self.database = database
        self.exclusion_policy = ExclusionPolicy(EXCLUSIONS_PATH)
        try:
            self.exclusion_patterns = self.exclusion_policy.load()
            self.exclusion_load_error: str | None = None
        except Exception as exc:
            self.exclusion_patterns = ()
            self.exclusion_load_error = str(exc)
        _enable_windows_dpi_awareness()
        self.root = tk.Tk()
        self.root.title(f"{APP_NAME}  ·  v{APP_VERSION}")
        self.root.update_idletasks()
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        window_width = min(1440, max(1000, screen_width - 64))
        window_height = min(940, max(680, screen_height - 88))
        window_x = max(0, (screen_width - window_width) // 2)
        window_y = max(0, (screen_height - window_height) // 2)
        self.root.geometry(
            f"{window_width}x{window_height}+{window_x}+{window_y}"
        )
        self.root.minsize(min(1040, window_width), min(680, window_height))
        self.root.configure(bg=self.BG)
        self._apply_window_icon()
        self.folder = tk.StringVar(value="")
        self.status = tk.StringVar(
            value=(
                "XAVFSIZLIK XATOSI: istisnolar sozlamasi ishonçli emas yoki öqilmadi — F10 orqali tuzating"
                if self.exclusion_load_error
                else "Tayyor — kuzatiş uçun jild tanlang"
            )
        )
        self.monitor: FileMonitor | None = None
        self.alert_manager = AlertManager(cooldown_seconds=30.0)
        self.backup_store = BackupStore()
        self._event_rows: dict[int, dict[str, object]] = {}
        self._pending_ui_events: deque[dict[str, str | None]] = deque(maxlen=500)
        self._ui_refresh_scheduled = False
        self._event_refresh_after: str | None = None
        self._search_refresh_after: str | None = None
        self._active_alert: tk.Toplevel | None = None
        self.background_status = tk.StringVar(value="Fon kuzatuvi: tekşirilmoqda")
        self._background_was_active = False
        self._background_stop_requested = False
        self._background_failure_reported = False
        self._background_start_requested_at: float | None = None
        self._local_monitor_failure_reported = False
        self._build_styles()
        self._build_layout()
        self._refresh_events()
        if self.exclusion_load_error:
            try:
                self.database.add_event(
                    "SECURITY_ERROR", str(EXCLUSIONS_PATH),
                    details=("Istisnolar sozlamasining HMAC imzosi tekshiruvdan ötmadi. "
                             "Yangi etalon va kuzatuv xavfsizlik sababli bloklandi."),
                )
                self._refresh_events()
            except Exception:
                pass
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(1200, self._poll_background_status)

    def _apply_window_icon(self) -> None:
        candidates = []
        bundle_root = getattr(sys, "_MEIPASS", None)
        if bundle_root:
            candidates.append(Path(bundle_root) / "assets" / "INTEGRIX.ico")
        candidates.append(Path(__file__).resolve().parents[3] / "build" / "INTEGRIX.ico")
        for icon_path in candidates:
            if icon_path.is_file():
                try:
                    self.root.iconbitmap(default=str(icon_path))
                    return
                except tk.TclError:
                    continue

    def _build_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10), background=self.BG, foreground=self.TEXT)
        style.configure("Treeview", background=self.PANEL, fieldbackground=self.PANEL,
                        foreground=self.TEXT, rowheight=36, borderwidth=0,
                        font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background=self.PANEL_ALT, foreground=self.MUTED,
                        font=("Segoe UI Semibold", 9), relief="flat", padding=(12, 11))
        style.map("Treeview", background=[("selected", "#24476a")],
                  foreground=[("selected", "#ffffff")])
        style.configure("TButton", padding=(14, 10), background=self.PANEL_ALT,
                        foreground=self.TEXT, borderwidth=0, focusthickness=0,
                        font=("Segoe UI Semibold", 9))
        style.map("TButton", background=[("active", "#263b58"), ("disabled", "#172235")],
                  foreground=[("disabled", "#64748b")])
        style.configure("Accent.TButton", background=self.ACCENT, foreground="#071711",
                        font=("Segoe UI Semibold", 9), padding=(16, 10))
        style.map("Accent.TButton", background=[("active", "#55d9b5")])
        style.configure("Danger.TButton", background="#422333", foreground="#ff9aaa",
                        font=("Segoe UI Semibold", 9), padding=(14, 10))
        style.map("Danger.TButton", background=[("active", "#5a2b3e")])
        style.configure("TEntry", fieldbackground=self.PANEL_ALT, foreground=self.TEXT,
                        insertcolor=self.TEXT, padding=10, borderwidth=0)
        style.configure("Vertical.TScrollbar", background=self.PANEL_ALT,
                        troughcolor=self.PANEL, bordercolor=self.PANEL, arrowcolor=self.MUTED)
        style.configure("Horizontal.TScrollbar", background=self.PANEL_ALT,
                        troughcolor=self.PANEL, bordercolor=self.PANEL, arrowcolor=self.MUTED)
        style.configure("TNotebook", background=self.BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=self.PANEL_ALT, foreground=self.MUTED,
                        padding=(13, 9), font=("Segoe UI Semibold", 9))
        style.map("TNotebook.Tab",
                  background=[("selected", self.PANEL), ("active", "#20334c")],
                  foreground=[("selected", self.ACCENT), ("active", self.TEXT)])

    def _build_layout(self) -> None:
        """Build the INTEGRIX desktop shell using the approved dashboard prototype."""
        shell = tk.Frame(self.root, bg=self.BG)
        shell.pack(fill="both", expand=True)

        sidebar = tk.Frame(shell, bg="#0a0f1b", width=248,
                           highlightbackground=self.BORDER, highlightthickness=1)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        brand = tk.Frame(sidebar, bg="#0a0f1b")
        brand.pack(fill="x", padx=18, pady=(24, 30))
        mark = tk.Frame(brand, bg="#202c4a", width=44, height=44)
        mark.pack(side="left", padx=(0, 11))
        mark.pack_propagate(False)
        tk.Label(mark, text="⬡", bg="#202c4a", fg="#91a5ff",
                 font=("Segoe UI Semibold", 23)).pack(expand=True)
        brand_text = tk.Frame(brand, bg="#0a0f1b")
        brand_text.pack(side="left", anchor="center")
        tk.Label(brand_text, text="INTEGRIX", bg="#0a0f1b", fg=self.TEXT,
                 font=("Segoe UI Semibold", 15)).pack(anchor="w")
        tk.Label(brand_text, text="FILE INTEGRITY MONITOR", bg="#0a0f1b",
                 fg=self.MUTED, font=("Segoe UI", 7)).pack(anchor="w", pady=(3, 0))

        nav_host = tk.Frame(sidebar, bg="#0a0f1b")
        nav_host.pack(fill="both", expand=True, padx=12)
        self._nav_buttons: dict[str, tk.Button] = {}
        groups = (
            ("ASOSIY", (
                ("dashboard", "▦", "Boshqaruv paneli"),
                ("monitor", "◉", "Real vaqt monitoringi"),
                ("files", "▤", "Fayllar va papkalar"),
                ("events", "◷", "Hodisalar jurnali"),
            )),
            ("HIMOYA VA TAHLIL", (
                ("security", "⬡", "Xavfsizlik markazi"),
                ("backup", "▣", "Zaxira nusxalari"),
                ("reports", "▥", "Hisobotlar"),
            )),
            ("TIZIM", (
                ("settings", "⚙", "Sozlamalar"),
                ("about", "ⓘ", "Dastur haqida"),
            )),
        )
        for group_title, items in groups:
            tk.Label(nav_host, text=group_title, bg="#0a0f1b", fg="#65738f",
                     font=("Segoe UI Semibold", 8)).pack(anchor="w", padx=10,
                                                         pady=(5, 9))
            for key, glyph, label in items:
                button = tk.Button(
                    nav_host, text=f"  {glyph}     {label}", anchor="w",
                    bg="#0a0f1b", fg="#a9b5cb", activebackground="#1b2942",
                    activeforeground=self.TEXT, relief="flat", bd=0,
                    padx=12, pady=11, cursor="hand2",
                    font=("Segoe UI", 9),
                    command=lambda page=key: self._show_page(page),
                )
                button.pack(fill="x", pady=2)
                self._nav_buttons[key] = button

        bottom = tk.Frame(sidebar, bg="#0a0f1b")
        bottom.pack(side="bottom", fill="x", padx=14, pady=16)
        system_card = tk.Frame(bottom, bg="#151f33",
                               highlightbackground=self.BORDER,
                               highlightthickness=1)
        system_card.pack(fill="x")
        tk.Label(system_card, text="TIZIM HOLATI", bg="#151f33", fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(anchor="w", padx=12, pady=(11, 4))
        self.sidebar_state = tk.Label(
            system_card, text="●  Tekshirilmoqda", bg="#151f33",
            fg=self.ACCENT, font=("Segoe UI Semibold", 9),
        )
        self.sidebar_state.pack(anchor="w", padx=12)
        tk.Label(system_card, text="Haqiqiy holat backenddan olinadi",
                 bg="#151f33", fg="#71809a",
                 font=("Segoe UI", 7)).pack(anchor="w", padx=12, pady=(4, 11))
        tk.Label(bottom, text=f"INTEGRIX  v{APP_VERSION}",
                 bg="#0a0f1b", fg="#596783",
                 font=("Segoe UI", 8)).pack(anchor="w", padx=4, pady=(10, 0))

        main = tk.Frame(shell, bg=self.BG)
        main.pack(side="left", fill="both", expand=True)
        topbar = tk.Frame(main, bg=self.BG, height=64)
        topbar.pack(fill="x", padx=30, pady=(15, 8))
        topbar.pack_propagate(False)
        crumb = tk.Frame(topbar, bg=self.BG)
        crumb.pack(side="left", anchor="center")
        tk.Label(crumb, text="INTEGRIX", bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 9)).pack(side="left")
        tk.Label(crumb, text="  /  ", bg=self.BG, fg="#4e5d78",
                 font=("Segoe UI", 9)).pack(side="left")
        self.page_crumb = tk.Label(crumb, text="Boshqaruv paneli",
                                   bg=self.BG, fg=self.TEXT,
                                   font=("Segoe UI Semibold", 9))
        self.page_crumb.pack(side="left")
        right = tk.Frame(topbar, bg=self.BG)
        right.pack(side="right", anchor="center")
        help_button = ttk.Button(right, text="?  Yordam", command=self._show_help)
        help_button.pack(side="left", padx=(0, 10))
        tk.Label(right, text="●  WINDOWS 11", bg=self.BG, fg=self.ACCENT,
                 font=("Segoe UI Semibold", 8)).pack(side="left", padx=8)
        avatar = tk.Label(right, text="BN", bg="#28365a", fg="#e7edff",
                          width=4, pady=8,
                          font=("Segoe UI Semibold", 9))
        avatar.pack(side="left", padx=(10, 0))

        self.page_host = tk.Frame(main, bg=self.BG)
        self.page_host.pack(fill="both", expand=True, padx=30, pady=(0, 18))
        self.pages: dict[str, tk.Frame] = {}

        def page(key: str, eyebrow: str, title: str, description: str,
                 actions: tk.Frame | None = None) -> tk.Frame:
            frame = tk.Frame(self.page_host, bg=self.BG)
            self.pages[key] = frame
            heading = tk.Frame(frame, bg=self.BG)
            heading.pack(fill="x", pady=(4, 20))
            copy = tk.Frame(heading, bg=self.BG)
            copy.pack(side="left", fill="x", expand=True)
            tk.Label(copy, text=eyebrow, bg=self.BG, fg="#8297ff",
                     font=("Segoe UI Semibold", 8)).pack(anchor="w", pady=(0, 6))
            tk.Label(copy, text=title, bg=self.BG, fg=self.TEXT,
                     font=("Segoe UI Semibold", 22)).pack(anchor="w")
            tk.Label(copy, text=description, bg=self.BG, fg=self.MUTED,
                     font=("Segoe UI", 9)).pack(anchor="w", pady=(5, 0))
            if actions is not None:
                actions.pack(in_=heading, side="right", anchor="e")
            return frame

        def panel(parent: tk.Widget, title: str, subtitle: str = "") -> tk.Frame:
            box = tk.Frame(parent, bg=self.PANEL, highlightbackground=self.BORDER,
                           highlightthickness=1)
            box.pack(fill="x", pady=(0, 14))
            head = tk.Frame(box, bg=self.PANEL)
            head.pack(fill="x", padx=17, pady=(15, 12))
            tk.Label(head, text=title, bg=self.PANEL, fg=self.TEXT,
                     font=("Segoe UI Semibold", 10)).pack(anchor="w")
            if subtitle:
                tk.Label(head, text=subtitle, bg=self.PANEL, fg=self.MUTED,
                         font=("Segoe UI", 8)).pack(anchor="w", pady=(3, 0))
            return box

        # Dashboard
        dash = page("dashboard", "XAVFSIZLIK MONITORINGI",
                    "Boshqaruv paneli",
                    "Tizimingizdagi fayllar yaxlitligi va xavfsizlik holati.")
        banner = tk.Frame(dash, bg="#142b2b", highlightbackground="#28534b",
                          highlightthickness=1)
        banner.pack(fill="x", pady=(0, 16))
        tk.Label(banner, text="✓", bg="#1a3a35", fg=self.ACCENT,
                 font=("Segoe UI Semibold", 17), width=3, pady=7).pack(side="left", padx=12, pady=10)
        banner_text = tk.Frame(banner, bg="#142b2b")
        banner_text.pack(side="left", fill="x", expand=True, pady=10)
        tk.Label(banner_text, text="INTEGRIX himoya holati",
                 bg="#142b2b", fg=self.TEXT,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(banner_text, textvariable=self.status, bg="#142b2b",
                 fg=self.MUTED, font=("Segoe UI", 8),
                 wraplength=720, justify="left").pack(anchor="w", pady=(3, 0))
        tk.Label(banner, text="HAQIQIY HOLAT", bg="#142b2b", fg=self.ACCENT,
                 font=("Segoe UI Semibold", 8)).pack(side="right", padx=18)

        stats = tk.Frame(dash, bg=self.BG)
        stats.pack(fill="x", pady=(0, 16))
        for col in range(4):
            stats.grid_columnconfigure(col, weight=1, uniform="stats")
        self.metric_files = self._metric(stats, "ETALON FAYLLAR", "0",
                                         "SHA-256 nazorati", "#6d8cff", 0)
        self.metric_events = self._metric(stats, "HODISALAR", "0",
                                          "Audit jurnali", self.ACCENT, 1)
        self.metric_integrity = self._metric(stats, "BAZA YAXLITLIGI",
                                             "Tekshirilmagan", "HMAC himoyasi",
                                             "#f5c66a", 2)
        self.metric_state = self._metric(stats, "MONITORING HOLATI",
                                         "O‘chiq", "Mahalliy va fon kuzatuvi",
                                         "#9a7bff", 3)

        quick = panel(dash, "Tezkor amallar",
                      "Ko‘p ishlatiladigan xavfsizlik boshqaruvlari")
        quick_row = tk.Frame(quick, bg=self.PANEL)
        quick_row.pack(fill="x", padx=17, pady=(0, 16))
        ttk.Button(quick_row, text="＋  Jildni tanlash",
                   command=self._choose_folder).pack(side="left", padx=(0, 8))
        ttk.Button(quick_row, text="◉  Etalon yaratish",
                   style="Accent.TButton", command=self._scan_baseline).pack(side="left", padx=4)
        ttk.Button(quick_row, text="▶  Monitoringni boshlash",
                   command=self._start_monitor).pack(side="left", padx=4)
        ttk.Button(quick_row, text="✓  Yaxlitlikni tekshirish",
                   command=self._verify_integrity).pack(side="left", padx=4)

        info = panel(dash, "Himoya modullari",
                     "Holat ko‘rsatkichlari faqat amaldagi backend tekshiruvlaridan olinadi")
        modules = tk.Frame(info, bg=self.PANEL)
        modules.pack(fill="x", padx=17, pady=(0, 15))
        for label, detail in (
            ("SHA-256 etalon", "Fayl xeshlarini solishtirish"),
            ("Audit jurnali", "HMAC zanjiri bilan himoyalangan qaydlar"),
            ("Shifrlangan zaxira", "AES-256-GCM va Windows DPAPI"),
            ("Fon monitoringi", "Alohida jarayonda kuzatuv"),
        ):
            tile = tk.Frame(modules, bg="#141f32", highlightbackground=self.BORDER,
                            highlightthickness=1)
            tile.pack(side="left", fill="both", expand=True, padx=(0, 8))
            tk.Label(tile, text="⬡", bg="#141f32", fg="#91a5ff",
                     font=("Segoe UI", 14)).pack(anchor="w", padx=12, pady=(10, 2))
            tk.Label(tile, text=label, bg="#141f32", fg=self.TEXT,
                     font=("Segoe UI Semibold", 8)).pack(anchor="w", padx=12)
            tk.Label(tile, text=detail, bg="#141f32", fg=self.MUTED,
                     font=("Segoe UI", 7), wraplength=150,
                     justify="left").pack(anchor="w", padx=12, pady=(3, 11))

        # Monitoring
        monitor = page("monitor", "REAL VAQT NAZORATI",
                       "Real vaqt monitoringi",
                       "Kuzatuv manbasini tanlang va mahalliy yoki fon monitoringini boshqaring.")
        folder_panel = panel(monitor, "Kuzatuv manbasi",
                             "Etalon yaratish va monitoring uchun jild manzili")
        folder_line = tk.Frame(folder_panel, bg=self.PANEL)
        folder_line.pack(fill="x", padx=17, pady=(0, 12))
        ttk.Entry(folder_line, textvariable=self.folder).pack(side="left", fill="x", expand=True)
        ttk.Button(folder_line, text="Jildni tanlash  ↗",
                   command=self._choose_folder).pack(side="left", padx=(8, 0))
        ttk.Button(folder_line, text="Istisnolar",
                   command=self._manage_exclusions).pack(side="left", padx=(8, 0))
        local_actions = tk.Frame(folder_panel, bg=self.PANEL)
        local_actions.pack(fill="x", padx=17, pady=(0, 15))
        ttk.Button(local_actions, text="①  Etalon yaratish",
                   style="Accent.TButton", command=self._scan_baseline).pack(side="left", padx=(0, 8))
        ttk.Button(local_actions, text="▶  Monitoringni boshlash",
                   command=self._start_monitor).pack(side="left", padx=4)
        ttk.Button(local_actions, text="■  Monitoringni to‘xtatish",
                   style="Danger.TButton", command=self._stop_monitor).pack(side="left", padx=4)

        background = panel(monitor, "Fon monitoringi va avtomatlashtirish",
                           "Windows tizimiga kirishda avtomatik ishga tushirish")
        self.background_status_label = tk.Label(
            background, textvariable=self.background_status, bg=self.PANEL,
            fg=self.MUTED, font=("Segoe UI Semibold", 9),
        )
        self.background_status_label.pack(anchor="w", padx=17, pady=(0, 12))
        bg_actions = tk.Frame(background, bg=self.PANEL)
        bg_actions.pack(fill="x", padx=17, pady=(0, 15))
        ttk.Button(bg_actions, text="Fon kuzatuvini boshlash",
                   style="Accent.TButton", command=self._start_background).pack(side="left", padx=(0, 7))
        ttk.Button(bg_actions, text="Fon kuzatuvini to‘xtatish",
                   style="Danger.TButton", command=self._stop_background).pack(side="left", padx=7)
        ttk.Button(bg_actions, text="Avto-ishga tushirishni yoqish",
                   command=self._install_autostart).pack(side="left", padx=7)
        ttk.Button(bg_actions, text="Avto-ishga tushirishni o‘chirish",
                   command=self._remove_autostart).pack(side="left", padx=7)
        ttk.Button(bg_actions, text="Fon qaydlari",
                   command=self._open_worker_log).pack(side="right")

        # Files
        files = page("files", "SHA-256 INTEGRITY",
                     "Fayllar va papkalar",
                     "Joriy etalon bazasiga kiritilgan fayllar va ularning SHA-256 qiymatlari.")
        files_box = panel(files, "Etalon fayllari",
                          "Ma’lumotlar bazasidagi haqiqiy yozuvlar")
        file_tools = tk.Frame(files_box, bg=self.PANEL)
        file_tools.pack(fill="x", padx=17, pady=(0, 10))
        ttk.Button(file_tools, text="Ro‘yxatni yangilash",
                   command=self._refresh_files).pack(side="left")
        ttk.Button(file_tools, text="Etalonni qayta yaratish",
                   style="Accent.TButton", command=self._scan_baseline).pack(side="left", padx=8)
        file_wrap = tk.Frame(files_box, bg=self.PANEL)
        file_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        file_cols = ("path", "size", "sha")
        self.file_table = ttk.Treeview(file_wrap, columns=file_cols, show="headings",
                                       height=14)
        for col, label, width in (
            ("path", "FAYL MANZILI", 560),
            ("size", "HAJMI", 100),
            ("sha", "SHA-256", 340),
        ):
            self.file_table.heading(col, text=label)
            self.file_table.column(col, width=width, minwidth=90,
                                   anchor="w", stretch=col == "path")
        file_scroll = ttk.Scrollbar(file_wrap, orient="vertical",
                                    command=self.file_table.yview)
        self.file_table.configure(yscrollcommand=file_scroll.set)
        self.file_table.pack(side="left", fill="both", expand=True)
        file_scroll.pack(side="right", fill="y")

        # Events
        events = page("events", "AUDIT TRAIL",
                      "Hodisalar jurnali",
                      "Fayl faoliyati, xavfsizlik ogohlantirishlari va tizim amallari.")
        events_box = panel(events, "Barcha hodisalar",
                           "Eng yangi hodisalar birinchi ko‘rsatiladi")
        tools = tk.Frame(events_box, bg=self.PANEL)
        tools.pack(fill="x", padx=14, pady=(0, 10))
        self.event_search = tk.StringVar(value="")
        self.risk_filter = tk.StringVar(value="Barça darajalar")
        search = ttk.Entry(tools, textvariable=self.event_search, width=27)
        search.pack(side="left", padx=(0, 8))
        self.search_entry = search
        search.insert(0, "Hodisani qidirish...")
        search.bind("<FocusIn>", lambda _event: search.delete(0, "end")
                    if search.get() == "Hodisani qidirish..." else None)
        search.bind("<KeyRelease>", self._schedule_search_refresh)
        risk_select = ttk.Combobox(
            tools, textvariable=self.risk_filter, state="readonly", width=17,
            values=("Barça darajalar", "JIDDIY", "YUQORI", "ÖRTA", "PAST", "ANIQLANMAGAN"),
        )
        risk_select.pack(side="left", padx=(0, 8))
        risk_select.bind("<<ComboboxSelected>>",
                         lambda _event: self._refresh_events())
        ttk.Button(tools, text="Yangilash",
                   command=self._refresh_events).pack(side="left", padx=(0, 8))
        ttk.Button(tools, text="Tanlangan faylni tiklash",
                   command=self._restore_selected_event).pack(side="left", padx=(0, 8))
        ttk.Button(tools, text="CSV eksport",
                   command=self._export).pack(side="left")
        event_wrap = tk.Frame(events_box, bg=self.PANEL)
        event_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        columns = ("event_id", "time", "type", "risk", "path", "hash")
        self.table = ttk.Treeview(event_wrap, columns=columns, show="headings",
                                  selectmode="browse", height=16)
        headings = (
            ("event_id", "ID", 60), ("time", "SANA VA VAQT", 155),
            ("type", "HODISA TURI", 145), ("risk", "XAVF DARAJASI", 115),
            ("path", "FAYL MANZILI", 430), ("hash", "SHA-256", 260),
        )
        for col, label, width in headings:
            self.table.heading(col, text=label)
            self.table.column(col, width=width, minwidth=80 if col != "event_id" else 45,
                              anchor="w", stretch=col == "path")
        event_scroll = ttk.Scrollbar(event_wrap, orient="vertical",
                                     command=self.table.yview)
        self.table.configure(yscrollcommand=event_scroll.set)
        self.table.pack(side="left", fill="both", expand=True)
        event_scroll.pack(side="right", fill="y")
        self.table.tag_configure("critical", foreground="#ff7188")
        self.table.tag_configure("high", foreground="#ff9b72")
        self.table.tag_configure("medium", foreground="#f5c66a")
        self.table.tag_configure("low", foreground=self.ACCENT)
        self.table.tag_configure("unknown", foreground=self.MUTED)
        self.table.bind("<Double-1>", self._show_selected_event)
        self.table.bind("<Button-3>", self._show_event_context_menu)
        search.bind("<Control-a>", self._select_all_search)

        # Security
        security = page("security", "PROTECTION CENTER",
                        "Xavfsizlik markazi",
                        "Etalon, audit jurnali va himoya sozlamalarining yaxlitligini tekshiring.")
        integrity_box = panel(security, "Yaxlitlik nazorati",
                              "Tekshiruvlar ma’lumotlar bazasidagi haqiqiy imzo va HMAC zanjiriga asoslanadi")
        ttk.Button(integrity_box, text="✓  Barcha yaxlitlik tekshiruvlarini bajarish",
                   style="Accent.TButton", command=self._verify_integrity).pack(
                       anchor="w", padx=17, pady=(0, 15))
        modules_box = panel(security, "Himoya qatlamlari",
                            "INTEGRIX xavfsizlik komponentlari")
        for label, detail in (
            ("Etalon imzosi", "HMAC bilan tasdiqlanadigan SHA-256 bazasi"),
            ("Audit jurnali", "HMAC zanjiri va alohida himoya belgisi"),
            ("Zaxira shifrlashi", "AES-256-GCM va Windows DPAPI kaliti"),
            ("Windows ruxsatlari", "Himoyalangan kataloglar va ACL tekshiruvlari"),
        ):
            line = tk.Frame(modules_box, bg=self.PANEL)
            line.pack(fill="x", padx=17, pady=6)
            tk.Label(line, text="●", bg=self.PANEL, fg=self.ACCENT,
                     font=("Segoe UI", 10)).pack(side="left", padx=(0, 10))
            text_block = tk.Frame(line, bg=self.PANEL)
            text_block.pack(side="left", fill="x", expand=True)
            tk.Label(text_block, text=label, bg=self.PANEL, fg=self.TEXT,
                     font=("Segoe UI Semibold", 9)).pack(anchor="w")
            tk.Label(text_block, text=detail, bg=self.PANEL, fg=self.MUTED,
                     font=("Segoe UI", 8)).pack(anchor="w", pady=(2, 0))
        ttk.Button(modules_box, text="Istisnolarni boshqarish",
                   command=self._manage_exclusions).pack(anchor="w", padx=17, pady=(10, 15))

        # Backups
        backup = page("backup", "RECOVERY & BACKUP",
                      "Zaxira nusxalari",
                      "Himoyalangan zaxirani yaratish, tekshirish yoki tasdiqlangan nusxadan tiklash.")
        backup_box = panel(backup, "Himoyalangan zaxira",
                           "Baza, DPAPI kaliti, jurnal himoyasi va istisnolar birgalikda saqlanadi")
        ttk.Button(backup_box, text="＋  Himoyalangan zaxira yaratish",
                   style="Accent.TButton", command=self._export_secure_backup).pack(
                       anchor="w", padx=17, pady=(0, 8))
        ttk.Button(backup_box, text="✓  Zaxira arxivini tekshirish",
                   command=self._verify_secure_backup).pack(anchor="w", padx=17, pady=8)
        ttk.Button(backup_box, text="↻  Zaxiradan to‘liq tiklash",
                   style="Danger.TButton", command=self._restore_secure_backup).pack(
                       anchor="w", padx=17, pady=(8, 15))

        # Reports
        reports = page("reports", "REPORTING",
                       "Hisobotlar",
                       "Xavfsizlik hodisalari va audit ma’lumotlarini eksport qiling.")
        report_box = panel(reports, "Audit hisoboti",
                           "CSV hisobot faqat real ma’lumotlar bazasidagi yozuvlardan tuziladi")
        ttk.Button(report_box, text="↓  Hodisalar hisobotini CSV formatida saqlash",
                   style="Accent.TButton", command=self._export).pack(
                       anchor="w", padx=17, pady=(0, 15))

        # Settings
        settings = page("settings", "APPLICATION SETTINGS",
                        "Sozlamalar",
                        "Kuzatuv istisnolari va Windows bilan avtomatik ishga tushirish.")
        exclusion_box = panel(settings, "Kuzatuv istisnolari",
                              "Imzolangan istisnolar ro‘yxatini ko‘rish va boshqarish")
        self.exclusion_summary = tk.Label(
            exclusion_box, text="", bg=self.PANEL, fg=self.MUTED,
            font=("Segoe UI", 8), justify="left", anchor="w",
        )
        self.exclusion_summary.pack(fill="x", padx=17, pady=(0, 10))
        ttk.Button(exclusion_box, text="Istisnolarni boshqarish",
                   command=self._manage_exclusions).pack(anchor="w", padx=17, pady=(0, 15))
        startup_box = panel(settings, "Windows avtomatik ishga tushirish",
                            "Avtomatik ishga tushirish faqat tekshirilgan etalon bilan yoqiladi")
        startup_row = tk.Frame(startup_box, bg=self.PANEL)
        startup_row.pack(fill="x", padx=17, pady=(0, 15))
        ttk.Button(startup_row, text="Yoqish", command=self._install_autostart).pack(side="left")
        ttk.Button(startup_row, text="O‘chirish", command=self._remove_autostart).pack(
            side="left", padx=8)

        # About
        about = page("about", "ABOUT INTEGRIX",
                     "Dastur haqida",
                     "INTEGRIX — fayllar yaxlitligi va tahdidlarni kuzatish tizimi.")
        about_box = panel(about, "INTEGRIX",
                          f"File Integrity Monitor  ·  Version {APP_VERSION}")
        tk.Label(about_box, text="SHA-256  ·  Real-time monitoring  ·  AES-256-GCM",
                 bg=self.PANEL, fg="#aebcff",
                 font=("Segoe UI Semibold", 10)).pack(anchor="w", padx=17, pady=(0, 10))
        tk.Label(about_box,
                 text="INTEGRIX fayl va papkalarning yaxlitligini nazorat qilish, o‘zgarishlarni aniqlash, xavfsizlik hodisalarini qayd etish hamda himoyalangan zaxira nusxalarini yaratish uchun ishlab chiqilgan.",
                 bg=self.PANEL, fg=self.MUTED, wraplength=760, justify="left",
                 font=("Segoe UI", 9)).pack(anchor="w", padx=17, pady=(0, 16))
        tk.Label(about_box, text="Loyiha muallifi: BAXTIYOR NAJIMOV",
                 bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI Semibold", 9)).pack(anchor="w", padx=17, pady=(0, 18))

        self.status_bar = tk.Label(main, textvariable=self.status, anchor="w",
                                   bg="#0d1421", fg=self.MUTED,
                                   padx=14, pady=8, font=("Segoe UI", 8))
        self.status_bar.pack(side="bottom", fill="x")
        self._show_page("dashboard")
        self._refresh_files()
        self._update_metrics()
        self._update_exclusion_summary()

    def _show_page(self, key: str) -> None:
        if key not in self.pages:
            return
        for frame in self.pages.values():
            frame.pack_forget()
        self.pages[key].pack(fill="both", expand=True)
        labels = {
            "dashboard": "Boshqaruv paneli",
            "monitor": "Real vaqt monitoringi",
            "files": "Fayllar va papkalar",
            "events": "Hodisalar jurnali",
            "security": "Xavfsizlik markazi",
            "backup": "Zaxira nusxalari",
            "reports": "Hisobotlar",
            "settings": "Sozlamalar",
            "about": "Dastur haqida",
        }
        self.page_crumb.config(text=labels[key])
        for name, button in self._nav_buttons.items():
            active = name == key
            button.config(
                bg="#202c49" if active else "#0a0f1b",
                fg="#ffffff" if active else "#a9b5cb",
                activebackground="#202c49",
                font=("Segoe UI Semibold" if active else "Segoe UI", 9),
            )
        if key == "files":
            self._refresh_files()
        elif key == "events":
            self._refresh_events()
        elif key == "settings":
            self._update_exclusion_summary()

    def _refresh_files(self) -> None:
        if not hasattr(self, "file_table"):
            return
        try:
            rows = self.database.get_all_baseline()
            self.file_table.delete(*self.file_table.get_children())
            for item in rows:
                path = str(item.get("path", ""))
                size = item.get("size", 0)
                digest = str(item.get("sha256", ""))
                self.file_table.insert(
                    "", "end",
                    values=(path, f"{int(size):,} B" if str(size).isdigit() else size, digest),
                )
            if hasattr(self, "status"):
                self.status.set(f"Etalon ro‘yxati yangilandi: {len(rows)} ta fayl")
        except Exception as exc:
            self.status.set(f"Fayllar ro‘yxatini o‘qishda xato: {exc}")

    def _update_exclusion_summary(self) -> None:
        if not hasattr(self, "exclusion_summary"):
            return
        if self.exclusion_load_error:
            value = "XAVFSIZLIK XATOSI: istisnolar imzosi tekshiruvdan o‘tmadi."
        elif self.exclusion_patterns:
            value = "\n".join(f"• {pattern}" for pattern in self.exclusion_patterns)
        else:
            value = "Hozircha maxsus istisnolar belgilanmagan."
        self.exclusion_summary.config(text=value)

    @staticmethod
    def _event_label(event_type: str) -> str:
        labels = {
            "CREATED": "Yangi fayl yaratildi",
            "MODIFIED": "Fayl özgartirildi",
            "DELETED": "Fayl öçirildi",
            "MOVED": "Fayl joyi özgartirildi",
            "DIRECTORY_CREATED": "Yangi ichki jild yaratildi",
            "DIRECTORY_DELETED": "Içki jild öçirildi",
            "DIRECTORY_MOVED": "Jild joyi özgartirildi",
            "RESTORED": "Fayl qayta tiklandi",
            "BACKUP_EXPORTED": "Himoyalangan zaxira arxivi saqlandi",
            "BACKUP_VERIFIED": "Himoyalangan zaxira arxivi tekşirildi",
            "BACKUP_RESTORED": "To'liq zaxira tiklandi",
            "BASELINE_CREATED": "Etalon yaratildi",
            "MONITOR_STARTED": "Oyna kuzatuvi boşlandi",
            "MONITOR_STOPPED": "Oyna kuzatuvi töxtatildi",
            "BACKGROUND_START_REQUESTED": "Fon kuzatuvini boşlaş söraldi",
            "BACKGROUND_STARTED": "Fon kuzatuvi boşlandi",
            "BACKGROUND_STOP_REQUESTED": "Fon kuzatuvini töxtatiş söraldi",
            "BACKGROUND_STOPPED": "Fon kuzatuvi töxtatildi",
            "AUTOSTART_ENABLED": "Avtomatik boşlaş yoqildi",
            "AUTOSTART_DISABLED": "Avtomatik boşlaş öçirildi",
            "ERROR": "Dastur xatoligi",
            "RETRY": "Qayta uriniş",
            "MOVED_PENDING": "Köçiriş tekşirilmoqda",
            "SECURITY_ERROR": "Xavfsizlik qoidasi buzildi",
            "BASELINE_TAMPERED": "Etalon ma'lumotlari buzilgan",
            "JOURNAL_INTEGRITY_ERROR": "Nazorat jurnali yaxlitligi buzilgan",
            "DATABASE_TAMPERED": "Ma'lumotlar bazasi özgartirilgan",
            "EVENT_GUARD_ERROR": "Jurnal himoyasi xatoligi",
            "RANSOMWARE_SUSPECTED": "Tölov dasturi hujumi alomati",
            "EXCLUSIONS_UPDATED": "Kuzatuv istisnolari yangilandi",
            "UNKNOWN": "Noma'lum hodisa",
        }
        return labels.get(str(event_type or "UNKNOWN").upper(), "BOŞQA HODISA")

    @staticmethod
    def _risk_label(risk: str) -> str:
        return {"KRITIK": "JIDDIY", "O'RTA": "ÖRTA", "NOMA'LUM": "ANIQLANMAGAN"}.get(risk, risk)

    @staticmethod
    def _operator_context() -> str:
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USERNAME") or "noma'lum"
        try:
            host = socket.gethostname()
        except OSError:
            host = "noma'lum"
        user = str(user).replace("\n", " ").replace("\r", " ")[:128]
        host = str(host).replace("\n", " ").replace("\r", " ")[:128]
        return f"Foydalanuvçi={user}; kompyuter={host}; PID={os.getpid()}"

    def _record_ui_action(self, event_type: str, path: str, details: str) -> None:
        try:
            self.database.add_event(event_type, path, details=f"{details}; {self._operator_context()}")
            self._refresh_events()
            self._update_metrics()
        except Exception as exc:
            self.status.set(f"Amal bajarildi, ammo nazorat jurnaliga yozilmadi: {exc}")
            messagebox.showwarning(
                "Nazorat jurnaliga yozilmadi",
                f"Amal bajarildi, lekin uning qaydi saqlanmadi. Jurnal yaxlitligini tekşiring.\n\n{exc}",
                parent=self.root,
            )

    def _show_help(self) -> None:
        """Dastur içidagi batafsil, bölimlarga ajratilgan özbekça qöllanma."""
        window = tk.Toplevel(self.root)
        window.title("Foydalaniş qöllanmasi — INTEGRIX")
        window.geometry("1000x680")
        window.minsize(820, 560)
        window.configure(bg=self.BG)
        window.transient(self.root)
        window.update_idletasks()
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - window.winfo_width()) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - window.winfo_height()) // 2)
        window.geometry(f"+{x}+{y}")
        window.lift()
        window.focus_set()

        hero = tk.Frame(window, bg="#123b38", padx=24, pady=19)
        hero.pack(fill="x", padx=18, pady=(18, 12))
        tk.Label(hero, text="INTEGRIX  /  FOYDALANIŞ QÖLLANMASI",
                 bg="#123b38", fg=self.ACCENT,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(hero, text="Fayllaringiz yaxlitligini nazorat qiling",
                 bg="#123b38", fg="#ffffff",
                 font=("Segoe UI Semibold", 20)).pack(anchor="w", pady=(6, 4))
        tk.Label(hero, text="Bosqiçma-bosqiç yöriqnoma, tugmalar izohi, xavfsizlik tavsiyalari va muammolar yeçimi.",
                 bg="#123b38", fg="#c3d9d5",
                 font=("Segoe UI", 9), wraplength=930, justify="left").pack(anchor="w")

        body = tk.Frame(window, bg=self.BG)
        body.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        notebook = ttk.Notebook(body)
        notebook.pack(fill="both", expand=True)

        pages = [
            ("Boşlaş", [
                ("Dastur nima qiladi?",
                 "INTEGRIX tanlangan jilddagi fayllarni tekşiradi, ularning SHA-256 xeşlarini etalon sifatida saqlaydi va keyingi özgarişlarni aniqlaydi. Fayl özgartirilsa, öçirilsa yoki joyi almaştirilsa, hodisa nazorat jurnaliga yoziladi. Dastur özgarişni özi bloklamaydi."),
                ("1-qadam — jild tanlaş",
                 "«Jildni tanlaş» tugmasini bosing va kuzatmoqçi bölgan jildni belgilang. Şaxsiy hujjatlar yoki loyiha jildi kabi kerakli manzilni tanlang. Windows tizimining himoyalangan jildlari uçun administrator ruxsati talab qilinişi mumkin."),
                ("2-qadam — etalon yaratiş",
                 "«Etalon yaratiş» tugmasini bosing. Dastur jild içidagi fayllarni tekşiradi, har birining SHA-256 xeşini hisoblaydi va mazmunini tiklaş uçun zaxira omboriga saqlaydi. Tekşiruv xatosiz tugamagunça avvalgi etalon özgarmaydi. Jarayon davomida fayllarni tahrirlamang."),
                ("3-qadam — kuzatuvni boşlaş",
                 "«Kuzatuvni boşlaş» tugmasini bosing. Dastur jilddagi yangi, özgargan, öçirilgan yoki köçirilgan fayllarni haqiqiy vaqtda kuzatadi. Bu usul dastur oynasi oçiq turganida işlaydi. Oyna yopilganda şu oynaga boğlangan kuzatuv töxtaydi."),
                ("Tavsiya etilgan tartib",
                 "Har bir yangi jild uçun: jildni tanlang → etalon yarating → etalon yaxlitligini tekşiring → kuzatuvni boşlang. Jildning mazmunini ataylab yangilaganingizdan keyingina yangi etalon yarating.")
            ]),
            ("Boşqaruv", [
                ("Jildni tanlaş",
                 "Kuzatiladigan jildni tanlaydi. Tanlangan manzil yuqoridagi yöl maydonida körinadi. Boşqa jildni tanlaş avvalgi etalonni avtomatik almaştirmaydi."),
                ("Kuzatuv istisnolari — F10",
                 "F10 yoki «Istisnolar…» tugmasi orqali kuzatuvdan chiqariladigan fayl va jild naqshlarini belgilang. Masalan, *.tmp vaqtinchalik fayllarni, Cache/ nomi Cache bölgan içki jildlarni, build/** esa build jildi ichidagilarni istisno qiladi. Qoidalar faqat tanlangan asosiy jild ichida amal qiladi. Mutlaq yöllar va .. orqali taşqariga çiqiş taqiqlanadi. Istisnolar özgarsa, yangi etalon yaratish va fon kuzatuvini qayta işga tuşiriş tavsiya etiladi."),
                ("Etalon yaratiş",
                 "Tanlangan jilddagi fayllarning boşlanğiç holatini hisoblaydi va himoyalangan etalon bazasiga yozadi. Şu bilan birga fayllarning tiklaş nusxalari ham tayyorlanadi. Bu amalni faqat jildning ayni holati işonçli ekaniga amin bölganingizda bajaring."),
                ("Kuzatuvni boşlaş / töxtatiş",
                 "Birinçi tugma haqiqiy vaqtdagi kuzatuvni işga tuşiradi. Ikkinçisi faqat şu dastur oynasidagi kuzatuvni töxtatadi; alohida fon jarayonini töxtatmaydi."),
                ("Fon kuzatuvini boşlaş / töxtatiş",
                 "Fon jarayoni dastur oynasidan mustaqil işlaydi. Oynani yopsangiz ham davom etadi. Töxtatiş tugmasi unga xavfsiz töxtaş buyruğini yuboradi."),
                ("Windows bilan avtomatik boşlaş",
                 "Windows foydalanuvçisi tizimga kirganida fon jarayonini işga tuşiradigan vazifani rejalaştirgiçga qöşadi. Buning uçun avval etalon yaratilgan va aynan şu jild tanlangan bölişi kerak."),
                ("Avtomatik boşlaşni öçiriş",
                 "Avval yaratilgan avtomatik boşlaş vazifasini olib taşlaydi. Bu fon jarayonini darhol töxtatmaydi; zarur bölsa, fon kuzatuvini töxtatiş tugmasini ham bosing."),
                ("Fon qaydlarini oçiş",
                 "Fon jarayoni yozgan texnik qaydlar faylini oçadi. Xatolik yuz bersa, mutaxassisga uşbu qaydlar yordam berişi mumkin."),
                ("Jadval hisobotini saqlaş",
                 "Nazorat jurnalidagi hodisalarni jadval fayli körinişida saqlaydi. Faylni elektron jadval dasturida oçiş mumkin.")
            ]),
            ("Hodisalar", [
                ("Nazorat jadvali",
                 "Jadvalda hodisa vaqti, turi, xavf darajasi, fayl manzili va yangi SHA-256 xeşi körsatiladi. Qator ustiga ikki marta bosilsa, hodisaning batafsil ma'lumoti oçiladi."),
                ("Izlaş va saralaş",
                 "Izlaş maydoniga fayl nomi, manzil, hodisa turi yoki xeşning bir qismini kiriting. Xavf darajasi röyxati orqali faqat kerakli darajadagi hodisalarni köring. «Qayta yuklaş» jadvalni yangilaydi."),
                ("JIDDIY",
                 "Etalon, ma'lumotlar bazasi, xavfsizlik kaliti yoki nazorat jurnali yaxlitligiga tahdid aniqlanganini bildiradi. Bunday holatda tiklaş va yangi kuzatuvni boşlaşdan oldin sababini aniqlang."),
                ("YUQORI",
                 "Kuzatilayotgan fayl özgartirilgan, öçirilgan yoki joyi almaştirilgan. Hodisani oçib, manzil va xeşlarni tekşiring. Özgariş sizga tegişli bölmasa, faylni işonçli zaxiradan tiklaşni körib çiqing."),
                ("Tölov dasturi hujumi alomati",
                 "20 soniya ichida kamida 25 ta hodisa va 15 ta alohida fayl manzili özgartirilishi, öçirilishi yoki köçirilishi aniqlansa, JIDDIY ogohlantirish yoziladi. Bu ehtimoliy alomat, aniq tashxis emas; katta hajmdagi qonuniy fayl amallari ham signal berishi mumkin. Dastur fayllarni avtomatik bloklamaydi; kompyuterni tarmoqdan uzish va muhim fayllarni tekshirishni körib çiqing. Bir xil signal 120 soniya davomida takroran chiqarilmaydi."),
                ("ÖRTA",
                 "Qayta uriniş yoki vaqtinçalik muammo kabi e'tibor talab qiladigan, ammo darhol jiddiy xavf bölmagan hodisa."),
                ("PAST",
                 "Yangi fayl yaratilişi yoki foydalanuvçi tasdiği bilan muvaffaqiyatli tiklaş kabi odatiy hodisa."),
                ("Ogohlantirişlar",
                 "JIDDIY va YUQORI darajadagi hodisalar ekranda alohida ogohlantiriş sifatida çiqadi. Bir xil hodisa qayta-qayta takrorlansa, foydalanuvçini ortiqça bezovta qilmaslik uçun qisqa muddat içida takroriy ogohlantiriş çeklanadi."),
                ("Faylni o'zgartirgan jarayon",
                 "Jurnaldagi INTEGRIX PID'i kuzatuv dasturining o'z PID raqamidir. Tashqi dastur nomi va PID'i faqat Windows Security 4663 hodisasi hamda papka SACL auditi sozlangan bo'lsa qo'shiladi. Audit yoqilmagan yoki mos hodisa topilmagan bo'lsa, dastur jarayonni taxmin qilmaydi va «aniqlanmadi» deb yozadi.")
            ]),
            ("Tiklaş", [
                ("Tiklaşdan oldin",
                 "Tiklaş faqat etalon yaratilgan paytda zaxiraga olingan fayllar uçun işlaydi. Tanlangan jild etalon bilan mos bölişi, nazorat jurnali işonçli bölişi va zaxira nusxasining SHA-256 xeşi töğri çiqişi şart."),
                ("Tiklaş tartibi",
                 "1) Nazorat jadvalidan özgargan, öçirilgan yoki köçirilgan fayl hodisasini tanlang. 2) «Tanlangan faylni tiklaş» tugmasini bosing. 3) Körsatilgan manzilni tekşiring. 4) Tasdiqlaş oynasida «Ha» desangiz, zaxira nusxasi faylga qayta yoziladi. 5) Amal alohida «Fayl qayta tiklandi» hodisasi sifatida jurnalga qöşiladi."),
                ("Muhim ogohlantiriş",
                 "Tiklaş faylning hozirgi mazmunini almaştiradi. Agar hozirgi mazmun ham kerak bölsa, avval uni boşqa joyga nusxalang. Dastur faqat kuzatilayotgan jild içiga tiklaydi; taşqi manzilga tiklaşga ruxsat bermaydi."),
                ("Zaxira nusxalari qayerda?",
                 "Zaxiralar Windows foydalanuvçi profilidagi %LOCALAPPDATA%\\FIM\\backups jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozirça eski nusxalarni avtomatik tozalaş yöq; diskdagi böş joyni nazorat qiling. Bu alohida disk yoki masofaviy zaxira örnini bosmaydi."),
                ("Ma'lumotlar bazasining himoyalangan arxivi",
                 "Alohida .fimbackup arxivi SQLite bazasi, DPAPI kaliti va jurnal himoya belgisini saqlaydi. Yangi arxivlar AES-256-GCM bilan shifrlanadi, HMAC va SHA-256 bilan tekshiriladi. Eski shifrlanmagan arxivlar ham moslik uchun o'qiladi."),
                ("To'liq zaxiradan tiklash",
                 "«Zaxiradan to'liq tiklash» tugmasi tanlangan arxivdan baza, DPAPI kaliti, jurnal himoyasi va HMAC imzoli istisno sozlamalarini qaytaradi. Avval mahalliy watcher va fon worker to'xtatiladi. ZIP tarkibi, fayl turlari, yo'llar, hajmlar, AES-GCM, HMAC va SHA-256 tekshiriladi. Joriy holat ishonchli bo'lsa, %LOCALAPPDATA%\\FIM\\recovery ichida favqulodda shifrlangan nusxa yaratiladi. O'rnatish xatosida to'rtta faylning avvalgi holati rollback qilinadi; rollbackning o'zi ham xato bersa, bu alohida ogohlantiriladi. Tiklash tugagach kuzatuvni qo'lda qayta yoqing.")
            ]),
            ("Fon", [
                ("Oyna içidagi kuzatuv va fon kuzatuvi farqi",
                 "Oyna içidagi kuzatuv dastur oynasi bilan birga işlaydi. Fon kuzatuvi esa alohida jarayonda işlaydi va oyna yopilgandan keyin ham davom etadi."),
                ("Fon jarayonini işga tuşiriş",
                 "Avval kerakli jildni tanlang va şu jild uçun etalon yarating. Söng «Fon kuzatuvini boşlaş» tugmasini bosing. Dastur etalon imzosini va jild mosligini tekşirmasdan fon jarayonini işga tuşirmaydi."),
                ("Windows kirişida avtomatik boşlaş",
                 "«Windows bilan avtomatik boşlaş» tugmasi foydalanuvçi tizimga kirganda işga tuşadigan vazifani yaratadi. Bu Windows xizmati emas; foydalanuvçi tizimga kirişi kerak. Vazifani öçiriş uçun «Avtomatik boşlaşni öçiriş» tugmasidan foydalaning."),
                ("Fon jarayonini töxtatiş",
                 "«Fon kuzatuvini töxtatiş» tugmasini bosing. Jarayonga xavfsiz töxtaş belgisi yuboriladi. Töxtaganiga işonç hosil qiliş uçun fon qaydlarini tekşirişingiz mumkin.")
            ]),
            ("Atamalar", [
                ("SHA-256 xeşi",
                 "Fayl mazmunidan hisoblanadigan raqamli iz. Fayl mazmuni özgarsa, xeş ham odatda özgaradi. Xeş faylning özini tiklamaydi; u özgarişni aniqlaş va nusxani tekşiriş uçun işlatiladi."),
                ("Etalon",
                 "Fayllarning işonçli deb qabul qilingan boşlanğiç holati. Keyingi holatlar şu ma'lumot bilan soliştiriladi."),
                ("HMAC-SHA256",
                 "Maxfiy kalit yordamida etalon va nazorat jurnalining özgartirilmaganini tekşiruvçi raqamli tasdiq. Windows DPAPI kalitni joriy foydalanuvçi profiliga boğlab himoyalaşga yordam beradi."),
                ("Nazorat jurnali",
                 "Dastur aniqlagan hodisalar ketma-ketligi. Yozuvlar HMAC zanjiri bilan boğlanadi. Jurnal yaxlitligi buzilgan bölsa, dastur işonçsiz ma'lumotga tayangan holda tiklaşni bloklaydi."),
                ("Zaxira nusxasi",
                 "Etalon yaratilgan vaqtdagi fayl mazmunining alohida saqlangan nusxasi. Tiklaşdan oldin uning xeşi qayta tekşiriladi."),
                ("Haqiqiy vaqtdagi kuzatuv",
                 "Fayl tizimida sodir bölayotgan hodisalarni kutmasdan aniqlaşga möljallangan kuzatuv usuli."),
                ("Himoya çegarasi",
                 "Dastur özgarişlarni aniqlaydi va qayd etadi, lekin zararli dasturni töxtatmaydi. Joriy zaxira ombori şu kompyuter va foydalanuvçi profilida joylaşadi. Mahalliy administrator yoki şu foydalanuvçi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.")
            ]),
            ("Yeçimlar", [
                ("Jildni tanlab bölmayapti",
                 "Jild mavjudligini va unga kiriş huquqingiz borligini tekşiring. Windows himoyalangan jildi bölsa, dasturni administrator sifatida işga tuşiriş talab qilinişi mumkin. Belgili havola yoki maxsus yönaltiruvçi jildlar xavfsizlik sababli qabul qilinmaydi."),
                ("Etalon yaratiş xato bilan tugadi",
                 "Xato oynasidagi manzil va sababni öqing. Fayl oçiq yoki band bölişi, ruxsat yetişmasligi yoki tekşiruv vaqtida özgarişi mumkin. Muammoni bartaraf etib, etalon yaratişni qayta bajaring. Çala natija eski etalonni almaştirmaydi."),
                ("Fon kuzatuvi boşlanmayapti",
                 "Etalon mavjudligi, uning yaxlitligi va tanlangan jild mosligini tekşiring. Fon jarayoni allaqaçon işlayotgan bölişi ham mumkin. Fon qaydlarini oçib, oxirgi xabarni köring."),
                ("Faylni tiklab bölmayapti",
                 "Etalon uçun zaxira nusxasi mavjudligini tekşiring. Jild yöli etalon yaratilgan manzil bilan bir xil bölişi kerak. Nazorat jurnali yaxlitligi buzilgan bölsa, tiklaş xavfsizlik sababli bloklanadi."),
                ("Jadvalda hodisa körinmayapti",
                 "Izlaş maydonini tozalang, xavf darajasini «Barça darajalar»ga qaytaring va «Qayta yuklaş»ni bosing."),
                ("Yordam kerak",
                 "Muammoni takrorlaş ketma-ketligini yozib oling va fon qaydlari faylini saqlang. Maxfiy fayllar mazmunini yoki şaxsiy ma'lumotlarni begonalarga yubormang.")
            ]),
            ("Tezkor", [
                ("F1 — qöllanmani oçiş",
                 "Istalgan vaqtda F1 tugmasini bosing yoki yuqori öng burçakdagi «?» tugmasini tanlang."),
                ("F2 — etalon yaratiş",
                 "Tanlangan jild uçun fayllar etalonini qayta yaratadi. Işonçli jild ekanini tekşirmasdan bosmang."),
                ("F5 — jadvalni yangilaş",
                 "Nazorat jurnalidagi sönggi hodisalarni qayta yuklaydi."),
                ("F6 / Shift + F6 — oyna kuzatuvi",
                 "F6 kuzatuvni boşlaydi, Shift + F6 esa oyna içidagi kuzatuvni töxtatadi."),
                ("F7 / Shift + F7 — fon kuzatuvi",
                 "F7 fon kuzatuvini boşlaydi, Shift + F7 esa unga xavfsiz töxtatiş buyruğini yuboradi."),
                ("F8 — yaxlitlikni tekşirish",
                 "Etalonning HMAC imzosini, nazorat jurnalining HMAC zanjirini va alohida himoya belgisini tekshiradi. Muammo topilsa, yozuvlar özgartirilmaydi."),
                ("F9 — zaxira arxivini tekşirish",
                 "Tanlangan .fimbackup arxivining AES-GCM autentifikatsiyasini, HMAC imzosini, fayl xeshlarini, DPAPI kalitini va ichidagi ma'lumotlar bazasini tekshiradi. Arxiv ichidagi fayllarni tiklamaydi yoki özgartirmaydi."),
                ("F10 — kuzatuv istisnolari",
                 "Fayl nomi naqshlari yoki nisbiy jild yo'llari orqali keraksiz fayllarni kuzatuvdan chiqarish oynasini ochadi. O'zgarishlar yangi etalon va qayta ishga tushirilgan kuzatuvda qo'llanadi."),
                ("Ctrl + F — izlaş",
                 "Hodisalarni izlaş maydoniga ötadi."),
                ("Ctrl + L — izlaş maydoni",
                 "Izlaş maydoniga fokusni ötkazadi."),
                ("Ctrl + A — barçasini tanlaş",
                 "Izlaş maydoni fokusda bölsa, undagi barça matnni tanlaydi."),
                ("Ctrl + E — hisobot",
                 "Jadval hisobotini saqlaş oynasini oçadi."),
                ("Ctrl + R — tiklaş",
                 "Tanlangan mos hodisa böyiça faylni tiklaş amalini boşlaydi; avval rozilik söraladi."),
                ("Ctrl + C — manzil nusxasi",
                 "Tanlangan hodisaning fayl manzilini vaqtinçalik buferga nusxalaydi."),
                ("Ctrl + Shift + C — xeş nusxasi",
                 "Tanlangan hodisaning SHA-256 xeşini vaqtinçalik buferga nusxalaydi."),
                ("Ctrl + Shift + S — etalon",
                 "Tanlangan jild uçun yangi etalon yaratişni boşlaydi; avvalgi etalon yangilanişi mumkin."),
                ("Ctrl + Shift + B — himoyalangan zaxira",
                 "Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisini AES-256-GCM bilan shifrlangan, HMAC imzoli arxivga saqlaydi. Arxivni faqat ayni Windows foydalanuvçisi DPAPI orqali oça oladi."),
                ("Siçqonçaning öng tugmasi",
                 "Hodisa ustida bosilganda nusxalaş, tafsilotlarni oçiş va tiklaş buyruqlarini körsatadi."),
                ("Esc — filtrlarni tozalaş",
                 "Izlaş matni va xavf darajasi filtrini boşlanğiç holatga qaytaradi."),
                ("Ikki marta bosiş",
                 "Tanlangan hodisaning batafsil ma'lumotlarini oçadi.")
            ])
        ]

        for page_title, sections in pages:
            page = tk.Frame(notebook, bg=self.PANEL)
            notebook.add(page, text=page_title)
            text_frame = tk.Frame(page, bg=self.PANEL)
            text_frame.pack(fill="both", expand=True, padx=12, pady=12)
            content = tk.Text(
                text_frame, wrap="word", bg=self.PANEL, fg=self.TEXT,
                insertbackground=self.TEXT, relief="flat", bd=0,
                padx=18, pady=15, spacing1=3, spacing3=8,
                font=("Segoe UI", 10), cursor="arrow",
                selectbackground="#24476a", selectforeground="#ffffff",
            )
            scroll = ttk.Scrollbar(text_frame, orient="vertical", command=content.yview)
            content.configure(yscrollcommand=scroll.set)
            content.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")
            content.tag_configure("heading", font=("Segoe UI Semibold", 12), foreground=self.ACCENT, spacing1=12, spacing3=4)
            content.tag_configure("body", font=("Segoe UI", 10), foreground=self.TEXT, lmargin1=8, lmargin2=8, spacing3=8)
            for heading, paragraph in sections:
                content.insert("end", heading + "\n", "heading")
                content.insert("end", paragraph + "\n\n", "body")
            content.configure(state="disabled")

        footer = tk.Frame(window, bg=self.BG)
        footer.pack(fill="x", padx=18, pady=(0, 16))
        tk.Label(footer, text="Qöllanmani istalgan vaqtda F1 tugmasi orqali oçişingiz mumkin.",
                 bg=self.BG, fg=self.MUTED, font=("Segoe UI", 9)).pack(side="left")
        ttk.Button(footer, text="Yopiş", command=window.destroy).pack(side="right")

    def _metric(self, parent: tk.Widget, title: str, value: str, subtitle: str,
                accent: str, column: int) -> tk.Label:
        card = tk.Frame(parent, bg=self.PANEL, highlightbackground=self.BORDER,
                        highlightthickness=1)
        card.grid(row=0, column=column, sticky="nsew",
                  padx=(0 if column == 0 else 7, 7 if column < 3 else 0))
        stripe = tk.Frame(card, bg=accent, height=3)
        stripe.pack(fill="x")
        tk.Label(card, text=title, bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(anchor="w", padx=15, pady=(12, 5))
        label = tk.Label(card, text=value, bg=self.PANEL, fg=self.TEXT,
                         font=("Segoe UI Semibold", 18))
        label.pack(anchor="w", padx=15)
        tk.Label(card, text=subtitle, bg=self.PANEL, fg="#657b98",
                 font=("Segoe UI", 8)).pack(anchor="w", padx=15, pady=(4, 12))
        return label

    def _choose_folder(self) -> None:
        selected = filedialog.askdirectory(title="Kuzatiladigan jildni tanlang")
        if not selected:
            return
        current = self.folder.get().strip()
        if current and os.path.normcase(os.path.abspath(current)) != os.path.normcase(os.path.abspath(selected)):
            if self.monitor is not None:
                if not messagebox.askyesno(
                    "Kuzatuvni almaştiriş",
                    "Jildni almaştirsangiz, hozirgi oyna içidagi kuzatuv töxtaydi. Davom etasizmi?",
                    parent=self.root,
                ):
                    return
                self.monitor.stop()
                self.monitor = None
                self.metric_state.config(text="Öçiq", fg=self.TEXT)
            try:
                background_active, _pid = background_worker_status()
            except Exception:
                background_active = False
            if background_active:
                messagebox.showinfo(
                    "Fon kuzatuvi haqida",
                    "Alohida fon jarayoni avvalgi jildni kuzatişda davom etadi. Yangi jild uçun uni töxtatib, qayta işga tuşiring.",
                    parent=self.root,
                )
        self.folder.set(selected)

    def _manage_exclusions(self) -> None:
        """Foydalanuvchiga nisbiy fayl/jild istisnolarini boshqarish imkonini beradi."""
        try:
            self.exclusion_patterns = self.exclusion_policy.load()
            self.exclusion_load_error = None
        except Exception as exc:
            self.exclusion_load_error = str(exc)
        window = tk.Toplevel(self.root)
        window.title("Kuzatuv istisnolari")
        window.geometry("700x560")
        window.minsize(560, 440)
        window.configure(bg=self.BG)
        window.transient(self.root)
        window.grab_set()
        tk.Label(
            window, text="Kuzatuvdan chiqariladigan fayl va jildlar",
            bg=self.BG, fg=self.TEXT, font=("Segoe UI Semibold", 15),
        ).pack(anchor="w", padx=20, pady=(20, 6))
        tk.Label(
            window,
            text=("Har bir qoidani alohida qatorda yozing. Qoidalar faqat tanlangan kuzatuv jildi ichida ishlaydi. "
                  "Özgarishlar yangi etalon va kuzatuv qayta işga tuşirilganda töliq qöllanadi."),
            bg=self.BG, fg=self.MUTED, justify="left", wraplength=650,
            font=("Segoe UI", 9),
        ).pack(fill="x", padx=20, pady=(0, 10))
        editor_wrap = tk.Frame(window, bg=self.BG)
        editor_wrap.pack(fill="both", expand=True, padx=20, pady=(0, 10))
        editor = tk.Text(
            editor_wrap, height=15, wrap="word", undo=True,
            bg=self.PANEL, fg=self.TEXT, insertbackground=self.TEXT,
            relief="flat", font=("Consolas", 10), padx=12, pady=10,
        )
        editor_scroll = ttk.Scrollbar(editor_wrap, orient="vertical", command=editor.yview)
        editor.configure(yscrollcommand=editor_scroll.set)
        editor.pack(side="left", fill="both", expand=True)
        editor_scroll.pack(side="right", fill="y")
        initial = "\n".join(self.exclusion_patterns)
        if self.exclusion_load_error:
            tk.Label(
                window, text=f"Avvalgi istisnolar faylida xato: {self.exclusion_load_error}",
                bg=self.BG, fg=self.RED, wraplength=650, justify="left",
            ).pack(fill="x", padx=20, pady=(0, 6))
        editor.insert("1.0", initial)
        tk.Label(
            window,
            text=("Misollar:  *.tmp   |   ~$*   |   Cache/   |   build/**   |   hisobotlar/qoralama.docx\n"
                  "Izoh: # bilan boshlangan qatorlar sharh hisoblanadi. Mutlaq manzil va .. taqiqlanadi."),
            bg=self.BG, fg=self.MUTED, justify="left", wraplength=650,
            font=("Segoe UI", 8),
        ).pack(fill="x", padx=20, pady=(0, 12))
        buttons = tk.Frame(window, bg=self.BG)
        buttons.pack(fill="x", padx=20, pady=(0, 18))

        def save() -> None:
            try:
                requested = ExclusionPolicy.validate(editor.get("1.0", "end").splitlines())
                if any(pattern in {"*", "**"} for pattern in requested) and not messagebox.askyesno(
                    "Butun jildni istisno qilish",
                    "Bu keng qoida deyarli barcha fayl va ichki jildlarni kuzatuvdan chiqaradi. Davom etasizmi?",
                    parent=window,
                ):
                    return
                patterns = self.exclusion_policy.save(requested)
            except Exception as exc:
                messagebox.showerror("Istisnolar saqlanmadi", str(exc), parent=window)
                return
            changed = patterns != self.exclusion_patterns or self.exclusion_load_error is not None
            self.exclusion_patterns = patterns
            self.exclusion_load_error = None
            window.destroy()
            if changed:
                self._record_ui_action(
                    "EXCLUSIONS_UPDATED", str(EXCLUSIONS_PATH),
                    f"Kuzatuv istisnolari yangilandi; qoidalar soni={len(patterns)}",
                )
                if self.monitor is not None:
                    messagebox.showinfo(
                        "Istisnolar saqlandi",
                        "Joriy kuzatuv eski qoidalar bilan ishlashda davom etadi. Avval uni va fon kuzatuvini to'xtating, yangi etalon yarating, keyin kuzatuvlarni qayta boshlang.",
                        parent=self.root,
                    )
                else:
                    self.status.set(
                        f"Istisnolar saqlandi: {len(patterns)} ta qoida. Fon kuzatuvini to'xtating va yangi etalon yarating."
                    )

        ttk.Button(buttons, text="Bekor qilish", command=window.destroy).pack(side="right")
        ttk.Button(buttons, text="Saqlash", style="Accent.TButton", command=save).pack(side="right", padx=(0, 8))

    def _scan_baseline(self) -> None:
        if self.exclusion_load_error:
            messagebox.showerror("Istisnolar fayli xatosi", "Istisnolarni F10 orqali tekshirib, qayta saqlang.\n\n" + self.exclusion_load_error, parent=self.root)
            return
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        try:
            background_active, _background_pid = background_worker_status()
        except Exception:
            background_active = True
        if background_active:
            messagebox.showwarning(
                "Fon kuzatuvini avval to'xtating",
                "Etalonni yangilashdan oldin alohida fon kuzatuvini to'xtating. Bu eski istisno siyosati bilan yangi etalon o'rtasida nomuvofiqlik paydo bo'lishining oldini oladi.",
                parent=self.root,
            )
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Jildga kiriş imkoni yöq", access_error or "Jildni öqib bölmadi.")
            return
        if not self.database.verify_event_integrity():
            messagebox.showerror("Nazorat jurnali ishonçsiz", "Nazorat jurnali yaxlitligi tasdiqlanmadi. Avval jurnal muammosini hal qiling.")
            return
        try:
            existing_count = self.database.count_baseline()
            has_existing_root = self.database.verify_baseline_root(folder)
        except Exception as exc:
            self._show_error(f"Etalon holatini tekşirib bölmadi: {exc}")
            return
        if (existing_count or has_existing_root) and not messagebox.askyesno(
            "Etalonni yangilaşni tasdiqlang",
            f"Yangi etalon avvalgi ishonçli holatni almashtiradi.\n\nJild: {folder}\nMavjud etalon fayllari: {existing_count}\n\nJilddagi joriy fayllar ishonçli ekanini tekşirdingizmi?",
            parent=self.root,
        ):
            return
        excluded_patterns = self.exclusion_patterns
        self.status.set("Jild tekşirilmoqda…")
        def worker() -> None:
            try:
                hashes, errors = scan_directory_detailed(
                    folder, excluded_patterns=excluded_patterns
                )
                if errors:
                    details = "\n".join(f"{item.path}: {item.error}" for item in errors[:20])
                    extra = f"\n... yana {len(errors) - 20} ta xato" if len(errors) > 20 else ""
                    raise RuntimeError(
                        f"Tekşiriş töliq bajarilmadi ({len(errors)} ta xato). "
                        "Avvalgi etalon saqlab qolindi; çala natija yozilmadi.\n\n"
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
                        raise RuntimeError(f"Fayl etalonga yozilişidan oldin özgardi: {path}. Qayta tekşiring.")
                    records.append({"path": path, "sha256": digest,
                                    "size": after.st_size, "mtime_ns": after.st_mtime_ns})
                if self.exclusion_policy.load() != excluded_patterns:
                    raise RuntimeError(
                        "Skanerlash davomida istisno qoidalari o'zgardi. Yangi etalon yaratishni qayta boshlang."
                    )
                # Baseline imzolanishidan oldin tekshirilgan mazmun zaxiraga olinadi.
                # Zaxiralash xatosi bo'lsa, eski baseline o'zgarmaydi.
                for record in records:
                    self.backup_store.store_file(record["path"], record["sha256"])
                self.database.replace_baseline(records, root=folder, exclusions=excluded_patterns)
                audit_warning = None
                try:
                    self.database.add_event(
                        "BASELINE_CREATED", folder,
                        details=f"Etalon yaratildi; fayllar soni={len(records)}; {self._operator_context()}",
                    )
                except Exception as audit_error:
                    audit_warning = str(audit_error)
                self.root.after(0, lambda warning=audit_warning: self._scan_done(
                    len(records), len(errors), warning
                ))
            except Exception as exc:
                self.root.after(0, lambda error=str(exc): self._show_error(error))
        threading.Thread(target=worker, daemon=True).start()

    def _scan_done(self, count: int, errors: int, audit_warning: str | None = None) -> None:
        self.status.set(f"Tekşiriş tugadi: {count} ta fayl; xatolar yöq")
        self._update_metrics()
        self._refresh_events()
        if audit_warning:
            messagebox.showwarning(
                "Etalon yaratildi, ammo jurnal qaydi saqlanmadi",
                f"Etalon yaratildi, lekin nazorat jurnaliga yozilmadi.\n\n{audit_warning}",
                parent=self.root,
            )
        else:
            messagebox.showinfo(
                "Tekşiruv yakunlandi",
                f"{count} ta fayl etalon va tekşirilgan zaxira nusxalariga saqlandi. Xatolar: 0.",
                parent=self.root,
            )

    def _start_monitor(self) -> None:
        try:
            current_exclusions = self.exclusion_policy.load()
            self.exclusion_load_error = None
        except Exception as exc:
            self.exclusion_load_error = str(exc)
            messagebox.showerror("Istisnolar fayli xatosi", "Istisnolarni F10 orqali tekshirib, qayta saqlang.\n\n" + self.exclusion_load_error, parent=self.root)
            return
        if current_exclusions != self.exclusion_patterns:
            self.exclusion_patterns = current_exclusions
            messagebox.showwarning(
                "Istisnolar o'zgargan",
                "Istisno qoidalari dastur oynasi ochilgandan keyin yangilangan. Avval yangi qoidalar bilan etalon yarating, so'ng kuzatuvni boshlang.",
                parent=self.root,
            )
            return
        if self.exclusion_load_error:
            messagebox.showerror("Istisnolar fayli xatosi", "Istisnolarni F10 orqali tekshirib, qayta saqlang.\n\n" + self.exclusion_load_error, parent=self.root)
            return
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Jildga kiriş imkoni yöq", access_error or "Jildni öqib bölmadi.")
            return
        try:
            if self.monitor:
                self.monitor.stop()
            self.monitor = FileMonitor(
                folder, self.database,
                callback=lambda event: self.root.after(0, self._queue_event_ui_update, event),
                exclude_patterns=self.exclusion_patterns,
            )
            self.monitor.start()
            self._record_ui_action("MONITOR_STARTED", folder, "Oyna içidagi fayl kuzatuvi foydalanuvçi tomonidan boşlandi")
            self._local_monitor_failure_reported = False
            self.metric_state.config(text="Faol", fg=self.ACCENT)
            self.status.set("Haqiqiy vaqtdagi kuzatuv faol. Bu rejim dastur oynasi oçiq turganida işlaydi.")
        except Exception as exc:
            if self.monitor is not None:
                try:
                    self.monitor.stop()
                except Exception:
                    pass
                self.monitor = None
            self.metric_state.config(text="XATO", fg=self.RED)
            self._show_error(str(exc))

    def _stop_monitor(self, *, require_drained: bool = False) -> bool:
        if self.monitor:
            drained = self.monitor.stop(wait_timeout=15.0)
            if not drained:
                self.metric_state.config(text="KUTISH", fg=self.YELLOW)
                self.status.set("Faol fayl hodisalari yakunlanmoqda; ma'lumotlar bazasi xavfsizligi uchun kutilyapti")
                if require_drained:
                    raise RuntimeError("Mahalliy monitoring workerlarining barchasi 15 soniyada tugamadi; tiklash xavfsizlik uchun bekor qilindi.")
                return False
            self.monitor = None
            self._record_ui_action("MONITOR_STOPPED", self.folder.get().strip() or "INTEGRIX", "Oyna içidagi fayl kuzatuvi foydalanuvçi tomonidan töxtatildi")
        self.metric_state.config(text="Öçiq", fg=self.TEXT)
        self.status.set("Kuzatuv töxtatildi")
        return True

    def _queue_event_ui_update(self, event: dict[str, str | None]) -> None:
        """Coalesce bursts so Tk redraws the audit view once per burst."""
        self._pending_ui_events.append(event)
        if not self._ui_refresh_scheduled:
            self._ui_refresh_scheduled = True
            self._event_refresh_after = self.root.after(140, self._flush_event_ui_updates)

    def _flush_event_ui_updates(self) -> None:
        self._ui_refresh_scheduled = False
        self._event_refresh_after = None
        if not self.root.winfo_exists():
            self._pending_ui_events.clear()
            return
        pending = list(self._pending_ui_events)
        self._pending_ui_events.clear()
        if not pending:
            return
        self._refresh_events()
        self._update_metrics()
        for event in pending:
            self._on_event(event, refresh=False)

    def _schedule_search_refresh(self, _event=None) -> None:
        if self._search_refresh_after is not None:
            try:
                self.root.after_cancel(self._search_refresh_after)
            except tk.TclError:
                pass
        self._search_refresh_after = self.root.after(180, self._run_search_refresh)

    def _run_search_refresh(self) -> None:
        self._search_refresh_after = None
        self._refresh_events()

    def _on_event(self, event: dict[str, str | None], *, refresh: bool = True) -> None:
        if refresh:
            self._refresh_events()
            self._update_metrics()
        event_type = str(event.get("event_type") or "UNKNOWN")
        if event_type == "JOURNAL_INTEGRITY_ERROR" or (
            event_type in {"SECURITY_ERROR", "ROOT_UNAVAILABLE"}
            and self.monitor is not None and self.monitor._closed
        ):
            self._local_monitor_failure_reported = True
            self.metric_state.config(text="XATO", fg=self.RED)
        path = str(event.get("path") or "")
        self.status.set(f"Yangi hodisa aniqlandi: {self._event_label(event_type)} — {path}")
        alert = self.alert_manager.evaluate(event)
        if alert is not None:
            self._show_alert(alert.title, alert.message, alert.severity)
    def _show_alert(self, title: str, message: str, severity: str) -> None:
        """Takrorlanmaydigan, modal bölmagan xavfsizlik ogohlantirişi."""
        if not self.root.winfo_exists():
            return
        if self._active_alert is not None:
            try:
                if self._active_alert.winfo_exists():
                    self._active_alert.destroy()
            except tk.TclError:
                pass
        palette = {
            "KRITIK": ("#3b1e2b", "#ff7188"),
            "YUQORI": ("#39271e", "#ffad78"),
        }
        background, accent = palette.get(severity, ("#1d2d43", self.ACCENT))
        popup = tk.Toplevel(self.root)
        self._active_alert = popup
        popup.title("Xavfsizlik ogohlantirişi")
        popup.configure(bg=background)
        popup.resizable(False, False)
        popup.transient(self.root)
        popup.attributes("-topmost", True)
        frame = tk.Frame(popup, bg=background, padx=20, pady=16)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text=f"{self._risk_label(severity)} XAVF", bg=background, fg=accent,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(frame, text=title, bg=background, fg=self.TEXT,
                 font=("Segoe UI Semibold", 12)).pack(anchor="w", pady=(5, 7))
        tk.Label(frame, text=message, bg=background, fg=self.MUTED,
                 font=("Segoe UI", 9), justify="left", wraplength=420).pack(anchor="w")
        ttk.Button(frame, text="Yopiş", command=popup.destroy).pack(anchor="e", pady=(12, 0))
        popup.update_idletasks()
        width, height = popup.winfo_width(), popup.winfo_height()
        x = self.root.winfo_rootx() + max(20, self.root.winfo_width() - width - 28)
        y = self.root.winfo_rooty() + 70
        popup.geometry(f"+{x}+{y}")
        popup.after(8000, lambda: popup.destroy() if popup.winfo_exists() else None)

    def _refresh_events(self) -> None:
        # Clear both the visible rows and backing selection cache together;
        # otherwise a failed journal read could leave stale event details actionable.
        for item in self.table.get_children():
            self.table.delete(item)
        self._event_rows = {}
        try:
            events = self.database.get_events(150)
        except Exception as exc:
            self.table.insert("", "end", values=(0, "—", "JURNAL XATOSI", "JIDDIY", "Jurnalni öqib bölmadi: " + str(exc), "—"), tags=("critical",))
            return
        query = self.event_search.get().strip().lower() if hasattr(self, "event_search") else ""
        if query in {"hodisani izlaş...", "hodisani qidirish..."}:
            query = ""
        selected_risk_label = self.risk_filter.get() if hasattr(self, "risk_filter") else "Barça darajalar"
        selected_risk = {
            "JIDDIY": "KRITIK", "YUQORI": "YUQORI", "ÖRTA": "O'RTA",
            "PAST": "PAST", "ANIQLANMAGAN": "NOMA'LUM",
        }.get(selected_risk_label, selected_risk_label)
        visible_count = 0
        for event in events:
            digest = event.get("new_sha256") or "—"
            event_type = event.get("event_type", "")
            risk = classify_event_risk(event_type)
            if selected_risk != "Barça darajalar" and risk != selected_risk:
                continue
            if event.get("integrity_status") == "Eski yozuv — imzosiz":
                event_type += " [ESKI YOZUV, IMZOSIZ]"
            event_type_label = self._event_label(event_type.split(" [", 1)[0])
            if " [ESKI YOZUV, IMZOSIZ]" in event_type:
                event_type_label += " [ESKI YOZUV, IMZOSIZ]"
            risk_label = self._risk_label(risk)
            path = event.get("path", "")
            created_at = event.get("created_at", "")
            searchable = " ".join((str(created_at), str(event_type), str(event_type_label),
                                   str(risk), str(risk_label), str(path), str(digest),
                                   str(event.get("old_sha256") or ""),
                                   str(event.get("details") or ""))).lower()
            if query and query not in searchable:
                continue
            risk_tag = {
                "KRITIK": "critical", "YUQORI": "high",
                "ÖRTA": "medium", "PAST": "low",
            }.get(risk, "unknown")
            event_id = int(event.get("id") or 0)
            self._event_rows[event_id] = event
            self.table.insert("", "end", values=(
                event_id, created_at, event_type_label, risk_label, path, digest
            ), tags=(risk_tag,))
            visible_count += 1
        if visible_count == 0:
            self.table.insert("", "end", values=(
                0, "—", "HODISA TOPILMADI", "—",
                "Izlaş yoki xavf darajasi böyiça natija topilmadi", "—"
            ), tags=("unknown",))

    def _select_all_search(self, event):
        if event.widget is self.search_entry:
            event.widget.select_range(0, "end")
            event.widget.icursor("end")
            return "break"
        return None

    def _shortcut_if_not_typing(self, event, action):
        if isinstance(event.widget, (tk.Entry, ttk.Entry, tk.Text, ttk.Combobox)):
            return None
        action()
        return "break"

    def _copy_path_shortcut(self, event):
        if event.widget is self.table:
            self._copy_selected_path()
            return "break"
        return None

    def _copy_hash_shortcut(self, event):
        if event.widget is self.table:
            self._copy_selected_hash()
            return "break"
        return None

    def _copy_selected_hash(self) -> None:
        selection = self.table.selection()
        if not selection:
            self.status.set("Nusxa oliş uçun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        value = str(values[5] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("SHA-256 xeşi buferga nusxalandi")

    def _show_event_context_menu(self, event) -> None:
        row = self.table.identify_row(event.y)
        if not row:
            return
        self.table.selection_set(row)
        menu = tk.Menu(self.root, tearoff=False, bg=self.PANEL_ALT, fg=self.TEXT,
                       activebackground="#24476a", activeforeground="#ffffff")
        menu.add_command(label="Fayl manzilidan nusxa oliş", command=self._copy_selected_path)
        menu.add_command(label="SHA-256 xeşidan nusxa oliş", command=self._copy_selected_hash)
        menu.add_separator()
        menu.add_command(label="Hodisa tafsilotlarini oçiş", command=self._show_selected_event)
        menu.add_command(label="Tanlangan faylni tiklaş", command=self._restore_selected_event)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _copy_selected_path(self) -> None:
        selection = self.table.selection()
        if not selection:
            self.status.set("Nusxa oliş uçun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        value = str(values[4] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("Fayl manzili buferga nusxalandi")

    def _clear_event_filters(self) -> None:
        self.event_search.set("")
        self.risk_filter.set("Barça darajalar")
        self._refresh_events()

    def _show_selected_event(self, _event=None) -> None:
        selection = self.table.selection()
        if not selection:
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        labels = ("Hodisa raqami", "Vaqt", "Hodisa turi", "Xavf darajasi", "Fayl manzili", "Yangi SHA-256 xeşi")
        details = "\n\n".join(
            f"{label}:\n{value}" for label, value in zip(labels, values)
        )
        try:
            event = self._event_rows.get(int(values[0]), {})
        except (TypeError, ValueError):
            event = {}
        extra = (
            ("Oldingi SHA-256 xeşi", event.get("old_sha256") or "—"),
            ("Jurnal yaxlitligi", event.get("integrity_status") or "Aniqlanmagan"),
            ("Izoh", event.get("details") or "Qöşimça izoh yöq"),
        )
        details += "\n\n" + "\n\n".join(
            f"{label}:\n{value}" for label, value in extra
        )
        messagebox.showinfo("Hodisa tafsilotlari", details, parent=self.root)

    def _restore_selected_event(self) -> None:
        selection = self.table.selection()
        if not selection:
            messagebox.showinfo("Hodisa tanlanmagan", "Tiklaş uçun nazorat jadvalidan hodisani tanlang.")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        try:
            event_id = int(values[0])
        except (TypeError, ValueError):
            return
        event = self._event_rows.get(event_id)
        if not event:
            messagebox.showwarning("Hodisa topilmadi", "Jadvalni qayta yuklang va hodisani yana tanlang.")
            return
        event_type = str(event.get("event_type") or "")
        if event_type not in {"MODIFIED", "DELETED", "MOVED"}:
            messagebox.showwarning(
                "Tiklaş mumkin emas",
                "Faqat özgartirilgan, öçirilgan yoki köçirilgan faylni tiklaş mumkin."
            )
            return
        path = str(event.get("path") or "")
        try:
            baseline = self.database.get_baseline(path)
        except Exception as exc:
            self._show_error(f"Etalon ma'lumotini öqib bölmadi: {exc}")
            return
        old_digest = str((baseline or {}).get("sha256") or "")
        folder = self.folder.get().strip()
        if not path or not old_digest or not folder:
            messagebox.showwarning("Etalon ma'lumoti yetarli emas", "Oldingi xeş yoki kuzatiladigan jild aniqlanmadi.")
            return
        if not self.database.verify_baseline_root(folder):
            messagebox.showwarning("Jild mos emas", "Tanlangan jild uşbu etalon bilan mos emas.")
            return
        if not self.database.verify_event_integrity():
            messagebox.showerror("Nazorat jurnali işonçsiz", "Tiklaş taqiqlandi: avval nazorat jurnalining HMAC yaxlitligini tekşiriş zarur.")
            return
        if not self.backup_store.has_snapshot(old_digest):
            messagebox.showerror("Zaxira nusxasi topilmadi", "Uşbu etalon uçun tekşirilgan zaxira nusxasi mavjud emas.")
            return
        confirmed = messagebox.askyesno(
            "Faylni tiklaşga rozilik bering",
            f"Quyidagi fayl etalonda saqlangan avvalgi holatiga qaytariladi:\n\n{path}\n\n"
            "Faylning hozirgi mazmuni zaxira nusxasi bilan almaştiriladi. Davom etişga rozimisiz?",
            parent=self.root,
        )
        if not confirmed:
            return
        try:
            restored = self.backup_store.restore_file(path, old_digest, folder)
            try:
                self.database.add_event(
                    "RESTORED", path,
                    old_sha256=str(event.get("new_sha256") or "") or None,
                    new_sha256=old_digest,
                    details=f"Foydalanuvçi roziligi bilan etalon nusxasi tiklandi; dastlabki hodisa raqami={event_id}; {self._operator_context()}",
                )
            except Exception as audit_error:
                messagebox.showwarning(
                    "Fayl tiklandi, ammo nazorat jurnaliga yozişda xato yuz berdi",
                    f"Fayl tiklandi: {restored}\nNazorat jurnaliga yozişda xato: {audit_error}",
                    parent=self.root,
                )
                self._refresh_events()
                return
            self._refresh_events()
            self._update_metrics()
            messagebox.showinfo("Tiklaş yakunlandi", f"Fayl etalondagi holatiga qaytarildi:\n{restored}", parent=self.root)
        except Exception as exc:
            self._show_error(f"Faylni tiklab bölmadi: {exc}")

    def _poll_background_status(self) -> None:
        """Fon jarayoni soğliğini muntazam tekşiradi va kutilmagan töxtaşni qayd etadi."""
        if self.monitor is not None:
            observer = self.monitor._observer
            if self.monitor._closed or observer is None or not observer.is_alive():
                self.monitor.stop()
                self.monitor = None
                self.metric_state.config(text="TÖXTAGAN", fg=self.RED)
                if not self._local_monitor_failure_reported:
                    self._local_monitor_failure_reported = True
                    details = "Oyna içidagi fayl kuzatuvi kutilmaganda töxtadi. Etalon va nazorat jurnali yaxlitligini tekşiring."
                    try:
                        self.database.add_event("ERROR", self.folder.get().strip() or "INTEGRIX", details=details)
                        self._refresh_events()
                        self._update_metrics()
                    except Exception:
                        pass
                    messagebox.showwarning("Fayl kuzatuvi töxtadi", details, parent=self.root)
        try:
            active, pid = background_worker_status()
            if active:
                suffix = f" · PID {pid}" if pid else ""
                self.background_status.set(f"Fon kuzatuvi: FAOL{suffix}")
                self.background_status_label.config(fg=self.ACCENT)
                self._background_was_active = True
                self._background_start_requested_at = None
                self._background_stop_requested = False
                self._background_failure_reported = False
            else:
                self.background_status.set("Fon kuzatuvi: ÖÇIQ")
                self.background_status_label.config(fg=self.MUTED)
                if self._background_was_active:
                    self._background_was_active = False
                    if not self._background_stop_requested and not self._background_failure_reported:
                        self._background_failure_reported = True
                        details = "Fon kuzatuvi kutilmaganda töxtadi. Fon qaydlarini tekşiring va etalon yaxlitligini tasdiqlang."
                        try:
                            self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                            self._refresh_events()
                            self._update_metrics()
                        except Exception:
                            pass
                        messagebox.showwarning("Fon kuzatuvi töxtadi", details, parent=self.root)
                if (
                    self._background_start_requested_at is not None
                    and not self._background_stop_requested
                    and not self._background_failure_reported
                    and time.monotonic() - self._background_start_requested_at >= 10.0
                ):
                    self._background_start_requested_at = None
                    self._background_failure_reported = True
                    details = "Fon kuzatuvi 10 soniya içida işga tuşmadi. Fon qaydlarini tekşiring."
                    try:
                        self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                        self._refresh_events()
                        self._update_metrics()
                    except Exception:
                        pass
                    messagebox.showwarning("Fon kuzatuvi işga tuşmadi", details, parent=self.root)
                self._background_stop_requested = False
        except Exception as exc:
            self.background_status.set("Fon kuzatuvi: HOLAT ANIQLANMADI")
            self.background_status_label.config(fg="#e8bd62")
            self.status.set(f"Fon holatini tekşirişda xato: {exc}")
        try:
            if self.root.winfo_exists():
                self.root.after(3000, self._poll_background_status)
        except tk.TclError:
            return

    def _update_metrics(self) -> None:
        try:
            baseline_count = self.database.count_baseline()
            baseline_valid = True
            self.metric_files.config(text=str(baseline_count), fg=self.TEXT)
        except Exception:
            baseline_valid = False
            self.metric_files.config(text="—", fg=self.RED)
        try:
            event_count = self.database.count_events()
            journal_valid = True
            self.metric_events.config(text=str(event_count), fg=self.TEXT)
        except Exception:
            journal_valid = False
            self.metric_events.config(text="XATO", fg=self.RED)
        valid = baseline_valid and journal_valid
        self.metric_integrity.config(
            text="Ishonchli" if valid else "XATO",
            fg=self.ACCENT if valid else self.RED,
        )
        active = self.monitor is not None and not self.monitor._closed
        try:
            background_active, _pid = background_worker_status()
            active = active or background_active
        except Exception:
            pass
        self.metric_state.config(
            text="FAOL" if active else "O‘CHIQ",
            fg=self.ACCENT if active else self.MUTED,
        )
        if hasattr(self, "sidebar_state"):
            self.sidebar_state.config(
                text="●  Himoya faol" if active else "●  Kutish holati",
                fg=self.ACCENT if active else self.MUTED,
            )

    def _verify_integrity(self) -> None:
        try:
            baseline_count = self.database.count_baseline()
            baseline_valid = True
            self.metric_files.config(text=str(baseline_count), fg=self.TEXT)
        except Exception:
            baseline_valid = False
            self.metric_files.config(text="—", fg=self.RED)
        try:
            event_count = self.database.count_events()
            journal_valid = True
            self.metric_events.config(text=str(event_count), fg=self.TEXT)
        except Exception:
            journal_valid = False
            self.metric_events.config(text="XATO", fg=self.RED)
        self.metric_integrity.config(
            text="Işonçli" if baseline_valid and journal_valid else "XATO",
            fg=self.ACCENT if baseline_valid and journal_valid else self.RED,
        )
        if baseline_valid and journal_valid:
            self.status.set("Etalon va nazorat jurnali yaxlitligi tasdiqlandi")
            messagebox.showinfo(
                "Yaxlitlik tasdiqlandi",
                "Etalon HMAC imzosi, nazorat jurnalining HMAC zanjiri va alohida himoya belgisi töğri.",
                parent=self.root,
            )
        else:
            self.status.set("Yaxlitlik tekşiruvida xato aniqlandi")
            messagebox.showerror(
                "Yaxlitlik tasdiqlanmadi",
                "Etalon yoki nazorat jurnalining himoyasi tekşiruvdan ötmadi. Yangi etalon yaratish yoki kuzatuvni davom ettirishdan oldin muammoni tekşiring.",
                parent=self.root,
            )

    def _verify_secure_backup(self) -> None:
        source = filedialog.askopenfilename(
            title="Tekşiriladigan himoyalangan zaxira arxivini tanlang",
            filetypes=[("INTEGRIX himoyalangan zaxirasi", "*.fimbackup")],
        )
        if not source:
            return
        try:
            payload = self.database.verify_secure_backup_bundle(source)
            self._record_ui_action(
                "BACKUP_VERIFIED", source,
                "Himoyalangan zaxira arxivining imzosi, xeshlari, DPAPI kaliti va ma'lumotlar bazasi tekshirildi",
            )
            created_at = str(payload.get("created_at") or "Noma'lum")
            original_path = str(payload.get("original_database_path") or "Manzil körsatilmagan")
            file_count = len(payload.get("files", {}))
            messagebox.showinfo(
                "Zaxira arxivi ishonçli",
                f"Arxivning barcha tekşiruvlari muvaffaqiyatli ötdi.\n\n"
                f"Yaratilgan vaqt: {created_at}\n"
                f"Arxiv fayllari: {file_count} ta\n"
                f"Asl ma'lumotlar bazasi: {original_path}",
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(f"Zaxira arxivi ishonçli emas yoki tekşirib bölmadi: {exc}")

    def _restore_secure_backup(self) -> None:
        """Tasdiqlangan arxivni kuzatuvchilar to'xtatilgach to'liq tiklaydi."""
        source = filedialog.askopenfilename(
            title="Tiklanadigan INTEGRIX zaxira arxivini tanlang",
            filetypes=[("INTEGRIX himoyalangan zaxirasi", "*.fimbackup")],
        )
        if not source:
            return
        confirmed = messagebox.askyesno(
            "To'liq tiklashni tasdiqlang",
            "Tanlangan arxivdagi ma'lumotlar bazasi, DPAPI kaliti, jurnal himoyasi va istisno sozlamalari "
            "joriy holat bilan almashtiriladi.\n\n"
            "Tiklashdan oldin arxiv to'liq tekshiriladi. Davom etasizmi?",
            icon="warning", parent=self.root,
        )
        if not confirmed:
            return

        restore_completed = False
        try:
            # Noto'g'ri arxiv sababli kuzatuvni behuda to'xtatmaslik uchun avval tekshiramiz.
            # Backend tiklashdan oldin yana tekshiradi: bu ikki bosqich orasidagi almashtirishni aniqlaydi.
            self.database.verify_secure_backup_bundle(source)
            # Mahalliy watcher va uning barcha faol event workerlarini tugatamiz.
            self._stop_monitor(require_drained=True)
            active, _pid = background_worker_status()
            if active:
                stopped, message = stop_background_worker()
                if not stopped:
                    raise RuntimeError(f"Fon kuzatuvini to'xtatib bo'lmadi: {message}")
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    active, _pid = background_worker_status()
                    if not active:
                        break
                    time.sleep(0.1)
                if active:
                    raise TimeoutError("Fon kuzatuvi 15 soniyada to'xtamadi. Ma'lumotlar bazasiga tegilmadi.")

            payload = self.database.restore_secure_backup_bundle(source)
            restore_completed = True
            # Restore kalit va imzolangan istisno faylini almashtirdi; GUI keshini
            # eski siyosat bilan qoldirmasdan yangi, tekshirilgan holatni qayta yuklaymiz.
            self.exclusion_patterns = self.exclusion_policy.load()
            self.exclusion_load_error = None
            self._refresh_events()
            self._update_metrics()
            self._record_ui_action(
                "BACKUP_RESTORED", source,
                "Foydalanuvchi tasdig'i bilan tekshirilgan zaxiradan baza, DPAPI kaliti, jurnal himoyasi va istisno sozlamalari tiklandi",
            )
            self.status.set("To'liq zaxira tiklandi; kuzatuv qayta ishga tushirilmagan")
            backup_created_at = payload.get("created_at") or "Noma'lum"
            messagebox.showinfo(
                "Tiklash yakunlandi",
                "Ma'lumotlar bazasi, DPAPI kaliti, jurnal himoyasi va istisno sozlamalari muvaffaqiyatli tiklandi.\n\n"
                f"Zaxira yaratilgan vaqt: {backup_created_at}\n"
                + (
                    f"Joriy holatning favqulodda shifrlangan nusxasi: {payload.get('pre_restore_recovery')}\n\n"
                    if payload.get("pre_restore_recovery")
                    else "Joriy baza ishonchli bo'lmagani uchun favqulodda arxiv yaratilmadi; tiklash xatolarida vaqtinchalik rollback nusxalari ishlatildi.\n\n"
                )
                + "Xavfsizlik uchun kuzatuv avtomatik qayta yoqilmadi. Etalon jildi va istisnolarni "
                "tekshirib, kerak bo'lsa kuzatuvni qo'lda boshlang.",
                parent=self.root,
            )
        except Exception as exc:
            if restore_completed:
                self._show_error(
                    "Zaxira tiklash amali bazada muvaffaqiyatli yakunlandi, ammo dastur oynasini "
                    "yangilashda xato yuz berdi. Tiklangan ma'lumotlar avtomatik rollback qilinmadi.\n\n"
                    f"Sabab: {exc}\n\n"
                    "Dastur oynasini yoping va qayta oching. Kuzatuv xavfsizlik uchun qayta yoqilmadi."
                )
            else:
                self._show_error(
                    "To'liq tiklash bajarilmadi. Tizim oldingi fayllarni qaytarishga urindi.\n\n"
                    f"Sabab: {exc}\n\n"
                    "Agar kuzatuv to'xtatilgan bo'lsa, xavfsizlik uchun u qayta yoqilmadi. "
                    "Ma'lumotlar holatini tekshirib, kuzatuvni qo'lda boshlang."
                )

    def _export_secure_backup(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Himoyalangan zaxira nusxasini saqlaş",
            defaultextension=".fimbackup",
            filetypes=[("INTEGRIX himoyalangan zaxirasi", "*.fimbackup")],
            initialfile="INTEGRIX-himoyalangan-zaxira.fimbackup",
        )
        if not destination:
            return
        try:
            archive = self.database.export_secure_backup(destination)
            self._record_ui_action(
                "BACKUP_EXPORTED", str(archive),
                "Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisi alohida arxivga saqlandi",
            )
            messagebox.showinfo(
                "Himoyalangan zaxira tayyor",
                f"Zaxira arxivi saqlandi:\n{archive}\n\nArxiv AES-256-GCM bilan shifrlangan; DPAPI sababli uni faqat shu Windows foydalanuvçisi ochishi mumkin.",
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(f"Himoyalangan zaxira yaratilmadi: {exc}")

    def _export(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Hisobotni saqlaş", defaultextension=".csv",
            filetypes=[("Jadval fayli (CSV)", "*.csv")], initialfile="xavfsizlik_hisoboti.csv")
        if destination:
            try:
                ReportExporter(self.database).export_csv(destination)
                messagebox.showinfo("Hisobot tayyor", f"Hisobot saqlandi:\n{destination}")
            except Exception as exc:
                self._show_error(str(exc))

    def _show_error(self, error: str) -> None:
        self.status.set("Xatolik yuz berdi")
        messagebox.showerror("Dastur xatoligi", error)

    def _start_background(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            messagebox.showwarning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            messagebox.showwarning("Jildga kiriş imkoni yöq", access_error or "Jildni öqib bölmadi.")
            return
        ok, message = start_background_worker(folder)
        if ok:
            self._background_stop_requested = False
            self._background_failure_reported = False
            self._background_start_requested_at = time.monotonic()
            self._record_ui_action("BACKGROUND_START_REQUESTED", folder, "Alohida fon kuzatuvini işga tuşiriş buyruği yuborildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Fon kuzatuvi", message)

    def _stop_background(self) -> None:
        ok, message = stop_background_worker()
        if ok:
            self._background_stop_requested = True
            self._background_start_requested_at = None
            self._record_ui_action("BACKGROUND_STOP_REQUESTED", self.folder.get().strip() or "FIM", "Fon kuzatuviga töxtaş buyruği yuborildi")
        self.status.set(message)
        messagebox.showinfo("Fon kuzatuvi", message)

    def _install_autostart(self) -> None:
        if self.exclusion_load_error:
            messagebox.showerror(
                "Istisnolar sozlamasi ishonchsiz",
                "Avtomatik bo'shlashni yoqishdan oldin F10 orqali istisnolar faylini tekshirib, qayta saqlang.",
                parent=self.root,
            )
            return
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        if (
            not self.database.verify_baseline_integrity()
            or not self.database.verify_baseline_root(folder)
            or not self.database.verify_baseline_exclusions(self.exclusion_patterns)
        ):
            messagebox.showwarning("Etalon mos emas", "Avval aynan şu jild uçun töliq etalon yarating.")
            return
        ok, message = install_logon_task(folder)
        if ok:
            self._record_ui_action("AUTOSTART_ENABLED", folder, "Windows tizimiga kirişda avtomatik boşlaş vazifasi yaratildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boşlaş", message)

    def _remove_autostart(self) -> None:
        ok, message = remove_logon_task()
        if ok:
            self._record_ui_action("AUTOSTART_DISABLED", self.folder.get().strip() or "FIM", "Avtomatik boşlaş vazifasi olib taşlandi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boşlaş", message)

    def _open_worker_log(self) -> None:
        if not WORKER_LOG.is_file():
            messagebox.showinfo("Fon qaydlari", "Hozirça fon kuzatuvi qaydlar fayli yaratilmagan.")
            return
        try:
            os.startfile(str(WORKER_LOG))
        except OSError as exc:
            self._show_error(f"Fon qaydlarini oçib bölmadi: {exc}")

    def _on_close(self) -> None:
        if not self._stop_monitor():
            self.status.set("Faol hodisalar xavfsiz yakunlanmoqda; oyna avtomatik yopilish uchun kutmoqda…")
            self.root.after(1000, self._on_close)
            return
        for callback_id in (self._event_refresh_after, self._search_refresh_after):
            if callback_id is not None:
                try:
                    self.root.after_cancel(callback_id)
                except tk.TclError:
                    pass
        self._pending_ui_events.clear()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()