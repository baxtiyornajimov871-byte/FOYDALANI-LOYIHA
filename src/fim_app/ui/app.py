"""Zamonaviy, o‘zbekcha INTEGRIX boshqaruv paneli — Tkinter/ttk."""
from __future__ import annotations

import ctypes
import queue
import getpass
import json
import os
import socket
import stat
import sys
import threading
import time
from datetime import datetime, timedelta
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk
from pathlib import Path

from fim_app.core.monitor import FileMonitor
from fim_app.core.exclusions import ExclusionPolicy
from fim_app.core.scanner import scan_directory_detailed
from fim_app.core.hash_engine import calculate_sha256, has_reparse_component
from fim_app.core.integrity_scan import perform_full_integrity_scan
from fim_app.core.risk import classify_event_risk
from fim_app.core.alerts import AlertManager
from fim_app.core.backups import BackupStore
from fim_app.reports.exporter import ReportExporter
from fim_app.storage.database import Database
from fim_app.security.windows_compat import enable_dpi_awareness, inspect_windows_environment
from fim_app.security.windows import check_directory_access
from fim_app.background import (
    start_background_worker, stop_background_worker,
    background_worker_status, WORKER_LOG,
)
from fim_app.security.scheduler import (
    install_logon_task, remove_logon_task, get_logon_task_status,
)
from fim_app.config.settings import APP_NAME, APP_VERSION, APP_DATA_DIR, DATABASE_PATH, LOG_PATH, EXCLUSIONS_PATH


def _load_ui_contract() -> dict:
    """Load the shared design contract used by both desktop UI and W/W."""
    candidates = []
    bundle_root = getattr(sys, "_MEIPASS", None)
    if bundle_root:
        candidates.append(Path(bundle_root) / "static" / "ui_contract.json")
    candidates.append(Path(__file__).resolve().parents[3] / "static" / "ui_contract.json")
    for contract_path in candidates:
        try:
            payload = json.loads(contract_path.read_text(encoding="utf-8"))
            screens = payload.get("screens")
            navigation = payload.get("navigation")
            if payload.get("schema_version") != 1 or not isinstance(screens, list) or not isinstance(navigation, list):
                continue
            screen_keys = [item.get("key") for item in screens if isinstance(item, dict)]
            nav_keys = [
                item.get("key")
                for group in navigation if isinstance(group, dict)
                for item in group.get("items", []) if isinstance(item, dict)
            ]
            if (
                len(screen_keys) != len(screens)
                or not screen_keys
                or len(set(screen_keys)) != len(screen_keys)
                or set(nav_keys) != set(screen_keys)
                or len(nav_keys) != len(screen_keys)
                or not isinstance(payload.get("theme"), dict)
                or not isinstance(payload.get("layout"), dict)
            ):
                continue
            return payload
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError):
            continue
    raise RuntimeError(
        "Umumiy interfeys dizayni topilmadi: static/ui_contract.json. "
        "INTEGRIX fayllari to‘liq o‘rnatilganini tekshiring."
    )


UI_CONTRACT = _load_ui_contract()
_UI_THEME = UI_CONTRACT["theme"]
_UI_LAYOUT = UI_CONTRACT["layout"]
_UI_SCREEN_BY_KEY = {screen["key"]: screen for screen in UI_CONTRACT["screens"]}
_UI_SCREEN_TITLES = {key: screen["title"] for key, screen in _UI_SCREEN_BY_KEY.items()}

def _ui_action_text(screen_key: str, action_key: str, fallback: str) -> str:
    """Read visible action labels from the shared Windows/W/W UI contract."""
    screen = _UI_SCREEN_BY_KEY.get(screen_key, {})
    for panel in screen.get("panels", []):
        for action in panel.get("actions", []) + panel.get("secondaryActions", []):
            if action[0] == action_key:
                return action[1]
    return fallback



def _safe_local_regular_file(path: str | Path) -> bool:
    """Mahalliy fayl oddiy fayl va ota yo‘llari reparse-point emasligini tekshiradi."""
    target = Path(path)
    try:
        if has_reparse_component(target.parent):
            return False
        info = target.lstat()
        return stat.S_ISREG(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & 0x400
        )
    except OSError:
        return False


def _enable_windows_dpi_awareness() -> None:
    """Tk oynasini Windows yuqori DPI va monitorlararo masshtabga moslaydi."""
    enable_dpi_awareness()


class FIMDashboard:
    BG = _UI_THEME["background"]
    PANEL = _UI_THEME["panel"]
    PANEL_ALT = _UI_THEME["panel_alt"]
    BORDER = _UI_THEME["border"]
    TEXT = _UI_THEME["text"]
    MUTED = _UI_THEME["muted"]
    ACCENT = _UI_THEME["accent"]
    BLUE = _UI_THEME["blue"]
    CYAN = _UI_THEME["cyan"]
    PURPLE = _UI_THEME["purple"]
    RED = _UI_THEME["red"]
    YELLOW = _UI_THEME["yellow"]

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
        # Inter faqat mavjud bo‘lsa ishlatiladi; aks holda Windows uchun Segoe UI.
        try:
            installed_fonts = set(tkfont.families(self.root))
        except tk.TclError:
            installed_fonts = set()
        self.FONT = next((name for name in ("Inter", "Segoe UI Variable", "Segoe UI") if name in installed_fonts), "Segoe UI")
        self.root.title(f"{APP_NAME}  ·  v{APP_VERSION}")
        self.root.update_idletasks()
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        window_spec = _UI_LAYOUT["window"]
        # Kichik ekranlarda ham oyna ish maydonidan tashqariga chiqib ketmasin.
        # Shartnomadagi minimum o‘lcham katta monitorlar uchun mo‘ljallangan;
        # amaldagi ekran chegarasi undan ustun turadi.
        available_width = max(640, screen_width - window_spec["screen_margin_width"])
        available_height = max(480, screen_height - window_spec["screen_margin_height"])
        window_width = min(window_spec["max_width"], available_width)
        window_height = min(window_spec["max_height"], available_height)
        self._sidebar_width = min(
            _UI_LAYOUT["sidebar_width"], max(180, window_width // 4),
        )
        window_x = max(0, (screen_width - window_width) // 2)
        window_y = max(0, (screen_height - window_height) // 2)
        self.root.geometry(
            f"{window_width}x{window_height}+{window_x}+{window_y}"
        )
        self.root.minsize(min(window_spec["min_width"], window_width), min(window_spec["min_height"], window_height))
        self.root.configure(bg=self.BG)
        self._apply_window_icon()
        try:
            remembered_folder = database.get_baseline_root() or ""
        except Exception:
            remembered_folder = ""
        self.folder = tk.StringVar(value=remembered_folder)
        self.status = tk.StringVar(
            value=(
                "XAVFSIZLIK XATOSI: istisnolar sozlamasi ishonchli emas yoki o‘qilmadi — F10 orqali tuzating"
                if self.exclusion_load_error
                else "Boshlash uchun: 1) Jildni tanlang  2) Etalon yarating  3) Monitoringni boshlang."
            )
        )
        self.monitor: FileMonitor | None = None
        self._scan_active = False
        self.full_scan_buttons: list[ttk.Button] = []
        self.alert_manager = AlertManager(cooldown_seconds=30.0)
        self.backup_store = BackupStore()
        self._event_rows: dict[int, dict[str, object]] = {}
        # Watchdog ishchi oqimidan Tkinter API chaqirilmaydi: hodisalar thread-safe navbatga tushadi.
        self._pending_ui_events: queue.Queue[dict[str, str | None]] = queue.Queue(maxsize=5000)
        self._ui_event_overflow_count = 0
        self._ui_event_overflow_lock = threading.Lock()
        self._ui_event_poll_after: str | None = None
        self._event_refresh_after: str | None = None
        self._search_refresh_after: str | None = None
        self._file_search_after: str | None = None
        self._event_page = 0
        self._event_page_size = 500
        self._last_event_query = ""
        self._last_event_risk_filter = "Barcha darajalar"
        self._active_alert: tk.Toplevel | None = None
        self.background_status = tk.StringVar(value="Fon kuzatuvi: tekshirilmoqda")
        self._background_was_active = False
        self._background_stop_requested = False
        self._background_failure_reported = False
        self._background_start_requested_at: float | None = None
        self._local_monitor_failure_reported = False
        self._file_verify_active = False
        self._autostart_check_active = False
        self._autostart_check_generation = 0
        self._folder_access_check_active = False
        self._folder_access_check_generation = 0
        self._build_styles()
        self._build_layout()
        self._refresh_events()
        self._refresh_worker_log_summary()
        self._refresh_autostart_status(force=True)
        if self.exclusion_load_error:
            try:
                self.database.add_event(
                    "SECURITY_ERROR", str(EXCLUSIONS_PATH),
                    details=("Istisnolar sozlamasining HMAC imzosi tekshiruvdan o‘tmadi. "
                             "Yangi etalon va kuzatuv xavfsizlik sababli bloklandi."),
                )
                self._refresh_events()
            except Exception:
                pass
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(1200, self._poll_background_status)
        self._ui_event_poll_after = self.root.after(100, self._poll_pending_ui_events)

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
        style.configure(".", font=(self.FONT, 10), background=self.BG, foreground=self.TEXT)
        style.configure(
            "Treeview", background=self.PANEL, fieldbackground=self.PANEL,
            foreground="#C5D0E4", rowheight=42, borderwidth=0, relief="flat",
            font=(self.FONT, 11), padding=(9, 6),
        )
        style.configure(
            "Treeview.Heading", background=self.PANEL_ALT, foreground="#71809B",
            font=(self.FONT, 9, "bold"), relief="flat", padding=(10, 9),
        )
        style.map(
            "Treeview",
            background=[("selected", "#24476a")],
            foreground=[("selected", "#ffffff")],
        )
        style.map(
            "Treeview.Heading",
            background=[("active", "#20314D")],
            foreground=[("active", "#EAF0FF")],
        )
        style.configure("TButton", padding=(10, 14), background="#172137",
                        foreground=self.TEXT, borderwidth=0, focusthickness=2,
                        focuscolor=self.BLUE, font=(self.FONT, 12, "bold"))
        style.map("TButton", background=[("active", "#1C2A46"), ("disabled", "#172235")],
                  foreground=[("disabled", "#64748b")])
        style.configure("Accent.TButton", background="#6685FF", foreground="#ffffff",
                        font=(self.FONT, 12, "bold"), padding=(10, 14))
        style.map("Accent.TButton", background=[("active", "#8068E9")])
        style.configure("Danger.TButton", background="#2B1D2C", foreground="#FF9AAA",
                        font=(self.FONT, 12, "bold"), padding=(10, 14))
        style.map("Danger.TButton", background=[("active", "#3A2636")])
        style.configure("TEntry", fieldbackground=_UI_THEME["entry_background"], foreground=self.TEXT,
                        insertcolor=self.TEXT, padding=10, borderwidth=0)
        style.map("TEntry", bordercolor=[("focus", self.BLUE)])
        style.configure("TCombobox", fieldbackground=_UI_THEME["entry_background"], background=self.PANEL_ALT,
                        foreground=self.TEXT, arrowcolor=self.MUTED, padding=9,
                        borderwidth=0, relief="flat")
        style.map("TCombobox",
                  fieldbackground=[("readonly", _UI_THEME["entry_background"]), ("focus", _UI_THEME["entry_background"])],
                  foreground=[("readonly", self.TEXT)],
                  selectbackground=[("readonly", "#2A4165")],
                  selectforeground=[("readonly", self.TEXT)],
                  background=[("active", "#2A4165")])
        style.configure("Vertical.TScrollbar", background=self.PANEL_ALT,
                        troughcolor=self.PANEL, bordercolor=self.PANEL, arrowcolor=self.MUTED)
        style.configure("Horizontal.TScrollbar", background=self.PANEL_ALT,
                        troughcolor=self.PANEL, bordercolor=self.PANEL, arrowcolor=self.MUTED)
        style.configure(
            "INTEGRIX.Horizontal.TProgressbar", background=self.BLUE,
            troughcolor=self.PANEL_ALT, bordercolor=self.BORDER,
            lightcolor=self.BLUE, darkcolor=self.BLUE, thickness=6,
        )
        style.configure("TNotebook", background=self.BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=self.PANEL_ALT, foreground=self.MUTED,
                        padding=(15, 10), font=(self.FONT, 9, "bold"))
        style.map("TNotebook.Tab",
                  background=[("selected", self.PANEL), ("active", "#243653")],
                  foreground=[("selected", self.ACCENT), ("active", self.TEXT)])

    def _build_layout(self) -> None:
        """Build the INTEGRIX desktop shell using the approved dashboard prototype."""
        shell = tk.Frame(self.root, bg=self.BG)
        shell.pack(fill="both", expand=True)

        sidebar = tk.Frame(shell, bg=_UI_THEME["sidebar_background"], width=self._sidebar_width,
                           highlightbackground=self.BORDER, highlightthickness=1)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        brand = tk.Frame(sidebar, bg=_UI_THEME["sidebar_background"])
        brand.pack(fill="x", padx=16, pady=(24, 26))
        mark = tk.Frame(brand, bg=self.BLUE, width=42, height=42)
        mark.pack(side="left", padx=(0, 11))
        mark.pack_propagate(False)
        tk.Label(mark, text="⬡", bg=self.BLUE, fg="#ffffff",
                 font=(self.FONT, 16, "bold")).pack(expand=True)
        brand_text = tk.Frame(brand, bg=_UI_THEME["sidebar_background"])
        brand_text.pack(side="left", anchor="center")
        tk.Label(brand_text, text="INTEGRIX", bg=_UI_THEME["sidebar_background"], fg=self.TEXT,
                 font=(self.FONT, 12, "bold")).pack(anchor="w")
        tk.Label(
            brand_text, text="FAYL YAXLITLIGI NAZORATI", bg=_UI_THEME["sidebar_background"],
            fg=self.MUTED, font=(self.FONT, 7),
            wraplength=max(96, self._sidebar_width - 84), justify="left",
        ).pack(anchor="w", pady=(3, 0))

        nav_view = tk.Frame(sidebar, bg=_UI_THEME["sidebar_background"])
        nav_view.pack(fill="both", expand=True, padx=12)
        nav_canvas = tk.Canvas(
            nav_view, bg=_UI_THEME["sidebar_background"], highlightthickness=0, bd=0,
            yscrollincrement=22,
        )
        nav_scroll = ttk.Scrollbar(
            nav_view, orient="vertical", command=nav_canvas.yview,
        )
        nav_canvas.configure(yscrollcommand=nav_scroll.set)
        nav_canvas.pack(side="left", fill="both", expand=True)
        nav_host = tk.Frame(nav_canvas, bg=_UI_THEME["sidebar_background"])
        nav_window = nav_canvas.create_window(
            (0, 0), window=nav_host, anchor="nw",
        )

        def update_navigation_region(_event=None) -> None:
            bounds = nav_canvas.bbox("all")
            nav_canvas.configure(scrollregion=bounds)

            def fit_navigation_scrollbar() -> None:
                content_height = (bounds[3] - bounds[1]) if bounds else 0
                viewport_height = max(1, nav_canvas.winfo_height())
                needs_scroll = content_height > viewport_height + 2
                if needs_scroll and not nav_scroll.winfo_manager():
                    nav_scroll.pack(side="right", fill="y")
                elif not needs_scroll and nav_scroll.winfo_manager():
                    nav_scroll.pack_forget()
                    nav_canvas.yview_moveto(0)

            nav_canvas.after_idle(fit_navigation_scrollbar)

        nav_host.bind("<Configure>", update_navigation_region, add="+")
        nav_canvas.bind(
            "<Configure>",
            lambda event: (
                nav_canvas.itemconfigure(nav_window, width=event.width),
                update_navigation_region(),
            ),
        )

        def scroll_navigation(event) -> str:
            if event.delta:
                direction = -1 if event.delta > 0 else 1
                nav_canvas.yview_scroll(direction, "units")
            return "break"

        def bind_navigation_scroll(widget: tk.Widget) -> None:
            widget.bind("<MouseWheel>", scroll_navigation, add="+")

        bind_navigation_scroll(nav_canvas)
        bind_navigation_scroll(nav_host)
        self._nav_buttons: dict[str, tk.Button] = {}
        self._nav_markers: dict[str, tk.Frame] = {}
        groups = tuple(
            (
                group["label"],
                tuple((item["key"], item["icon"], item["label"]) for item in group["items"]),
            )
            for group in UI_CONTRACT["navigation"]
        )
        for group_title, items in groups:
            group_label = tk.Label(
                nav_host, text=group_title, bg=_UI_THEME["sidebar_background"], fg=_UI_THEME["sidebar_muted"],
                font=(self.FONT, 10, "bold"),
            )
            group_label.pack(anchor="w", padx=10, pady=(5, 8))
            bind_navigation_scroll(group_label)
            for key, glyph, label in items:
                nav_item = tk.Frame(nav_host, bg=_UI_THEME["sidebar_background"])
                nav_item.pack(fill="x", pady=2)
                bind_navigation_scroll(nav_item)
                marker = tk.Frame(nav_item, bg=_UI_THEME["sidebar_background"], width=4)
                marker.pack(side="left", fill="y")
                marker.pack_propagate(False)
                button = tk.Button(
                    nav_item, text=f"  {glyph}     {label}", anchor="w",
                    bg=_UI_THEME["sidebar_background"], fg=_UI_THEME["sidebar_text"], activebackground="#1b2942",
                    activeforeground=self.TEXT, relief="flat", bd=0,
                    padx=12, pady=11, cursor="hand2",
                    font=(self.FONT, 9), takefocus=True,
                    highlightthickness=1, highlightbackground=_UI_THEME["sidebar_background"],
                    highlightcolor=self.BLUE,
                    wraplength=max(118, self._sidebar_width - 58),
                    justify="left",
                    command=lambda page=key: self._show_page(page),
                )
                button.pack(side="left", fill="x", expand=True)
                bind_navigation_scroll(button)
                button.bind("<Enter>", lambda _event, page=key: self._set_nav_hover(page, True))
                button.bind("<Leave>", lambda _event, page=key: self._set_nav_hover(page, False))
                button.bind("<FocusIn>", lambda _event, page=key: self._set_nav_hover(page, True))
                button.bind("<FocusOut>", lambda _event, page=key: self._set_nav_hover(page, False))
                self._nav_buttons[key] = button
                self._nav_markers[key] = marker

        bottom = tk.Frame(sidebar, bg=_UI_THEME["sidebar_background"])
        bottom.pack(side="bottom", fill="x", padx=14, pady=16)
        system_card = tk.Frame(bottom, bg=_UI_THEME["sidebar_background"])
        system_card.pack(fill="x")
        system_card_background = tk.Canvas(
            system_card, bg=_UI_THEME["sidebar_background"],
            highlightthickness=0, bd=0,
        )
        system_card_background.place(x=0, y=0, relwidth=1, relheight=1)
        # Canvas.tag_lower() expects a canvas item tag, not a widget.

        def draw_system_card(event) -> None:
            width, height = max(2, event.width), max(2, event.height)
            radius = min(14, width // 2, height // 2)
            points = (
                radius, 1, width - radius, 1, width - 1, radius,
                width - 1, height - radius, width - radius, height - 1,
                radius, height - 1, 1, height - radius, 1, radius,
            )
            system_card_background.delete("system-card-background")
            system_card_background.create_polygon(
                *points, fill="#151f33", outline=self.BORDER,
                smooth=True, splinesteps=14, width=1,
                tags="system-card-background",
            )

        system_card.bind("<Configure>", draw_system_card, add="+")
        tk.Label(system_card, text="TIZIM HOLATI", bg="#151f33", fg=self.MUTED,
                 font=(self.FONT, 8, "bold")).pack(anchor="w", padx=12, pady=(11, 4))
        self.sidebar_state = tk.Label(
            system_card, text="●  Tekshirilmoqda", bg="#151f33",
            fg=self.ACCENT, font=(self.FONT, 9, "bold"),
        )
        self.sidebar_state.pack(anchor="w", padx=12)
        tk.Label(
            system_card, text="Ma’lumotlar shu kompyuterda saqlanadi",
            bg="#151f33", fg="#71809a", font=(self.FONT, 7),
            wraplength=max(110, self._sidebar_width - 48), justify="left",
        ).pack(anchor="w", padx=12, pady=(4, 11))
        tk.Label(bottom, text=f"INTEGRIX  v{APP_VERSION}",
                 bg=_UI_THEME["sidebar_background"], fg="#596783",
                 font=(self.FONT, 8)).pack(anchor="w", padx=4, pady=(10, 0))

        main = tk.Frame(shell, bg=self.BG)
        main.pack(side="left", fill="both", expand=True)
        topbar = tk.Frame(main, bg=self.BG, height=64)
        topbar.pack(fill="x", padx=32, pady=(18, 8))
        topbar.pack_propagate(False)
        crumb = tk.Frame(topbar, bg=self.BG)
        crumb.pack(side="left", anchor="center")
        tk.Label(crumb, text="INTEGRIX", bg=self.BG, fg=self.MUTED,
                 font=(self.FONT, 9)).pack(side="left")
        tk.Label(crumb, text="  /  ", bg=self.BG, fg="#4e5d78",
                 font=(self.FONT, 9)).pack(side="left")
        self.page_crumb = tk.Label(crumb, text="Boshqaruv paneli",
                                   bg=self.BG, fg=self.TEXT,
                                   font=(self.FONT, 9, "bold"))
        self.page_crumb.pack(side="left")
        right = tk.Frame(topbar, bg=self.BG)
        right.pack(side="right", anchor="center")
        self.topbar_updated_label = tk.Label(
            right, text="Ma’lumotlar yangilanmoqda", bg=self.BG,
            fg="#71809A", font=(self.FONT, 8),
        )
        self.topbar_updated_label.pack(side="left", padx=(0, 12))
        help_button = ttk.Button(right, text="?  Yordam", command=self._show_help)
        help_button.pack(side="left", padx=(0, 8))
        notification_button = tk.Canvas(
            right, width=34, height=32, bg=self.BG,
            highlightthickness=1, highlightbackground=self.BG,
            highlightcolor=self.BLUE, bd=0, cursor="hand2", takefocus=1,
        )
        notification_button.pack(side="left", padx=(0, 8))
        bell_color = self.MUTED
        notification_button.create_line(
            8, 21, 10, 18, 10, 12, 12, 7, 17, 5,
            22, 7, 24, 12, 24, 18, 26, 21,
            fill=bell_color, width=1.7, smooth=True,
            capstyle="round", joinstyle="round", tags="bell",
        )
        notification_button.create_line(
            8, 21, 26, 21, fill=bell_color, width=1.7,
            capstyle="round", tags="bell",
        )
        notification_button.create_arc(
            14, 20, 20, 26, start=180, extent=180,
            style="arc", outline=bell_color, width=1.6, tags="bell",
        )
        notification_button.bind(
            "<Button-1>", lambda _event: self._show_notifications(),
        )
        notification_button.bind(
            "<Return>", lambda _event: self._show_notifications(),
        )
        notification_button.bind(
            "<space>", lambda _event: self._show_notifications(),
        )
        notification_button.bind(
            "<Enter>", lambda _event: notification_button.configure(bg="#172238"),
        )
        notification_button.bind(
            "<Leave>", lambda _event: notification_button.configure(bg=self.BG),
        )
        notification_button.bind(
            "<FocusIn>",
            lambda _event: notification_button.configure(highlightbackground=self.BLUE),
        )
        notification_button.bind(
            "<FocusOut>",
            lambda _event: notification_button.configure(highlightbackground=self.BG),
        )
        self.windows_badge = tk.Label(
            right, text="●  WINDOWS 11", bg=self.BG, fg=self.ACCENT,
            font=(self.FONT, 8, "bold"),
        )
        self.windows_badge.pack(side="left", padx=6)
        avatar = tk.Canvas(
            right, width=34, height=34, bg=self.BG,
            highlightthickness=0, bd=0,
        )
        avatar.create_oval(
            1, 1, 33, 33, fill="#28365a", outline="#394A70", width=1,
            tags="avatar-background",
        )
        avatar_initials = (getpass.getuser().strip()[:2] or "IN").upper()
        avatar.create_text(
            17, 17, text=avatar_initials, fill="#E7EDFF",
            font=(self.FONT, 9, "bold"), tags="avatar-initials",
        )
        avatar.pack(side="left", padx=(8, 0))

        def adapt_topbar(event) -> None:
            compact = event.width < 560
            if event.width < 680:
                self.topbar_updated_label.pack_forget()
            elif not self.topbar_updated_label.winfo_manager():
                self.topbar_updated_label.pack(side="left", padx=(0, 12))
            help_button.configure(text="?")
            if not compact:
                help_button.configure(text="?  Yordam")
            self.windows_badge.configure(
                text="●  WIN 11" if event.width < 520 else "●  WINDOWS 11"
            )

        topbar.bind("<Configure>", adapt_topbar, add="+")

        topbar_rule = tk.Frame(main, bg="#1B2940", height=1)
        topbar_rule.pack(fill="x", padx=30, pady=(0, 14))

        page_view = tk.Frame(main, bg=self.BG)
        page_view.pack(fill="both", expand=True, padx=(32, 24), pady=(0, 22))

        def adapt_main_padding(event) -> None:
            if event.width >= 900:
                inset = 32
            elif event.width >= 640:
                inset = 18
            else:
                inset = 10
            topbar.pack_configure(padx=inset)
            page_view.pack_configure(padx=(inset, max(10, inset - 8)))

        main.bind("<Configure>", adapt_main_padding, add="+")
        self.page_canvas = tk.Canvas(
            page_view, bg=self.BG, highlightthickness=0, bd=0,
            yscrollincrement=24,
        )
        page_scroll = ttk.Scrollbar(
            page_view, orient="vertical", command=self.page_canvas.yview,
        )
        self.page_canvas.configure(yscrollcommand=page_scroll.set)
        self.page_canvas.pack(side="left", fill="both", expand=True)
        page_scroll.pack(side="right", fill="y", padx=(8, 0))
        self.page_host = tk.Frame(self.page_canvas, bg=self.BG)
        self._page_window = self.page_canvas.create_window(
            (0, 0), window=self.page_host, anchor="nw",
        )
        self.page_host.bind(
            "<Configure>",
            lambda _event: self.page_canvas.configure(
                scrollregion=self.page_canvas.bbox("all")
            ),
        )
        self.page_canvas.bind(
            "<Configure>",
            lambda event: self.page_canvas.itemconfigure(
                self._page_window, width=event.width
            ),
        )

        self.pages: dict[str, tk.Frame] = {}

        active_screen_key: str | None = None
        active_panel_index = 0

        def page(key: str, eyebrow: str, title: str, description: str,
                 actions: tk.Frame | None = None) -> tk.Frame:
            nonlocal active_screen_key, active_panel_index
            active_screen_key = key
            active_panel_index = 0
            screen_spec = _UI_SCREEN_BY_KEY[key]
            frame = tk.Frame(self.page_host, bg=self.BG)
            self.pages[key] = frame
            heading = tk.Frame(frame, bg=self.BG)
            heading.pack(fill="x", pady=(4, 20))
            copy = tk.Frame(heading, bg=self.BG)
            copy.pack(side="left", fill="x", expand=True)
            eyebrow_row = tk.Frame(copy, bg=self.BG)
            eyebrow_row.pack(anchor="w", pady=(0, 7))
            tk.Frame(eyebrow_row, bg=self.BLUE, width=18, height=2).pack(
                side="left", pady=5,
            )
            tk.Label(
                eyebrow_row, text=screen_spec["eyebrow"], bg=self.BG,
                fg="#8297FF", font=(self.FONT, 10, "bold"),
            ).pack(side="left", padx=(8, 0))
            title_label = tk.Label(
                copy, text=screen_spec["title"], bg=self.BG, fg=self.TEXT,
                font=(self.FONT, 27, "bold"), anchor="w", justify="left",
            )
            title_label.pack(anchor="w")
            description_label = tk.Label(
                copy, text=screen_spec["description"], bg=self.BG, fg=self.MUTED,
                font=(self.FONT, 12), anchor="w", justify="left",
            )
            description_label.pack(anchor="w", pady=(5, 0))
            def fit_heading_text(event) -> None:
                available = max(180, event.width - (actions.winfo_reqwidth() + 24 if actions is not None else 0))
                title_label.configure(wraplength=available)
                description_label.configure(wraplength=available)
            heading.bind("<Configure>", fit_heading_text, add="+")
            if actions is not None:
                actions.pack(in_=heading, side="right", anchor="e")
            return frame

        def panel(parent: tk.Widget, title: str, subtitle: str = "") -> tk.Frame:
            nonlocal active_panel_index
            screen_spec = _UI_SCREEN_BY_KEY.get(active_screen_key or "", {})
            panel_specs = screen_spec.get("panels", [])
            if active_panel_index < len(panel_specs):
                panel_spec = panel_specs[active_panel_index]
                title = panel_spec.get("title", title)
                if active_screen_key != "about":
                    subtitle = panel_spec.get("description", subtitle)
            active_panel_index += 1
            box = tk.Frame(parent, bg=self.BG)
            box.pack(fill="x", pady=(0, 16))
            panel_background = tk.Canvas(
                box, bg=self.BG, highlightthickness=0, bd=0,
            )
            panel_background.place(x=0, y=0, relwidth=1, relheight=1)
            # Canvas.tag_lower() expects a canvas item tag, not a widget.

            def draw_rounded_panel(event) -> None:
                width, height = max(2, event.width), max(2, event.height)
                radius = min(17, width // 2, height // 2)
                points = (
                    radius, 1, width - radius, 1, width - 1, radius,
                    width - 1, height - radius, width - radius, height - 1,
                    radius, height - 1, 1, height - radius, 1, radius,
                )
                panel_background.delete("panel-background")
                panel_background.create_polygon(
                    *points, fill=self.PANEL, outline=self.BORDER,
                    smooth=True, splinesteps=16, width=1,
                    tags="panel-background",
                )

            box.bind("<Configure>", draw_rounded_panel, add="+")
            head = tk.Frame(box, bg=self.PANEL)
            head.pack(fill="x", padx=18, pady=(16, 12))
            panel_title_label = tk.Label(
                head, text=title, bg=self.PANEL, fg=self.TEXT,
                font=(self.FONT, 13, "bold"), justify="left", anchor="w",
                wraplength=1040,
            )
            panel_title_label.pack(anchor="w")
            subtitle_label: tk.Label | None = None
            if subtitle:
                subtitle_label = tk.Label(
                    head, text=subtitle, bg=self.PANEL, fg=self.MUTED,
                    font=(self.FONT, 10), wraplength=1040,
                    justify="left", anchor="w",
                )
                subtitle_label.pack(anchor="w", pady=(4, 0))

            def fit_panel_heading(event) -> None:
                available = max(180, event.width - 44)
                panel_title_label.configure(wraplength=available)
                if subtitle_label is not None:
                    subtitle_label.configure(wraplength=available)

            head.bind("<Configure>", fit_panel_heading, add="+")
            return box

        def fit_wrapping_label(label: tk.Label, parent: tk.Widget, inset: int = 34) -> None:
            """Uzun izohlarni joriy panel kengligiga moslab, kesilib qolishdan saqlaydi."""
            def update_width(event) -> None:
                label.configure(wraplength=max(220, event.width - inset))
            parent.bind("<Configure>", update_width, add="+")
            parent.after_idle(
                lambda: label.configure(
                    wraplength=max(220, parent.winfo_width() - inset)
                )
            )

        # Dashboard
        dash = page("dashboard", "XAVFSIZLIK MONITORINGI",
                    _UI_SCREEN_TITLES["dashboard"],
                    "Tizimingizdagi fayllar yaxlitligi va xavfsizlik holati.")
        banner = tk.Frame(dash, bg=self.BG)
        banner.pack(fill="x", pady=(0, 16))
        self.dashboard_banner = banner
        self.dashboard_banner_fill = "#142B35"
        self.dashboard_banner_border = "#28534B"
        self.dashboard_banner_background = tk.Canvas(
            banner, bg=self.BG, highlightthickness=0, bd=0,
        )
        self.dashboard_banner_background.place(
            x=0, y=0, relwidth=1, relheight=1,
        )
        # Canvas.tag_lower() expects a canvas item tag, not a widget.

        def draw_dashboard_banner() -> None:
            width = max(2, banner.winfo_width())
            height = max(2, banner.winfo_height())
            radius = min(14, width // 2, height // 2)
            points = (
                radius, 1, width - radius, 1, width - 1, radius,
                width - 1, height - radius, width - radius, height - 1,
                radius, height - 1, 1, height - radius, 1, radius,
            )
            self.dashboard_banner_background.delete("banner-background")
            self.dashboard_banner_background.create_polygon(
                *points, fill=self.dashboard_banner_fill,
                outline=self.dashboard_banner_border, smooth=True,
                splinesteps=14, width=1, tags="banner-background",
            )

        self._draw_dashboard_banner = draw_dashboard_banner
        banner.bind("<Configure>", lambda _event: draw_dashboard_banner(), add="+")
        self.dashboard_status_icon = tk.Label(
            banner, text="✓", bg="#183B36", fg=self.ACCENT,
            font=(self.FONT, 17, "bold"), width=3, pady=7,
        )
        self.dashboard_status_icon.pack(side="left", padx=12, pady=10)
        banner_text = tk.Frame(banner, bg="#142B35")
        self.dashboard_banner_text = banner_text
        banner_text.pack(side="left", fill="x", expand=True, pady=10)
        self.dashboard_banner_title = tk.Label(
            banner_text, text="INTEGRIX himoya holati",
            bg="#142B35", fg=self.TEXT, font=(self.FONT, 12, "bold"),
        )
        self.dashboard_banner_title.pack(anchor="w")
        self.dashboard_banner_message = tk.Label(
            banner_text, textvariable=self.status, bg="#142B35",
            fg=self.MUTED, font=(self.FONT, 11), wraplength=720, justify="left",
        )
        self.dashboard_banner_message.pack(anchor="w", pady=(3, 0))
        fit_wrapping_label(self.dashboard_banner_message, banner_text, inset=12)
        self.dashboard_banner_badge = tk.Label(
            banner, text="TEKSHIRILMOQDA", bg="#142B35", fg=self.ACCENT,
            font=(self.FONT, 11, "bold"),
        )
        self.dashboard_banner_badge.pack(side="right", padx=18)

        stats = tk.Frame(dash, bg=self.BG)
        stats.pack(fill="x", pady=(0, 16))
        for col in range(5):
            stats.grid_columnconfigure(col, weight=1, uniform="stats")
        self.metric_files = self._metric(stats, _UI_SCREEN_BY_KEY["dashboard"]["metrics"][0][0], "0",
                                         _UI_SCREEN_BY_KEY["dashboard"]["metrics"][0][2], _UI_THEME["blue"], 0)
        self.metric_events = self._metric(stats, _UI_SCREEN_BY_KEY["dashboard"]["metrics"][1][0], "0",
                                          _UI_SCREEN_BY_KEY["dashboard"]["metrics"][1][2], self.ACCENT, 1)
        self.metric_integrity = self._metric(stats, _UI_SCREEN_BY_KEY["dashboard"]["metrics"][2][0],
                                             _UI_SCREEN_BY_KEY["dashboard"]["metrics"][2][1], _UI_SCREEN_BY_KEY["dashboard"]["metrics"][2][2],
                                             "#f5c66a", 2)
        self.metric_state = self._metric(stats, _UI_SCREEN_BY_KEY["dashboard"]["metrics"][3][0],
                                         _UI_SCREEN_BY_KEY["dashboard"]["metrics"][3][1], _UI_SCREEN_BY_KEY["dashboard"]["metrics"][3][2],
                                         self.CYAN, 3)
        self.metric_risks = self._metric(
            stats, _UI_SCREEN_BY_KEY["dashboard"]["metrics"][4][0], "0", _UI_SCREEN_BY_KEY["dashboard"]["metrics"][4][2], self.RED, 4,
        )

        def arrange_dashboard_metrics(event) -> None:
            # 945 px content ~= 1251 px window after the 250 px sidebar and page gutters;
            # this mirrors the web prototype's 1250 px five-to-three-column breakpoint.
            columns = 5 if event.width >= 945 else 3 if event.width >= 620 else 2
            for column in range(5):
                stats.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="stats" if column < columns else "",
                )
            for index, card in enumerate(getattr(stats, "_metric_cards", [])):
                card.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="nsew",
                )

        stats.bind("<Configure>", arrange_dashboard_metrics, add="+")

        quick = panel(dash, "Tezkor amallar",
                      "Windows ilovasidagi asosiy boshqaruvlar")
        quick_row = tk.Frame(quick, bg=self.PANEL)
        quick_row.pack(fill="x", padx=20, pady=(0, 18))
        for column in range(3):
            quick_row.grid_columnconfigure(column, weight=1, uniform="quick-actions")
        dashboard_buttons = (
            ("choose_folder", ttk.Button(
                quick_row,
                text=_ui_action_text("dashboard", "choose_folder", "＋  Jildni tanlash"),
                command=self._choose_folder,
            )),
            ("create_baseline", ttk.Button(
                quick_row,
                text=_ui_action_text("dashboard", "create_baseline", "◉  Etalon yaratish"),
                style="Accent.TButton", command=self._scan_baseline,
            )),
            ("start_monitor", ttk.Button(
                quick_row,
                text=_ui_action_text("dashboard", "start_monitor", "▶  Monitoringni boshlash"),
                command=self._start_monitor,
            )),
            ("verify_signatures", ttk.Button(
                quick_row,
                text=_ui_action_text("dashboard", "verify_signatures", "✓  Imzolarni tekshirish"),
                command=self._verify_integrity,
            )),
            ("compare_files", ttk.Button(
                quick_row,
                text=_ui_action_text("dashboard", "compare_files", "⌕  Fayllarni solishtirish"),
                command=self._scan_files_against_baseline,
            )),
        )
        dashboard_full_scan = None
        quick_action_widgets: list[ttk.Button] = []
        for action_index, (action_key, button) in enumerate(dashboard_buttons):
            quick_action_widgets.append(button)
            button.grid(
                row=action_index // 3, column=action_index % 3,
                sticky="ew", padx=(0 if action_index % 3 == 0 else 5, 5),
                pady=(0, 7),
            )
            if action_key == "compare_files":
                dashboard_full_scan = button
        if dashboard_full_scan is not None:
            self.full_scan_buttons.append(dashboard_full_scan)

        def arrange_quick_actions(event) -> None:
            columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1
            for column in range(3):
                quick_row.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="quick-actions" if column < columns else "",
                )
            for index, button in enumerate(quick_action_widgets):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew",
                    padx=(0 if index % columns == 0 else 5, 5),
                    pady=(0, 7),
                )

        quick_row.bind("<Configure>", arrange_quick_actions, add="+")

        info = panel(dash, "Himoya imkoniyatlari",
                     "INTEGRIX tarkibidagi asosiy himoya qatlamlari va texnologiyalar")
        modules = tk.Frame(info, bg=self.PANEL)
        modules.pack(fill="x", padx=20, pady=(0, 20))
        module_tiles: list[tk.Frame] = []
        for label, detail in _UI_SCREEN_BY_KEY["dashboard"]["panels"][1]["cards"]:
            tile = tk.Frame(modules, bg=self.BG)
            tile_background = tk.Canvas(
                tile, bg=self.BG, highlightthickness=0, bd=0,
            )
            tile_background.place(x=0, y=0, relwidth=1, relheight=1)
            # Canvas.tag_lower() expects a canvas item tag, not a widget.

            def draw_module_tile(event, canvas=tile_background) -> None:
                width, height = max(2, event.width), max(2, event.height)
                radius = min(12, width // 2, height // 2)
                points = (
                    radius, 1, width - radius, 1, width - 1, radius,
                    width - 1, height - radius, width - radius, height - 1,
                    radius, height - 1, 1, height - radius, 1, radius,
                )
                canvas.delete("module-background")
                canvas.create_polygon(
                    *points, fill=_UI_THEME["panel_alt"],
                    outline=_UI_THEME["border"], smooth=True,
                    splinesteps=14, width=1, tags="module-background",
                )

            tile.bind("<Configure>", draw_module_tile, add="+")
            module_tiles.append(tile)
            tk.Label(tile, text="⬡", bg=_UI_THEME["panel_alt"], fg="#91a5ff",
                     font=(self.FONT, 14)).pack(anchor="w", padx=13, pady=(12, 3))
            tile_title = tk.Label(
                tile, text=label, bg=_UI_THEME["panel_alt"], fg=self.TEXT,
                font=(self.FONT, 8, "bold"), justify="left", anchor="w",
            )
            tile_title.pack(anchor="w", fill="x", padx=13)
            fit_wrapping_label(tile_title, tile, inset=26)
            tile_detail = tk.Label(
                tile, text=detail, bg=_UI_THEME["panel_alt"], fg=self.MUTED,
                font=(self.FONT, 7), wraplength=150,
                justify="left", anchor="w",
            )
            tile_detail.pack(anchor="w", fill="x", padx=13, pady=(4, 13))
            fit_wrapping_label(tile_detail, tile, inset=26)

        def arrange_module_tiles(event) -> None:
            columns = 4 if event.width >= 900 else 2 if event.width >= 420 else 1
            for column in range(4):
                modules.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="module-tiles" if column < columns else "",
                )
            for index, tile in enumerate(module_tiles):
                tile.grid(
                    row=index // columns, column=index % columns,
                    sticky="nsew", padx=(0, 8), pady=(0, 8),
                )

        modules.bind("<Configure>", arrange_module_tiles, add="+")

        activity_box = panel(
            dash, "Monitoring faolligi",
            "Oxirgi 7 kun · nazorat jurnalidagi so‘nggi 500 ta yozuv asosida",
        )
        self.dashboard_activity_chart = tk.Canvas(
            activity_box, height=180, bg="#101625", highlightthickness=0, bd=0,
        )
        self.dashboard_activity_chart.pack(fill="x", padx=16, pady=(0, 16))
        self.dashboard_activity_events: list[dict[str, object]] = []
        self.dashboard_activity_error: str | None = None
        self.dashboard_activity_chart.bind(
            "<Configure>", lambda _event: self._draw_dashboard_activity_chart()
        )

        # So‘nggi real ma’lumotlar — demo namunalaridan foydalanilmaydi.
        bottom_grid = tk.Frame(dash, bg=self.BG)
        bottom_grid.pack(fill="x", pady=(0, 14))
        recent_files_box = panel(
            bottom_grid, "So‘nggi etalon fayllari",
            "Haqiqiy bazadan olingan oxirgi yangilangan yozuvlar",
        )
        recent_files_box.pack_configure(side="left", fill="both", expand=True, padx=(0, 7))
        recent_events_box = panel(
            bottom_grid, "So‘nggi hodisalar",
            "Nazorat jurnalidagi eng yangi qaydlar",
        )
        recent_events_box.pack_configure(side="left", fill="both", expand=True, padx=(7, 0))

        def arrange_recent_panels(event) -> None:
            if event.width >= 900:
                recent_files_box.pack_configure(
                    side="left", fill="both", expand=True, padx=(0, 7),
                )
                recent_events_box.pack_configure(
                    side="left", fill="both", expand=True, padx=(7, 0),
                )
            else:
                recent_files_box.pack_configure(
                    side="top", fill="x", expand=False, padx=0,
                )
                recent_events_box.pack_configure(
                    side="top", fill="x", expand=False, padx=0,
                )

        bottom_grid.bind("<Configure>", arrange_recent_panels, add="+")
        self.dashboard_file_table = ttk.Treeview(
            recent_files_box, columns=("path", "hash"), show="headings", height=5,
        )
        self.dashboard_file_table.heading("path", text=_UI_SCREEN_BY_KEY["dashboard"]["panels"][3]["table"][0])
        self.dashboard_file_table.heading("hash", text=_UI_SCREEN_BY_KEY["dashboard"]["panels"][3]["table"][1])
        self.dashboard_file_table.column("path", width=190, minwidth=100, stretch=True)
        self.dashboard_file_table.column("hash", width=105, minwidth=80, stretch=False)
        self.dashboard_file_table.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.dashboard_event_table = ttk.Treeview(
            recent_events_box, columns=("time", "event", "path"), show="headings", height=5,
        )
        for col, label, width in (
            ("time", _UI_SCREEN_BY_KEY["dashboard"]["panels"][4]["table"][0], 80), ("event", _UI_SCREEN_BY_KEY["dashboard"]["panels"][4]["table"][1], 110), ("path", _UI_SCREEN_BY_KEY["dashboard"]["panels"][4]["table"][2], 120),
        ):
            self.dashboard_event_table.heading(col, text=label)
            self.dashboard_event_table.column(col, width=width, minwidth=70,
                                              stretch=col == "path")
        for table in (self.dashboard_file_table, self.dashboard_event_table):
            table.tag_configure("row_even", background=_UI_THEME["panel_alt"])
            table.tag_configure("row_odd", background=self.PANEL)
            table.tag_configure("empty", foreground=self.MUTED)
        self.dashboard_event_table.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        # Monitoring
        monitor = page("monitor", "REAL VAQT NAZORATI",
                       _UI_SCREEN_TITLES["monitor"],
                       "Kuzatuv manbasini tanlang va mahalliy yoki fon monitoringini boshqaring.")
        folder_panel = panel(monitor, "Kuzatuv manbasi",
                             "Etalon yaratish va monitoring uchun jild manzili")
        folder_line = tk.Frame(folder_panel, bg=self.PANEL)
        folder_line.pack(fill="x", padx=17, pady=(0, 12))
        ttk.Entry(folder_line, textvariable=self.folder).pack(side="left", fill="x", expand=True)
        ttk.Button(folder_line, text=_ui_action_text("monitor", "choose_folder", "Jildni tanlash  ↗"),
                   command=self._choose_folder).pack(side="left", padx=(8, 0))
        ttk.Button(folder_line, text=_ui_action_text("monitor", "exclusions", "Istisnolar"),
                   command=self._manage_exclusions).pack(side="left", padx=(8, 0))
        self.local_monitor_status_label = tk.Label(
            folder_panel, text="Mahalliy kuzatuv: O‘CHIQ", bg=self.PANEL,
            fg=self.MUTED, font=(self.FONT, 10, "bold"),
        )
        self.local_monitor_status_label.pack(anchor="w", padx=17, pady=(0, 10))
        local_actions = tk.Frame(folder_panel, bg=self.PANEL)
        local_actions.pack(fill="x", padx=17, pady=(0, 15))
        local_action_buttons = (
            ttk.Button(local_actions, text=_ui_action_text("monitor", "create_baseline", "①  Etalon yaratish"),
                       style="Accent.TButton", command=self._scan_baseline),
            ttk.Button(local_actions, text=_ui_action_text("monitor", "start_monitor", "▶  Monitoringni boshlash"),
                       command=self._start_monitor),
            ttk.Button(local_actions, text=_ui_action_text("monitor", "stop_monitor", "■  Monitoringni to‘xtatish"),
                       style="Danger.TButton", command=self._stop_monitor),
        )
        for column in range(3):
            local_actions.grid_columnconfigure(column, weight=1, uniform="local-actions")
        for index, button in enumerate(local_action_buttons):
            button.grid(row=0, column=index, sticky="ew", padx=(0, 5), pady=(0, 7))

        def arrange_local_actions(event) -> None:
            columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1
            for column in range(3):
                local_actions.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="local-actions" if column < columns else "",
                )
            for index, button in enumerate(local_action_buttons):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew", padx=(0, 5), pady=(0, 7),
                )

        local_actions.bind("<Configure>", arrange_local_actions, add="+")

        background = panel(monitor, "Fon monitoringi va avtomatlashtirish",
                           "Windows tizimiga kirishda avtomatik ishga tushirish")
        self.background_status_label = tk.Label(
            background, textvariable=self.background_status, bg=self.PANEL,
            fg=self.MUTED, font=(self.FONT, 9, "bold"),
        )
        self.background_status_label.pack(anchor="w", padx=17, pady=(0, 12))
        bg_actions = tk.Frame(background, bg=self.PANEL)
        bg_actions.pack(fill="x", padx=17, pady=(0, 15))
        bg_monitor_row = tk.Frame(bg_actions, bg=self.PANEL)
        bg_monitor_row.pack(fill="x")
        bg_monitor_buttons = (
            ttk.Button(bg_monitor_row, text=_ui_action_text("monitor", "start_background", "Fon kuzatuvini boshlash"),
                       style="Accent.TButton", command=self._start_background),
            ttk.Button(bg_monitor_row, text=_ui_action_text("monitor", "stop_background", "Fon kuzatuvini to‘xtatish"),
                       style="Danger.TButton", command=self._stop_background),
        )
        for column in range(2):
            bg_monitor_row.grid_columnconfigure(column, weight=1, uniform="background-monitor")
        for index, button in enumerate(bg_monitor_buttons):
            button.grid(row=0, column=index, sticky="ew", padx=(0, 8), pady=(0, 7))

        def arrange_background_monitor(event) -> None:
            columns = 2 if event.width >= 560 else 1
            for column in range(2):
                bg_monitor_row.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="background-monitor" if column < columns else "",
                )
            for index, button in enumerate(bg_monitor_buttons):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew", padx=(0, 8), pady=(0, 7),
                )

        bg_monitor_row.bind("<Configure>", arrange_background_monitor, add="+")
        bg_startup_row = tk.Frame(bg_actions, bg=self.PANEL)
        bg_startup_row.pack(fill="x", pady=(8, 0))
        bg_startup_buttons = (
            ttk.Button(bg_startup_row, text=_ui_action_text("monitor", "enable_autostart", "Avto-ishga tushirishni yoqish"),
                       command=self._install_autostart),
            ttk.Button(bg_startup_row, text=_ui_action_text("monitor", "disable_autostart", "Avto-ishga tushirishni o‘chirish"),
                       command=self._remove_autostart),
            ttk.Button(bg_startup_row, text=_ui_action_text("monitor", "worker_log", "Fon qaydlari"),
                       command=self._open_worker_log),
        )
        for column in range(3):
            bg_startup_row.grid_columnconfigure(column, weight=1, uniform="background-startup")
        for index, button in enumerate(bg_startup_buttons):
            button.grid(row=0, column=index, sticky="ew", padx=(0, 8), pady=(0, 7))

        def arrange_background_startup(event) -> None:
            columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1
            for column in range(3):
                bg_startup_row.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="background-startup" if column < columns else "",
                )
            for index, button in enumerate(bg_startup_buttons):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew", padx=(0, 8), pady=(0, 7),
                )

        bg_startup_row.bind("<Configure>", arrange_background_startup, add="+")

        # Files
        files = page("files", "SHA-256 YAXLITLIK NAZORATI",
                     _UI_SCREEN_TITLES["files"],
                     "Joriy etalon bazasiga kiritilgan fayllar va ularning SHA-256 qiymatlari.")
        files_box = panel(files, "Etalon fayllari",
                          "Ma’lumotlar bazasidagi haqiqiy yozuvlar")
        file_tools = tk.Frame(files_box, bg=self.PANEL)
        file_tools.pack(fill="x", padx=17, pady=(0, 10))
        file_search_row = tk.Frame(file_tools, bg=self.PANEL)
        file_search_row.pack(fill="x")
        self.file_search = tk.StringVar(value="")
        self._file_page = 0
        self._file_page_size = 500
        self._last_file_query = ""
        file_search_entry = ttk.Entry(file_search_row, textvariable=self.file_search, width=36)
        self.file_search_entry = file_search_entry
        file_search_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        file_search_entry.insert(0, "Fayl yoki manzilni qidirish...")
        file_search_entry.bind(
            "<FocusIn>",
            lambda _event: file_search_entry.delete(0, "end")
            if file_search_entry.get() == "Fayl yoki manzilni qidirish..." else None,
        )
        file_search_entry.bind(
            "<FocusOut>",
            lambda _event: file_search_entry.insert(0, "Fayl yoki manzilni qidirish...")
            if not file_search_entry.get().strip() else None,
        )
        file_search_entry.bind("<KeyRelease>", self._schedule_file_refresh)
        ttk.Button(
            file_search_row, text=_ui_action_text("files", "clear", "Tozalash"), command=self._clear_file_search,
        ).pack(side="left", padx=(0, 8))
        self.file_summary = tk.Label(
            file_search_row, text="Tayyor", bg=self.PANEL,
            fg=self.MUTED, font=(self.FONT, 10),
        )
        self.file_summary.pack(side="right", padx=(8, 0))

        def arrange_file_search(event) -> None:
            file_search_entry.configure(width=36 if event.width >= 900 else 24 if event.width >= 560 else 14)
            file_search_entry.pack_configure(fill="x", expand=True)
            self.file_summary.pack_configure(
                side="right" if event.width >= 760 else "bottom",
                anchor="w", padx=(8, 0),
                pady=(0, 0) if event.width >= 760 else (6, 0),
            )

        file_search_row.bind("<Configure>", arrange_file_search, add="+")
        file_actions = tk.Frame(file_tools, bg=self.PANEL)
        file_actions.pack(fill="x", pady=(8, 0))
        file_action_buttons = tk.Frame(file_actions, bg=self.PANEL)
        file_action_buttons.pack(side="left", fill="x", expand=True)
        file_refresh_button = ttk.Button(
            file_action_buttons, text=_ui_action_text("files", "refresh", "Ro‘yxatni yangilash"),
            command=self._refresh_files,
        )
        self.file_verify_button = ttk.Button(
            file_action_buttons, text=_ui_action_text("files", "verify_selected", "Tanlangan faylni tekshirish"),
            command=self._verify_selected_file,
        )
        file_rebuild_button = ttk.Button(
            file_action_buttons, text=_ui_action_text("files", "rebuild", "Etalonni qayta yaratish"),
            style="Accent.TButton", command=self._scan_baseline,
        )
        file_action_widgets = (file_refresh_button, self.file_verify_button, file_rebuild_button)
        for column in range(3):
            file_action_buttons.grid_columnconfigure(column, weight=1, uniform="file-actions")
        for index, button in enumerate(file_action_widgets):
            button.grid(row=0, column=index, sticky="ew", padx=(0, 5), pady=(0, 7))
        page_controls = tk.Frame(file_actions, bg=self.PANEL)
        page_controls.pack(side="right")
        self.file_prev_button = ttk.Button(
            page_controls, text="‹", width=3, command=self._previous_file_page,
        )
        self.file_prev_button.pack(side="left", padx=(0, 5))
        self.file_page_label = tk.Label(
            page_controls, text="1 / 1", bg=self.PANEL, fg=self.MUTED,
            font=(self.FONT, 8),
        )
        self.file_page_label.pack(side="left", padx=5)
        self.file_next_button = ttk.Button(
            page_controls, text="›", width=3, command=self._next_file_page,
        )
        self.file_next_button.pack(side="left", padx=(5, 0))

        def arrange_file_actions(event) -> None:
            columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1
            for column in range(3):
                file_action_buttons.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="file-actions" if column < columns else "",
                )
            for index, button in enumerate(file_action_widgets):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew", padx=(0, 5), pady=(0, 7),
                )
            page_controls.pack_configure(
                side="right" if event.width >= 760 else "bottom",
                anchor="e", pady=(0, 0) if event.width >= 760 else (6, 0),
            )

        file_actions.bind("<Configure>", arrange_file_actions, add="+")
        file_wrap = tk.Frame(files_box, bg=self.PANEL)
        file_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        file_cols = ("path", "size", "sha")
        self.file_table = ttk.Treeview(file_wrap, columns=file_cols, show="headings",
                                       height=14)
        for col, label, width in (
            ("path", _UI_SCREEN_BY_KEY["files"]["panels"][0]["table"][0], 560),
            ("size", _UI_SCREEN_BY_KEY["files"]["panels"][0]["table"][1], 100),
            ("sha", _UI_SCREEN_BY_KEY["files"]["panels"][0]["table"][2], 340),
        ):
            self.file_table.heading(col, text=label)
            self.file_table.column(col, width=width, minwidth=90,
                                   anchor="w", stretch=col == "path")
        self.file_table.tag_configure("empty", foreground=self.MUTED)
        self.file_table.tag_configure("row_even", background=_UI_THEME["panel_alt"])
        self.file_table.tag_configure("row_odd", background=self.PANEL)
        file_scroll = ttk.Scrollbar(file_wrap, orient="vertical",
                                    command=self.file_table.yview)
        file_scroll_x = ttk.Scrollbar(file_wrap, orient="horizontal",
                                      command=self.file_table.xview)
        self.file_table.configure(
            yscrollcommand=file_scroll.set, xscrollcommand=file_scroll_x.set,
        )
        file_scroll_x.pack(side="bottom", fill="x")
        self.file_table.pack(side="left", fill="both", expand=True)
        file_scroll.pack(side="right", fill="y")
        self.file_table.bind("<Double-1>", lambda _event: self._verify_selected_file())
        self.file_table.bind("<Button-3>", self._show_file_context_menu)

        # Events
        events = page("events", "NAZORAT JURNALI",
                      _UI_SCREEN_TITLES["events"],
                      "Fayl faoliyati, xavfsizlik ogohlantirishlari va tizim amallari.")
        events_box = panel(events, "Hodisalar jurnali",
                           "Barcha jurnal yozuvlari · 500 tadan sahifalar · eng yangi yozuvlar birinchi · qidiruv va xavf filtri tanlangan sahifaga qo‘llanadi")
        tools = tk.Frame(events_box, bg=self.PANEL)
        tools.pack(fill="x", padx=14, pady=(0, 7))
        self.event_search = tk.StringVar(value="")
        self.risk_filter = tk.StringVar(value="Barcha darajalar")
        search = ttk.Entry(tools, textvariable=self.event_search, width=27)
        search.pack(side="left", padx=(0, 8))
        self.search_entry = search
        search.insert(0, "Hodisani qidirish...")
        search.bind(
            "<FocusIn>",
            lambda _event: search.delete(0, "end")
            if search.get() == "Hodisani qidirish..." else None,
        )
        search.bind(
            "<FocusOut>",
            lambda _event: search.insert(0, "Hodisani qidirish...")
            if not search.get().strip() else None,
        )
        search.bind("<KeyRelease>", self._schedule_search_refresh)
        risk_select = ttk.Combobox(
            tools, textvariable=self.risk_filter, state="readonly", width=17,
            values=("Barcha darajalar", "JIDDIY", "YUQORI", "O‘RTA", "PAST", "ANIQLANMAGAN"),
        )
        risk_select.pack(side="left", padx=(0, 8))
        risk_select.bind("<<ComboboxSelected>>",
                         lambda _event: self._reset_event_page_and_refresh())
        self.event_summary = tk.Label(
            tools, text="Jurnal yuklanadi…", bg=self.PANEL,
            fg=self.MUTED, font=(self.FONT, 10), justify="left",
        )
        self.event_summary.pack(side="right", padx=(8, 0))

        def arrange_event_filters(event) -> None:
            search.configure(width=27 if event.width >= 900 else 18 if event.width >= 560 else 12)
            risk_select.configure(width=17 if event.width >= 900 else 14 if event.width >= 560 else 12)
            search.pack_configure(fill="x", expand=True)
            self.event_summary.pack_configure(
                side="right" if event.width >= 760 else "bottom",
                anchor="w", padx=(8, 0),
                pady=(0, 0) if event.width >= 760 else (6, 0),
            )

        tools.bind("<Configure>", arrange_event_filters, add="+")
        event_actions = tk.Frame(events_box, bg=self.PANEL)
        event_actions.pack(fill="x", padx=14, pady=(0, 10))
        event_action_buttons = tk.Frame(event_actions, bg=self.PANEL)
        event_action_buttons.pack(side="left", fill="x", expand=True)
        event_buttons = (
            ttk.Button(event_action_buttons, text=_ui_action_text("events", "refresh", "Yangilash"),
                       command=self._refresh_events),
            ttk.Button(event_action_buttons, text=_ui_action_text("events", "clear_filters", "Filtrlarni tozalash"),
                       command=self._clear_event_filters),
            ttk.Button(event_action_buttons, text=_ui_action_text("events", "restore_event", "Tanlangan faylni tiklash"),
                       command=self._restore_selected_event),
            ttk.Button(event_action_buttons, text=_ui_action_text("events", "export", "CSV eksport"),
                       command=self._export),
        )
        for column in range(4):
            event_action_buttons.grid_columnconfigure(column, weight=1, uniform="event-actions")
        for index, button in enumerate(event_buttons):
            button.grid(row=0, column=index, sticky="ew", padx=(0, 5), pady=(0, 7))
        event_page_controls = tk.Frame(event_actions, bg=self.PANEL)
        event_page_controls.pack(side="right")
        self.event_prev_button = ttk.Button(
            event_page_controls, text="‹", width=3, command=self._previous_event_page,
        )
        self.event_prev_button.pack(side="left", padx=(0, 5))
        self.event_page_label = tk.Label(
            event_page_controls, text="1 / 1", bg=self.PANEL, fg=self.MUTED,
            font=(self.FONT, 10, "bold"), padx=5,
        )
        self.event_page_label.pack(side="left", padx=5)
        self.event_next_button = ttk.Button(
            event_page_controls, text="›", width=3, command=self._next_event_page,
        )
        self.event_next_button.pack(side="left", padx=(5, 0))

        def arrange_event_actions(event) -> None:
            columns = 4 if event.width >= 1050 else 2 if event.width >= 620 else 1
            for column in range(4):
                event_action_buttons.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="event-actions" if column < columns else "",
                )
            for index, button in enumerate(event_buttons):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew", padx=(0, 5), pady=(0, 7),
                )
            event_page_controls.pack_configure(
                side="right" if event.width >= 760 else "bottom",
                anchor="e", pady=(0, 0) if event.width >= 760 else (6, 0),
            )

        event_actions.bind("<Configure>", arrange_event_actions, add="+")
        event_wrap = tk.Frame(events_box, bg=self.PANEL)
        event_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        columns = ("event_id", "time", "type", "risk", "path", "hash")
        self.table = ttk.Treeview(event_wrap, columns=columns, show="headings",
                                  selectmode="browse", height=16)
        headings = (
            ("event_id", _UI_SCREEN_BY_KEY["events"]["panels"][0]["table"][0], 60), ("time", _UI_SCREEN_BY_KEY["events"]["panels"][0]["table"][1], 155),
            ("type", _UI_SCREEN_BY_KEY["events"]["panels"][0]["table"][2], 145), ("risk", _UI_SCREEN_BY_KEY["events"]["panels"][0]["table"][3], 115),
            ("path", _UI_SCREEN_BY_KEY["events"]["panels"][0]["table"][4], 430), ("hash", _UI_SCREEN_BY_KEY["events"]["panels"][0]["table"][5], 260),
        )
        for col, label, width in headings:
            self.table.heading(col, text=label.upper())
            self.table.column(col, width=width, minwidth=80 if col != "event_id" else 45,
                              anchor="w", stretch=col == "path")
        event_scroll = ttk.Scrollbar(event_wrap, orient="vertical",
                                     command=self.table.yview)
        event_scroll_x = ttk.Scrollbar(event_wrap, orient="horizontal",
                                       command=self.table.xview)
        self.table.configure(
            yscrollcommand=event_scroll.set, xscrollcommand=event_scroll_x.set,
        )
        event_scroll_x.pack(side="bottom", fill="x")
        self.table.pack(side="left", fill="both", expand=True)
        event_scroll.pack(side="right", fill="y")
        self.table.tag_configure("critical", foreground="#ff7188")
        self.table.tag_configure("high", foreground="#ff9b72")
        self.table.tag_configure("medium", foreground="#f5c66a")
        self.table.tag_configure("low", foreground=self.ACCENT)
        self.table.tag_configure("unknown", foreground=self.MUTED)
        # Risk ranglari saqlanadi; oxirgi tag faqat qator fonini belgilaydi.
        self.table.tag_configure("row_even", background=_UI_THEME["panel_alt"])
        self.table.tag_configure("row_odd", background=self.PANEL)
        self.table.bind("<Double-1>", self._show_selected_event)
        self.table.bind("<Button-3>", self._show_event_context_menu)
        search.bind("<Control-a>", self._select_all_search)

        # Security
        security = page("security", "HIMOYA MARKAZI",
                        _UI_SCREEN_TITLES["security"],
                        "Etalon, audit jurnali va himoya sozlamalarining yaxlitligini tekshiring.")
        security_status_banner = tk.Frame(
            security, bg="#14243A", highlightthickness=1,
            highlightbackground="#28534B",
        )
        security_status_banner.pack(fill="x", pady=(0, 16))
        security_status_icon = tk.Label(
            security_status_banner, text="⬡", bg="#183B36", fg=self.ACCENT,
            font=(self.FONT, 16, "bold"), width=3, pady=7,
        )
        security_status_icon.pack(side="left", padx=(12, 10), pady=10)
        security_status_text = tk.Frame(security_status_banner, bg="#14243A")
        security_status_text.pack(side="left", fill="x", expand=True, pady=10)
        tk.Label(
            security_status_text, text="Himoya tekshiruvi agent ulangach bajariladi",
            bg="#14243A", fg=self.TEXT, font=(self.FONT, 11, "bold"),
        ).pack(anchor="w")
        security_status_description = tk.Label(
            security_status_text,
            text="Himoya modullari holati Windows ilovasining haqiqiy tekshiruv natijalaridan olinadi.",
            bg="#14243A", fg=self.MUTED, font=(self.FONT, 10),
            justify="left", anchor="w", wraplength=760,
        )
        security_status_description.pack(anchor="w", pady=(2, 0))
        fit_wrapping_label(security_status_description, security_status_text, inset=10)
        tk.Label(
            security_status_banner, text="AGENT KUTILMOQDA", bg="#14243A",
            fg=self.ACCENT, font=(self.FONT, 10, "bold"),
        ).pack(side="right", padx=17)
        integrity_box = panel(security, "Yaxlitlik nazorati",
                              "Etalon va jurnal imzolarini tekshiring yoki tanlangan jilddagi fayllarni to‘liq solishtiring")
        security_actions = tk.Frame(integrity_box, bg=self.PANEL)
        security_actions.pack(fill="x", padx=17, pady=(0, 15))
        security_actions.grid_columnconfigure(0, weight=1, uniform="security-actions")
        security_actions.grid_columnconfigure(1, weight=1, uniform="security-actions")
        security_verify_button = ttk.Button(
            security_actions,
            text=_ui_action_text("security", "verify_signatures", "✓  Etalon va jurnal imzolarini tekshirish"),
            style="Accent.TButton", command=self._verify_integrity,
        )
        security_verify_button.grid(row=0, column=0, sticky="ew", padx=(0, 5))
        security_full_scan = ttk.Button(
            security_actions,
            text=_ui_action_text("security", "full_scan", "⌕  Fayllarni etalon bilan to‘liq solishtirish"),
            command=self._scan_files_against_baseline,
        )
        security_full_scan.grid(row=0, column=1, sticky="ew", padx=(5, 0))
        self.full_scan_buttons.append(security_full_scan)
        security_buttons = (security_verify_button, security_full_scan)

        def arrange_security_actions(event) -> None:
            columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1
            for column in range(3):
                security_actions.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="security-actions" if column < columns else "",
                )
            for index, button in enumerate(security_buttons):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew", padx=(0, 5) if index % columns == 0 else (5, 0),
                    pady=(0, 7),
                )

        security_actions.bind("<Configure>", arrange_security_actions, add="+")
        modules_box = panel(security, "Himoya qatlamlari",
                            "Holatlar haqiqiy tekshiruv natijasiga ko‘ra yangilanadi")
        self.security_status_labels: dict[str, tk.Label] = {}
        for key, (label, detail, initial_status) in zip(
            ("baseline", "journal", "backup", "acl"),
            _UI_SCREEN_BY_KEY["security"]["panels"][1]["statusRows"],
        ):
            line = tk.Frame(modules_box, bg=self.PANEL)
            line.pack(fill="x", padx=17, pady=6)
            dot = tk.Label(line, text="●", bg=self.PANEL, fg=self.MUTED,
                           font=(self.FONT, 10))
            dot.pack(side="left", padx=(0, 10))
            text_block = tk.Frame(line, bg=self.PANEL)
            text_block.pack(side="left", fill="x", expand=True)
            tk.Label(text_block, text=label, bg=self.PANEL, fg=self.TEXT,
                     font=(self.FONT, 10, "bold")).pack(anchor="w")
            detail_label = tk.Label(
                text_block, text=detail, bg=self.PANEL, fg=self.MUTED,
                font=(self.FONT, 9), justify="left", anchor="w",
                wraplength=640,
            )
            detail_label.pack(anchor="w", fill="x", pady=(2, 0))
            text_block.bind(
                "<Configure>",
                lambda event, target=detail_label: target.configure(
                    wraplength=max(180, event.width - 8)
                ),
                add="+",
            )
            state = tk.Label(line, text=initial_status, bg=self.PANEL, fg=self.MUTED,
                             font=(self.FONT, 10, "bold"))
            state.pack(side="right", padx=(8, 0))
            self.security_status_labels[key] = state
            setattr(self, f"_security_dot_{key}", dot)
        ttk.Button(modules_box, text=_ui_action_text("security", "exclusions", "Istisnolarni boshqarish"),
                   command=self._manage_exclusions).pack(anchor="w", padx=17, pady=(10, 15))

        # Backups
        backup = page("backup", "TIKLASH VA ZAXIRA",
                      _UI_SCREEN_TITLES["backup"],
                      "Himoyalangan zaxirani yaratish, tekshirish yoki tasdiqlangan nusxadan tiklash.")
        backup_heading = backup.winfo_children()[0]
        backup_header_actions = tk.Frame(backup_heading, bg=self.BG)
        backup_header_actions.pack(side="right", anchor="e")
        backup_status_panel = panel(
            backup, "Himoyalangan zaxira",
            "Baza, DPAPI kaliti, jurnal himoyasi va istisnolar birgalikda saqlanadi",
        )
        backup_status = tk.Frame(
            backup_status_panel, bg="#14243A", highlightthickness=1,
            highlightbackground="#28534B",
        )
        backup_status.pack(fill="x", pady=(0, 16))
        backup_status_icon = tk.Label(
            backup_status, text="▣", bg="#183B36", fg=self.ACCENT,
            font=(self.FONT, 16, "bold"), width=3, pady=7,
        )
        backup_status_icon.pack(side="left", padx=(12, 10), pady=10)
        backup_status_text = tk.Frame(backup_status, bg="#14243A")
        backup_status_text.pack(side="left", fill="x", expand=True, pady=10)
        tk.Label(
            backup_status_text, text="Shifrlash va tiklash holati",
            bg="#14243A", fg=self.TEXT, font=(self.FONT, 11, "bold"),
        ).pack(anchor="w")
        backup_status_description = tk.Label(
            backup_status_text,
            text="Arxiv AES-256-GCM bilan shifrlanadi, himoya kaliti Windows DPAPI orqali saqlanadi.",
            bg="#14243A", fg=self.MUTED, font=(self.FONT, 10),
            justify="left", anchor="w", wraplength=760,
        )
        backup_status_description.pack(anchor="w", pady=(2, 0))
        fit_wrapping_label(backup_status_description, backup_status_text, inset=10)
        tk.Label(
            backup_status, text="AES-256-GCM", bg="#14243A", fg="#72E5B7",
            font=(self.FONT, 10, "bold"),
        ).pack(side="right", padx=17)
        for column in range(3):
            backup_header_actions.grid_columnconfigure(column, weight=1, uniform="backup-header-actions")
        backup_action_buttons = (
            ttk.Button(
                backup_header_actions,
                text=_ui_action_text("backup", "create_backup", "＋  Himoyalangan zaxira yaratish"),
                style="Accent.TButton", command=self._export_secure_backup,
            ),
            ttk.Button(
                backup_header_actions,
                text=_ui_action_text("backup", "verify_backup", "✓  Zaxira arxivini tekshirish"),
                command=self._verify_secure_backup,
            ),
            ttk.Button(
                backup_header_actions,
                text=_ui_action_text("backup", "restore_backup", "↻  Zaxiradan to‘liq tiklash"),
                style="Danger.TButton", command=self._restore_secure_backup,
            ),
        )
        for index, button in enumerate(backup_action_buttons):
            button.grid(row=0, column=index, sticky="ew", padx=(0, 5) if index == 0 else (5, 0) if index == 2 else 5)

        def arrange_backup_actions(event) -> None:
            columns = 3 if event.width >= 430 else 2 if event.width >= 280 else 1
            for column in range(3):
                backup_header_actions.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="backup-header-actions" if column < columns else "",
                )
            for index, button in enumerate(backup_action_buttons):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew", padx=(0, 5) if index % columns == 0 else (5, 0),
                    pady=(0, 6),
                )

        backup_header_actions.bind("<Configure>", arrange_backup_actions, add="+")
        backup_history_box = panel(
            backup, "Zaxira amallari tarixi",
            "Jurnaldagi eng so‘nggi 30 ta zaxira yaratish, tekshirish va tiklash amali",
        )
        backup_history_tools = tk.Frame(backup_history_box, bg=self.PANEL)
        backup_history_tools.pack(fill="x", padx=12, pady=(0, 8))
        ttk.Button(backup_history_tools, text=_ui_action_text("backup", "refresh", "Tarixni yangilash"),
                   command=self._refresh_backup_history).pack(side="left")
        self.backup_history_table = ttk.Treeview(
            backup_history_box, columns=("time", "action", "path"),
            show="headings", height=6,
        )
        self.backup_history_table.tag_configure("row_even", background=_UI_THEME["panel_alt"])
        self.backup_history_table.tag_configure("row_odd", background=self.PANEL)
        for col, label, width in (
            ("time", _UI_SCREEN_BY_KEY["backup"]["panels"][1]["table"][0], 155),
            ("action", _UI_SCREEN_BY_KEY["backup"]["panels"][1]["table"][1], 190),
            ("path", _UI_SCREEN_BY_KEY["backup"]["panels"][1]["table"][2], 390),
        ):
            self.backup_history_table.heading(col, text=label)
            self.backup_history_table.column(col, width=width, minwidth=80,
                                             stretch=col == "path")
        backup_history_wrap = tk.Frame(backup_history_box, bg=self.PANEL)
        backup_history_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        backup_history_y = ttk.Scrollbar(
            backup_history_wrap, orient="vertical", command=self.backup_history_table.yview,
        )
        backup_history_x = ttk.Scrollbar(
            backup_history_wrap, orient="horizontal", command=self.backup_history_table.xview,
        )
        self.backup_history_table.configure(
            yscrollcommand=backup_history_y.set, xscrollcommand=backup_history_x.set,
        )
        backup_history_x.pack(side="bottom", fill="x")
        self.backup_history_table.pack(side="left", fill="both", expand=True)
        backup_history_y.pack(side="right", fill="y")

        # Reports
        reports = page("reports", "HISOBOTLAR",
                       _UI_SCREEN_TITLES["reports"],
                       "Xavfsizlik hodisalari va audit ma’lumotlarini eksport qiling.")
        report_stats = tk.Frame(reports, bg=self.BG)
        report_stats.pack(fill="x", pady=(0, 16))
        for col in range(4):
            report_stats.grid_columnconfigure(col, weight=1, uniform="report-stats")
        self.report_metric_files = self._metric(
            report_stats, _UI_SCREEN_BY_KEY["reports"]["metrics"][0][0], "—", _UI_SCREEN_BY_KEY["reports"]["metrics"][0][2], self.BLUE, 0,
        )
        self.report_metric_events = self._metric(
            report_stats, _UI_SCREEN_BY_KEY["reports"]["metrics"][1][0], "—", _UI_SCREEN_BY_KEY["reports"]["metrics"][1][2], self.ACCENT, 1,
        )
        self.report_metric_baseline = self._metric(
            report_stats, _UI_SCREEN_BY_KEY["reports"]["metrics"][2][0], "—", _UI_SCREEN_BY_KEY["reports"]["metrics"][2][2], self.YELLOW, 2,
        )
        self.report_metric_journal = self._metric(
            report_stats, _UI_SCREEN_BY_KEY["reports"]["metrics"][3][0], "—", _UI_SCREEN_BY_KEY["reports"]["metrics"][3][2], self.PURPLE, 3,
        )

        def arrange_report_metrics(event) -> None:
            columns = 4 if event.width >= 1100 else 2 if event.width >= 720 else 1
            for column in range(4):
                report_stats.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="report-stats" if column < columns else "",
                )
            for index, card in enumerate(getattr(report_stats, "_metric_cards", [])):
                card.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="nsew",
                )

        report_stats.bind("<Configure>", arrange_report_metrics, add="+")
        report_box = panel(reports, "Audit hisoboti",
                           "CSV, JSON va HTML hisobotlar HMAC tekshiruvidan o‘tgan haqiqiy jurnal yozuvlaridan tuziladi")
        report_actions = tk.Frame(report_box, bg=self.PANEL)
        report_actions.pack(fill="x", padx=17, pady=(0, 15))
        for column in range(2):
            report_actions.grid_columnconfigure(column, weight=1, uniform="report-actions")
        report_buttons = (
            ttk.Button(
                report_actions,
                text=_ui_action_text("reports", "export_csv", "↓  Hodisalar hisobotini CSV formatida saqlash"),
                style="Accent.TButton", command=self._export,
            ),
            ttk.Button(
                report_actions,
                text=_ui_action_text("reports", "export_json", "JSON  Hodisalar hisobotini saqlash"),
                command=self._export_json,
            ),
            ttk.Button(
                report_actions,
                text=_ui_action_text("reports", "export_html", "HTML  Brauzer uchun xavfsizlik hisoboti"),
                command=self._export_html,
            ),
            ttk.Button(
                report_actions,
                text=_ui_action_text("reports", "export_pdf", "PDF  Mustaqil xavfsizlik hisobotini saqlash"),
                command=self._export_pdf,
            ),
            ttk.Button(
                report_actions,
                text=_ui_action_text("reports", "export_baseline", "▤  Etalon fayllari ro‘yxatini CSV formatida saqlash"),
                command=self._export_baseline,
            ),
        )
        for action_index, button in enumerate(report_buttons):
            button.grid(
                row=action_index // 2, column=action_index % 2, sticky="ew",
                padx=(0 if action_index % 2 == 0 else 5, 5),
                pady=(0, 7),
            )

        def arrange_report_actions(event) -> None:
            columns = 3 if event.width >= 900 else 2 if event.width >= 560 else 1
            for column in range(3):
                report_actions.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="report-actions" if column < columns else "",
                )
            for index, button in enumerate(report_buttons):
                button.grid_configure(
                    row=index // columns, column=index % columns,
                    sticky="ew",
                    padx=(0, 5) if index % columns == 0 else (5, 0),
                    pady=(0, 7),
                )

        report_actions.bind("<Configure>", arrange_report_actions, add="+")

        # Settings
        settings = page("settings", "DASTUR SOZLAMALARI",
                        _UI_SCREEN_TITLES["settings"],
                        "Kuzatuv istisnolari va Windows bilan avtomatik ishga tushirish.")
        exclusion_box = panel(settings, "Kuzatuv istisnolari",
                              "Imzolangan istisnolar ro‘yxatini ko‘rish va boshqarish")
        self.exclusion_summary = tk.Label(
            exclusion_box, text="", bg=self.PANEL, fg=self.MUTED,
            font=(self.FONT, 10), justify="left", anchor="w",
        )
        self.exclusion_summary.pack(fill="x", padx=17, pady=(0, 10))
        ttk.Button(exclusion_box, text=_ui_action_text("settings", "exclusions", "Istisnolarni boshqarish"),
                   command=self._manage_exclusions).pack(anchor="w", padx=17, pady=(0, 15))
        startup_box = panel(settings, "Windows avtomatik ishga tushirish",
                            "Avtomatik ishga tushirish faqat tekshirilgan etalon bilan yoqiladi")
        startup_row = tk.Frame(startup_box, bg=self.PANEL)
        startup_row.pack(fill="x", padx=17, pady=(0, 15))
        ttk.Button(startup_row, text=_ui_action_text("settings", "enable_autostart", "Yoqish"), command=self._install_autostart).pack(side="left")
        ttk.Button(startup_row, text=_ui_action_text("settings", "disable_autostart", "O‘chirish"), command=self._remove_autostart).pack(
            side="left", padx=8)
        self.autostart_status_label = tk.Label(
            startup_box, text="Oxirgi amal natijasi: hali tekshirilmagan",
            bg=_UI_THEME["entry_background"], fg=self.MUTED, font=(self.FONT, 10, "bold"),
            padx=11, pady=8, anchor="w",
        )
        self.autostart_status_label.pack(anchor="w", padx=17, pady=(0, 8))
        fit_wrapping_label(self.autostart_status_label, startup_box)
        ttk.Button(
            startup_box,
            text=_ui_action_text("settings", "refresh_autostart", "Holatni yangilash"),
            command=self._refresh_autostart_status_from_button,
        ).pack(anchor="w", padx=17, pady=(0, 14))

        worker_log_box = panel(
            settings, "Fon kuzatuvi qaydlari",
            "Mustaqil fon jarayonining ishga tushishi, holati va xatoliklarini mahalliy qaydlardan ko‘rish",
        )
        worker_log_info = tk.Label(
            worker_log_box,
            text="Fon kuzatuvi alohida jarayonda ishlaydi. Qaydlar ushbu kompyuterda saqlanadi; ularni ochish uchun tashqi server talab qilinmaydi.",
            bg=self.PANEL, fg=self.MUTED, wraplength=760, justify="left",
            font=(self.FONT, 11),
        )
        worker_log_info.pack(anchor="w", padx=17, pady=(0, 8))
        fit_wrapping_label(worker_log_info, worker_log_box)
        self.worker_log_summary = tk.Label(
            worker_log_box, text="Qayd fayli holati tekshirilmoqda…",
            bg=_UI_THEME["entry_background"], fg=self.MUTED, font=(self.FONT, 9, "bold"),
            justify="left", anchor="w", padx=11, pady=8,
        )
        self.worker_log_summary.pack(anchor="w", padx=17, pady=(0, 10))
        fit_wrapping_label(self.worker_log_summary, worker_log_box)
        log_actions = tk.Frame(worker_log_box, bg=self.PANEL)
        log_actions.pack(fill="x", padx=17, pady=(0, 15))
        ttk.Button(log_actions, text=_ui_action_text("settings", "worker_log", "Fon qaydlari faylini ochish"), command=self._open_worker_log).pack(side="left")
        ttk.Button(log_actions, text=_ui_action_text("settings", "refresh_worker_log", "Yangilash"), command=self._refresh_worker_log_summary).pack(side="left", padx=(8, 0))

        data_box = panel(
            settings, "Mahalliy ma’lumotlar joylashuvi",
            "Barcha asosiy ma’lumotlar ushbu Windows foydalanuvchi profilida saqlanadi",
        )
        data_path_label = tk.Label(
            data_box, text=f"Saqlash jildi: {APP_DATA_DIR}",
            bg=self.PANEL, fg=self.MUTED, wraplength=760, justify="left",
            font=(self.FONT, 9),
        )
        data_path_label.pack(anchor="w", padx=17, pady=(0, 5))
        fit_wrapping_label(data_path_label, data_box)
        data_files_label = tk.Label(
            data_box, text=f"Ma’lumotlar bazasi: {DATABASE_PATH.name}  ·  Dastur qaydlari: {LOG_PATH.name}",
            bg=self.PANEL, fg=self.MUTED, wraplength=760, justify="left",
            font=(self.FONT, 9),
        )
        data_files_label.pack(anchor="w", padx=17, pady=(0, 10))
        fit_wrapping_label(data_files_label, data_box)
        ttk.Button(
            data_box, text=_ui_action_text("settings", "open_data_folder", "Saqlash jildini ochish"),
            command=self._open_data_folder,
        ).pack(anchor="w", padx=17, pady=(0, 15))

        app_log_box = panel(
            settings, "Dastur qaydlari",
            "INTEGRIX ishga tushishi va ichki xatolar haqidagi mahalliy qaydlar",
        )
        ttk.Button(
            app_log_box, text=_ui_action_text("settings", "open_app_log", "Dastur qaydlarini ochish"),
            command=self._open_application_log,
        ).pack(anchor="w", padx=17, pady=(0, 15))

        advanced_box = panel(
            settings, "Kengaytirilgan himoya sozlamalari",
            "Majburiy kriptografik himoya qatlamlari va ularning amaldagi sozlamalari",
        )
        advanced_note = tk.Label(
            advanced_box,
            text="Bu himoya mexanizmlari xavfsizlik uchun majburiy. Ularni o‘chirish yoki zaiflashtirish mumkin emas; amaldagi holatni Xavfsizlik markazida tekshirishingiz mumkin.",
            bg=self.PANEL, fg=self.MUTED, font=(self.FONT, 9),
            justify="left", anchor="w", wraplength=760,
        )
        advanced_note.pack(fill="x", padx=17, pady=(0, 10))
        fit_wrapping_label(advanced_note, advanced_box)
        advanced_grid = tk.Frame(advanced_box, bg=self.PANEL)
        advanced_grid.pack(fill="x", padx=17, pady=(0, 12))
        advanced_settings = (
            ("Fayl xesh algoritmi", "SHA-256"),
            ("Jurnal imzosi", "HMAC-SHA256"),
            ("Zaxira shifrlash", "AES-256-GCM"),
            ("Kalit himoyasi", "Windows DPAPI"),
            ("Etalon-jild bog‘lanishi", "Tekshiriladi"),
            ("Jurnal yaxlitligi", "Zanjirli nazorat"),
        )
        advanced_cards: list[tk.Frame] = []
        for setting_title, setting_value in advanced_settings:
            item = tk.Frame(advanced_grid, bg=_UI_THEME["panel_alt"])
            advanced_cards.append(item)
            tk.Label(
                item, text=setting_title, bg=_UI_THEME["panel_alt"],
                fg=self.MUTED, font=(self.FONT, 9), anchor="w",
            ).pack(anchor="w", padx=12, pady=(9, 2))
            tk.Label(
                item, text=setting_value, bg=_UI_THEME["panel_alt"],
                fg=self.ACCENT, font=(self.FONT, 10, "bold"), anchor="w",
            ).pack(anchor="w", padx=12, pady=(0, 9))

        def arrange_advanced_settings(event) -> None:
            columns = 2 if event.width >= 760 else 1
            for column in range(2):
                advanced_grid.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                    uniform="advanced-settings" if column < columns else "",
                )
            for index, item in enumerate(advanced_cards):
                item.grid(
                    row=index // columns, column=index % columns,
                    sticky="ew", padx=(0, 8), pady=(0, 8),
                )

        advanced_grid.bind("<Configure>", arrange_advanced_settings, add="+")
        ttk.Button(
            advanced_box,
            text=_ui_action_text("settings", "open_security_center", "Xavfsizlik markaziga o‘tish"),
            command=lambda: self._show_page("security"),
        ).pack(anchor="w", padx=17, pady=(0, 15))

        # About
        about = page("about", "INTEGRIX HAQIDA",
                     _UI_SCREEN_TITLES["about"],
                     "INTEGRIX — fayllar yaxlitligi va tahdidlarni kuzatish tizimi.")
        about_box = panel(about, "INTEGRIX",
                          f"Fayl yaxlitligi nazorati  ·  {APP_VERSION}-versiya")
        about_features = tk.Frame(about_box, bg=self.PANEL)
        about_features.pack(fill="x", padx=17, pady=(0, 12))
        feature_chips: list[tk.Label] = []
        for feature in ("SHA-256", "HMAC himoyasi", "AES-256-GCM", "Windows DPAPI"):
            chip = tk.Label(
                about_features, text=feature, bg="#1A2B45", fg="#AFC5F5",
                padx=10, pady=5, font=(self.FONT, 9, "bold"),
            )
            feature_chips.append(chip)

        def arrange_feature_chips(event) -> None:
            columns = 4 if event.width >= 620 else 2 if event.width >= 360 else 1
            for column in range(4):
                about_features.grid_columnconfigure(
                    column, weight=1 if column < columns else 0,
                )
            for index, chip in enumerate(feature_chips):
                chip.grid(
                    row=index // columns, column=index % columns,
                    sticky="w", padx=(0, 7), pady=2,
                )

        about_features.bind("<Configure>", arrange_feature_chips, add="+")
        tk.Label(about_box, text="SHA-256  ·  Haqiqiy vaqtdagi kuzatuv  ·  AES-256-GCM",
                 bg=self.PANEL, fg="#aebcff",
                 font=(self.FONT, 10, "bold")).pack(anchor="w", padx=17, pady=(0, 10))
        about_description = tk.Label(
            about_box,
            text="INTEGRIX fayl va papkalarning yaxlitligini nazorat qilish, o‘zgarishlarni aniqlash, xavfsizlik hodisalarini qayd etish hamda himoyalangan zaxira nusxalarini yaratish uchun ishlab chiqilgan.",
            bg=self.PANEL, fg=self.MUTED, wraplength=760, justify="left",
            font=(self.FONT, 9),
        )
        about_description.pack(anchor="w", padx=17, pady=(0, 16))
        fit_wrapping_label(about_description, about_box)
        about_license = tk.Label(
            about_box,
            text="Mustaqil va bepul dastur. Litsenziya, akkaunt, obuna, internet yoki server talab qilinmaydi. Ma’lumotlar faqat ushbu kompyuterda saqlanadi.",
            bg=self.PANEL, fg=self.ACCENT, wraplength=760, justify="left",
            font=(self.FONT, 10, "bold"),
        )
        about_license.pack(anchor="w", padx=17, pady=(0, 16))
        fit_wrapping_label(about_license, about_box)
        tk.Label(about_box, text="Loyiha muallifi: BAXTIYOR NAJIMOV",
                 bg=self.PANEL, fg=self.TEXT,
                 font=(self.FONT, 9, "bold")).pack(anchor="w", padx=17, pady=(0, 18))

        compatibility_box = panel(
            about, "Windows muhiti mosligi",
            "Windows versiyasi, Python arxitekturasi va ishga tushirish huquqlarini tekshirish",
        )
        self.compatibility_summary = tk.Label(
            compatibility_box, text="Muhit holati hali tekshirilmagan",
            bg=self.PANEL, fg=self.MUTED, font=(self.FONT, 9), justify="left",
        )
        self.compatibility_summary.pack(anchor="w", padx=17, pady=(0, 10))
        fit_wrapping_label(self.compatibility_summary, compatibility_box)
        ttk.Button(
            compatibility_box,
            text=_ui_action_text("about", "windows_compatibility", "Windows muhitini tekshirish"),
            command=self._show_windows_compatibility,
        ).pack(anchor="w", padx=17, pady=(0, 15))
        self.folder_access_summary = tk.Label(
            compatibility_box, text="Tanlangan jild ruxsati hali tekshirilmagan",
            bg=self.PANEL, fg=self.MUTED, font=(self.FONT, 8), justify="left",
            wraplength=760,
        )
        self.folder_access_summary.pack(anchor="w", padx=17, pady=(0, 9))
        fit_wrapping_label(self.folder_access_summary, compatibility_box)
        ttk.Button(
            compatibility_box,
            text=_ui_action_text("about", "folder_permissions", "Tanlangan jild ruxsatlarini tekshirish"),
            command=self._check_selected_folder_access,
        ).pack(anchor="w", padx=17, pady=(0, 15))

        status_row = tk.Frame(main, bg="#0d1421")
        status_row.pack(side="bottom", fill="x")
        self.status_bar = tk.Label(status_row, textvariable=self.status, anchor="w",
                                   bg="#0d1421", fg=self.MUTED,
                                   padx=14, pady=8, font=(self.FONT, 8))
        self.status_bar.pack(side="left", fill="x", expand=True)

        def fit_status_bar(event) -> None:
            self.status_bar.configure(wraplength=max(260, event.width - 28))

        status_row.bind("<Configure>", fit_status_bar, add="+")
        self.scan_progress = ttk.Progressbar(
            status_row, mode="indeterminate", length=128,
            style="INTEGRIX.Horizontal.TProgressbar",
        )
        for shortcut_index, page_key in enumerate(
            ("dashboard", "monitor", "files", "events", "security", "backup", "reports", "settings", "about"),
            start=1,
        ):
            self.root.bind(
                f"<Control-Key-{shortcut_index}>",
                lambda event, target=page_key: self._shortcut_if_not_typing(
                    event, lambda: self._show_page(target)
                ),
            )
        self.root.bind("<F1>", lambda _event: self._show_help())
        self.root.bind("<F2>", lambda event: self._shortcut_if_not_typing(event, self._scan_baseline))
        self.root.bind("<F5>", lambda event: self._shortcut_if_not_typing(
            event, lambda: (self._refresh_events(), self._refresh_files(),
                            self._refresh_dashboard_activity(), self._update_metrics())
        ))
        self.root.bind("<F6>", lambda event: self._shortcut_if_not_typing(event, self._start_monitor))
        self.root.bind("<Shift-F6>", lambda event: self._shortcut_if_not_typing(event, self._stop_monitor))
        self.root.bind("<F7>", lambda event: self._shortcut_if_not_typing(event, self._start_background))
        self.root.bind("<Shift-F7>", lambda event: self._shortcut_if_not_typing(event, self._stop_background))
        self.root.bind("<F8>", lambda event: self._shortcut_if_not_typing(event, self._verify_integrity))
        self.root.bind("<F9>", lambda event: self._shortcut_if_not_typing(event, self._verify_secure_backup))
        self.root.bind("<F10>", lambda event: self._shortcut_if_not_typing(event, self._manage_exclusions))
        self.root.bind("<Control-f>", lambda event: self._shortcut_if_not_typing(event, self._focus_event_search))
        self.root.bind("<Control-l>", lambda event: self._shortcut_if_not_typing(event, self._focus_event_search))
        self.root.bind("<Control-a>", self._select_all_search)
        self.root.bind("<Control-e>", lambda event: self._shortcut_if_not_typing(event, self._export))
        self.root.bind("<Control-r>", lambda event: self._shortcut_if_not_typing(event, self._restore_selected_event))
        self.root.bind("<Control-c>", self._copy_path_shortcut)
        self.root.bind("<Control-Shift-C>", self._copy_hash_shortcut)
        self.root.bind("<Control-Shift-S>", lambda event: self._shortcut_if_not_typing(event, self._scan_baseline))
        self.root.bind("<Control-Shift-B>", lambda event: self._shortcut_if_not_typing(event, self._export_secure_backup))
        self.root.bind("<Escape>", lambda event: self._shortcut_if_not_typing(
            event, self._clear_event_filters if self.current_page == "events" else lambda: None
        ))
        self.root.bind_all("<MouseWheel>", self._on_page_mousewheel, add="+")
        self._show_page("dashboard")
        self._refresh_files()
        self._update_metrics()
        self._update_exclusion_summary()

    def _show_page(self, key: str) -> None:
        if key not in self.pages:
            return
        self.current_page = key
        for frame in self.pages.values():
            frame.pack_forget()
        self.pages[key].pack(fill="both", expand=True)
        self.page_canvas.yview_moveto(0)
        # Breadcrumb nomlari ham W/W va Windows uchun yagona shartnomadan olinadi.
        self.page_crumb.config(text=_UI_SCREEN_TITLES[key])
        if hasattr(self, "topbar_updated_label"):
            self.topbar_updated_label.configure(
                text=f"Yangilandi · {datetime.now().astimezone().strftime('%H:%M:%S')}"
            )
        for name in self._nav_buttons:
            self._set_nav_hover(name, False)
        if key in {"dashboard", "security", "reports"}:
            self._update_metrics()
        if key == "dashboard":
            self._refresh_dashboard_activity()
        elif key == "files":
            self._refresh_files()
        elif key == "events":
            self._refresh_events()
        elif key == "backup":
            self._refresh_backup_history()
        elif key == "settings":
            self._update_exclusion_summary()
            self._refresh_autostart_status()

    def _set_nav_hover(self, key: str, hovered: bool) -> None:
        """Yon menyuda faol, kursor ostidagi va klaviatura fokusidagi holatlarni uyg‘unlashtiradi."""
        button = self._nav_buttons.get(key)
        if button is None:
            return
        active = getattr(self, "current_page", "dashboard") == key
        focused = self.root.focus_get() is button
        highlighted = active or hovered or focused
        background = "#202B49" if active else "#172137" if highlighted else _UI_THEME["sidebar_background"]
        foreground = "#FFFFFF" if active or highlighted else _UI_THEME["sidebar_text"]
        button.configure(
            bg=background,
            fg=foreground,
            activebackground="#263653",
            activeforeground="#FFFFFF",
            font=(self.FONT, 8, "bold" if active or highlighted else "normal"),
        )
        marker = self._nav_markers.get(key)
        if marker is not None:
            marker.configure(bg=self.BLUE if active else self.ACCENT if highlighted else _UI_THEME["sidebar_background"])

    def _on_page_mousewheel(self, event) -> str | None:
        """Sahifa bo‘sh joyida g‘ildirak bilan aylantiradi; jadval va maydonlarga xalaqit bermaydi."""
        widget = event.widget
        if isinstance(widget, (ttk.Treeview, tk.Text, tk.Entry, ttk.Entry, ttk.Combobox, ttk.Scrollbar)):
            return None
        widget_path = str(widget)
        host_path = str(self.page_host)
        if widget_path != host_path and not widget_path.startswith(host_path + "."):
            return None
        steps = int(-event.delta / 120)
        if steps == 0:
            steps = -1 if event.delta > 0 else 1
        self.page_canvas.yview_scroll(steps, "units")
        return "break"

    def _focus_event_search(self) -> None:
        if getattr(self, "current_page", None) == "files":
            self.file_search_entry.focus_set()
            self.file_search_entry.select_range(0, "end")
            return
        if getattr(self, "current_page", None) != "events":
            self._show_page("events")
        self.search_entry.focus_set()
        self.search_entry.select_range(0, "end")

    def _refresh_backup_history(self) -> None:
        """Zaxira bilan bog‘liq amallarni imzolangan audit jurnalidan ko‘rsatadi."""
        if not hasattr(self, "backup_history_table"):
            return
        self.backup_history_table.delete(*self.backup_history_table.get_children())
        labels = {
            "BACKUP_EXPORTED": "Zaxira yaratildi",
            "BACKUP_VERIFIED": "Arxiv tekshirildi",
            "BACKUP_RESTORED": "Zaxiradan tiklandi",
        }
        try:
            backups = []
            for row in self.database.iter_events(limit=None, batch_size=512):
                if row.get("event_type") in labels:
                    backups.append(row)
                    if len(backups) == 30:
                        break
            for row_index, row in enumerate(backups):
                self.backup_history_table.insert(
                    "", "end",
                    values=(
                        self._display_timestamp(row.get("created_at")),
                        labels[str(row.get("event_type"))],
                        str(row.get("path") or "—"),
                    ),
                    tags=("row_even" if row_index % 2 == 0 else "row_odd",),
                )
            if not backups:
                self.backup_history_table.insert(
                    "", "end", values=("—", "Hozircha zaxira amali yo‘q", "—")
                )
        except Exception as exc:
            self.backup_history_table.insert(
                "", "end", values=("XATO", "Jurnal o‘qilmadi", str(exc)[:80])
            )

    def _refresh_dashboard_activity(self) -> None:
        """Boshqaruv panelidagi so‘nggi fayl va hodisalarni haqiqiy bazadan yangilaydi."""
        if not hasattr(self, "dashboard_file_table"):
            return
        # Jadval adapterlari va haqiqiy ttk.Treeview uchun bir xil xavfsiz tozalash:
        # ayrim test/alternativ adapterlar delete() ga faqat bitta ID qabul qiladi.
        for table in (self.dashboard_file_table, self.dashboard_event_table):
            for item_id in table.get_children():
                table.delete(item_id)
        try:
            rows = self.database.get_all_baseline()
            rows = sorted(
                rows,
                key=lambda item: str(item.get("updated_at") or ""),
                reverse=True,
            )[:5]
            for row_index, item in enumerate(rows):
                digest = str(item.get("sha256") or "—")
                digest_preview = digest if digest == "—" else f"{digest[:16]}…"
                self.dashboard_file_table.insert(
                    "", "end",
                    values=(str(item.get("path") or ""), digest_preview),
                    tags=("row_even" if row_index % 2 == 0 else "row_odd",),
                )
            if not rows:
                label = "Etalon yaratilmagan" if not self.database.has_baseline_root() else "Etalon jildi bo‘sh"
                self.dashboard_file_table.insert("", "end", values=(label, "—"), tags=("empty",))
        except Exception as exc:
            self.dashboard_file_table.insert("", "end", values=("Etalon o‘qilmadi", str(exc)[:48]))
        try:
            today = datetime.now().astimezone().date()
            days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
            activity_counts = {day: 0 for day in days}
            recent_events = []
            risk_cutoff = datetime.now().astimezone() - timedelta(hours=24)
            recent_risk_count = 0
            # Iteratsiya HMAC zanjirini bitta SQLite snapshot ichida tekshiradi;
            # 500 qator chegarasi sababli yetti kunlik grafik endi kam hisoblamaydi.
            for event in self.database.iter_events(batch_size=512):
                if len(recent_events) < 5:
                    recent_events.append(event)
                raw_time = str(event.get("created_at") or "")
                try:
                    stamp = datetime.fromisoformat(raw_time).astimezone()
                    day = stamp.date()
                except (TypeError, ValueError, OverflowError):
                    continue
                if day in activity_counts:
                    activity_counts[day] += 1
                event_type = str(event.get("event_type") or "UNKNOWN")
                if stamp >= risk_cutoff and classify_event_risk(event_type) in {"KRITIK", "YUQORI"}:
                    recent_risk_count += 1
            self.dashboard_activity_events = recent_events
            self.dashboard_activity_counts = activity_counts
            self.dashboard_activity_error = None
            self.metric_risks.config(
                text=str(recent_risk_count),
                fg=self.RED if recent_risk_count else self.ACCENT,
            )
            for row_index, event in enumerate(recent_events):
                self.dashboard_event_table.insert(
                    "", "end",
                    values=(
                        self._display_timestamp_compact(event.get("created_at")),
                        self._event_label(str(event.get("event_type") or "UNKNOWN")),
                        str(event.get("path") or "—"),
                    ),
                    tags=("row_even" if row_index % 2 == 0 else "row_odd",),
                )
            if not recent_events:
                self.dashboard_event_table.insert("", "end", values=("—", "Hozircha hodisa yo‘q", "—"), tags=("empty",))
        except Exception as exc:
            self.dashboard_activity_events = []
            self.dashboard_activity_counts = {}
            self.dashboard_activity_error = str(exc)
            self.metric_risks.config(text="XATO", fg=self.RED)
            self.dashboard_event_table.insert("", "end", values=("XATO", "Jurnal o‘qilmadi", str(exc)[:48]), tags=("empty",))
        self._draw_dashboard_activity_chart()

    def _draw_dashboard_activity_chart(self) -> None:
        """Oxirgi yetti kunlik haqiqiy jurnal faolligini sodda ustunli grafikda chizadi."""
        canvas = getattr(self, "dashboard_activity_chart", None)
        if canvas is None:
            return
        canvas.delete("all")
        width = max(320, canvas.winfo_width())
        height = max(130, canvas.winfo_height())
        if self.dashboard_activity_error:
            canvas.create_text(
                16, height // 2, anchor="w",
                text="Jurnal ma’lumotlarini o‘qib bo‘lmadi: " + self.dashboard_activity_error[:110],
                fill=self.RED, font=(self.FONT, 10),
            )
            return
        today = datetime.now().astimezone().date()
        days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
        counts = {
            day: int(getattr(self, "dashboard_activity_counts", {}).get(day, 0))
            for day in days
        }
        left, right, top, bottom = 34, width - 14, 12, height - 28
        plot_height = max(40, bottom - top)
        max_value = max(counts.values(), default=0)
        scale_max = max(4, ((max_value + 3) // 4) * 4)
        for step in range(5):
            value = scale_max * step / 4
            y = bottom - plot_height * step / 4
            canvas.create_line(left, y, right, y, fill=self.BORDER, width=1, dash=(2, 4))
            canvas.create_text(
                left - 8, y, text=str(int(value)), anchor="e",
                fill=self.MUTED, font=(self.FONT, 9),
            )
        slot = (right - left) / 7
        bar_width = max(8, slot * 0.46)
        day_labels = ("Du", "Se", "Ch", "Pa", "Ju", "Sh", "Ya")
        for index, day in enumerate(days):
            value = counts[day]
            bar_height = (value / scale_max) * plot_height if value else 0
            x_center = left + slot * (index + 0.5)
            x0, x1 = x_center - bar_width / 2, x_center + bar_width / 2
            if value:
                canvas.create_rectangle(
                    x0, bottom - bar_height, x1, bottom,
                    fill="#6D8CFF", outline="", width=0,
                )
            canvas.create_text(
                x_center, height - 12, text=day_labels[day.weekday()],
                fill=self.MUTED, font=(self.FONT, 9),
            )
            if value:
                canvas.create_text(
                    x_center, max(top + 5, bottom - bar_height - 9),
                    text=str(value), fill=self.TEXT, font=(self.FONT, 9, "bold"),
                )
        if max_value == 0:
            canvas.create_text(
                (left + right) / 2, top + plot_height / 2,
                text="Oxirgi 7 kunda qayd etilgan hodisa yo‘q",
                fill=self.MUTED, font=(self.FONT, 12),
            )

    def _schedule_file_refresh(self, _event=None) -> None:
        if self._file_search_after is not None:
            try:
                self.root.after_cancel(self._file_search_after)
            except tk.TclError:
                pass
        self._file_search_after = self.root.after(180, self._run_file_search_refresh)

    def _run_file_search_refresh(self) -> None:
        self._file_search_after = None
        self._refresh_files()

    def _clear_file_search(self) -> None:
        if self._file_search_after is not None:
            try:
                self.root.after_cancel(self._file_search_after)
            except tk.TclError:
                pass
            self._file_search_after = None
        self.file_search.set("")
        self._file_page = 0
        self._last_file_query = ""
        self._refresh_files()
        self.file_search_entry.focus_set()

    def _previous_file_page(self) -> None:
        if self._file_page > 0:
            self._file_page -= 1
            self._refresh_files()

    def _next_file_page(self) -> None:
        self._file_page += 1
        self._refresh_files()

    def _refresh_files(self) -> None:
        if not hasattr(self, "file_table"):
            return
        try:
            rows = self.database.get_all_baseline()
            for item_id in self.file_table.get_children():
                self.file_table.delete(item_id)
            query = self.file_search.get().strip().lower() if hasattr(self, "file_search") else ""
            if query == "fayl yoki manzilni qidirish...":
                query = ""
            if query != self._last_file_query:
                self._file_page = 0
                self._last_file_query = query
            filtered = [
                item for item in rows
                if not query or query in str(item.get("path", "")).lower()
            ]
            total = len(filtered)
            page_count = max(1, (total + self._file_page_size - 1) // self._file_page_size)
            self._file_page = min(max(0, self._file_page), page_count - 1)
            start = self._file_page * self._file_page_size
            page_rows = filtered[start:start + self._file_page_size]
            has_next_page = start + len(page_rows) < total
            for row_index, item in enumerate(page_rows):
                path = str(item.get("path", ""))
                size = item.get("size", 0)
                digest = str(item.get("sha256", ""))
                self.file_table.insert(
                    "", "end",
                    values=(path, f"{int(size):,} B" if str(size).isdigit() else size, digest),
                    tags=("row_even" if row_index % 2 == 0 else "row_odd",),
                )
            if total == 0:
                if query:
                    empty_text = "Qidiruv bo‘yicha fayl topilmadi"
                elif self.database.has_baseline_root():
                    empty_text = "Etalon jildi bo‘sh — etalon yaratilgan"
                else:
                    empty_text = "Etalon hali yaratilmagan"
                self.file_table.insert(
                    "", "end", values=(empty_text, "—", "—"), tags=("empty",)
                )
            self.file_prev_button.config(state="normal" if self._file_page > 0 else "disabled")
            self.file_next_button.config(state="normal" if has_next_page else "disabled")
            self.file_page_label.config(text=f"{self._file_page + 1} / {page_count}")
            if hasattr(self, "file_summary"):
                if query:
                    summary = f"{total} ta natija · {start + 1 if total else 0}–{min(start + self._file_page_size, total)}"
                elif self.database.has_baseline_root():
                    summary = f"{total} ta etalon fayli"
                else:
                    summary = "Etalon yaratilmagan"
                self.file_summary.config(text=summary, fg=self.MUTED)
            status_set = getattr(getattr(self, "status", None), "set", None)
            if callable(status_set):
                suffix = f" · qidiruv: {total} ta natija" if query else ""
                status_set(f"Etalon ro‘yxati yangilandi: {total} ta fayl{suffix}")
        except Exception as exc:
            if hasattr(self, "file_summary"):
                self.file_summary.config(text="Etalon o‘qilmadi", fg=self.RED)
            if hasattr(self, "file_page_label"):
                self.file_page_label.config(text="—")
                self.file_prev_button.config(state="disabled")
                self.file_next_button.config(state="disabled")
            status_set = getattr(getattr(self, "status", None), "set", None)
            if callable(status_set):
                status_set(f"Fayllar ro‘yxatini o‘qishda xato: {exc}")

    def _selected_file_values(self) -> tuple[str, str, str] | None:
        selected = self.file_table.selection()
        if not selected:
            return None
        values = self.file_table.item(selected[0], "values")
        if not values or len(values) < 3:
            return None
        path, size, digest = (str(values[0]), str(values[1]), str(values[2]))
        if not path or path.startswith(("Etalon ", "Qidiruv ")):
            return None
        return path, size, digest

    def _show_file_context_menu(self, event) -> None:
        row = self.file_table.identify_row(event.y)
        if not row:
            return
        self.file_table.selection_set(row)
        if self._selected_file_values() is None:
            return
        menu = tk.Menu(self.root, tearoff=0, bg=self.PANEL, fg=self.TEXT,
                       activebackground=self.PANEL_ALT, activeforeground=self.TEXT,
                       relief="flat", borderwidth=1)
        menu.add_command(label="Fayl manzilini nusxalash", command=self._copy_selected_file_path)
        menu.add_command(label="SHA-256 xeshini nusxalash", command=self._copy_selected_file_hash)
        menu.add_separator()
        menu.add_command(label="Fayl yaxlitligini tekshirish", command=self._verify_selected_file)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _copy_selected_file_path(self) -> None:
        values = self._selected_file_values()
        if values is None:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(values[0])
            self.status.set("Fayl manzili buferga nusxalandi")
        except tk.TclError as exc:
            self._show_error(f"Fayl manzilini nusxalab bo‘lmadi: {exc}")

    def _copy_selected_file_hash(self) -> None:
        values = self._selected_file_values()
        if values is None:
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(values[2])
            self.status.set("SHA-256 xeshi buferga nusxalandi")
        except tk.TclError as exc:
            self._show_error(f"SHA-256 xeshini nusxalab bo‘lmadi: {exc}")

    def _verify_selected_file(self) -> None:
        """Tanlangan faylning joriy SHA-256 xeshini etalon bilan fon oqimida solishtiradi."""
        if self._scan_active or self._file_verify_active:
            messagebox.showinfo(
                "Tekshiruv bajarilmoqda", "Avval joriy tekshiruv yakunlanishini kuting.",
                parent=self.root,
            )
            return
        values = self._selected_file_values()
        if values is None:
            messagebox.showinfo(
                "Fayl tanlanmagan", "Avval ro‘yxatdan tekshiriladigan faylni tanlang.",
                parent=self.root,
            )
            return
        path = values[0]
        folder = self.folder.get().strip()
        self._file_verify_active = True
        self._scan_active = True
        self._start_scan_progress()
        self.file_verify_button.config(state="disabled")
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        self.status.set(f"Faylning SHA-256 xeshi tekshirilmoqda: {path}")

        def worker() -> None:
            expected: str | None = None
            actual: str | None = None
            error: str | None = None
            journal_error: str | None = None
            try:
                # UI maydonidagi jild etalon bilan aynan mos bo‘lishi va fayl shu
                # jild ichida qolishi shart. Boshqa jild tanlanganida yoki jadvaldagi
                # eskirgan/manipulyatsiya qilingan manzil bo‘lsa, xeshlashni boshlamaymiz.
                if not folder or not self.database.verify_baseline_root(folder):
                    raise PermissionError(
                        "Tanlangan kuzatuv jildi amaldagi etalon bilan mos emas. "
                        "Etalon jildini qayta tanlang."
                    )
                root = os.path.normcase(os.path.abspath(folder))
                target = os.path.normcase(os.path.abspath(path))
                try:
                    common = os.path.commonpath((root, target))
                except ValueError as exc:
                    raise PermissionError("Fayl manzili etalon jildidan tashqarida.") from exc
                if common != root or target == root:
                    raise PermissionError("Tanlangan fayl etalon jildi ichida emas.")
                record, baseline_signature = self.database.get_baseline_with_signature(path)
                if record is None:
                    raise FileNotFoundError("Tanlangan fayl etalon bazasida topilmadi.")
                expected = str(record.get("sha256") or "")
                if len(expected) != 64:
                    raise PermissionError("Etalondagi SHA-256 qiymati noto‘g‘ri.")
                actual = calculate_sha256(path)
            except Exception as exc:
                error = str(exc)
            if error is None and expected is not None and actual is not None and actual != expected:
                journal_error = self._record_file_mismatch(
                    path, expected, actual, baseline_signature,
                )
            try:
                self.root.after(
                    0, self._finish_file_verification,
                    path, expected, actual, error, journal_error,
                )
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name="fim-file-integrity-check", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._file_verify_active = False
            self._scan_active = False
            self._stop_scan_progress()
            self.file_verify_button.config(state="normal")
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self.status.set("Fayl tekshiruv oqimini boshlash muvaffaqiyatsiz")
            messagebox.showerror(
                "Tekshiruv boshlanmadi", str(exc), parent=self.root,
            )

    def _record_file_mismatch(
        self, path: str, expected: str, actual: str, baseline_signature: str,
    ) -> str | None:
        """Fayl farqini aynan tekshirilgan etalon imzosiga bog‘lab jurnalga yozadi."""
        try:
            self.database.add_events(
                [{
                    "event_type": "FILE_INTEGRITY_MISMATCH",
                    "path": path,
                    "old_sha256": expected,
                    "new_sha256": actual,
                    "details": (
                        "Foydalanuvchi faylni qo‘lda tekshirganda joriy SHA-256 etalon bilan mos kelmadi. "
                        + self._operator_context()
                    ),
                }],
                expected_baseline_signature=baseline_signature,
            )
            return None
        except Exception as exc:
            return str(exc)

    def _finish_file_verification(
        self, path: str, expected: str | None, actual: str | None,
        error: str | None, journal_error: str | None = None,
    ) -> None:
        self._file_verify_active = False
        self._scan_active = False
        self._stop_scan_progress()
        if not self.root.winfo_exists():
            return
        self.file_verify_button.config(state="normal")
        for button in self.full_scan_buttons:
            button.config(state="normal")
        if error is not None or expected is None or actual is None:
            self.status.set("Fayl yaxlitligini tekshirish muvaffaqiyatsiz")
            messagebox.showerror(
                "Faylni tekshirib bo‘lmadi",
                f"Fayl xavfsiz o‘qilmadi yoki tekshiruv davomida o‘zgardi.\n\n{path}\n\n{error or 'SHA-256 natijasi olinmadi.'}",
                parent=self.root,
            )
            return
        if actual == expected:
            self.status.set("Fayl etalon bilan mos — yaxlitlik tasdiqlandi")
            messagebox.showinfo(
                "Fayl yaxlitligi tasdiqlandi",
                f"Faylning joriy SHA-256 xeshi etalon bilan bir xil.\n\n{path}\n\nSHA-256: {actual}",
                parent=self.root,
            )
        else:
            self.status.set("Fayl etalondan farq qiladi — xavfsizlik hodisasi")
            if journal_error:
                self._apply_integrity_metrics(
                    None, None,
                    integrity_label="TEKSHIRISH KERAK", integrity_color=self.YELLOW,
                    baseline_label="Tekshirish kerak", baseline_color=self.YELLOW,
                    journal_label="Tekshirish kerak", journal_color=self.YELLOW,
                )
            else:
                self._apply_integrity_metrics(
                    *self.database.get_display_counts(),
                    integrity_label="Ishonchli", integrity_color=self.ACCENT,
                    baseline_label="Ishonchli", baseline_color=self.ACCENT,
                    journal_label="Ishonchli", journal_color=self.ACCENT,
                )
            if getattr(self, "current_page", None) == "events":
                self._refresh_events()
            elif getattr(self, "current_page", None) == "dashboard":
                self._refresh_dashboard_activity()
            message = (
                f"Faylning joriy SHA-256 xeshi etalon bilan mos emas.\n\n{path}\n\n"
                f"Etalon: {expected}\nJoriy: {actual}\n\n"
                "Etalonni shoshilinch yangilamang. Avval fayl o‘zgarishining sababini tekshiring."
            )
            if journal_error:
                message += f"\n\nDIQQAT: hodisani himoyalangan jurnalga yozib bo‘lmadi: {journal_error}"
            messagebox.showwarning(
                "Fayl etalondan farq qiladi", message, parent=self.root,
            )

    def _start_scan_progress(self) -> None:
        progress = getattr(self, "scan_progress", None)
        if progress is None:
            return
        if not progress.winfo_manager():
            progress.pack(side="right", padx=14, pady=4)
        progress.start(60)

    def _stop_scan_progress(self) -> None:
        progress = getattr(self, "scan_progress", None)
        if progress is None:
            return
        progress.stop()
        progress.pack_forget()

    def _set_security_status(self, key: str, label: str, color: str) -> None:
        """Xavfsizlik markazidagi holatni faqat bajarilgan tekshiruv natijasiga ko‘ra yangilaydi."""
        state = getattr(self, "security_status_labels", {}).get(key)
        if state is not None:
            state.config(text=label, fg=color)
            dot = getattr(self, f"_security_dot_{key}", None)
            if dot is not None:
                dot.config(fg=color)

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
            "BACKGROUND_STOP_REQUESTED": "Fon kuzatuvini to‘xtatish so‘raldi",
            "BACKGROUND_STOPPED": "Fon kuzatuvi to‘xtatildi",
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
            "RANSOMWARE_SUSPECTED": "Tovlamachi dastur hujumi alomati",
            "EXCLUSIONS_UPDATED": "Kuzatuv istisnolari yangilandi",
            "REPORT_EXPORTED": "Hisobot eksport qilindi",
            "FULL_SCAN_COMPLETED": "Fayllarni to‘liq solishtirish yakunlandi",
            "UNKNOWN": "Noma'lum hodisa",
        }
        return labels.get(str(event_type or "UNKNOWN").upper(), "BOSHQA HODISA")

    @staticmethod
    def _display_timestamp(value: object) -> str:
        """ISO vaqtni foydalanuvchining mahalliy vaqtiga ixcham formatda o‘giradi."""
        raw = str(value or "")
        if not raw:
            return "—"
        try:
            stamp = datetime.fromisoformat(raw)
            if stamp.tzinfo is not None:
                stamp = stamp.astimezone()
            return stamp.strftime("%d.%m.%Y %H:%M:%S")
        except (TypeError, ValueError, OverflowError):
            return raw

    @staticmethod
    def _display_timestamp_compact(value: object) -> str:
        """Kichik boshqaruv paneli jadvallari uchun qisqa mahalliy vaqt."""
        raw = str(value or "")
        if not raw:
            return "—"
        try:
            stamp = datetime.fromisoformat(raw)
            if stamp.tzinfo is not None:
                stamp = stamp.astimezone()
            return stamp.strftime("%d.%m %H:%M")
        except (TypeError, ValueError, OverflowError):
            return raw[:16]

    @staticmethod
    def _risk_label(risk: str) -> str:
        return {"KRITIK": "JIDDIY", "O'RTA": "O‘RTA", "NOMA'LUM": "ANIQLANMAGAN"}.get(risk, risk)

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
        return f"Foydalanuvchi={user}; kompyuter={host}; PID={os.getpid()}"

    def _record_ui_action(self, event_type: str, path: str, details: str) -> bool:
        try:
            self.database.add_event(event_type, path, details=f"{details}; {self._operator_context()}")
            current_page = getattr(self, "current_page", None)
            if current_page == "events":
                self._refresh_events()
            elif current_page == "dashboard":
                self._refresh_dashboard_activity()
            elif current_page == "backup":
                self._refresh_backup_history()
            self._update_event_counts_fast()
            return True
        except Exception as exc:
            self.metric_integrity.config(text="TEKSHIRISH KERAK", fg=self.YELLOW)
            self._set_security_status("journal", "Yozish xatosi", self.YELLOW)
            self.report_metric_journal.config(text="Tekshirish kerak", fg=self.YELLOW)
            self.status.set(f"Amal bajarildi, ammo jurnalga yozilmadi: {exc}")
            messagebox.showwarning(
                "Nazorat jurnaliga yozilmadi",
                f"Amal bajarildi, lekin uning qaydi saqlanmadi. Jurnal yaxlitligini tekshiring.\n\n{exc}",
                parent=self.root,
            )
            return False

    def _prepare_auxiliary_window(
        self, window: tk.Toplevel, *, width: int, height: int,
        min_width: int, min_height: int, modal: bool = False,
    ) -> None:
        """Yordamchi oynalarni markazlash, klaviatura va yopilish holatini birxillashtiradi."""
        window.configure(bg=self.BG)
        window.transient(self.root)
        window.update_idletasks()
        screen_width = max(1, window.winfo_screenwidth())
        screen_height = max(1, window.winfo_screenheight())
        available_width = max(560, screen_width - 48)
        available_height = max(420, screen_height - 80)
        width = min(width, available_width)
        height = min(height, available_height)
        window.minsize(min(min_width, width), min(min_height, height))
        window.geometry(f"{width}x{height}")
        window.update_idletasks()
        root_x, root_y = self.root.winfo_rootx(), self.root.winfo_rooty()
        root_width = max(1, self.root.winfo_width())
        root_height = max(1, self.root.winfo_height())
        x = max(0, min(root_x + (root_width - width) // 2, screen_width - width))
        y = max(0, min(root_y + (root_height - height) // 2, screen_height - height))
        window.geometry(f"+{x}+{y}")
        window.protocol("WM_DELETE_WINDOW", window.destroy)
        window.bind("<Escape>", lambda _event: window.destroy())
        if modal:
            window.grab_set()
        window.lift()
        window.focus_set()

    def _show_notifications(self) -> None:
        """Bildirishnomalar tugmasi orqali haqiqiy hodisalar jurnalini ochadi."""
        self._show_page("events")
        self._refresh_events()
        self.status.set("So‘nggi bildirishnomalar hodisalar jurnalida ko‘rsatilmoqda.")

    def _show_help(self) -> None:
        """Dastur ichidagi batafsil, bo‘limlarga ajratilgan o‘zbekcha qo‘llanma."""
        window = tk.Toplevel(self.root)
        window.title("Foydalanish qo‘llanmasi — INTEGRIX")
        self._prepare_auxiliary_window(window, width=1000, height=680, min_width=820, min_height=560)

        hero = tk.Frame(window, bg="#123b38", padx=24, pady=19)
        hero.pack(fill="x", padx=18, pady=(18, 12))
        tk.Label(hero, text="INTEGRIX  /  FOYDALANISH QO‘LLANMASI",
                 bg="#123b38", fg=self.ACCENT,
                 font=(self.FONT, 10, "bold")).pack(anchor="w")
        help_hero_title = tk.Label(
            hero, text="Fayllaringiz yaxlitligini nazorat qiling",
            bg="#123b38", fg="#ffffff", font=(self.FONT, 20, "bold"),
            justify="left", anchor="w",
        )
        help_hero_title.pack(anchor="w", pady=(6, 4))
        help_hero_description = tk.Label(
            hero,
            text="Bosqichma-bosqich yo‘riqnoma, tugmalar izohi, xavfsizlik tavsiyalari va muammolar yechimi.",
            bg="#123b38", fg="#c3d9d5", font=(self.FONT, 9),
            wraplength=930, justify="left", anchor="w",
        )
        help_hero_description.pack(anchor="w")
        def fit_help_hero(event) -> None:
            available = max(220, event.width - 48)
            help_hero_title.configure(wraplength=available)
            help_hero_description.configure(wraplength=available)

        hero.bind("<Configure>", fit_help_hero, add="+")

        body = tk.Frame(window, bg=self.BG)
        body.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        notebook = ttk.Notebook(body)
        notebook.pack(fill="both", expand=True)

        pages = [
            ("Interfeys", [
                ("Boshqaruv paneli",
                 "Etalon va jurnal imzolari holati, fayllar soni, hodisalar soni, monitoring holati, so‘nggi 24 soatdagi yuqori xavfli hodisalar, so‘nggi fayllar va yetti kunlik faollik grafigini ko‘rsatadi."),
                ("Real vaqt monitoringi",
                 "Kuzatuv jildini tanlash, etalon yaratish, oyna ichidagi monitoringni va mustaqil fon monitoringini boshqarish uchun ishlatiladi. Mahalliy va fon rejimlarini bir vaqtda yoqmang."),
                ("Fayllar va papkalar",
                 "Etalondagi fayllarning manzili, hajmi va SHA-256 xeshini ko‘rsatadi. Qidiruv maydoni orqali fayl manzilining bir qismini toping; katta ro‘yxatlar 500 tadan sahifalarga bo‘lingan. Fayl ustida o‘ng tugmani bosib manzil yoki SHA-256 xeshini nusxalang; faylni tanlab «Tanlangan faylni tekshirish» tugmasini bosing yoki qator ustiga ikki marta bosing — joriy xesh etalon bilan solishtiriladi."),
                ("Hodisalar jurnali",
                 "Jurnalning barcha yozuvlarini 500 tadan sahifalab ko‘rsatadi. Matn bo‘yicha tanlangan sahifada qidiring, xavf darajasini tanlang, tafsilotlarni oching, mos faylni tiklang yoki CSV hisobotini saqlang."),
                ("Xavfsizlik markazi",
                 "Etalon va jurnal HMAC imzolarini alohida tekshiring yoki tanlangan jilddagi barcha fayllarni etalon bilan to‘liq solishtiring. To‘liq solishtirishdan oldin mahalliy va fon kuzatuvini to‘xtating. Farqlar yangi etalon bilan yashirilmaydi, HMAC himoyalangan jurnalga yoziladi."),
                ("Zaxira nusxalari",
                 "AES-256-GCM bilan shifrlangan to‘liq arxiv yarating, tekshiring yoki tasdiqlangan nusxadan tiklang. Oldingi zaxira amallari tarixi ham shu yerda ko‘rinadi."),
                ("Hisobotlar",
                 "Hodisalar jurnalini CSV, JSON, HTML va mustaqil PDF formatlarida saqlash mumkin. HTML hisobotda qidiruv, xavf va sana filtrlari mavjud; uni brauzer orqali ham PDF qilib saqlash mumkin. HMAC bilan tasdiqlangan etalon ro‘yxati CSV formatida eksport qilinadi."),
                ("Sozlamalar",
                 "Imzolangan istisno qoidalarini boshqaring va Windows tizimiga kirishda avtomatik ishga tushirish vazifasini yoqing yoki o‘chiring."),
                ("Dastur haqida",
                 "INTEGRIX versiyasi, vazifasi va asosiy himoya texnologiyalari haqida ma’lumot beradi."),
                ("Oynani boshqarish",
                 "Sahifa balandligi oynaga sig‘masa, o‘ng tomondagi aylantirish paneli yoki sichqoncha g‘ildiragidan foydalaning. Jadvallarda uzun manzil va xeshlar uchun gorizontal aylantirish mavjud."),
                ("Ekranlar orasida tez o‘tish",
                 "Ctrl+1 — boshqaruv paneli; Ctrl+2 — monitoring; Ctrl+3 — fayllar; Ctrl+4 — hodisalar; Ctrl+5 — xavfsizlik; Ctrl+6 — zaxira; Ctrl+7 — hisobotlar; Ctrl+8 — sozlamalar; Ctrl+9 — dastur haqida. Yorliqlar matn kiritish maydonlarida ishlamaydi.")
            ]),
            ("Boshlash", [
                ("Dastur nima qiladi?",
                 "INTEGRIX tanlangan jilddagi fayllarni tekshiradi, ularning SHA-256 xeshlarini etalon sifatida saqlaydi va keyingi o‘zgarishlarni aniqlaydi. Fayl o‘zgartirilsa, o‘chirilsa yoki joyi almashtirilsa, hodisa nazorat jurnaliga yoziladi. Dastur o‘zgarishni o‘zi bloklamaydi."),
                ("1-qadam — jild tanlash",
                 "«Jildni tanlash» tugmasini bosing va kuzatmoqchi bo‘lgan jildni belgilang. Shaxsiy hujjatlar yoki loyiha jildi kabi kerakli manzilni tanlang. Windows himoyalangan jildi faqat joriy foydalanuvchiga kirish taqiqlangan bo‘lsa cheklanadi; dastur administrator huquqini asossiz talab qilmaydi."),
                ("2-qadam — etalon yaratish",
                 "«Etalon yaratish» tugmasini bosing. Dastur jild ichidagi fayllarni tekshiradi, har birining SHA-256 xeshini hisoblaydi va mazmunini tiklash uchun zaxira omboriga saqlaydi. Tekshiruv xatosiz tugamaguncha avvalgi etalon o‘zgarmaydi. Jarayon davomida fayllarni tahrirlamang."),
                ("3-qadam — kuzatuvni boshlash",
                 "«Kuzatuvni boshlash» tugmasini bosing. Dastur jilddagi yangi, o‘zgargan, o‘chirilgan yoki ko‘chirilgan fayllarni haqiqiy vaqtda kuzatadi. Bu usul dastur oynasi ochiq turganida ishlaydi. Oyna yopilganda shu oynaga bog‘langan kuzatuv to‘xtaydi."),
                ("Tavsiya etilgan tartib",
                 "Har bir yangi jild uchun: jildni tanlang → etalon yarating → etalon yaxlitligini tekshiring → kuzatuvni boshlang. Jildning mazmunini ataylab yangilaganingizdan keyingina yangi etalon yarating.")
            ]),
            ("Boshqaruv", [
                ("Jildni tanlash",
                 "Kuzatiladigan jildni tanlaydi. Tanlangan manzil yuqoridagi yo‘l maydonida ko‘rinadi. Boshqa jildni tanlash avvalgi etalonni avtomatik almashtirmaydi."),
                ("Kuzatuv istisnolari — F10",
                 "F10 yoki «Istisnolar…» tugmasi orqali kuzatuvdan chiqariladigan fayl va jild naqshlarini belgilang. Masalan, *.tmp vaqtinchalik fayllarni, Cache/ nomi Cache bo‘lgan ichki jildlarni, build/** esa build jildi ichidagilarni istisno qiladi. Qoidalar faqat tanlangan asosiy jild ichida amal qiladi. Mutlaq yo‘llar va .. orqali tashqariga chiqish taqiqlanadi. Istisnolar o‘zgarsa, yangi etalon yaratish va fon kuzatuvini qayta ishga tushirish tavsiya etiladi."),
                ("Etalon yaratish",
                 "Tanlangan jilddagi fayllarning boshlang‘ich holatini hisoblaydi va himoyalangan etalon bazasiga yozadi. Shu bilan birga fayllarning tiklash nusxalari ham tayyorlanadi. Bu amalni faqat jildning ayni holati ishonchli ekaniga amin bo‘lganingizda bajaring."),
                ("Kuzatuvni boshlash / to‘xtatish",
                 "Birinchi tugma haqiqiy vaqtdagi kuzatuvni ishga tushiradi. Ikkinchisi faqat shu dastur oynasidagi kuzatuvni to‘xtatadi; alohida fon jarayonini to‘xtatmaydi."),
                ("Fon kuzatuvini boshlash / to‘xtatish",
                 "Fon jarayoni dastur oynasidan mustaqil ishlaydi. Oynani yopsangiz ham davom etadi. To‘xtatish tugmasi unga xavfsiz to‘xtash buyrug‘ini yuboradi."),
                ("Windows bilan avtomatik boshlash",
                 "Windows foydalanuvchisi tizimga kirganida fon jarayonini ishga tushiradigan vazifani rejalashtirgichga qo‘shadi. Buning uchun avval etalon yaratilgan va aynan shu jild tanlangan bo‘lishi kerak."),
                ("Avtomatik boshlashni o‘chirish",
                 "Avval yaratilgan avtomatik boshlash vazifasini olib tashlaydi. Bu fon jarayonini darhol to‘xtatmaydi; zarur bo‘lsa, fon kuzatuvini to‘xtatish tugmasini ham bosing."),
                ("Fon qaydlarini ochish",
                 "Fon jarayoni yozgan texnik qaydlar faylini ochadi. Xatolik yuz bersa, mutaxassisga ushbu qaydlar yordam berishi mumkin."),
                ("Jadval hisobotini saqlash",
                 "Nazorat jurnalidagi hodisalarni jadval fayli ko‘rinishida saqlaydi. Faylni elektron jadval dasturida ochish mumkin.")
            ]),
            ("Hodisalar", [
                ("Nazorat jadvali",
                 "Jadvalda hodisa vaqti, turi, xavf darajasi, fayl manzili va yangi SHA-256 xeshi ko‘rsatiladi. Qator ustiga ikki marta bosilsa, hodisaning batafsil ma'lumoti ochiladi."),
                ("Izlash va saralash",
                 "Izlash maydoniga fayl nomi, manzil, hodisa turi yoki xeshning bir qismini kiriting. Xavf darajasi ro‘yxati orqali faqat kerakli darajadagi hodisalarni ko‘ring. «Qayta yuklash» jadvalni yangilaydi."),
                ("JIDDIY",
                 "Etalon, ma'lumotlar bazasi, xavfsizlik kaliti yoki nazorat jurnali yaxlitligiga tahdid aniqlanganini bildiradi. Bunday holatda tiklash va yangi kuzatuvni boshlashdan oldin sababini aniqlang."),
                ("YUQORI",
                 "Kuzatilayotgan fayl o‘zgartirilgan, o‘chirilgan yoki joyi almashtirilgan. Hodisani ochib, manzil va xeshlarni tekshiring. O‘zgarish sizga tegishli bo‘lmasa, faylni ishonchli zaxiradan tiklashni ko‘rib chiqing."),
                ("To‘lov dasturi hujumi alomati",
                 "20 soniya ichida kamida 25 ta hodisa va 15 ta alohida fayl manzili o‘zgartirilishi, o‘chirilishi yoki ko‘chirilishi aniqlansa, JIDDIY ogohlantirish yoziladi. Bu ehtimoliy alomat, aniq tashxis emas; katta hajmdagi qonuniy fayl amallari ham signal berishi mumkin. Dastur fayllarni avtomatik bloklamaydi; kompyuterni tarmoqdan uzish va muhim fayllarni tekshirishni ko‘rib chiqing. Bir xil signal 120 soniya davomida takroran chiqarilmaydi."),
                ("O‘RTA",
                 "Qayta urinish yoki vaqtinchalik muammo kabi e'tibor talab qiladigan, ammo darhol jiddiy xavf bo‘lmagan hodisa."),
                ("PAST",
                 "Yangi fayl yaratilishi yoki foydalanuvchi tasdig‘i bilan muvaffaqiyatli tiklash kabi odatiy hodisa."),
                ("Ogohlantirishlar",
                 "JIDDIY va YUQORI darajadagi hodisalar ekranda alohida ogohlantirish sifatida chiqadi. Bir xil hodisa qayta-qayta takrorlansa, foydalanuvchini ortiqcha bezovta qilmaslik uchun qisqa muddat ichida takroriy ogohlantirish cheklanadi."),
                ("Faylni o'zgartirgan jarayon",
                 "Jurnaldagi INTEGRIX PID'i kuzatuv dasturining o'z PID raqamidir. Tashqi dastur nomi va PID'i faqat Windows Security 4663 hodisasi hamda papka SACL auditi sozlangan bo'lsa qo'shiladi. Audit yoqilmagan yoki mos hodisa topilmagan bo'lsa, dastur jarayonni taxmin qilmaydi va «aniqlanmadi» deb yozadi.")
            ]),
            ("Tiklash", [
                ("Tiklashdan oldin",
                 "Tiklash faqat etalon yaratilgan paytda zaxiraga olingan fayllar uchun ishlaydi. Tanlangan jild etalon bilan mos bo‘lishi, nazorat jurnali ishonchli bo‘lishi va zaxira nusxasining SHA-256 xeshi to‘g‘ri chiqishi shart."),
                ("Tiklash tartibi",
                 "1) Nazorat jadvalidan o‘zgargan, o‘chirilgan, ko‘chirilgan yoki qo‘lda tekshirishda farqi aniqlangan fayl hodisasini tanlang. 2) «Tanlangan faylni tiklash» tugmasini bosing. 3) Ko‘rsatilgan manzilni tekshiring. 4) Tasdiqlash oynasida «Ha» desangiz, zaxira nusxasi faylga qayta yoziladi. 5) Amal alohida «Fayl qayta tiklandi» hodisasi sifatida jurnalga qo‘shiladi."),
                ("Muhim ogohlantirish",
                 "Tiklash faylning hozirgi mazmunini almashtiradi. Agar hozirgi mazmun ham kerak bo‘lsa, avval uni boshqa joyga nusxalang. Dastur faqat kuzatilayotgan jild ichiga tiklaydi; tashqi manzilga tiklashga ruxsat bermaydi."),
                ("Zaxira nusxalari qayerda?",
                 "Zaxiralar Windows foydalanuvchi profilidagi %LOCALAPPDATA%\\FIM\\backups jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozircha eski nusxalarni avtomatik tozalash yo‘q; diskdagi bo‘sh joyni nazorat qiling. Bu alohida disk yoki masofaviy zaxira o‘rnini bosmaydi."),
                ("Ma'lumotlar bazasining himoyalangan arxivi",
                 "Alohida .fimbackup arxivi SQLite bazasi, DPAPI kaliti va jurnal himoya belgisini saqlaydi. Yangi arxivlar AES-256-GCM bilan shifrlanadi, HMAC va SHA-256 bilan tekshiriladi. Eski shifrlanmagan arxivlar ham moslik uchun o'qiladi."),
                ("To'liq zaxiradan tiklash",
                 "«Zaxiradan to'liq tiklash» tugmasi tanlangan arxivdan baza, DPAPI kaliti, jurnal himoyasi va HMAC imzoli istisno sozlamalarini qaytaradi. Avval mahalliy watcher va fon worker to'xtatiladi. ZIP tarkibi, fayl turlari, yo'llar, hajmlar, AES-GCM, HMAC va SHA-256 tekshiriladi. Joriy holat ishonchli bo'lsa, %LOCALAPPDATA%\\FIM\\recovery ichida favqulodda shifrlangan nusxa yaratiladi. O'rnatish xatosida to'rtta faylning avvalgi holati rollback qilinadi; rollbackning o'zi ham xato bersa, bu alohida ogohlantiriladi. Tiklash tugagach kuzatuvni qo'lda qayta yoqing.")
            ]),
            ("Fon", [
                ("Oyna ichidagi kuzatuv va fon kuzatuvi farqi",
                 "Oyna ichidagi kuzatuv dastur oynasi bilan birga ishlaydi. Fon kuzatuvi esa alohida jarayonda ishlaydi va oyna yopilgandan keyin ham davom etadi."),
                ("Fon jarayonini ishga tushirish",
                 "Avval kerakli jildni tanlang va shu jild uchun etalon yarating. So‘ng «Fon kuzatuvini boshlash» tugmasini bosing. Dastur etalon imzosini va jild mosligini tekshirmasdan fon jarayonini ishga tushirmaydi."),
                ("Windows kirishida avtomatik boshlash",
                 "«Windows bilan avtomatik boshlash» tugmasi foydalanuvchi tizimga kirganda ishga tushadigan vazifani yaratadi. Bu Windows xizmati emas; foydalanuvchi tizimga kirishi kerak. Vazifani o‘chirish uchun «Avtomatik boshlashni o‘chirish» tugmasidan foydalaning."),
                ("Fon jarayonini to‘xtatish",
                 "«Fon kuzatuvini to‘xtatish» tugmasini bosing. Jarayonga xavfsiz to‘xtash belgisi yuboriladi. To‘xtaganiga ishonch hosil qilish uchun fon qaydlarini tekshirishingiz mumkin.")
            ]),
            ("Atamalar", [
                ("SHA-256 xeshi",
                 "Fayl mazmunidan hisoblanadigan raqamli iz. Fayl mazmuni o‘zgarsa, xesh ham odatda o‘zgaradi. Xesh faylning o‘zini tiklamaydi; u o‘zgarishni aniqlash va nusxani tekshirish uchun ishlatiladi."),
                ("Etalon",
                 "Fayllarning ishonchli deb qabul qilingan boshlang‘ich holati. Keyingi holatlar shu ma'lumot bilan solishtiriladi."),
                ("HMAC-SHA256",
                 "Maxfiy kalit yordamida etalon va nazorat jurnalining o‘zgartirilmaganini tekshiruvchi raqamli tasdiq. Windows DPAPI kalitni joriy foydalanuvchi profiliga bog‘lab himoyalashga yordam beradi."),
                ("Nazorat jurnali",
                 "Dastur aniqlagan hodisalar ketma-ketligi. Yozuvlar HMAC zanjiri bilan bog‘lanadi. Jurnal yaxlitligi buzilgan bo‘lsa, dastur ishonchsiz ma'lumotga tayangan holda tiklashni bloklaydi."),
                ("Zaxira nusxasi",
                 "Etalon yaratilgan vaqtdagi fayl mazmunining alohida saqlangan nusxasi. Tiklashdan oldin uning xeshi qayta tekshiriladi."),
                ("Haqiqiy vaqtdagi kuzatuv",
                 "Fayl tizimida sodir bo‘layotgan hodisalarni kutmasdan aniqlashga mo‘ljallangan kuzatuv usuli."),
                ("Himoya chegarasi",
                 "Dastur o‘zgarishlarni aniqlaydi va qayd etadi, lekin zararli dasturni to‘xtatmaydi. Joriy zaxira ombori shu kompyuter va foydalanuvchi profilida joylashadi. Mahalliy administrator yoki shu foydalanuvchi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.")
            ]),
            ("Yechimlar", [
                ("Jildni tanlab bo‘lmayapti",
                 "Jild mavjudligini tekshiring. Dastur faqat joriy foydalanuvchi o‘qiy oladigan manzillarni kuzatadi; kirish taqiqlangan bo‘lsa, Windows ruxsatini o‘zgartirish uchun administrator roziligi kerak bo‘lishi mumkin. INTEGRIX UAC yoki ACL himoyasini chetlab o‘tmaydi. Belgili havola va maxsus yo‘naltiruvchi jildlar xavfsizlik sababli qabul qilinmaydi."),
                ("Etalon yaratish xato bilan tugadi",
                 "Xato oynasidagi manzil va sababni o‘qing. Fayl ochiq yoki band bo‘lishi, ruxsat yetishmasligi yoki tekshiruv vaqtida o‘zgarishi mumkin. Muammoni bartaraf etib, etalon yaratishni qayta bajaring. Chala natija eski etalonni almashtirmaydi."),
                ("Fon kuzatuvi boshlanmayapti",
                 "Etalon mavjudligi, uning yaxlitligi va tanlangan jild mosligini tekshiring. Fon jarayoni allaqachon ishlayotgan bo‘lishi ham mumkin. Fon qaydlarini ochib, oxirgi xabarni ko‘ring."),
                ("Faylni tiklab bo‘lmayapti",
                 "Etalon uchun zaxira nusxasi mavjudligini tekshiring. Jild yo‘li etalon yaratilgan manzil bilan bir xil bo‘lishi kerak. Nazorat jurnali yaxlitligi buzilgan bo‘lsa, tiklash xavfsizlik sababli bloklanadi."),
                ("Jadvalda hodisa ko‘rinmayapti",
                 "Izlash maydonini tozalang, xavf darajasini «Barcha darajalar»ga qaytaring va «Qayta yuklash»ni bosing."),
                ("Yordam kerak",
                 "Muammoni takrorlash ketma-ketligini yozib oling va fon qaydlari faylini saqlang. Maxfiy fayllar mazmunini yoki shaxsiy ma'lumotlarni begonalarga yubormang.")
            ]),
            ("Tezkor", [
                ("F1 — qo‘llanmani ochish",
                 "Istalgan vaqtda F1 tugmasini bosing yoki yuqori o‘ng burchakdagi «?» tugmasini tanlang."),
                ("F2 — etalon yaratish",
                 "Tanlangan jild uchun fayllar etalonini qayta yaratadi. Ishonchli jild ekanini tekshirmasdan bosmang."),
                ("F5 — jadvalni yangilash",
                 "Nazorat jurnalidagi so‘nggi hodisalarni qayta yuklaydi."),
                ("F6 / Shift + F6 — oyna kuzatuvi",
                 "F6 kuzatuvni boshlaydi, Shift + F6 esa oyna ichidagi kuzatuvni to‘xtatadi."),
                ("F7 / Shift + F7 — fon kuzatuvi",
                 "F7 fon kuzatuvini boshlaydi, Shift + F7 esa unga xavfsiz to‘xtatish buyrug‘ini yuboradi."),
                ("F8 — yaxlitlikni tekshirish",
                 "Etalonning HMAC imzosini, nazorat jurnalining HMAC zanjirini va alohida himoya belgisini tekshiradi. Muammo topilsa, yozuvlar o‘zgartirilmaydi."),
                ("F9 — zaxira arxivini tekshirish",
                 "Tanlangan .fimbackup arxivining AES-GCM autentifikatsiyasini, HMAC imzosini, fayl xeshlarini, DPAPI kalitini va ichidagi ma'lumotlar bazasini tekshiradi. Arxiv ichidagi fayllarni tiklamaydi yoki o‘zgartirmaydi."),
                ("F10 — kuzatuv istisnolari",
                 "Fayl nomi naqshlari yoki nisbiy jild yo'llari orqali keraksiz fayllarni kuzatuvdan chiqarish oynasini ochadi. O'zgarishlar yangi etalon va qayta ishga tushirilgan kuzatuvda qo'llanadi."),
                ("Ctrl + F — izlash",
                 "Hodisalarni izlash maydoniga o‘tadi."),
                ("Ctrl + L — izlash maydoni",
                 "Izlash maydoniga fokusni o‘tkazadi."),
                ("Ctrl + A — barchasini tanlash",
                 "Izlash maydoni fokusda bo‘lsa, undagi barcha matnni tanlaydi."),
                ("Ctrl + E — hisobot",
                 "Jadval hisobotini saqlash oynasini ochadi."),
                ("Ctrl + R — tiklash",
                 "Tanlangan mos hodisa bo‘yicha faylni tiklash amalini boshlaydi; avval rozilik so‘raladi."),
                ("Ctrl + C — manzil nusxasi",
                 "Tanlangan hodisaning fayl manzilini vaqtinchalik buferga nusxalaydi."),
                ("Ctrl + Shift + C — xesh nusxasi",
                 "Tanlangan hodisaning SHA-256 xeshini vaqtinchalik buferga nusxalaydi."),
                ("Ctrl + Shift + S — etalon",
                 "Tanlangan jild uchun yangi etalon yaratishni boshlaydi; avvalgi etalon yangilanishi mumkin."),
                ("Ctrl + Shift + B — himoyalangan zaxira",
                 "Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisini AES-256-GCM bilan shifrlangan, HMAC imzoli arxivga saqlaydi. Arxivni faqat ayni Windows foydalanuvchisi DPAPI orqali ocha oladi."),
                ("Sichqonchaning o‘ng tugmasi",
                 "Hodisa ustida bosilganda nusxalash, tafsilotlarni ochish va tiklash buyruqlarini ko‘rsatadi."),
                ("Esc — filtrlarni tozalash",
                 "Izlash matni va xavf darajasi filtrini boshlang‘ich holatga qaytaradi."),
                ("Ikki marta bosish",
                 "Tanlangan hodisaning batafsil ma'lumotlarini ochadi.")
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
                font=(self.FONT, 10), cursor="arrow",
                selectbackground="#24476a", selectforeground="#ffffff",
            )
            scroll = ttk.Scrollbar(text_frame, orient="vertical", command=content.yview)
            content.configure(yscrollcommand=scroll.set)
            content.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")
            content.tag_configure("heading", font=(self.FONT, 12, "bold"), foreground=self.ACCENT, spacing1=12, spacing3=4)
            content.tag_configure("body", font=(self.FONT, 10), foreground=self.TEXT, lmargin1=8, lmargin2=8, spacing3=8)
            for heading, paragraph in sections:
                content.insert("end", heading + "\n", "heading")
                content.insert("end", paragraph + "\n\n", "body")
            content.configure(state="disabled")

        footer = tk.Frame(window, bg=self.BG)
        footer.pack(fill="x", padx=18, pady=(0, 16))
        tk.Label(footer, text="Qo‘llanmani istalgan vaqtda F1 tugmasi orqali ochishingiz mumkin.",
                 bg=self.BG, fg=self.MUTED, font=(self.FONT, 9)).pack(side="left")
        ttk.Button(footer, text="Yopish", command=window.destroy).pack(side="right")

    def _metric(self, parent: tk.Widget, title: str, value: str, subtitle: str,
                accent: str, column: int) -> tk.Label:
        """Dashboard KPI kartasi: ixcham sarlavha, yirik qiymat va rangli holat belgisi."""
        card = tk.Frame(parent, bg="#17243B", padx=0, pady=0)
        card_background = tk.Canvas(
            card, bg=self.BG, highlightthickness=0, bd=0,
        )
        card_background.place(x=0, y=0, relwidth=1, relheight=1)
        # Canvas.tag_lower() expects a canvas item tag, not a widget.

        def draw_metric_card(event) -> None:
            width, height = max(2, event.width), max(2, event.height)
            radius = min(16, width // 2, height // 2)
            points = (
                radius, 1, width - radius, 1, width - 1, radius,
                width - 1, height - radius, width - radius, height - 1,
                radius, height - 1, 1, height - radius, 1, radius,
            )
            card_background.delete("metric-background")
            card_background.create_polygon(
                *points, fill="#17243B", outline=self.BORDER,
                smooth=True, splinesteps=16, width=1,
                tags="metric-background",
            )

        card.bind("<Configure>", draw_metric_card, add="+")
        metric_cards = getattr(parent, "_metric_cards", None)
        if metric_cards is None:
            metric_cards = []
            setattr(parent, "_metric_cards", metric_cards)
        metric_cards.append(card)
        card.grid(
            row=0, column=column, sticky="nsew",
            padx=(0 if column == 0 else 6, 6 if column < 4 else 0),
            pady=(0, 8),
        )
        content = tk.Frame(card, bg="#17243B")
        content.pack(fill="both", expand=True, padx=17, pady=(15, 16))
        heading = tk.Frame(content, bg="#17243B")
        heading.pack(fill="x")
        indicator = tk.Frame(heading, bg=accent, width=7, height=7)
        indicator.pack(side="left", pady=2)
        indicator.pack_propagate(False)
        title_label = tk.Label(
            heading, text=title, bg="#17243B", fg=self.MUTED,
            font=(self.FONT, 11, "bold"), anchor="w", justify="left",
            wraplength=145,
        )
        title_label.pack(side="left", fill="x", expand=True, padx=(7, 0))
        value_font_size = 19 if len(str(value)) > 11 else 27
        label = tk.Label(
            content, text=value, bg="#17243B", fg=self.TEXT,
            font=(self.FONT, value_font_size, "bold"), anchor="w",
            justify="left", wraplength=175,
        )
        label.pack(anchor="w", pady=(10, 3))
        subtitle_label = tk.Label(
            content, text=subtitle, bg="#17243B", fg="#75849f",
            font=(self.FONT, 10), anchor="w", justify="left",
            wraplength=175,
        )
        subtitle_label.pack(anchor="w")

        def fit_metric_text(event) -> None:
            available = max(90, event.width - 32)
            title_label.configure(wraplength=available)
            label.configure(wraplength=available)
            subtitle_label.configure(wraplength=available)

        card.bind("<Configure>", fit_metric_text, add="+")
        return label

    def _choose_folder(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Tekshiruv bajarilmoqda",
                "Skanerlash tugamaguncha kuzatuv jildini almashtirib bo‘lmaydi.",
                parent=self.root,
            )
            return
        selected = filedialog.askdirectory(title="Kuzatiladigan jildni tanlang")
        if not selected:
            return
        current = self.folder.get().strip()
        if current and os.path.normcase(os.path.abspath(current)) == os.path.normcase(os.path.abspath(selected)):
            return
        # Avval fon jarayonini tekshiramiz: uni bilmasdan joriy oynadagi kuzatuvni to‘xtatmaymiz.
        try:
            background_active, background_pid = background_worker_status()
        except Exception as exc:
            messagebox.showwarning(
                "Fon kuzatuvi holati aniqlanmadi",
                "Fon jarayoni holatini ishonchli tekshirib bo‘lmadi. Xavfsizlik uchun jild tanlovi o‘zgartirilmadi.\n\n"
                f"Texnik ma’lumot: {exc}",
                parent=self.root,
            )
            return
        if background_active:
            suffix = f" (PID {background_pid})" if background_pid else ""
            messagebox.showwarning(
                "Fon kuzatuvi faol",
                "Alohida fon jarayoni avvalgi jildni kuzatmoqda" + suffix + ".\n\n"
                "Avval fon kuzatuvini to‘xtating. Shundan keyin yangi jildni tanlab, etalon yarating.",
                parent=self.root,
            )
            return
        if self.monitor is not None and not self.monitor._closed:
            if not messagebox.askyesno(
                "Kuzatuvni almashtirish",
                "Jildni almashtirishdan oldin joriy kuzatuv va faol hodisa ishlovchilari xavfsiz to‘xtatiladi. Davom etasizmi?",
                parent=self.root,
            ):
                return
        try:
            self._stop_monitor(require_drained=True)
        except Exception as exc:
            messagebox.showwarning(
                "Kuzatuv hali yakunlanmadi",
                f"Yangi jild tanlanmadi. Avval faol hodisalar yakunlanishi kerak.\n\n{exc}",
                parent=self.root,
            )
            return
        self.folder.set(selected)
        self._set_security_status("acl", "Tekshirilmagan", self.MUTED)
        self._update_metrics()

    def _manage_exclusions(self) -> None:
        """Foydalanuvchiga nisbiy fayl/jild istisnolarini boshqarish imkonini beradi."""
        if self._scan_active:
            messagebox.showinfo(
                "Tekshiruv bajarilmoqda",
                "Fayllar tekshirilayotgan paytda istisno qoidalarini o‘zgartirib bo‘lmaydi.",
                parent=self.root,
            )
            return
        try:
            self.exclusion_patterns = self.exclusion_policy.load()
            self.exclusion_load_error = None
        except Exception as exc:
            self.exclusion_load_error = str(exc)
        window = tk.Toplevel(self.root)
        window.title("Kuzatuv istisnolari")
        self._prepare_auxiliary_window(window, width=700, height=560, min_width=560, min_height=440, modal=True)
        tk.Label(
            window, text="Kuzatuvdan chiqariladigan fayl va jildlar",
            bg=self.BG, fg=self.TEXT, font=(self.FONT, 15, "bold"),
        ).pack(anchor="w", padx=20, pady=(20, 6))
        exclusion_description = tk.Label(
            window,
            text=("Har bir qoidani alohida qatorda yozing. Qoidalar faqat tanlangan kuzatuv jildi ichida ishlaydi. "
                  "O‘zgarishlar yangi etalon va kuzatuv qayta ishga tushirilganda to‘liq qo‘llanadi."),
            bg=self.BG, fg=self.MUTED, justify="left", wraplength=650,
            font=(self.FONT, 9),
        )
        exclusion_description.pack(fill="x", padx=20, pady=(0, 10))
        exclusion_description.bind(
            "<Configure>",
            lambda event: exclusion_description.configure(
                wraplength=max(240, event.width - 40)
            ),
            add="+",
        )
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
            exclusion_error = tk.Label(
                window, text=f"Avvalgi istisnolar faylida xato: {self.exclusion_load_error}",
                bg=self.BG, fg=self.RED, wraplength=650, justify="left",
            )
            exclusion_error.pack(fill="x", padx=20, pady=(0, 6))
            exclusion_error.bind(
                "<Configure>",
                lambda event: exclusion_error.configure(
                    wraplength=max(240, event.width - 40)
                ),
                add="+",
            )
        editor.insert("1.0", initial)
        exclusion_examples = tk.Label(
            window,
            text=("Misollar:  *.tmp   |   ~$*   |   Cache/   |   build/**   |   hisobotlar/qoralama.docx\n"
                  "Izoh: # bilan boshlangan qatorlar sharh hisoblanadi. Mutlaq manzil va .. taqiqlanadi."),
            bg=self.BG, fg=self.MUTED, justify="left", wraplength=650,
            font=(self.FONT, 8),
        )
        exclusion_examples.pack(fill="x", padx=20, pady=(0, 12))
        exclusion_examples.bind(
            "<Configure>",
            lambda event: exclusion_examples.configure(
                wraplength=max(240, event.width - 40)
            ),
            add="+",
        )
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
        if self._scan_active:
            messagebox.showinfo("Tekshiruv bajarilmoqda", "Joriy skanerlash tugashini kuting.", parent=self.root)
            return
        if self.monitor is not None:
            if not self.monitor._closed:
                messagebox.showwarning(
                    "Mahalliy monitoringni to‘xtating",
                    "Etalonni yangilashdan oldin mahalliy monitoring va uning faol hodisa ishlovchilari to‘liq yakunlanishi kerak.",
                    parent=self.root,
                )
                return
            try:
                self._stop_monitor(require_drained=True)
            except Exception as exc:
                self._show_error(f"Oldingi monitoring oqimlari yakunlanmadi: {exc}")
                return
        if self.exclusion_load_error:
            messagebox.showerror("Istisnolar fayli xatosi", "Istisnolarni F10 orqali tekshirib, qayta saqlang.\n\n" + self.exclusion_load_error, parent=self.root)
            return
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        try:
            background_active, _background_pid = background_worker_status()
        except Exception as exc:
            messagebox.showwarning(
                "Fon kuzatuvi holati aniqlanmadi",
                f"Fon jarayoni holatini tekshirib bo‘lmadi. Etalonni o‘zgartirish xavfsizlik uchun bloklandi.\n\n{exc}",
                parent=self.root,
            )
            return
        if background_active:
            messagebox.showwarning(
                "Fon kuzatuvini avval to'xtating",
                "Etalonni yangilashdan oldin alohida fon kuzatuvini to'xtating. Bu eski istisno siyosati bilan yangi etalon o'rtasida nomuvofiqlik paydo bo'lishining oldini oladi.",
                parent=self.root,
            )
            return
        accessible, access_error = check_directory_access(folder)
        self._set_security_status(
            "acl", "Ruxsat mavjud" if accessible else "Ruxsat xatosi",
            self.ACCENT if accessible else self.RED,
        )
        if not accessible:
            messagebox.showwarning("Jildga kirish imkoni yo‘q", access_error or "Jildni o‘qib bo‘lmadi.")
            return
        if not self.database.verify_event_integrity():
            messagebox.showerror("Nazorat jurnali ishonchsiz", "Nazorat jurnali yaxlitligi tasdiqlanmadi. Avval jurnal muammosini hal qiling.")
            return
        try:
            if self.database.has_baseline_signature():
                # Imzosi mavjud bo‘lsa, count_baseline uning haqiqiyligini tekshiradi.
                # Buzilgan imzoni yangi etalon bilan ustidan yozishga yo‘l qo‘ymaymiz.
                existing_count = self.database.count_baseline()
                if existing_count and not self.database.has_baseline_root():
                    raise PermissionError(
                        "Etalon fayllari mavjud, ammo ularning kuzatuv jildi bilan kriptografik bog‘lanishi yo‘q. "
                        "Xavfsizlik sababli eski yozuvlar ustidan yangi etalon yozilmadi."
                    )
                has_existing_root = self.database.verify_baseline_root(folder)
            else:
                # initialize() yangi ma'lumotlar bazasi uchun bo‘sh etalon imzosini yaratadi.
                # Shu sabab imzo yo‘qligi buzilish/migratsiya muammosi bo‘lishi mumkin;
                # uni chetlab o‘tib, yangi etalon bilan ustidan yozish taqiqlanadi.
                raise PermissionError(
                    "Etalon HMAC imzosi mavjud emas. Yangi etalon yaratish xavfsizlik sababli bloklandi."
                )
        except Exception as exc:
            self._show_error(f"Etalon holatini tekshirib bo‘lmadi: {exc}")
            return
        if (existing_count or has_existing_root) and not messagebox.askyesno(
            "Etalonni yangilashni tasdiqlang",
            f"Yangi etalon avvalgi ishonchli holatni almashtiradi.\n\nJild: {folder}\nMavjud etalon fayllari: {existing_count}\n\nJilddagi joriy fayllar ishonchli ekanini tekshirdingizmi?",
            parent=self.root,
        ):
            return
        excluded_patterns = self.exclusion_patterns
        self._scan_active = True
        self._start_scan_progress()
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        self.file_verify_button.config(state="disabled")
        self.status.set("Jild tekshirilmoqda…")
        def worker() -> None:
            try:
                hashes, errors = scan_directory_detailed(
                    folder, excluded_patterns=excluded_patterns
                )
                if errors:
                    details = "\n".join(f"{item.path}: {item.error}" for item in errors[:20])
                    extra = f"\n... yana {len(errors) - 20} ta xato" if len(errors) > 20 else ""
                    raise RuntimeError(
                        f"Tekshirish to‘liq bajarilmadi ({len(errors)} ta xato). "
                        "Avvalgi etalon saqlab qolindi; chala natija yozilmadi.\n\n"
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
                        raise RuntimeError(f"Fayl etalonga yozilishidan oldin o‘zgardi: {path}. Qayta tekshiring.")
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
                # Etalon va BASELINE_CREATED hodisasi bitta tranzaksiyada saqlanadi.
                # Jurnal buzilgan yoki yozib bo‘lmaydigan bo‘lsa, etalon ham almashtirilmaydi.
                self.database.replace_baseline(
                    records,
                    root=folder,
                    exclusions=excluded_patterns,
                    audit_event={
                        "event_type": "BASELINE_CREATED",
                        "path": folder,
                        "details": f"Etalon yaratildi; fayllar soni={len(records)}; {self._operator_context()}",
                    },
                )
                self.root.after(0, lambda: self._scan_done(
                    len(records), len(errors), None
                ))
            except Exception as exc:
                try:
                    self.root.after(0, lambda error=str(exc): self._scan_failed(error))
                except (tk.TclError, RuntimeError):
                    pass
        try:
            threading.Thread(target=worker, daemon=True, name="fim-baseline-scan").start()
        except RuntimeError as exc:
            self._scan_active = False
            self._stop_scan_progress()
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self.file_verify_button.config(state="normal")
            self._show_error(f"Etalon tekshiruv oqimini boshlash imkonsiz: {exc}")

    def _scan_failed(self, error: str) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        for button in self.full_scan_buttons:
            button.config(state="normal")
        self.file_verify_button.config(state="normal")
        self._show_error(error)

    def _scan_done(self, count: int, errors: int, audit_warning: str | None = None) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        for button in self.full_scan_buttons:
            button.config(state="normal")
        self.file_verify_button.config(state="normal")
        self.status.set(
            f"Etalon yaratildi: {count} ta fayl" + (f"; {errors} ta xato" if errors else "; xatolar yo‘q")
        )
        baseline_count, event_count = self.database.get_display_counts()
        if audit_warning:
            self._apply_integrity_metrics(
                baseline_count, event_count,
                integrity_label="TEKSHIRISH KERAK", integrity_color=self.YELLOW,
                baseline_label="Ishonchli", baseline_color=self.ACCENT,
                journal_label="Yozish xatosi", journal_color=self.YELLOW,
            )
        else:
            self._apply_integrity_metrics(
                baseline_count, event_count,
                integrity_label="Ishonchli", integrity_color=self.ACCENT,
                baseline_label="Ishonchli", baseline_color=self.ACCENT,
                journal_label="Ishonchli", journal_color=self.ACCENT,
            )
        if getattr(self, "current_page", None) == "events":
            self._refresh_events()
        elif getattr(self, "current_page", None) == "dashboard":
            self._refresh_dashboard_activity()
        if errors:
            messagebox.showwarning(
                "Etalon qisman tekshirildi",
                f"Etalonga {count} ta fayl kiritildi. Aniqlangan xatolar: {errors}.\n\n"
                "Kuzatuvni boshlashdan oldin xatolarni ko‘rib chiqing va etalonni to‘liq qayta yarating.",
                parent=self.root,
            )
        elif audit_warning:
            messagebox.showwarning(
                "Etalon yaratildi, ammo jurnal qaydi saqlanmadi",
                f"Etalon yaratildi, lekin nazorat jurnaliga yozilmadi.\n\n{audit_warning}",
                parent=self.root,
            )
        else:
            messagebox.showinfo(
                "Tekshiruv yakunlandi",
                f"{count} ta fayl tekshirilib, etalon va fayl zaxirasiga saqlandi. Xatolar: {errors}.",
                parent=self.root,
            )

    def _validate_monitor_baseline(self, folder: str) -> str | None:
        """Monitoringni faqat joriy jild, etalon, istisnolar va jurnal ishonchli bo‘lsa yoqadi."""
        try:
            current_exclusions = self.exclusion_policy.load()
        except Exception as exc:
            self.exclusion_load_error = str(exc)
            return f"Istisnolar sozlamasini o‘qib bo‘lmadi: {exc}"
        self.exclusion_load_error = None
        if current_exclusions != self.exclusion_patterns:
            self.exclusion_patterns = current_exclusions
            return "Istisno qoidalari o‘zgargan. Avval yangi qoidalar bilan etalon yarating."
        try:
            trusted_root = self.database.get_baseline_root()
            if not trusted_root:
                return "Ishonchli etalon mavjud emas. Avval kuzatuv jildi uchun SHA-256 etalonini yarating."
            normalize = lambda value: os.path.normcase(os.path.abspath(value))
            if normalize(trusted_root) != normalize(folder):
                return "Tanlangan jild amaldagi etalon jildi bilan mos emas. Etalon jildini qayta tanlang."
            # count_baseline HMAC imzosini tekshiradi; exclusions tekshiruvi esa
            # joriy siyosat etalon yaratilgan paytdagi siyosat bilan birligini tasdiqlaydi.
            self.database.count_baseline()
            if not self.database.verify_baseline_exclusions(current_exclusions):
                return "Etalon va istisno qoidalari yaxlitligi tasdiqlanmadi. Yangi etalon yarating."
            if not self.database.verify_event_integrity():
                return "Nazorat jurnalining HMAC yaxlitligi tasdiqlanmadi. Monitoring bloklandi."
        except Exception as exc:
            return f"Etalon yoki nazorat jurnalini tekshirib bo‘lmadi: {exc}"
        return None

    def _start_monitor(self) -> None:
        if self._scan_active:
            messagebox.showwarning("Tekshiruv bajarilmoqda", "Joriy tekshiruv yakunlangandan keyin monitoringni boshlang.", parent=self.root)
            return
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
        baseline_error = self._validate_monitor_baseline(folder)
        if baseline_error:
            messagebox.showwarning("Ishonchli etalon talab qilinadi", baseline_error, parent=self.root)
            return
        accessible, access_error = check_directory_access(folder)
        self._set_security_status(
            "acl", "Ruxsat mavjud" if accessible else "Ruxsat xatosi",
            self.ACCENT if accessible else self.RED,
        )
        if not accessible:
            messagebox.showwarning("Jildga kirish imkoni yo‘q", access_error or "Jildni o‘qib bo‘lmadi.")
            return
        try:
            background_active, background_pid = background_worker_status()
        except Exception as exc:
            messagebox.showwarning(
                "Fon kuzatuvi holati aniqlanmadi",
                f"Fon jarayoni holatini ishonchli tekshirib bo‘lmadi. Mahalliy monitoring xavfsizlik uchun boshlanmadi.\n\n{exc}",
                parent=self.root,
            )
            return
        if background_active:
            suffix = f" (PID {background_pid})" if background_pid else ""
            messagebox.showwarning(
                "Fon kuzatuvi allaqachon faol",
                "Bir jildni mahalliy va fon rejimida bir vaqtda kuzatish takroriy hodisalar keltirib chiqarishi mumkin.\n\n"
                f"Avval fon kuzatuvini to‘xtating{suffix}, keyin mahalliy rejimni boshlang.",
                parent=self.root,
            )
            return
        try:
            if self.monitor is not None:
                same_folder = (
                    not self.monitor._closed
                    and os.path.normcase(os.path.abspath(str(self.monitor.directory)))
                    == os.path.normcase(os.path.abspath(folder))
                )
                if same_folder:
                    messagebox.showinfo("Monitoring faol", "Tanlangan jild allaqachon mahalliy rejimda kuzatilmoqda.", parent=self.root)
                    return
                self._stop_monitor(require_drained=True)
            self.monitor = FileMonitor(
                folder, self.database,
                callback=self._queue_event_ui_update,
                exclude_patterns=self.exclusion_patterns,
            )
            self.monitor.start()
            self._record_ui_action("MONITOR_STARTED", folder, "Oyna ichidagi fayl kuzatuvi foydalanuvchi tomonidan boshlandi")
            self._local_monitor_failure_reported = False
            self.metric_state.config(text="Faol", fg=self.ACCENT)
            self.status.set("Haqiqiy vaqtdagi kuzatuv faol. Bu rejim dastur oynasi ochiq turganida ishlaydi.")
        except Exception as exc:
            if self.monitor is not None:
                try:
                    drained = self.monitor.stop(wait_timeout=2.0)
                except Exception:
                    drained = False
                if drained:
                    self.monitor = None
                    self.metric_state.config(text="XATO", fg=self.RED)
                else:
                    # Workerlar tugamagan bo‘lsa, obyektga havolani saqlaymiz:
                    # uni tashlab yuborish fon ishlarini nazoratsiz qoldiradi.
                    self.metric_state.config(text="KUTISH", fg=self.YELLOW)
                    self.status.set("Monitoring oqimlari hali yakunlanmadi; qayta boshlash bloklandi")
            else:
                self.metric_state.config(text="XATO", fg=self.RED)
            self._local_monitor_failure_reported = True
            self._show_error(str(exc))

    def _stop_monitor(self, *, require_drained: bool = False) -> bool:
        if self.monitor:
            drained = self.monitor.stop(wait_timeout=2.0)
            if not drained:
                self.metric_state.config(text="KUTISH", fg=self.YELLOW)
                self.status.set("Faol fayl hodisalari yakunlanmoqda; ma’lumotlar bazasi xavfsizligi uchun kutilyapti")
                self._update_monitor_state_metric()
                if require_drained:
                    raise RuntimeError("Mahalliy monitoring oqimlari 2 soniyada yakunlanmadi; xavfsiz tugashini kutib, qayta urinib ko‘ring.")
                return False
            self.monitor = None
            self._record_ui_action("MONITOR_STOPPED", self.folder.get().strip() or "INTEGRIX", "Oyna ichidagi fayl kuzatuvi foydalanuvchi tomonidan to‘xtatildi")
        self.metric_state.config(text="O‘chiq", fg=self.TEXT)
        self.status.set("Kuzatuv to‘xtatildi")
        return True

    def _queue_event_ui_update(self, event: dict[str, str | None]) -> None:
        """Watchdog oqimidan faqat thread-safe navbatga yozadi; Tk API chaqirmaydi."""
        if hasattr(self._pending_ui_events, "put_nowait"):
            try:
                self._pending_ui_events.put_nowait(dict(event))
            except queue.Full:
                # Hodisa SQLite audit jurnalida saqlangan; navbat to‘lsa,
                # Tk asosiy oqimidagi davriy tekshiruv jurnalni qayta yuklaydi.
                with self._ui_event_overflow_lock:
                    self._ui_event_overflow_count += 1
            return

        # deque faqat sinov/yengil adapter uchun. Haqiqiy Queue yo‘li
        # yuqorida Tk API chaqirmasdan yakunlanadi.
        try:
            self._pending_ui_events.append(dict(event))
        except (AttributeError, IndexError):
            return
        if not getattr(self, "_ui_refresh_scheduled", False):
            self._ui_refresh_scheduled = True
            self._schedule_deque_ui_event_flush()

    def _schedule_deque_ui_event_flush(self) -> None:
        """Deque sinov adapteri uchun UI oqimidagi kechiktirilgan yangilash."""
        try:
            self.root.after(140, self._flush_pending_ui_event_batch)
        except (AttributeError, tk.TclError, RuntimeError):
            self._ui_refresh_scheduled = False

    def _flush_pending_ui_event_batch(self) -> None:
        self._ui_refresh_scheduled = False
        pending_queue = getattr(self, "_pending_ui_events", None)
        if pending_queue is None:
            return
        pending: list[dict[str, str | None]] = []
        for _ in range(500):
            try:
                if hasattr(pending_queue, "get_nowait"):
                    pending.append(pending_queue.get_nowait())
                else:
                    pending.append(pending_queue.popleft())
            except (queue.Empty, IndexError):
                break
        if not pending:
            return
        current_page = getattr(self, "current_page", None)
        if current_page == "events":
            self._refresh_events()
        elif current_page == "dashboard":
            self._refresh_dashboard_activity()
        self._update_event_counts_fast()
        for event in pending:
            self._on_event(event, refresh=False)

    def _poll_pending_ui_events(self) -> None:
        """Tk mainloop ichida navbatni o'qib, barcha UI o'zgarishlarini xavfsiz bajaradi."""
        self._ui_event_poll_after = None
        try:
            if not self.root.winfo_exists():
                return
            pending: list[dict[str, str | None]] = []
            for _ in range(500):
                try:
                    pending_queue = self._pending_ui_events
                    if hasattr(pending_queue, "get_nowait"):
                        pending.append(pending_queue.get_nowait())
                    else:
                        pending.append(pending_queue.popleft())
                except (queue.Empty, IndexError):
                    break
            overflow_lock = getattr(self, "_ui_event_overflow_lock", None)
            if overflow_lock is None:
                overflow_count = getattr(self, "_ui_event_overflow_count", 0)
                self._ui_event_overflow_count = 0
            else:
                with overflow_lock:
                    overflow_count = self._ui_event_overflow_count
                    self._ui_event_overflow_count = 0
            if pending or overflow_count:
                current_page = getattr(self, "current_page", None)
                if current_page == "events":
                    self._refresh_events()
                elif current_page == "dashboard":
                    self._refresh_dashboard_activity()
                self._update_event_counts_fast()
                for event in pending:
                    self._on_event(event, refresh=False)
                if overflow_count:
                    # Navbatdan tushib qolgan bildirishnomalar uchun eng so'nggi
                    # audit yozuvlarini bazadan qayta o'qiymiz. AlertManager takroriy
                    # ogohlantirishlarni cooldown orqali birlashtiradi.
                    try:
                        for stored_event in reversed(self.database.get_events(limit=500)):
                            self._on_event(stored_event, refresh=False)
                        self.status.set(
                            f"UI navbati {overflow_count} ta hodisani o'tkazib yubordi; "
                            "so'nggi audit yozuvlari qayta yuklandi."
                        )
                    except Exception as exc:
                        self.status.set(
                            "UI navbati to'ldi va audit jurnalini qayta o'qish amalga oshmadi: "
                            f"{type(exc).__name__}: {exc}"
                        )
        except tk.TclError:
            return
        finally:
            try:
                if self.root.winfo_exists():
                    self._ui_event_poll_after = self.root.after(100, self._poll_pending_ui_events)
            except tk.TclError:
                self._ui_event_poll_after = None

    def _schedule_search_refresh(self, _event=None) -> None:
        if self._search_refresh_after is not None:
            try:
                self.root.after_cancel(self._search_refresh_after)
            except tk.TclError:
                pass
        self._search_refresh_after = self.root.after(180, self._run_search_refresh)

    def _run_search_refresh(self) -> None:
        self._search_refresh_after = None
        query = self.event_search.get().strip().casefold()
        if query in {"hodisani qidirish...", "hodisani izlash..."}:
            query = ""
        if query != self._last_event_query:
            self._event_page = 0
            self._last_event_query = query
        self._refresh_events()

    def _reset_event_page_and_refresh(self) -> None:
        self._event_page = 0
        self._last_event_query = self.event_search.get().strip().casefold()
        self._refresh_events()

    def _previous_event_page(self) -> None:
        if self._event_page > 0:
            self._event_page -= 1
            self._refresh_events()

    def _next_event_page(self) -> None:
        if self._event_page + 1 < getattr(self, "_event_page_count", 1):
            self._event_page += 1
            self._refresh_events()

    def _on_event(self, event: dict[str, str | None], *, refresh: bool = True) -> None:
        if refresh:
            current_page = getattr(self, "current_page", None)
            if current_page == "events":
                self._refresh_events()
            elif current_page == "dashboard":
                self._refresh_dashboard_activity()
            self._update_event_counts_fast()
        event_type = str(event.get("event_type") or "UNKNOWN")
        if event_type in {"JOURNAL_INTEGRITY_ERROR", "JOURNAL_WRITE_ERROR", "EVENT_GUARD_ERROR"}:
            self._local_monitor_failure_reported = True
            self.metric_state.config(text="XATO", fg=self.RED)
            self.metric_integrity.config(text="XATO", fg=self.RED)
            self._set_security_status(
                "journal",
                "Yozish xatosi" if event_type == "JOURNAL_WRITE_ERROR" else "XATO",
                self.RED,
            )
            self.report_metric_journal.config(text="XATO", fg=self.RED)
        elif event_type == "BASELINE_TAMPERED":
            self._local_monitor_failure_reported = True
            self.metric_state.config(text="XATO", fg=self.RED)
            self.metric_integrity.config(text="XATO", fg=self.RED)
            self._set_security_status("baseline", "XATO", self.RED)
            self.report_metric_baseline.config(text="XATO", fg=self.RED)
        elif event_type == "DATABASE_TAMPERED":
            self._local_monitor_failure_reported = True
            self.metric_state.config(text="XATO", fg=self.RED)
            self.metric_integrity.config(text="XATO", fg=self.RED)
            self._set_security_status("baseline", "XATO", self.RED)
            self._set_security_status("journal", "XATO", self.RED)
            self.report_metric_baseline.config(text="XATO", fg=self.RED)
            self.report_metric_journal.config(text="XATO", fg=self.RED)
        elif (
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
        """Takrorlanmaydigan, modal bo‘lmagan xavfsizlik ogohlantirishi."""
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
        popup.title("Xavfsizlik ogohlantirishi")
        popup.configure(bg=background)
        popup.resizable(False, False)
        popup.transient(self.root)
        popup.attributes("-topmost", True)
        frame = tk.Frame(popup, bg=background, padx=20, pady=16)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text=f"{self._risk_label(severity)} XAVF", bg=background, fg=accent,
                 font=(self.FONT, 10, "bold")).pack(anchor="w")
        tk.Label(frame, text=title, bg=background, fg=self.TEXT,
                 font=(self.FONT, 12, "bold")).pack(anchor="w", pady=(5, 7))
        tk.Label(frame, text=message, bg=background, fg=self.MUTED,
                 font=(self.FONT, 9), justify="left", wraplength=420).pack(anchor="w")
        ttk.Button(frame, text="Yopish", command=popup.destroy).pack(anchor="e", pady=(12, 0))
        popup.update_idletasks()
        width, height = popup.winfo_width(), popup.winfo_height()
        x = self.root.winfo_rootx() + max(20, self.root.winfo_width() - width - 28)
        y = self.root.winfo_rooty() + 70
        popup.geometry(f"+{x}+{y}")
        popup.after(8000, lambda: popup.destroy() if popup.winfo_exists() else None)

    def _refresh_events(self) -> None:
        # Jurnal sahifasi, filtrlar va tanlangan hodisa keshi birga yangilanadi.
        for item in self.table.get_children():
            self.table.delete(item)
        self._event_rows = {}
        query = self.event_search.get().strip().casefold() if hasattr(self, "event_search") else ""
        if query in {"hodisani qidirish...", "hodisani izlash..."}:
            query = ""
        if query != self._last_event_query:
            self._event_page = 0
            self._last_event_query = query
        selected_risk_label = self.risk_filter.get() if hasattr(self, "risk_filter") else "Barcha darajalar"
        if not hasattr(self, "_last_event_risk_filter"):
            self._last_event_risk_filter = "Barcha darajalar"
        if selected_risk_label != self._last_event_risk_filter:
            self._event_page = 0
        self._last_event_risk_filter = selected_risk_label
        selected_risk = {
            "JIDDIY": "KRITIK", "YUQORI": "YUQORI", "O‘RTA": "O'RTA",
            "PAST": "PAST", "ANIQLANMAGAN": "NOMA'LUM",
        }.get(selected_risk_label, selected_risk_label)
        filters_active = bool(query) or selected_risk != "Barcha darajalar"

        def matches_filters(event: dict[str, object]) -> bool:
            event_type = str(event.get("event_type") or "")
            risk = classify_event_risk(event_type)
            if selected_risk != "Barcha darajalar" and risk != selected_risk:
                return False
            if not query:
                return True
            event_type_search = event_type
            if event.get("integrity_status") == "Eski yozuv — imzosiz":
                event_type_search += " [ESKI YOZUV, IMZOSIZ]"
            event_label = self._event_label(event_type.split(" [", 1)[0])
            if " [ESKI YOZUV, IMZOSIZ]" in event_type_search:
                event_label += " [ESKI YOZUV, IMZOSIZ]"
            searchable = " ".join((
                str(event.get("created_at") or ""),
                event_type_search,
                event_label,
                risk,
                self._risk_label(risk),
                str(event.get("path") or ""),
                str(event.get("new_sha256") or ""),
                str(event.get("old_sha256") or ""),
                str(event.get("details") or ""),
            )).casefold()
            return query in searchable

        try:
            offset = self._event_page * self._event_page_size
            if filters_active:
                # Filtrlar barcha jurnal yozuvlariga tatbiq qilinadi, xotirada esa
                # faqat joriy sahifa saqlanadi. iter_events HMAC zanjirini avval tekshiradi.
                def load_filtered_page(page_offset: int) -> tuple[list[dict[str, object]], int]:
                    selected: list[dict[str, object]] = []
                    matched_total = 0
                    for row in self.database.iter_events(limit=None):
                        if not matches_filters(row):
                            continue
                        if page_offset <= matched_total < page_offset + self._event_page_size:
                            selected.append(row)
                        matched_total += 1
                    return selected, matched_total

                events, total = load_filtered_page(offset)
                page_count = max(1, (total + self._event_page_size - 1) // self._event_page_size)
                if self._event_page >= page_count:
                    self._event_page = page_count - 1
                    offset = self._event_page * self._event_page_size
                    events, total = load_filtered_page(offset)
            else:
                events, total = self.database.get_events_page(
                    limit=self._event_page_size, offset=offset,
                )
                page_count = max(1, (total + self._event_page_size - 1) // self._event_page_size)
                if self._event_page >= page_count:
                    self._event_page = page_count - 1
                    events, total = self.database.get_events_page(
                        limit=self._event_page_size,
                        offset=self._event_page * self._event_page_size,
                    )
            self._event_page_count = page_count
        except Exception as exc:
            if hasattr(self, "event_summary"):
                self.event_summary.config(text="Jurnal o‘qilmadi", fg=self.RED)
            if hasattr(self, "event_page_label"):
                self.event_page_label.config(text="—")
                self.event_prev_button.config(state="disabled")
                self.event_next_button.config(state="disabled")
            self.table.insert(
                "", "end",
                values=(0, "—", "JURNAL XATOSI", "JIDDIY", "Jurnalni o‘qib bo‘lmadi: " + str(exc), "—"),
                tags=("critical",),
            )
            return

        visible_count = 0
        for row_index, event in enumerate(events):
            digest = event.get("new_sha256") or "—"
            event_type = event.get("event_type", "")
            risk = classify_event_risk(event_type)
            if selected_risk != "Barcha darajalar" and risk != selected_risk:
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
                                   str(event.get("details") or ""))).casefold()
            if query and query not in searchable:
                continue
            risk_tag = {
                "KRITIK": "critical", "YUQORI": "high",
                "O'RTA": "medium", "PAST": "low",
            }.get(risk, "unknown")
            event_id = int(event.get("id") or 0)
            self._event_rows[event_id] = event
            self.table.insert("", "end", values=(
                event_id, self._display_timestamp(created_at), event_type_label, risk_label, path, digest
            ), tags=(
                risk_tag,
                "row_even" if row_index % 2 == 0 else "row_odd",
            ))
            visible_count += 1

        if visible_count == 0:
            empty_label = "HODISA TOPILMADI" if filters_active else "JURNAL BO‘SH"
            empty_detail = (
                "Qidiruv yoki xavf filtri bo‘yicha mos hodisa topilmadi"
                if filters_active else "Hozircha nazorat jurnalida qayd yo‘q"
            )
            self.table.insert(
                "", "end", values=(0, "—", empty_label, "—", empty_detail, "—"),
                tags=("unknown",),
            )
        self.event_prev_button.config(state="normal" if self._event_page > 0 else "disabled")
        self.event_next_button.config(state="normal" if self._event_page + 1 < self._event_page_count else "disabled")
        self.event_page_label.config(text=f"{self._event_page + 1} / {self._event_page_count}")
        if hasattr(self, "event_summary"):
            self.event_summary.config(
                text=f"{visible_count} / {len(events)} ta · jami {total} · sahifa {self._event_page + 1}/{self._event_page_count}",
                fg=self.MUTED,
            )

    def _select_all_search(self, event):
        widget = event.widget
        if isinstance(widget, (tk.Entry, ttk.Entry, ttk.Combobox)):
            try:
                widget.selection_range(0, "end")
                widget.icursor("end")
                return "break"
            except tk.TclError:
                return None
        if isinstance(widget, tk.Text):
            widget.tag_add("sel", "1.0", "end-1c")
            return "break"
        return None

    def _shortcut_if_not_typing(self, event, action):
        if isinstance(event.widget, (tk.Entry, ttk.Entry, tk.Text, ttk.Combobox)):
            return None
        action()
        return "break"

    def _copy_path_shortcut(self, event):
        # Shift+Ctrl+C faqat xeshni nusxalaydi; oddiy Ctrl+C manzil uchun.
        if event.widget is self.table and not (event.state & 0x0001):
            self._copy_selected_path()
            return "break"
        return None

    def _copy_hash_shortcut(self, event):
        if event.widget is self.table and (event.state & 0x0001):
            self._copy_selected_hash()
            return "break"
        return None

    def _copy_selected_hash(self) -> None:
        selection = self.table.selection()
        if not selection:
            self.status.set("Nusxa olish uchun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] in {"HODISA TOPILMADI", "JURNAL BO‘SH", "JURNAL XATOSI"}:
            return
        value = str(values[5] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("SHA-256 xeshi buferga nusxalandi")

    def _show_event_context_menu(self, event) -> None:
        row = self.table.identify_row(event.y)
        if not row:
            return
        self.table.selection_set(row)
        menu = tk.Menu(self.root, tearoff=False, bg=self.PANEL_ALT, fg=self.TEXT,
                       activebackground="#24476a", activeforeground="#ffffff")
        menu.add_command(label="Fayl manzilidan nusxa olish", command=self._copy_selected_path)
        menu.add_command(label="SHA-256 xeshidan nusxa olish", command=self._copy_selected_hash)
        menu.add_separator()
        menu.add_command(label="Hodisa tafsilotlarini ochish", command=self._show_selected_event)
        menu.add_command(label="Tanlangan faylni tiklash", command=self._restore_selected_event)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _copy_selected_path(self) -> None:
        selection = self.table.selection()
        if not selection:
            self.status.set("Nusxa olish uchun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] in {"HODISA TOPILMADI", "JURNAL BO‘SH", "JURNAL XATOSI"}:
            return
        value = str(values[4] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("Fayl manzili buferga nusxalandi")

    def _clear_event_filters(self) -> None:
        if self._search_refresh_after is not None:
            try:
                self.root.after_cancel(self._search_refresh_after)
            except tk.TclError:
                pass
            self._search_refresh_after = None
        self.event_search.set("")
        self.risk_filter.set("Barcha darajalar")
        self._event_page = 0
        self._last_event_query = ""
        self._refresh_events()

    def _show_selected_event(self, _event=None) -> None:
        selection = self.table.selection()
        if not selection:
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] in {"HODISA TOPILMADI", "JURNAL BO‘SH", "JURNAL XATOSI"}:
            return
        labels = ("Hodisa raqami", "Vaqt", "Hodisa turi", "Xavf darajasi", "Fayl manzili", "Yangi SHA-256 xeshi")
        details = "\n\n".join(
            f"{label}:\n{value}" for label, value in zip(labels, values)
        )
        try:
            event = self._event_rows.get(int(values[0]), {})
        except (TypeError, ValueError):
            event = {}
        extra = (
            ("Oldingi SHA-256 xeshi", event.get("old_sha256") or "—"),
            ("Jurnal yaxlitligi", event.get("integrity_status") or "Aniqlanmagan"),
            ("Izoh", event.get("details") or "Qo‘shimcha izoh yo‘q"),
        )
        details += "\n\n" + "\n\n".join(
            f"{label}:\n{value}" for label, value in extra
        )
        messagebox.showinfo("Hodisa tafsilotlari", details, parent=self.root)

    def _restore_selected_event(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Boshqa amal bajarilmoqda",
                "Faylni tiklashdan oldin joriy tekshiruv yoki eksport yakunlanishini kuting.",
                parent=self.root,
            )
            return
        selection = self.table.selection()
        if not selection:
            messagebox.showinfo("Hodisa tanlanmagan", "Tiklash uchun nazorat jadvalidan hodisani tanlang.")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] in {"HODISA TOPILMADI", "JURNAL BO‘SH", "JURNAL XATOSI"}:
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
        if event_type not in {"MODIFIED", "DELETED", "MOVED", "FILE_INTEGRITY_MISMATCH"}:
            messagebox.showwarning(
                "Tiklash mumkin emas",
                "Faqat o‘zgargan, o‘chirilgan, ko‘chirilgan yoki qo‘lda tekshirilganda farq aniqlangan faylni tiklash mumkin.",
            )
            return
        path = str(event.get("path") or "")
        folder = self.folder.get().strip()
        if not path or not folder:
            messagebox.showwarning("Etalon ma’lumoti yetarli emas", "Fayl manzili yoki kuzatiladigan jild aniqlanmadi.")
            return
        if not messagebox.askyesno(
            "Faylni tiklashga rozilik bering",
            f"Quyidagi fayl etalonda saqlangan avvalgi holatiga qaytariladi:\n\n{path}\n\n"
            "Dastur etalon, nazorat jurnali va zaxira nusxasini fon rejimida qayta tekshiradi. "
            "Tekshiruvlardan o‘tsa, faylning hozirgi mazmuni zaxira nusxasi bilan almashtiriladi. Davom etasizmi?",
            parent=self.root,
        ):
            return

        self._scan_active = True
        self._start_scan_progress()
        self.file_verify_button.config(state="disabled")
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        self.status.set("Fayl zaxira nusxasi tekshirilmoqda va tiklanmoqda…")

        def worker() -> None:
            restored = None
            error = None
            journal_error = None
            try:
                verified_event = self.database.get_verified_event(event_id)
                if verified_event is None:
                    raise PermissionError("Tanlangan hodisa jurnalda topilmadi; jadvalni yangilang.")
                event_fields = (
                    "event_type", "path", "old_sha256", "new_sha256",
                    "created_at", "previous_hmac", "event_hmac", "details",
                )
                if any(verified_event.get(key) != event.get(key) for key in event_fields):
                    raise PermissionError("Tanlangan hodisa jadval yuklangandan keyin o‘zgargan; xavfsizlik uchun tiklash to‘xtatildi.")
                if verified_event.get("event_type") not in {"MODIFIED", "DELETED", "MOVED", "FILE_INTEGRITY_MISMATCH"}:
                    raise PermissionError("Jurnaldagi hodisa turi faylni tiklashga ruxsat bermaydi.")
                baseline = self.database.get_baseline(path)
                old_digest = str((baseline or {}).get("sha256") or "")
                if not old_digest:
                    raise PermissionError("Fayl uchun ishonchli etalon xeshi topilmadi.")
                if not self.database.verify_baseline_root(folder):
                    raise PermissionError("Tanlangan jild ushbu etalon bilan mos emas.")
                if not self.backup_store.has_snapshot(old_digest):
                    raise FileNotFoundError("Ushbu etalon uchun tekshirilgan zaxira nusxasi mavjud emas.")
                restored = self.backup_store.restore_file(path, old_digest, folder)
                try:
                    self.database.add_event(
                        "RESTORED", path,
                        old_sha256=str(verified_event.get("new_sha256") or "") or None,
                        new_sha256=old_digest,
                        details=(
                            f"Foydalanuvchi roziligi bilan etalon nusxasi tiklandi; "
                            f"dastlabki hodisa raqami={event_id}; {self._operator_context()}"
                        ),
                    )
                except Exception as exc:
                    journal_error = str(exc)
            except Exception as exc:
                error = str(exc)
            try:
                self.root.after(
                    0, self._finish_file_restore, path, restored, error, journal_error,
                )
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name="fim-file-restore", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._scan_active = False
            self._stop_scan_progress()
            self.file_verify_button.config(state="normal")
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self._show_error(f"Faylni tiklash oqimini boshlash imkonsiz: {exc}")

    def _finish_file_restore(
        self, path: str, restored, error: str | None, journal_error: str | None,
    ) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        if not self.root.winfo_exists():
            return
        self.file_verify_button.config(state="normal")
        for button in self.full_scan_buttons:
            button.config(state="normal")
        if error is not None or restored is None:
            self.status.set("Fayl tiklanmadi")
            self._show_error(f"Faylni tiklab bo‘lmadi: {error or 'Tiklash natijasi olinmadi.'}")
            return
        self._refresh_events()
        self._update_metrics()
        if journal_error:
            self.status.set("Fayl tiklandi, ammo audit qaydi yozilmadi")
            messagebox.showwarning(
                "Fayl tiklandi, jurnal yozuvi saqlanmadi",
                f"Fayl tiklandi: {restored}\n\nNazorat jurnaliga yozishda xato: {journal_error}\n\n"
                "Jurnal yaxlitligini tekshiring; tiklash amali qayd etilmagan bo‘lishi mumkin.",
                parent=self.root,
            )
            return
        self.status.set("Fayl etalondagi holatiga qaytarildi")
        messagebox.showinfo(
            "Tiklash yakunlandi",
            f"Fayl etalondagi holatiga qaytarildi:\n{restored}",
            parent=self.root,
        )

    def _poll_background_status(self) -> None:
        """Fon jarayoni sog‘lig‘ini muntazam tekshiradi va kutilmagan to‘xtashni qayd etadi."""
        if self.monitor is not None:
            observer = self.monitor._observer
            if self.monitor._closed or observer is None or not observer.is_alive():
                try:
                    drained = self.monitor.stop(wait_timeout=0.25)
                except Exception as exc:
                    drained = False
                    self.status.set(f"Monitoring oqimlarini yakunlashda xato: {exc}")
                if drained:
                    self.monitor = None
                    self.metric_state.config(text="TO‘XTAGAN", fg=self.RED)
                else:
                    # Faol workerlar qolgan bo‘lsa, monitoring obyektini tashlab yubormaymiz.
                    self.metric_state.config(text="KUTISH", fg=self.YELLOW)
                    self.status.set("Kuzatuv to‘xtadi, ammo faol hodisa ishlovchilari yakunlanmoqda")
                if not self._local_monitor_failure_reported:
                    self._local_monitor_failure_reported = True
                    details = "Oyna ichidagi fayl kuzatuvi kutilmaganda to‘xtadi. Etalon va nazorat jurnali yaxlitligini tekshiring."
                    try:
                        self.database.add_event("ERROR", self.folder.get().strip() or "INTEGRIX", details=details)
                        self._refresh_events()
                        self._update_metrics()
                    except Exception:
                        pass
                    messagebox.showwarning("Fayl kuzatuvi to‘xtadi", details, parent=self.root)
        try:
            active, pid = background_worker_status()
            if active:
                suffix = f" · PID {pid}" if pid else ""
                if self._background_stop_requested:
                    self.background_status.set(f"Fon kuzatuvi: TO‘XTATILMOQDA{suffix}")
                    self.background_status_label.config(fg=self.YELLOW)
                else:
                    self.background_status.set(f"Fon kuzatuvi: FAOL{suffix}")
                    self.background_status_label.config(fg=self.ACCENT)
                self._background_was_active = True
                self._background_start_requested_at = None
                # Stop so‘rovi worker haqiqatan yopilmaguncha saqlanadi.
                self._background_failure_reported = False
            else:
                if self._background_failure_reported:
                    # Oxirgi nosozlik holatini yangi start muvaffaqiyatli bo‘lmaguncha saqlaymiz.
                    self.background_status_label.config(fg=self.RED)
                elif self._background_start_requested_at is not None and not self._background_stop_requested:
                    self.background_status.set("Fon kuzatuvi: ISHGA TUSHMOQDA")
                    self.background_status_label.config(fg=self.YELLOW)
                else:
                    self.background_status.set("Fon kuzatuvi: O‘CHIQ")
                    self.background_status_label.config(fg=self.MUTED)
                if self._background_was_active:
                    self._background_was_active = False
                    if not self._background_stop_requested and not self._background_failure_reported:
                        self._background_failure_reported = True
                        self.background_status.set("Fon kuzatuvi: KUTILMAGANDA TO‘XTADI")
                        self.background_status_label.config(fg=self.RED)
                        details = "Fon kuzatuvi kutilmaganda to‘xtadi. Fon qaydlarini tekshiring va etalon yaxlitligini tasdiqlang."
                        try:
                            self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                            self._refresh_events()
                            self._update_metrics()
                        except Exception:
                            pass
                        messagebox.showwarning("Fon kuzatuvi to‘xtadi", details, parent=self.root)
                if (
                    self._background_start_requested_at is not None
                    and not self._background_stop_requested
                    and not self._background_failure_reported
                    and time.monotonic() - self._background_start_requested_at >= 10.0
                ):
                    self._background_start_requested_at = None
                    self._background_failure_reported = True
                    self.background_status.set("Fon kuzatuvi: ISHGA TUSHMADI")
                    self.background_status_label.config(fg=self.RED)
                    details = "Fon kuzatuvi 10 soniya ichida ishga tushmadi. Fon qaydlarini tekshiring."
                    try:
                        self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                        self._refresh_events()
                        self._update_metrics()
                    except Exception:
                        pass
                    messagebox.showwarning("Fon kuzatuvi ishga tushmadi", details, parent=self.root)
                self._background_stop_requested = False
        except Exception as exc:
            self.background_status.set("Fon kuzatuvi: HOLAT ANIQLANMADI")
            self.background_status_label.config(fg="#e8bd62")
            self.status.set(f"Fon holatini tekshirishda xato: {exc}")
        self._update_monitor_state_metric()
        try:
            if self.root.winfo_exists():
                self.root.after(3000, self._poll_background_status)
        except tk.TclError:
            return

    def _integrity_snapshot(self) -> tuple[int, int, bool | None, bool]:
        """Imzo, etalon jildi bog‘lanishi va audit jurnalini alohida tekshiradi."""
        raw_baseline_count, event_count = self.database.get_display_counts()
        has_signature = self.database.has_baseline_signature()
        if not has_signature:
            # Imzo yo‘qolgan bo‘lsa, uni "etalon yaratilmagan" deb yashirmaymiz.
            baseline_count, baseline_valid = 0, False
        else:
            signature_valid = self.database.verify_baseline_integrity()
            if not signature_valid:
                baseline_count, baseline_valid = 0, False
            elif not self.database.has_baseline_root():
                # Bo‘sh imzolangan yangi DB hali jildga bog‘lanmagan bo‘lishi mumkin.
                # Ammo yozuvlar bor-u, root bog‘lanishi yo‘q bo‘lsa, bu ishonchli etalon emas.
                baseline_count = 0
                baseline_valid = False if raw_baseline_count else None
            else:
                baseline_count = raw_baseline_count
                baseline_valid = True
        journal_valid = self.database.verify_event_integrity()
        return baseline_count, event_count, baseline_valid, journal_valid

    def _update_monitor_state_metric(self) -> None:
        """Monitoring holatini DB xeshlarini qayta hisoblamasdan tez yangilaydi."""
        local_active = self.monitor is not None and not self.monitor._closed
        local_stopping = self.monitor is not None and self.monitor._closed
        try:
            background_active, _pid = background_worker_status()
            status_known = True
        except Exception:
            background_active, status_known = False, False
        if local_active or (background_active and not self._background_stop_requested):
            state_text, state_color = "FAOL", self.ACCENT
            sidebar_text = "●  Himoya faol"
        elif background_active and self._background_stop_requested:
            state_text, state_color = "TO‘XTATILMOQDA", self.YELLOW
            sidebar_text = "●  Fon kuzatuvi to‘xtatilmoqda"
        elif local_stopping:
            state_text, state_color = "KUTISH", self.YELLOW
            sidebar_text = "●  Hodisalar yakunlanmoqda"
        elif self._local_monitor_failure_reported or self._background_failure_reported:
            state_text, state_color = "XATO", self.RED
            sidebar_text = "●  Kuzatuv xatosi"
        elif self._background_start_requested_at is not None and not self._background_failure_reported:
            state_text, state_color = "KUTILMOQDA", self.YELLOW
            sidebar_text = "●  Ishga tushmoqda"
        elif status_known:
            state_text, state_color = "O‘CHIQ", self.MUTED
            sidebar_text = "●  Kutish holati"
        else:
            state_text, state_color = "ANIQLANMADI", self.YELLOW
            sidebar_text = "●  Holat aniqlanmadi"
        self.metric_state.config(text=state_text, fg=state_color)
        if hasattr(self, "sidebar_state"):
            self.sidebar_state.config(text=sidebar_text, fg=state_color)
        if hasattr(self, "local_monitor_status_label"):
            if local_active:
                local_text, local_color = "Mahalliy kuzatuv: FAOL", self.ACCENT
            elif self._local_monitor_failure_reported:
                local_text, local_color = "Mahalliy kuzatuv: XATO", self.RED
            elif self.monitor is not None:
                local_text, local_color = "Mahalliy kuzatuv: YAKUNLANMOQDA", self.YELLOW
            else:
                local_text, local_color = "Mahalliy kuzatuv: O‘CHIQ", self.MUTED
            self.local_monitor_status_label.config(text=local_text, fg=local_color)

    def _apply_integrity_metrics(
        self,
        baseline_count: int | None,
        event_count: int | None,
        *,
        integrity_label: str,
        integrity_color: str,
        baseline_label: str,
        baseline_color: str,
        journal_label: str,
        journal_color: str,
    ) -> None:
        """Oldindan tekshirilgan holatni barcha ko‘rsatkichlarga bir xil qo‘llaydi."""
        self.metric_files.config(
            text=str(baseline_count) if baseline_count is not None else "—",
            fg=self.TEXT if baseline_count is not None else self.YELLOW,
        )
        self.metric_events.config(
            text=str(event_count) if event_count is not None else "—",
            fg=self.TEXT if event_count is not None else self.YELLOW,
        )
        self.metric_integrity.config(text=integrity_label, fg=integrity_color)
        self.report_metric_files.config(
            text=str(baseline_count) if baseline_count is not None else "—",
            fg=self.TEXT if baseline_count is not None else self.YELLOW,
        )
        self.report_metric_events.config(
            text=str(event_count) if event_count is not None else "—",
            fg=self.TEXT if event_count is not None else self.YELLOW,
        )
        self.report_metric_baseline.config(text=baseline_label, fg=baseline_color)
        self.report_metric_journal.config(text=journal_label, fg=journal_color)
        for key, (label, color) in (
            ("baseline", (baseline_label, baseline_color)),
            ("journal", (journal_label, journal_color)),
        ):
            self.security_status_labels[key].config(text=label, fg=color)
            getattr(self, f"_security_dot_{key}").config(fg=color)
        self._update_monitor_state_metric()

    def _update_event_counts_fast(self) -> None:
        """Yangi hodisa saqlangach, qimmat HMAC qayta tekshiruvini takrorlamasdan sonlarni yangilaydi."""
        try:
            baseline_count, event_count = self.database.get_display_counts()
            self.metric_files.config(text=str(baseline_count), fg=self.TEXT)
            self.metric_events.config(text=str(event_count), fg=self.TEXT)
            self.report_metric_files.config(text=str(baseline_count), fg=self.TEXT)
            self.report_metric_events.config(text=str(event_count), fg=self.TEXT)
        except Exception:
            self.metric_files.config(text="XATO", fg=self.RED)
            self.metric_events.config(text="XATO", fg=self.RED)
            self.report_metric_files.config(text="XATO", fg=self.RED)
            self.report_metric_events.config(text="XATO", fg=self.RED)

    def _update_metrics(self) -> None:
        baseline_valid: bool | None = False
        journal_valid = False
        baseline_matches_selected: bool | None = None
        try:
            baseline_count, event_count, baseline_valid, journal_valid = self._integrity_snapshot()
            selected_folder = self.folder.get().strip()
            if baseline_valid is True and selected_folder:
                baseline_matches_selected = self.database.verify_baseline_root(selected_folder)
            self.metric_files.config(
                text=str(baseline_count) if baseline_valid is not False else "—",
                fg=self.TEXT if baseline_valid is not False else self.RED,
            )
            self.metric_events.config(
                text=str(event_count) if journal_valid else "—",
                fg=self.TEXT if journal_valid else self.RED,
            )
            if not journal_valid or baseline_valid is False:
                integrity_text, integrity_color = "XATO", self.RED
            elif baseline_valid is None:
                integrity_text, integrity_color = "Etalon yo‘q", self.MUTED
            elif baseline_matches_selected is False:
                integrity_text, integrity_color = "Jild mos emas", self.YELLOW
            else:
                integrity_text, integrity_color = "Ishonchli", self.ACCENT
            self.metric_integrity.config(text=integrity_text, fg=integrity_color)
            if hasattr(self, "report_metric_files"):
                self.report_metric_files.config(
                    text=str(baseline_count) if baseline_valid is not False else "—",
                    fg=self.TEXT if baseline_valid is not False else self.RED,
                )
                self.report_metric_events.config(
                    text=str(event_count) if journal_valid else "—",
                    fg=self.TEXT if journal_valid else self.RED,
                )
                baseline_label = "Ishonchli" if baseline_valid is True else "Etalon yo‘q" if baseline_valid is None else "XATO"
                baseline_color = self.ACCENT if baseline_valid is True else self.MUTED if baseline_valid is None else self.RED
                self.report_metric_baseline.config(text=baseline_label, fg=baseline_color)
                self.report_metric_journal.config(
                    text="Ishonchli" if journal_valid else "XATO",
                    fg=self.ACCENT if journal_valid else self.RED,
                )
            if hasattr(self, "security_status_labels"):
                baseline_state = (
                    ("Etalon yo‘q", self.MUTED) if baseline_valid is None
                    else ("XATO", self.RED) if baseline_valid is False
                    else ("Boshqa jild", self.YELLOW) if baseline_matches_selected is False
                    else ("Ishonchli", self.ACCENT)
                )
                journal_state = ("Ishonchli", self.ACCENT) if journal_valid else ("XATO", self.RED)
                for key, (label, color) in (("baseline", baseline_state), ("journal", journal_state)):
                    self.security_status_labels[key].config(text=label, fg=color)
                    getattr(self, f"_security_dot_{key}").config(fg=color)
        except Exception as exc:
            baseline_valid, journal_valid = False, False
            self.metric_integrity.config(text="TEKSHIRUV XATOSI", fg=self.RED)
            self.metric_files.config(text="—", fg=self.RED)
            self.metric_events.config(text="—", fg=self.RED)
            if hasattr(self, "security_status_labels"):
                for key in ("baseline", "journal"):
                    self.security_status_labels[key].config(text="TEKSHIRUV XATOSI", fg=self.RED)
                    getattr(self, f"_security_dot_{key}").config(fg=self.RED)
            if hasattr(self, "report_metric_files"):
                for label in (
                    self.report_metric_files, self.report_metric_events,
                    self.report_metric_baseline, self.report_metric_journal,
                ):
                    label.config(text="XATO", fg=self.RED)
        self._update_monitor_state_metric()
        if hasattr(self, "dashboard_banner"):
            if not journal_valid or baseline_valid is False:
                banner_bg, banner_border = "#2a1824", "#633147"
                icon_bg, icon_fg, icon_text = "#452033", self.RED, "!"
                banner_title, badge_text, badge_fg = "Xavfsizlik tekshiruvida xato", "XAVFSIZLIK XATOSI", self.RED
            elif baseline_matches_selected is False:
                banner_bg, banner_border = "#2a271c", "#5b4a28"
                icon_bg, icon_fg, icon_text = "#3b321e", self.YELLOW, "!"
                banner_title, badge_text, badge_fg = "Tanlangan jild etalon bilan mos emas", "JILDNI TEKSHIRING", self.YELLOW
            elif baseline_valid is None:
                banner_bg, banner_border = "#2a271c", "#5b4a28"
                icon_bg, icon_fg, icon_text = "#3b321e", self.YELLOW, "!"
                banner_title, badge_text, badge_fg = "Etalon yaratish kutilmoqda", "ETALON KUTILMOQDA", self.YELLOW
            else:
                banner_bg, banner_border = "#142b2b", "#28534b"
                icon_bg, icon_fg, icon_text = "#1a3a35", self.ACCENT, "✓"
                banner_title, badge_text, badge_fg = "Etalon va jurnal imzolari tasdiqlandi", "IMZOLAR TASDIQLANDI", self.ACCENT
            self.dashboard_banner_fill = banner_bg
            self.dashboard_banner_border = banner_border
            self._draw_dashboard_banner()
            self.dashboard_banner_text.config(bg=banner_bg)
            self.dashboard_status_icon.config(text=icon_text, bg=icon_bg, fg=icon_fg)
            self.dashboard_banner_title.config(text=banner_title, bg=banner_bg)
            self.dashboard_banner_message.config(bg=banner_bg)
            self.dashboard_banner_badge.config(text=badge_text, bg=banner_bg, fg=badge_fg)

    def _scan_files_against_baseline(self) -> None:
        """Tanlangan jildni etalon bilan to‘liq solishtiradi; etalonni hech qachon o‘zi yangilamaydi."""
        if self._scan_active:
            messagebox.showinfo(
                "Tekshiruv bajarilmoqda", "Joriy tekshiruv tugashini kuting.", parent=self.root,
            )
            return
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo(
                "Jild tanlanmagan", "Avval kuzatuv jildini tanlang va etalon yarating.",
                parent=self.root,
            )
            return
        if self.monitor is not None and not self.monitor._closed:
            messagebox.showwarning(
                "Mahalliy kuzatuv faol",
                "Takroriy hodisalar yuzaga kelmasligi uchun to‘liq solishtirishdan oldin mahalliy kuzatuvni to‘xtating.",
                parent=self.root,
            )
            return
        try:
            background_active, background_pid = background_worker_status()
        except Exception as exc:
            messagebox.showwarning(
                "Fon kuzatuvi holati aniqlanmadi",
                f"Fon jarayoni holatini tasdiqlab bo‘lmadi. To‘liq tekshiruv xavfsizlik uchun boshlanmadi.\n\n{exc}",
                parent=self.root,
            )
            return
        if background_active:
            suffix = f" (PID {background_pid})" if background_pid else ""
            messagebox.showwarning(
                "Fon kuzatuvi faol",
                "Takroriy hodisalarni oldini olish uchun avval fon kuzatuvini to‘xtating" + suffix + ".",
                parent=self.root,
            )
            return
        if self.exclusion_load_error:
            messagebox.showerror(
                "Istisnolar ishonchsiz",
                "Istisnolar fayli tekshiruvdan o‘tmadi. Avval uni F10 orqali tuzating.",
                parent=self.root,
            )
            return
        try:
            patterns = self.exclusion_policy.load()
            if patterns != self.exclusion_patterns:
                raise PermissionError(
                    "Istisno qoidalari dastur ochilgandan keyin o‘zgargan. Yangi qoidalar bilan etalon yarating."
                )
        except Exception as exc:
            messagebox.showerror(
                "To‘liq tekshiruv boshlanmadi",
                f"Avval etalon, jild va nazorat jurnali ishonchliligini tiklang.\n\n{exc}",
                parent=self.root,
            )
            return
        accessible, access_error = check_directory_access(folder)
        self._set_security_status(
            "acl", "Ruxsat mavjud" if accessible else "Ruxsat xatosi",
            self.ACCENT if accessible else self.RED,
        )
        if not accessible:
            messagebox.showwarning(
                "Jildga kirish imkoni yo‘q", access_error or "Jildni o‘qib bo‘lmadi.",
                parent=self.root,
            )
            return
        try:
            self._stop_monitor(require_drained=True)
        except Exception as exc:
            self._show_error(f"Oldingi kuzatuv oqimlari yakunlanmadi: {exc}")
            return

        self._scan_active = True
        self._start_scan_progress()
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        self.file_verify_button.config(state="disabled")
        self.status.set("Jilddagi fayllar etalon bilan to‘liq solishtirilmoqda…")

        def worker() -> None:
            result: dict[str, object] | None = None
            error: str | None = None
            try:
                scan_result = perform_full_integrity_scan(
                    self.database, folder, patterns,
                    exclusion_policy=self.exclusion_policy,
                )
                difference = scan_result.difference
                result = {
                    "scanned": scan_result.scanned_files,
                    "missing": len(difference.missing),
                    "modified": len(difference.modified),
                    "created": len(difference.created),
                    "samples": list(scan_result.sample_paths),
                    "journal_error": scan_result.journal_error,
                }
            except Exception as exc:
                error = str(exc)
            try:
                self.root.after(0, self._finish_full_scan, result, error)
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name="fim-full-integrity-scan", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._scan_active = False
            self._stop_scan_progress()
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self.file_verify_button.config(state="normal")
            self._show_error(f"To‘liq tekshiruv oqimini boshlash imkonsiz: {exc}")

    def _finish_full_scan(
        self, result: dict[str, object] | None, error: str | None,
    ) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        for button in self.full_scan_buttons:
            button.config(state="normal")
        self.file_verify_button.config(state="normal")
        if not self.root.winfo_exists():
            return
        if error is not None or result is None:
            self.status.set("To‘liq fayl tekshiruvi yakunlanmadi")
            messagebox.showerror(
                "To‘liq tekshiruv yakunlanmadi",
                error or "Tekshiruv natijasi olinmadi.", parent=self.root,
            )
            return
        scanned = int(result["scanned"])
        missing = int(result["missing"])
        modified = int(result["modified"])
        created = int(result["created"])
        total_differences = missing + modified + created
        self.status.set(
            f"To‘liq tekshiruv yakunlandi: {scanned} ta fayl; farqlar: {total_differences} ta"
        )
        journal_error = result.get("journal_error")
        if journal_error:
            self._apply_integrity_metrics(
                None, None,
                integrity_label="TEKSHIRISH KERAK", integrity_color=self.YELLOW,
                baseline_label="Tekshirish kerak", baseline_color=self.YELLOW,
                journal_label="Tekshirish kerak", journal_color=self.YELLOW,
            )
        elif total_differences:
            self._apply_integrity_metrics(
                *self.database.get_display_counts(),
                    integrity_label="Ishonchli", integrity_color=self.ACCENT,
                    baseline_label="Ishonchli", baseline_color=self.ACCENT,
                    journal_label="Ishonchli", journal_color=self.ACCENT,
            )
        else:
            self._apply_integrity_metrics(
                *self.database.get_display_counts(),
                integrity_label="Ishonchli", integrity_color=self.ACCENT,
                baseline_label="Ishonchli", baseline_color=self.ACCENT,
                journal_label="Ishonchli", journal_color=self.ACCENT,
            )
        if getattr(self, "current_page", None) == "events":
            self._refresh_events()
        elif getattr(self, "current_page", None) == "dashboard":
            self._refresh_dashboard_activity()
        details = (
            f"Tekshirilgan fayllar: {scanned} ta\n"
            f"O‘zgargan: {modified} ta\n"
            f"O‘chirilgan: {missing} ta\n"
            f"Yangi: {created} ta\n\n"
            "Etalon avtomatik yangilanmadi. Farqlarni tekshirib, keyin kerak bo‘lsa yangi etalon yarating."
        )
        samples = result.get("samples") or []
        if samples:
            details += "\n\nAniqlangan manzillardan namunalar:\n" + "\n".join(str(path) for path in samples)
        if journal_error:
            details += f"\n\nDIQQAT: natijalarni himoyalangan jurnalga yozib bo‘lmadi: {journal_error}"
        if total_differences:
            messagebox.showwarning("Fayllar etalondan farq qiladi", details, parent=self.root)
        elif journal_error:
            messagebox.showwarning("Tekshiruv yakunlandi, jurnal xatosi", details, parent=self.root)
        else:
            messagebox.showinfo(
                "Fayllar yaxlitligi tasdiqlandi",
                f"{scanned} ta fayl etalon bilan mos. Yangi, o‘zgargan yoki o‘chirilgan fayl topilmadi.\n\n"
                "Natija himoyalangan nazorat jurnaliga yozildi.", parent=self.root,
            )

    def _verify_integrity(self) -> None:
        """Etalon va jurnal imzolarini UI'ni bloklamasdan fon oqimida tekshiradi."""
        if self._scan_active:
            messagebox.showinfo(
                "Tekshiruv bajarilmoqda", "Joriy tekshiruv yakunlanishini kuting.",
                parent=self.root,
            )
            return
        selected_folder = self.folder.get().strip()
        self._scan_active = True
        self._start_scan_progress()
        self.file_verify_button.config(state="disabled")
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        self.status.set("Etalon va nazorat jurnali imzolari tekshirilmoqda…")

        def worker() -> None:
            result: tuple[int, int, bool | None, bool, bool] | None = None
            error: str | None = None
            try:
                baseline_count, event_count, baseline_valid, journal_valid = self._integrity_snapshot()
                folder_matches = True
                if baseline_valid is True and selected_folder:
                    folder_matches = self.database.verify_baseline_root(selected_folder)
                result = (
                    baseline_count, event_count, baseline_valid,
                    journal_valid, folder_matches,
                )
            except Exception as exc:
                error = str(exc)
            try:
                self.root.after(0, self._finish_integrity_verification, result, error)
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name="fim-signature-verification", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._scan_active = False
            self._stop_scan_progress()
            self.file_verify_button.config(state="normal")
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self._show_error(f"Imzo tekshiruv oqimini boshlash imkonsiz: {exc}")

    def _finish_integrity_verification(
        self,
        result: tuple[int, int, bool | None, bool, bool] | None,
        error: str | None,
    ) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        if not self.root.winfo_exists():
            return
        self.file_verify_button.config(state="normal")
        for button in self.full_scan_buttons:
            button.config(state="normal")
        if error is not None or result is None:
            self.metric_integrity.config(text="TEKSHIRUV XATOSI", fg=self.RED)
            self.metric_files.config(text="—", fg=self.RED)
            self.metric_events.config(text="—", fg=self.RED)
            for key in ("baseline", "journal"):
                self.security_status_labels[key].config(text="TEKSHIRUV XATOSI", fg=self.RED)
                getattr(self, f"_security_dot_{key}").config(fg=self.RED)
            for label in (
                self.report_metric_files, self.report_metric_events,
                self.report_metric_baseline, self.report_metric_journal,
            ):
                label.config(text="XATO", fg=self.RED)
            self.status.set("Yaxlitlik tekshiruvida xato aniqlandi")
            self._update_monitor_state_metric()
            messagebox.showerror(
                "Yaxlitlik tasdiqlanmadi",
                "Etalon yoki nazorat jurnalining kriptografik tekshiruvi muvaffaqiyatsiz. "
                "Yangi etalon yaratish yoki kuzatuvni davom ettirishdan oldin sababini aniqlang.\n\n"
                f"Texnik ma’lumot: {error or 'Tekshiruv natijasi olinmadi.'}",
                parent=self.root,
            )
            return

        baseline_count, event_count, baseline_valid, journal_valid, folder_matches = result
        self.metric_files.config(
            text=str(baseline_count) if baseline_valid is not False else "—",
            fg=self.TEXT if baseline_valid is not False else self.RED,
        )
        self.metric_events.config(
            text=str(event_count) if journal_valid else "—",
            fg=self.TEXT if journal_valid else self.RED,
        )
        baseline_label = (
            "Etalon yo‘q" if baseline_valid is None
            else "Ishonchli" if baseline_valid
            else "XATO"
        )
        baseline_color = (
            self.MUTED if baseline_valid is None
            else self.ACCENT if baseline_valid
            else self.RED
        )
        journal_label = "Ishonchli" if journal_valid else "XATO"
        journal_color = self.ACCENT if journal_valid else self.RED
        self.security_status_labels["baseline"].config(text=baseline_label, fg=baseline_color)
        self._security_dot_baseline.config(fg=baseline_color)
        self.security_status_labels["journal"].config(text=journal_label, fg=journal_color)
        self._security_dot_journal.config(fg=journal_color)
        self.report_metric_files.config(
            text=str(baseline_count) if baseline_valid is not False else "XATO",
            fg=self.TEXT if baseline_valid is not False else self.RED,
        )
        self.report_metric_events.config(
            text=str(event_count) if journal_valid else "XATO",
            fg=self.TEXT if journal_valid else self.RED,
        )
        self.report_metric_baseline.config(text=baseline_label, fg=baseline_color)
        self.report_metric_journal.config(text=journal_label, fg=journal_color)

        if baseline_valid is False or not journal_valid:
            self.metric_integrity.config(text="XATO", fg=self.RED)
            self.status.set("Etalon yoki nazorat jurnalining yaxlitligi tasdiqlanmadi")
            messagebox.showerror(
                "Yaxlitlik tasdiqlanmadi",
                "Etalon HMAC imzosi yoki nazorat jurnalining HMAC zanjiri / himoya belgisi noto‘g‘ri.",
                parent=self.root,
            )
        elif baseline_valid is None:
            self.metric_integrity.config(text="Etalon yo‘q", fg=self.MUTED)
            self.status.set("Etalon yaratilmagan; nazorat jurnali tekshirildi")
            messagebox.showwarning(
                "Etalon hali yaratilmagan",
                "Nazorat jurnalining HMAC zanjiri va himoya belgisi tekshiruvdan o‘tdi. "
                "Fayllar yaxlitligini tasdiqlash uchun avval kuzatiladigan jildni tanlab, etalon yarating.",
                parent=self.root,
            )
        elif not folder_matches:
            self.metric_integrity.config(text="JILD MOS EMAS", fg=self.YELLOW)
            self.status.set("Etalon boshqa jildga tegishli; tanlangan jild uchun monitoring bloklanadi")
            messagebox.showwarning(
                "Etalon boshqa jildga tegishli",
                "Etalonning HMAC imzosi va jurnal yaxlitligi haqiqiy, ammo tanlangan jild etalon bilan bog‘lanmagan. "
                "Monitoringni boshlashdan oldin to‘g‘ri jildni tanlang yoki yangi etalon yarating.",
                parent=self.root,
            )
        else:
            self.metric_integrity.config(text="Ishonchli", fg=self.ACCENT)
            self.status.set("Etalon HMAC imzosi va nazorat jurnali HMAC zanjiri tasdiqlandi")
            messagebox.showinfo(
                "Yaxlitlik tasdiqlandi",
                "Etalon HMAC imzosi, nazorat jurnalining HMAC zanjiri va alohida himoya belgisi haqiqiy.",
                parent=self.root,
            )
        self._update_monitor_state_metric()

    def _verify_secure_backup(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Tekshiruv bajarilmoqda", "Avval joriy tekshiruv yakunlanishini kuting.",
                parent=self.root,
            )
            return
        source = filedialog.askopenfilename(
            title="Tekshiriladigan himoyalangan zaxira arxivini tanlang",
            filetypes=[("INTEGRIX himoyalangan zaxirasi", "*.fimbackup")],
        )
        if not source:
            return
        self._scan_active = True
        self._start_scan_progress()
        self.file_verify_button.config(state="disabled")
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        self.status.set("Himoyalangan zaxira arxivi tekshirilmoqda…")

        def worker() -> None:
            payload = None
            error = None
            try:
                payload = self.database.verify_secure_backup_bundle(source)
            except Exception as exc:
                error = str(exc)
            try:
                self.root.after(0, self._finish_backup_verification, source, payload, error)
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name="fim-backup-verification", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._scan_active = False
            self._stop_scan_progress()
            self.file_verify_button.config(state="normal")
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self._show_error(f"Zaxira tekshiruv oqimini boshlash imkonsiz: {exc}")

    def _finish_backup_verification(self, source: str, payload, error: str | None) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        if not self.root.winfo_exists():
            return
        self.file_verify_button.config(state="normal")
        for button in self.full_scan_buttons:
            button.config(state="normal")
        if error is not None or payload is None:
            self._set_security_status("backup", "XATO", self.RED)
            self.status.set("Zaxira arxivi tekshiruvdan o‘tmadi")
            self._show_error(f"Zaxira arxivi ishonchli emas yoki tekshirib bo‘lmadi: {error or 'Natija olinmadi.'}")
            return
        self._set_security_status("backup", "Tasdiqlandi", self.ACCENT)
        journal_saved = self._record_ui_action(
            "BACKUP_VERIFIED", source,
            "Himoyalangan zaxira arxivining imzosi, xeshlari, DPAPI kaliti va ma'lumotlar bazasi tekshirildi",
        )
        created_at = str(payload.get("created_at") or "Noma'lum")
        original_path = str(payload.get("original_database_path") or "Manzil ko‘rsatilmagan")
        file_count = len(payload.get("files", {}))
        self.status.set(
            "Himoyalangan zaxira arxivi ishonchli" if journal_saved
            else "Zaxira tekshirildi; audit jurnaliga qayd yozilmadi"
        )
        messagebox.showinfo(
            "Zaxira arxivi ishonchli",
            f"Arxivning barcha tekshiruvlari muvaffaqiyatli o‘tdi.\n\n"
            f"Yaratilgan vaqt: {created_at}\n"
            f"Arxiv fayllari: {file_count} ta\n"
            f"Asl ma'lumotlar bazasi: {original_path}"
            + ("" if journal_saved else "\n\nDIQQAT: tekshiruv natijasi audit jurnaliga yozilmadi."),
            parent=self.root,
        )

    def _restore_secure_backup(self) -> None:
        """Avval zaxirani xavfsiz tekshiradi, keyin foydalanuvchi tasdig‘i bilan tiklaydi."""
        if self._scan_active:
            messagebox.showwarning(
                "Tekshiruv bajarilmoqda",
                "Joriy amal yakunlanmaguncha zaxiradan tiklash boshlanmaydi.",
                parent=self.root,
            )
            return
        source = filedialog.askopenfilename(
            title="Tiklanadigan INTEGRIX zaxira arxivini tanlang",
            filetypes=[("INTEGRIX himoyalangan zaxirasi", "*.fimbackup")],
        )
        if not source:
            return
        if not messagebox.askyesno(
            "Zaxirani tekshirish",
            "Tanlangan arxiv avval to‘liq tekshiriladi. Tekshiruvdan o‘tsa, uning tarkibi va yaratilgan vaqti ko‘rsatiladi; "
            "tiklashdan oldin alohida tasdiq so‘raladi. Davom etasizmi?",
            icon="warning", parent=self.root,
        ):
            return

        self._scan_active = True
        self._start_scan_progress()
        self.file_verify_button.config(state="disabled")
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        self.status.set("Zaxira arxivi tiklashdan oldin tekshirilmoqda…")

        def preflight_worker() -> None:
            payload = None
            error = None
            try:
                payload = self.database.verify_secure_backup_bundle(source)
            except Exception as exc:
                error = str(exc)
            try:
                self.root.after(0, finish_preflight, payload, error)
            except (tk.TclError, RuntimeError):
                pass

        def finish_preflight(payload, error: str | None) -> None:
            if not self.root.winfo_exists():
                return
            if error is not None or payload is None:
                self._scan_active = False
                self._stop_scan_progress()
                self.file_verify_button.config(state="normal")
                for button in self.full_scan_buttons:
                    button.config(state="normal")
                self._set_security_status("backup", "XATO", self.RED)
                self.status.set("Zaxira arxivi tekshiruvdan o‘tmadi; kuzatuv holati o‘zgartirilmadi")
                self._show_error(
                    "Zaxira arxivi ishonchli emas yoki tekshirib bo‘lmadi. "
                    "Mahalliy va fon kuzatuvi to‘xtatilmadi; ma’lumotlar bazasiga tegilmadi.\n\n"
                    f"Sabab: {error or 'Tekshiruv natijasi olinmadi.'}"
                )
                return

            created_at = str(payload.get("created_at") or "Noma’lum")
            original_path = str(payload.get("original_database_path") or "Manzil ko‘rsatilmagan")
            file_count = len(payload.get("files", {}))
            if not messagebox.askyesno(
                "Tiklash tarkibini tasdiqlang",
                "Zaxira arxivi tekshiruvdan muvaffaqiyatli o‘tdi.\n\n"
                f"Yaratilgan vaqt: {created_at}\n"
                f"Arxiv tarkibi: {file_count} ta fayl\n"
                f"Asl ma’lumotlar bazasi: {original_path}\n\n"
                "Tiklash joriy ma’lumotlar bazasi, DPAPI kaliti, jurnal himoyasi va istisno sozlamalarini "
                "arxivdagi holat bilan almashtiradi. Davom etasizmi?",
                icon="warning", parent=self.root,
            ):
                self._scan_active = False
                self._stop_scan_progress()
                self.file_verify_button.config(state="normal")
                for button in self.full_scan_buttons:
                    button.config(state="normal")
                self.status.set("Zaxiradan tiklash foydalanuvchi tomonidan bekor qilindi")
                return

            try:
                # Tk vidjetlariga tegadigan mahalliy kuzatuv faqat tekshiruv va tasdiqdan keyin to‘xtatiladi.
                self._stop_monitor(require_drained=True)
            except Exception as exc:
                self._scan_active = False
                self._stop_scan_progress()
                self.file_verify_button.config(state="normal")
                for button in self.full_scan_buttons:
                    button.config(state="normal")
                self._show_error(f"Mahalliy kuzatuv xavfsiz to‘xtamadi; tiklash boshlanmadi: {exc}")
                return

            self.status.set("Tekshirilgan zaxira tiklanmoqda; fon kuzatuvi xavfsiz to‘xtatilmoqda…")

            def restore_worker() -> None:
                restored_payload = None
                restore_error = None
                restore_completed = False
                try:
                    # Tekshiruvdan keyin arxiv o‘zgartirilmaganini tiklash oldidan yana tasdiqlaymiz.
                    self.database.verify_secure_backup_bundle(source)
                    active, _pid = background_worker_status()
                    if active:
                        stopped, message = stop_background_worker()
                        if not stopped:
                            raise RuntimeError(f"Fon kuzatuvini to‘xtatib bo‘lmadi: {message}")
                        deadline = time.monotonic() + 15.0
                        while time.monotonic() < deadline:
                            active, _pid = background_worker_status()
                            if not active:
                                break
                            time.sleep(0.1)
                        if active:
                            raise TimeoutError(
                                "Fon kuzatuvi 15 soniyada to‘xtamadi. Ma’lumotlar bazasiga tegilmadi."
                            )
                    restored_payload = self.database.restore_secure_backup_bundle(source)
                    restore_completed = True
                except Exception as exc:
                    restore_error = str(exc)
                try:
                    self.root.after(
                        0, self._finish_secure_restore, source,
                        restored_payload, restore_error, restore_completed,
                    )
                except (tk.TclError, RuntimeError):
                    pass

            try:
                threading.Thread(
                    target=restore_worker, name="fim-secure-backup-restore", daemon=True,
                ).start()
            except RuntimeError as exc:
                self._scan_active = False
                self._stop_scan_progress()
                self.file_verify_button.config(state="normal")
                for button in self.full_scan_buttons:
                    button.config(state="normal")
                self._show_error(f"Tiklash oqimini boshlash imkonsiz: {exc}")

        try:
            threading.Thread(
                target=preflight_worker, name="fim-backup-restore-preflight", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._scan_active = False
            self._stop_scan_progress()
            self.file_verify_button.config(state="normal")
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self._show_error(f"Zaxira tekshiruv oqimini boshlash imkonsiz: {exc}")

    def _finish_secure_restore(
        self, source: str, payload, error: str | None, restore_completed: bool,
    ) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        if not self.root.winfo_exists():
            return
        self.file_verify_button.config(state="normal")
        for button in self.full_scan_buttons:
            button.config(state="normal")
        if error is not None or payload is None:
            if restore_completed:
                self._show_error(
                    "Zaxira tiklash amali bazada muvaffaqiyatli yakunlandi, ammo dastur oynasini "
                    "yangilashda xato yuz berdi. Tiklangan ma’lumotlar avtomatik rollback qilinmadi.\n\n"
                    f"Sabab: {error or 'Natija olinmadi.'}\n\n"
                    "Dastur oynasini yoping va qayta oching. Kuzatuv xavfsizlik uchun qayta yoqilmadi."
                )
            else:
                self._set_security_status("backup", "XATO", self.RED)
                self._show_error(
                    "To‘liq tiklash bajarilmadi. Tizim oldingi fayllarni qaytarishga urindi.\n\n"
                    f"Sabab: {error or 'Natija olinmadi.'}\n\n"
                    "Agar kuzatuv to‘xtatilgan bo‘lsa, xavfsizlik uchun u qayta yoqilmadi. "
                    "Ma’lumotlar holatini tekshirib, kuzatuvni qo‘lda boshlang."
                )
            return
        try:
            self._set_security_status("backup", "Tiklandi", self.ACCENT)
            self.exclusion_patterns = self.exclusion_policy.load()
            self.exclusion_load_error = None
            # Arxiv boshqa kuzatuv jildi uchun yaratilgan bo‘lishi mumkin.
            # Oyna eski jildni ko‘rsatib, noto‘g‘ri monitoringni taklif qilmasin.
            restored_root = self.database.get_baseline_root() or ""
            self.folder.set(restored_root)
            self._refresh_files()
            self._refresh_events()
            self._update_metrics()
            journal_saved = self._record_ui_action(
                "BACKUP_RESTORED", source,
                "Foydalanuvchi tasdig‘i bilan tekshirilgan zaxiradan baza, DPAPI kaliti, jurnal himoyasi va istisno sozlamalari tiklandi",
            )
            self.status.set(
                "To‘liq zaxira tiklandi; kuzatuv qayta ishga tushirilmagan" if journal_saved
                else "Zaxira tiklandi; audit jurnaliga qayd yozilmadi"
            )
            backup_created_at = payload.get("created_at") or "Noma’lum"
            messagebox.showinfo(
                "Tiklash yakunlandi",
                "Ma’lumotlar bazasi, DPAPI kaliti, jurnal himoyasi va istisno sozlamalari muvaffaqiyatli tiklandi.\n\n"
                f"Zaxira yaratilgan vaqt: {backup_created_at}\n\n"
                + (
                    f"Joriy holatning favqulodda shifrlangan nusxasi: {payload.get('pre_restore_recovery')}\n\n"
                    if payload.get("pre_restore_recovery")
                    else "Joriy baza ishonchli bo‘lmagani uchun favqulodda arxiv yaratilmadi; tiklash xatolarida vaqtinchalik rollback nusxalari ishlatildi.\n\n"
                )
                + "Xavfsizlik uchun kuzatuv avtomatik qayta yoqilmadi. Etalon jildi va istisnolarni "
                "tekshirib, kerak bo‘lsa kuzatuvni qo‘lda boshlang."
                + ("" if journal_saved else "\n\nDIQQAT: tiklash amali audit jurnaliga yozilmadi."),
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(
                "Zaxira tiklash bazada yakunlandi, ammo oynani yangilashda xato yuz berdi. "
                "Dastur oynasini yoping va qayta oching.\n\n" + str(exc)
            )

    def _export_secure_backup(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Tekshiruv bajarilmoqda",
                "Zaxira nusxasini yaratishdan oldin joriy fayl tekshiruvi yakunlanishini kuting.",
                parent=self.root,
            )
            return
        destination = filedialog.asksaveasfilename(
            title="Himoyalangan zaxira nusxasini saqlash",
            defaultextension=".fimbackup",
            filetypes=[("INTEGRIX himoyalangan zaxirasi", "*.fimbackup")],
            initialfile="INTEGRIX-himoyalangan-zaxira.fimbackup",
        )
        if not destination:
            return
        self._scan_active = True
        self._start_scan_progress()
        self.file_verify_button.config(state="disabled")
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        self.status.set("Shifrlangan zaxira yaratilmoqda va tekshirilmoqda…")

        def worker() -> None:
            archive = None
            error = None
            try:
                archive = self.database.export_secure_backup(destination)
                self.database.verify_secure_backup_bundle(archive)
            except Exception as exc:
                error = str(exc)
            try:
                self.root.after(0, self._finish_backup_export, destination, archive, error)
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name="fim-backup-export", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._scan_active = False
            self._stop_scan_progress()
            self.file_verify_button.config(state="normal")
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self._show_error(f"Zaxira yaratish oqimini boshlash imkonsiz: {exc}")

    def _finish_backup_export(self, destination: str, archive, error: str | None) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        if not self.root.winfo_exists():
            return
        self.file_verify_button.config(state="normal")
        for button in self.full_scan_buttons:
            button.config(state="normal")
        if error is not None or archive is None:
            self._set_security_status("backup", "XATO", self.RED)
            self.status.set("Himoyalangan zaxira yaratilmadi")
            self._show_error(f"Himoyalangan zaxira yaratilmadi: {error or 'Arxiv yaratilmagan.'}")
            return
        self._set_security_status("backup", "Yaratildi va tekshirildi", self.ACCENT)
        journal_saved = self._record_ui_action(
            "BACKUP_EXPORTED", str(archive),
            "Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisi alohida arxivga saqlandi",
        )
        self.status.set(
            "Himoyalangan zaxira yaratildi va tekshirildi" if journal_saved
            else "Zaxira yaratildi; audit jurnaliga qayd yozilmadi"
        )
        messagebox.showinfo(
            "Himoyalangan zaxira tayyor",
            f"Zaxira arxivi saqlandi:\n{archive}\n\n"
            "Arxiv AES-256-GCM bilan shifrlangan; DPAPI sababli uni faqat shu Windows foydalanuvchisi ochishi mumkin."
            + ("" if journal_saved else "\n\nDIQQAT: zaxira yaratildi, ammo audit jurnaliga qayd yozilmadi."),
            parent=self.root,
        )

    def _start_report_export(self, kind: str, destination: str) -> None:
        """Katta CSV/JSON eksportlarni oynani bloklamasdan bajaradi."""
        if self._scan_active:
            messagebox.showinfo(
                "Boshqa amal bajarilmoqda", "Avval joriy tekshiruv yoki eksport yakunlanishini kuting.",
                parent=self.root,
            )
            return
        self._scan_active = True
        self._start_scan_progress()
        self.file_verify_button.config(state="disabled")
        for button in self.full_scan_buttons:
            button.config(state="disabled")
        labels = {
            "events_csv": "Hodisalar CSV hisoboti",
            "events_json": "Hodisalar JSON hisoboti",
            "events_html": "Brauzer uchun HTML xavfsizlik hisoboti",
            "events_pdf": "Mustaqil PDF xavfsizlik hisoboti",
            "baseline_csv": "Etalon fayllari CSV hisoboti",
        }
        self.status.set(f"{labels[kind]} tayyorlanmoqda…")

        def worker() -> None:
            error = None
            try:
                exporter = ReportExporter(self.database)
                if kind == "events_csv":
                    exporter.export_csv(destination)
                elif kind == "events_json":
                    exporter.export_json(destination)
                elif kind == "events_html":
                    exporter.export_html(destination)
                elif kind == "events_pdf":
                    exporter.export_pdf(destination)
                elif kind == "baseline_csv":
                    exporter.export_baseline_csv(destination)
                else:
                    raise ValueError("Noma'lum hisobot turi")
            except Exception as exc:
                error = str(exc)
            try:
                self.root.after(0, self._finish_report_export, kind, destination, error)
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name=f"fim-report-{kind}", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._scan_active = False
            self._stop_scan_progress()
            self.file_verify_button.config(state="normal")
            for button in self.full_scan_buttons:
                button.config(state="normal")
            self._show_error(f"Hisobot tayyorlash oqimini boshlash imkonsiz: {exc}")

    def _finish_report_export(self, kind: str, destination: str, error: str | None) -> None:
        self._scan_active = False
        self._stop_scan_progress()
        if not self.root.winfo_exists():
            return
        self.file_verify_button.config(state="normal")
        for button in self.full_scan_buttons:
            button.config(state="normal")
        if error is not None:
            self.status.set("Hisobot tayyorlanmadi")
            self._show_error(f"Hisobotni eksport qilib bo‘lmadi: {error}")
            return
        descriptions = {
            "events_csv": "Hodisalar jurnali CSV formatida eksport qilindi",
            "events_json": "HMAC bilan tekshirilgan hodisalar jurnali JSON formatida eksport qilindi",
            "events_html": "Xavfsizlik hodisalari brauzer uchun HTML hisobotga eksport qilindi",
            "events_pdf": "Xavfsizlik hodisalari mustaqil PDF hisobotga eksport qilindi",
            "baseline_csv": "HMAC bilan tasdiqlangan etalon fayllari CSV formatida eksport qilindi",
        }
        journal_saved = self._record_ui_action("REPORT_EXPORTED", destination, descriptions[kind])
        self.status.set(
            "Hisobot saqlandi" if journal_saved
            else "Hisobot saqlandi; audit jurnaliga qayd yozilmadi"
        )
        messagebox.showinfo(
            "Hisobot tayyor",
            f"Hisobot muvaffaqiyatli saqlandi:\n{destination}"
            + ("" if journal_saved else "\n\nDIQQAT: eksport amali audit jurnaliga yozilmadi."),
            parent=self.root,
        )

    def _export(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Boshqa amal bajarilmoqda", "Avval joriy tekshiruv yoki eksport yakunlanishini kuting.",
                parent=self.root,
            )
            return
        destination = filedialog.asksaveasfilename(
            title="Hodisalar hisobotini saqlash", defaultextension=".csv",
            filetypes=[("Jadval fayli (CSV)", "*.csv")], initialfile="xavfsizlik_hodisalari.csv")
        if destination:
            self._start_report_export("events_csv", destination)

    def _export_json(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Boshqa amal bajarilmoqda", "Avval joriy tekshiruv yoki eksport yakunlanishini kuting.",
                parent=self.root,
            )
            return
        destination = filedialog.asksaveasfilename(
            title="Hodisalar hisobotini JSON formatida saqlash",
            defaultextension=".json",
            filetypes=[("JSON ma’lumot fayli", "*.json")],
            initialfile="integrix_hodisalar_hisoboti.json",
        )
        if destination:
            self._start_report_export("events_json", destination)

    def _export_html(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Boshqa amal bajarilmoqda", "Avval joriy tekshiruv yoki eksport yakunlanishini kuting.",
                parent=self.root,
            )
            return
        destination = filedialog.asksaveasfilename(
            title="Xavfsizlik hisobotini HTML formatida saqlash",
            defaultextension=".html",
            filetypes=[("Brauzer hisoboti (HTML)", "*.html")],
            initialfile="integrix_xavfsizlik_hisoboti.html",
        )
        if destination:
            self._start_report_export("events_html", destination)

    def _export_pdf(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Boshqa amal bajarilmoqda", "Avval joriy tekshiruv yoki eksport yakunlanishini kuting.",
                parent=self.root,
            )
            return
        destination = filedialog.asksaveasfilename(
            title="Xavfsizlik hisobotini PDF formatida saqlash",
            defaultextension=".pdf",
            filetypes=[("PDF hujjati", "*.pdf")],
            initialfile="integrix_xavfsizlik_hisoboti.pdf",
        )
        if destination:
            self._start_report_export("events_pdf", destination)

    def _export_baseline(self) -> None:
        if self._scan_active:
            messagebox.showinfo(
                "Boshqa amal bajarilmoqda", "Avval joriy tekshiruv yoki eksport yakunlanishini kuting.",
                parent=self.root,
            )
            return
        try:
            if not self.database.has_baseline_root():
                messagebox.showinfo(
                    "Etalon mavjud emas",
                    "Avval kuzatuv jildini tanlab, etalon yarating. Hozircha eksport qilinadigan etalon ro‘yxati yo‘q.",
                    parent=self.root,
                )
                return
        except Exception as exc:
            self._show_error(f"Etalon holatini tekshirib bo‘lmadi: {exc}")
            return
        destination = filedialog.asksaveasfilename(
            title="Etalon fayllari hisobotini saqlash", defaultextension=".csv",
            filetypes=[("Jadval fayli (CSV)", "*.csv")], initialfile="etalon_fayllari.csv")
        if destination:
            self._start_report_export("baseline_csv", destination)

    def _show_error(self, error: str) -> None:
        self.status.set("Xatolik yuz berdi")
        messagebox.showerror("Dastur xatoligi", error)

    def _start_background(self) -> None:
        if self._scan_active:
            messagebox.showwarning("Tekshiruv bajarilmoqda", "Joriy tekshiruv yakunlangandan keyin fon kuzatuvini boshlang.", parent=self.root)
            return
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        if self.monitor is not None:
            if not self.monitor._closed:
                messagebox.showwarning(
                    "Mahalliy monitoring faol",
                    "Mahalliy va fon kuzatuvini bir vaqtda ishga tushirmang. Avval mahalliy monitoringni to‘xtating.",
                    parent=self.root,
                )
                return
            try:
                self._stop_monitor(require_drained=True)
            except Exception as exc:
                self._show_error(f"Mahalliy monitoring oqimlari yakunlanmadi: {exc}")
                return
        baseline_error = self._validate_monitor_baseline(folder)
        if baseline_error:
            messagebox.showwarning("Ishonchli etalon talab qilinadi", baseline_error, parent=self.root)
            return
        accessible, access_error = check_directory_access(folder)
        self._set_security_status(
            "acl", "Ruxsat mavjud" if accessible else "Ruxsat xatosi",
            self.ACCENT if accessible else self.RED,
        )
        if not accessible:
            messagebox.showwarning("Jildga kirish imkoni yo‘q", access_error or "Jildni o‘qib bo‘lmadi.")
            return
        ok, message = start_background_worker(folder)
        if ok:
            self._background_stop_requested = False
            self._background_failure_reported = False
            self._background_start_requested_at = time.monotonic()
            self.background_status.set("Fon kuzatuvi: ISHGA TUSHMOQDA")
            self.background_status_label.config(fg=self.YELLOW)
            self._record_ui_action("BACKGROUND_START_REQUESTED", folder, "Alohida fon kuzatuvini ishga tushirish buyrug‘i yuborildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Fon kuzatuvi", message)

    def _stop_background(self) -> None:
        ok, message = stop_background_worker()
        if ok:
            self._background_stop_requested = True
            self._background_start_requested_at = None
            self.background_status.set("Fon kuzatuvi: TO‘XTATILMOQDA")
            self.background_status_label.config(fg=self.YELLOW)
            self._record_ui_action("BACKGROUND_STOP_REQUESTED", self.folder.get().strip() or "FIM", "Fon kuzatuviga to‘xtash buyrug‘i yuborildi")
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Fon kuzatuvi", message)

    def _refresh_autostart_status_from_button(self) -> None:
        """Sozlamalardagi tugma orqali avtomatik ishga tushirish holatini yangilaydi."""
        self._refresh_autostart_status(force=True)

    def _refresh_autostart_status(self, *, force: bool = False) -> None:
        if self._autostart_check_active:
            return
        self._autostart_check_generation += 1
        generation = self._autostart_check_generation
        self._autostart_check_active = True
        self.autostart_status_label.config(
            text="Holat tekshirilmoqda…", fg=self.YELLOW,
        )

        def worker() -> None:
            try:
                status, detail = get_logon_task_status()
            except Exception as exc:
                status, detail = None, str(exc)
            try:
                self.root.after(
                    0, self._finish_autostart_status, generation, status, detail,
                )
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name="fim-autostart-status", daemon=True,
            ).start()
        except RuntimeError as exc:
            if generation == self._autostart_check_generation:
                self._autostart_check_active = False
                self.autostart_status_label.config(
                    text=f"Holat aniqlanmadi: {exc}", fg=self.YELLOW,
                )

    def _finish_autostart_status(
        self, generation: int, status: bool | None, detail: str,
    ) -> None:
        if generation != self._autostart_check_generation:
            return
        self._autostart_check_active = False
        if not self.root.winfo_exists():
            return
        if status is True:
            label = "Yoqilgan" if detail == "INTEGRIX Fon Kuzatuvi" else f"Eski vazifa topildi: {detail}"
            self.autostart_status_label.config(text=f"Holat: {label}", fg=self.ACCENT)
        elif status is False:
            self.autostart_status_label.config(text="Holat: O‘chiq", fg=self.MUTED)
        else:
            self.autostart_status_label.config(
                text=f"Holat aniqlanmadi: {detail}", fg=self.YELLOW,
            )

    def _install_autostart(self) -> None:
        if self.exclusion_load_error:
            messagebox.showerror(
                "Istisnolar sozlamasi ishonchsiz",
                "Avtomatik ishga tushirishni yoqishdan oldin F10 orqali istisnolar faylini tekshirib, qayta saqlang.",
                parent=self.root,
            )
            return
        try:
            current_exclusions = self.exclusion_policy.load()
        except Exception as exc:
            self.exclusion_load_error = str(exc)
            messagebox.showerror(
                "Istisnolar fayli xatosi",
                f"Avtomatik ishga tushirish yoqilmadi. Istisnolarni tekshiring.\n\n{exc}",
                parent=self.root,
            )
            return
        if current_exclusions != self.exclusion_patterns:
            self.exclusion_patterns = current_exclusions
            self.exclusion_load_error = None
            self._update_exclusion_summary()
            messagebox.showwarning(
                "Istisnolar o‘zgargan",
                "Istisno qoidalari yangilangan. Avval yangi qoidalar bilan etalon yarating.",
                parent=self.root,
            )
            return
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        accessible, access_error = check_directory_access(folder)
        self._set_security_status(
            "acl", "Ruxsat mavjud" if accessible else "Ruxsat xatosi",
            self.ACCENT if accessible else self.RED,
        )
        if not accessible:
            messagebox.showwarning("Jildga kirish imkoni yo‘q", access_error or "Jildni o‘qib bo‘lmadi.", parent=self.root)
            return
        if (
            not self.database.verify_baseline_integrity()
            or not self.database.verify_baseline_root(folder)
            or not self.database.verify_baseline_exclusions(self.exclusion_patterns)
            or not self.database.verify_event_integrity()
        ):
            messagebox.showwarning(
                "Himoya holati tasdiqlanmadi",
                "Avtomatik ishga tushirish faqat etalon, istisnolar va audit jurnali yaxlitligi tasdiqlanganda yoqiladi.",
                parent=self.root,
            )
            return
        ok, message = install_logon_task(folder)
        if hasattr(self, "autostart_status_label"):
            self.autostart_status_label.config(
                text="Oxirgi amal: vazifa yaratildi" if ok else "Oxirgi amal: vazifa yaratilmadi",
                fg=self.ACCENT if ok else self.RED,
            )
        if ok:
            self._record_ui_action("AUTOSTART_ENABLED", folder, "Windows tizimiga kirishda avtomatik boshlash vazifasi yaratildi")
        self.status.set(message)
        self._refresh_autostart_status(force=True)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boshlash", message)

    def _remove_autostart(self) -> None:
        ok, message = remove_logon_task()
        partial = ok and "Quyidagilarni o‘chirish amalga oshmadi:" in message
        if hasattr(self, "autostart_status_label"):
            self.autostart_status_label.config(
                text=(
                    "Oxirgi amal: ayrim vazifalar o‘chirilmadi" if partial
                    else "Oxirgi amal: vazifalar olib tashlandi" if ok
                    else "Oxirgi amal: vazifa topilmadi yoki o‘chirilmadi"
                ),
                fg=self.YELLOW if partial or not ok else self.MUTED,
            )
        if ok:
            self._record_ui_action(
                "AUTOSTART_DISABLED",
                self.folder.get().strip() or "FIM",
                "Avtomatik boshlash vazifalarining bir qismi olib tashlandi" if partial
                else "Avtomatik boshlash vazifalari olib tashlandi",
            )
        self.status.set(message)
        self._refresh_autostart_status(force=True)
        (messagebox.showwarning if partial or not ok else messagebox.showinfo)("Avtomatik boshlash", message)

    def _open_data_folder(self) -> None:
        """Mahalliy ma'lumotlar jildini faqat oddiy, yo‘naltirilmagan manzil bo‘lsa ochadi."""
        try:
            if has_reparse_component(APP_DATA_DIR):
                raise PermissionError("Saqlash jildi ramziy havola yoki maxsus yo‘naltirish orqali o‘zgartirilgan.")
            if not APP_DATA_DIR.is_dir():
                messagebox.showinfo("Mahalliy ma’lumotlar", "Saqlash jildi hali yaratilmagan.", parent=self.root)
                return
            os.startfile(str(APP_DATA_DIR))
        except (OSError, PermissionError) as exc:
            self._show_error(f"Mahalliy ma’lumotlar jildini ochib bo‘lmadi: {exc}")

    def _refresh_worker_log_summary(self) -> None:
        """Fon jurnali mavjudligi, hajmi va yangilangan vaqtini ko‘rsatadi."""
        label = getattr(self, "worker_log_summary", None)
        if label is None:
            return
        try:
            if not WORKER_LOG.exists():
                label.config(text="Holat: qayd fayli hali yaratilmagan", fg=self.MUTED)
                return
            if WORKER_LOG.is_symlink() or not WORKER_LOG.is_file():
                label.config(text="Holat: qayd manzili oddiy fayl emas — ochish bloklandi", fg=self.RED)
                return
            info = WORKER_LOG.stat()
            updated = datetime.fromtimestamp(info.st_mtime).strftime("%d.%m.%Y %H:%M:%S")
            size_kb = max(1, (info.st_size + 1023) // 1024)
            label.config(text=f"Holat: mavjud · {size_kb:,} KB · Yangilangan: {updated}", fg=self.ACCENT)
        except OSError as exc:
            label.config(text=f"Holatni aniqlab bo‘lmadi: {exc}", fg=self.YELLOW)

    def _show_windows_compatibility(self) -> None:
        """Windows muhitini o'zgartirmasdan tekshiradi va natijani ko'rsatadi."""
        try:
            report = inspect_windows_environment()
            state = "Mos" if report.compatible else "Ogohlantirish mavjud"
            self.compatibility_summary.config(
                text=f"{state} · Windows: {report.windows_version} · "
                     f"Arxitektura: {report.os_architecture} · Python: {report.process_bits}-bit",
                fg=self.ACCENT if report.compatible else self.YELLOW,
            )
            lines = [
                f"Tizim: {report.windows_version}",
                f"Windows 11 yoki yangi: {'Ha' if report.is_windows_11_or_newer else 'Yo‘q'}",
                f"Arxitektura: {report.os_architecture}",
                f"Python: {report.process_bits}-bit · talabga mos: {'Ha' if report.python_supported else 'Yo‘q'}",
                f"Administrator huquqi: {'Ha' if report.elevated else 'Yo‘q' if report.elevated is False else 'Aniqlanmadi'}",
            ]
            if report.warnings:
                lines.extend(("", "Ogohlantirishlar:", *[f"• {item}" for item in report.warnings]))
            else:
                lines.extend(("", "Muhit bo‘yicha ogohlantirish topilmadi."))
            messagebox.showinfo("Windows muhiti diagnostikasi", "\n".join(lines), parent=self.root)
        except Exception as exc:
            self._show_error(f"Windows muhitini tekshirib bo‘lmadi: {exc}")

    def _check_selected_folder_access(self) -> None:
        """Tanlangan jild ruxsatlarini UI'ni muzlatmasdan to'liq tekshiradi."""
        if self._folder_access_check_active:
            return
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.", parent=self.root)
            return
        self._folder_access_check_active = True
        self._folder_access_check_generation += 1
        generation = self._folder_access_check_generation
        self.folder_access_summary.config(text="Jild tarkibi va ruxsatlari tekshirilmoqda…", fg=self.YELLOW)

        def worker() -> None:
            try:
                accessible, detail = check_directory_access(folder)
            except Exception as exc:
                accessible, detail = False, f"{type(exc).__name__}: {exc}"
            try:
                self.root.after(0, self._finish_folder_access_check, generation, folder, accessible, detail)
            except (tk.TclError, RuntimeError):
                pass

        try:
            threading.Thread(
                target=worker, name="fim-folder-access-check", daemon=True,
            ).start()
        except RuntimeError as exc:
            self._folder_access_check_active = False
            self.folder_access_summary.config(text=f"Tekshiruv boshlanmadi: {exc}", fg=self.RED)

    def _finish_folder_access_check(
        self, generation: int, folder: str, accessible: bool, detail: str | None,
    ) -> None:
        if generation != self._folder_access_check_generation:
            return
        self._folder_access_check_active = False
        try:
            if not self.root.winfo_exists():
                return
            if folder != self.folder.get().strip():
                self.folder_access_summary.config(
                    text="Jild tanlovi o‘zgardi — yangi jild uchun tekshiruvni qayta boshlang.",
                    fg=self.YELLOW,
                )
                return
            self.folder_access_summary.config(
                text=(
                    f"Ruxsat mavjud · {folder}" if accessible
                    else f"Ruxsat cheklangan · {detail or folder}"
                ),
                fg=self.ACCENT if accessible else self.RED,
            )
            self._set_security_status(
                "acl", "Ruxsat mavjud" if accessible else "Ruxsat xatosi",
                self.ACCENT if accessible else self.RED,
            )
        except tk.TclError:
            return

    def _open_application_log(self) -> None:
        """Dastur jurnalini yo‘naltirilmagan oddiy fayl bo‘lsa ochadi."""
        try:
            if has_reparse_component(LOG_PATH.parent):
                raise PermissionError("Dastur qaydlari jildi maxsus yo‘naltirilgan manzil.")
            if LOG_PATH.is_symlink():
                raise PermissionError("Dastur qaydlari ramziy havola bo‘lishi mumkin emas.")
            if not _safe_local_regular_file(LOG_PATH):
                raise PermissionError("Dastur qaydlari oddiy mahalliy fayl emas yoki ota jildi maxsus yo‘naltirilgan.")
            if not LOG_PATH.is_file():
                messagebox.showinfo("Dastur qaydlari", "Hozircha dastur qaydlari fayli yaratilmagan.", parent=self.root)
                return
            os.startfile(str(LOG_PATH))
        except OSError as exc:
            self._show_error(f"Dastur qaydlarini ochib bo‘lmadi: {exc}")

    def _open_worker_log(self) -> None:
        self._refresh_worker_log_summary()
        if not _safe_local_regular_file(WORKER_LOG):
            messagebox.showwarning("Fon qaydlari", "Xavfsizlik sababli oddiy mahalliy fayl bo‘lmagan qayd manzili ochilmadi.", parent=self.root)
            return
        if not WORKER_LOG.is_file():
            messagebox.showinfo("Fon qaydlari", "Hozircha fon kuzatuvi qaydlar fayli yaratilmagan.", parent=self.root)
            return
        try:
            os.startfile(str(WORKER_LOG))
        except OSError as exc:
            self._show_error(f"Fon qaydlarini ochib bo‘lmadi: {exc}")

    def _on_close(self) -> None:
        if self._scan_active:
            self.status.set("Tekshiruv xavfsiz yakunlanmoqda; dastur yopilishi kutilyapti…")
            self.root.after(1000, self._on_close)
            return
        if not self._stop_monitor():
            self.status.set("Faol hodisalar xavfsiz yakunlanmoqda; oyna avtomatik yopilish uchun kutmoqda…")
            self.root.after(1000, self._on_close)
            return
        for callback_id in (
            self._event_refresh_after, self._search_refresh_after, self._file_search_after,
            self._ui_event_poll_after,
        ):
            if callback_id is not None:
                try:
                    self.root.after_cancel(callback_id)
                except tk.TclError:
                    pass
        while True:
            try:
                pending_queue = self._pending_ui_events
                if hasattr(pending_queue, "get_nowait"):
                    pending_queue.get_nowait()
                else:
                    pending_queue.popleft()
            except (queue.Empty, IndexError):
                break
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()