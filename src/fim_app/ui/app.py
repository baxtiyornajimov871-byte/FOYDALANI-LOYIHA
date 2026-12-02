"""Zamonaviy, o'zbekcha FIM boshqaruv paneli — Tkinter/ttk."""
from __future__ import annotations

import getpass
import os
import socket
import threading
import time
import tkinter as tk
from tkinter import filedialog, ttk
from tkinter import font as tkfont
from pathlib import Path

from fim_app.core.monitor import FileMonitor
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
from fim_app.security.scheduler import install_logon_task, remove_logon_task, is_logon_task_installed



# Yagona dizayn tizimi — modul darajasida, vidjet sinflaridan oldin.
BG = "#0a0f1a"
TOPBAR_BG = "#0d1524"
INPUT_BG = "#0c1422"
TABLE_HEAD_BG = "#111a2b"
PANEL = "#121b2e"
PANEL_ALT = "#17233a"
PANEL_HI = "#1d2b45"
BORDER = "#22314d"
BORDER_HI = "#314563"
TEXT = "#e8eef9"
MUTED = "#9aabc6"
FAINT = "#71839f"
ACCENT = "#3fd0b0"
ACCENT_HI = "#55dfc1"
ACCENT_LO = "#153c38"
BLUE = "#6aa4ff"
BLUE_LO = "#14243e"
AMBER = "#f2c14e"
AMBER_LO = "#2b2316"
VIOLET = "#a99bff"
VIOLET_LO = "#201c38"
RED = "#ff5d73"
RED_LO = "#2a1622"
ORANGE = "#ff9a4d"
WHITE = TEXT
SELECTED = PANEL_ALT
PRIMARY_TEXT = "#04201b"
RED_HI = "#3b1b2a"
CRITICAL_BG = "#2c1822"
INFO_TEXT = "#c8f4e9"
WARNING_BG = "#332719"
SHADOW_BG = "#0e1727"
PULSE_MID = "#2eb89c"
PULSE_LOW = "#238f79"
CRITICAL_FG = RED
HIGH_FG = ORANGE
ROW_ALT = "#0f1829"

S1, S2, S3, S4, S5, S6 = 4, 8, 14, 16, 24, 32
R_SM, R_MD, R_LG = 10, 12, 14
FONT = "Segoe UI"
FONT_SEMI = "Segoe UI Semibold"
FONT_MONO = "Consolas"
T_DISPLAY = (FONT_SEMI, 19)
T_TITLE = (FONT_SEMI, 16)
T_H2 = (FONT_SEMI, 11)
T_BODY = (FONT, 10)
T_SMALL = (FONT, 9)
T_CAPTION = (FONT_SEMI, 9)
T_MONO = (FONT_MONO, 10)


def round_rect(canvas, x1, y1, x2, y2, radius, **kwargs):
    """Canvas ustida silliq yumaloq to'rtburchak chizadi."""
    radius = max(0, min(radius, (x2 - x1) / 2, (y2 - y1) / 2))
    points = [
        x1 + radius, y1, x2 - radius, y1, x2, y1,
        x2, y1 + radius, x2, y2 - radius, x2, y2,
        x2 - radius, y2, x1 + radius, y2, x1, y2,
        x1, y2 - radius, x1, y1 + radius, x1, y1,
    ]
    return canvas.create_polygon(points, smooth=True, **kwargs)


class RoundedButton(tk.Canvas):
    """Klaviatura fokusini va hover holatini qo'llaydigan yumaloq tugma."""
    # (fill, hover_fill, press_fill, fg, disabled_fill, disabled_fg, border, hover_border, hover_fg)
    VARIANTS = {
        "primary": (ACCENT, ACCENT_HI, PULSE_MID, PRIMARY_TEXT, ACCENT_LO, MUTED, "", "", PRIMARY_TEXT),
        "secondary": (PANEL_ALT, PANEL_HI, BORDER, TEXT, PANEL, MUTED, BORDER_HI, "#49617f", TEXT),
        "danger": (RED_LO, RED_HI, CRITICAL_BG, RED, BG, MUTED, "#5a2433", "#7d3145", RED),
        "ghost": (PANEL, PANEL_ALT, PANEL_HI, MUTED, BG, FAINT, BORDER, BORDER_HI, TEXT),
    }

    def __init__(self, parent, text, command=None, variant="secondary",
                 radius=R_SM, padx=14, height=36, font=T_CAPTION, min_width=0):
        self._text = text
        self._command = command
        self._radius = radius
        self._padx = padx
        self._min_width = min_width
        self._colors = self.VARIANTS[variant]
        self._variant = variant
        self._font = tkfont.Font(root=parent, font=font)
        self._state = "normal"
        self._hovered = False
        self._pressed = False
        width = max(min_width, self._font.measure(text) + padx * 2)
        super().__init__(
            parent, width=width, height=height, bg=parent.cget("bg"),
            highlightthickness=0, bd=0, cursor="hand2", takefocus=True,
        )
        self._draw()
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonPress-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._release)
        self.bind("<Return>", lambda _event: self._invoke())
        self.bind("<space>", lambda _event: self._invoke())
        self.bind("<FocusIn>", lambda _event: self._draw(focus=True))
        self.bind("<FocusOut>", lambda _event: self._draw())

    def _draw(self, focus=False):
        self.delete("all")
        width, height = int(self["width"]), int(self["height"])
        c = self._colors
        if self._state == "disabled":
            fill, foreground, border = c[4], c[5], c[6]
        elif self._pressed:
            fill, foreground, border = c[2], c[8], c[7]
        elif self._hovered:
            fill, foreground, border = c[1], c[8], c[7]
        else:
            fill, foreground, border = c[0], c[3], c[6]
        if focus:
            round_rect(self, 0, 0, width, height, self._radius + 2,
                       fill="", outline=ACCENT, width=2)
        round_rect(self, 2, 2, width - 2, height - 2, self._radius,
                   fill=fill, outline=border,
                   width=1 if border else 0)
        self.create_text(width / 2, height / 2, text=self._text,
                         fill=foreground, font=self._font)

    def _on_enter(self, _event=None):
        if self._state == "normal":
            self._hovered = True
            self._draw()

    def _on_leave(self, _event=None):
        if self._state == "normal":
            self._hovered = False
            self._pressed = False
            self._draw()

    def _on_press(self, _event=None):
        if self._state == "normal":
            self._pressed = True
            self._draw()

    def _release(self, event):
        if self._state != "normal":
            return
        self._pressed = False
        self._draw()
        if 0 <= event.x <= self.winfo_width() and 0 <= event.y <= self.winfo_height():
            self._invoke()

    def _invoke(self):
        if self._state == "normal" and self._command:
            self._command()

    def set_text(self, text):
        self._text = text
        width = max(self._min_width, self._font.measure(text) + self._padx * 2)
        if int(self["width"]) != width:
            self.configure(width=width)
        self._draw()

    def set_variant(self, variant):
        self._colors = self.VARIANTS[variant]
        self._variant = variant
        self._draw()

    def configure_state(self, state):
        self._state = state
        self._hovered = False
        self._pressed = False
        self.configure(cursor="hand2" if state == "normal" else "arrow")
        self._draw()


class RoundedEntry(tk.Frame):
    """Qorong'i interfeys uchun chetlari yumaloq, fokus indikatorli matn maydoni."""
    def __init__(self, parent, textvariable=None, width=None, font=None, bg_fill=INPUT_BG):
        super().__init__(parent, bg=parent.cget("bg"), height=38)
        self.pack_propagate(False)
        self._bg_fill = bg_fill
        self._border_color = BORDER
        self._canvas = tk.Canvas(self, height=38, bg=parent.cget("bg"),
                                 highlightthickness=0, bd=0)
        self._canvas.pack(fill="both", expand=True)
        self._canvas.bind("<Configure>", self._draw)
        self.entry = tk.Entry(
            self._canvas, textvariable=textvariable, width=width or 24,
            bg=bg_fill, fg=TEXT, insertbackground=TEXT,
            relief="flat", bd=0, highlightthickness=0,
            font=font or T_BODY,
        )
        self._window = self._canvas.create_window(
            12, 19, window=self.entry, anchor="w", height=24, width=180
        )
        self.entry.bind("<FocusIn>", self._on_focus_in, add="+")
        self.entry.bind("<FocusOut>", self._on_focus_out, add="+")

    def _on_focus_in(self, _event=None):
        self._border_color = BLUE
        self._draw()

    def _on_focus_out(self, _event=None):
        self._border_color = BORDER
        self._draw()

    def _draw(self, event=None):
        self._canvas.delete("entry-bg")
        w = max(1, self._canvas.winfo_width())
        h = max(1, self._canvas.winfo_height())
        round_rect(self._canvas, 1, 1, w - 1, h - 1, R_SM,
                   fill=self._bg_fill, outline=self._border_color, width=1,
                   tags="entry-bg")
        self._canvas.tag_lower("entry-bg")
        self._resize_entry()

    def _resize_entry(self, _event=None):
        width = max(30, self._canvas.winfo_width() - 24)
        self._canvas.coords(self._window, 12, self._canvas.winfo_height() / 2)
        self._canvas.itemconfigure(self._window, width=width)

    def get(self):
        return self.entry.get()

    def insert(self, index, value):
        return self.entry.insert(index, value)

    def delete(self, first, last=None):
        return self.entry.delete(first, last)

    def configure(self, cnf=None, **kwargs):
        if "foreground" in kwargs:
            self.entry.configure(fg=kwargs.pop("foreground"))
        if "fg" in kwargs:
            self.entry.configure(fg=kwargs.pop("fg"))
        if kwargs:
            self.entry.configure(**kwargs)
        return super().configure(cnf) if cnf else None

    config = configure

    def bind(self, sequence=None, func=None, add=None):
        return self.entry.bind(sequence, func, add)

    def focus_set(self):
        self.entry.focus_set()


class RoundedCard(tk.Canvas):
    """Ichki Tkinter vidjetlarini yumaloq karta ichida joylashtiradi."""
    def __init__(self, parent, bg_card=None, border=None,
                 radius=R_LG, pad=18, inset=None):
        super().__init__(parent, bg=parent.cget("bg"), highlightthickness=0, bd=0)
        bg_card = bg_card or PANEL
        border = border or BORDER
        self._card_color = bg_card
        self._border_color = border
        self._radius = radius
        # Ichki to'rtburchak panel yumaloq tashqi burchaklarni yopib qo'ymasligi uchun
        # kontent oynasini kartaning chetidan alohida masofada ushlab turamiz.
        self._inset = max(0, int(pad if inset is None else inset))
        self.inner = tk.Frame(self, bg=bg_card)
        self._window = self.create_window(
            self._inset, self._inset, window=self.inner, anchor="nw"
        )
        self.bind("<Configure>", self._redraw)
        self.inner.bind("<Configure>", self._fit)

    def _fit(self, _event=None):
        # Kengayuvchi panel balandligini ota konteyner belgilaydi.
        try:
            if self.winfo_manager() == "pack" and self.pack_info().get("expand") in ("1", 1):
                return
        except tk.TclError:
            return
        target_height = self.inner.winfo_reqheight() + self._inset * 2
        if int(float(self.cget("height"))) != target_height:
            self.configure(height=target_height)

    def _redraw(self, event):
        self.delete("card-background")
        round_rect(
            self, 1, 1, event.width - 1, event.height - 1, self._radius,
            fill=self._card_color, outline=self._border_color, width=1,
            tags="card-background",
        )
        self.tag_lower("card-background")
        self.coords(self._window, self._inset, self._inset)
        self.itemconfigure(
            self._window,
            width=max(1, event.width - self._inset * 2),
            height=max(1, event.height - self._inset * 2),
        )

    def set_border(self, color):
        self._border_color = color
        self.itemconfigure("card-background", outline=color)


class StatusPill(tk.Canvas):
    """Dinamik yangilanadigan yumaloq holat nishoni (pill)."""
    def __init__(self, parent, text, foreground=ACCENT, background=ACCENT_LO,
                 border="", height=26):
        self._text = text
        self._fg = foreground
        self._bg = background
        self._border = border
        self._height = height
        self._font = tkfont.Font(root=parent, font=("Segoe UI Semibold", 8))
        width = self._font.measure(text) + 22
        super().__init__(
            parent, width=width, height=height,
            bg=parent.cget("bg"), highlightthickness=0, bd=0,
        )
        self._draw()

    def _draw(self):
        self.delete("all")
        w, h = int(self["width"]), int(self["height"])
        round_rect(
            self, 1, 1, w - 1, h - 1, h // 2,
            fill=self._bg, outline=self._border, width=1 if self._border else 0,
        )
        self.create_text(w / 2, h / 2, text=self._text, fill=self._fg, font=self._font)

    def set_state(self, text, foreground=None, background=None, border=None):
        self._text = text
        if foreground is not None:
            self._fg = foreground
        if background is not None:
            self._bg = background
        if border is not None:
            self._border = border
        width = self._font.measure(text) + 22
        if int(self["width"]) != width:
            self.configure(width=width)
        self._draw()


def rounded_badge(parent, text, foreground, background, parent_background):
    badge_font = tkfont.Font(root=parent, font=("Segoe UI Semibold", 8))
    width, height = badge_font.measure(text) + 22, 26
    canvas = tk.Canvas(parent, width=width, height=height, bg=parent_background, highlightthickness=0)
    round_rect(canvas, 0, 0, width, height, 13, fill=background, outline="")
    canvas.create_text(width / 2, height / 2, text=text, fill=foreground, font=badge_font)
    return canvas


class Tooltip:
    def __init__(self, widget, text):
        self.widget, self.text, self.window = widget, text, None
        widget.bind("<Enter>", self._show, add="+")
        widget.bind("<Leave>", self._hide, add="+")

    def _show(self, _event=None):
        if self.window is not None:
            return
        try:
            x = self.widget.winfo_rootx() + 8
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
            self.window = tk.Toplevel(self.widget)
            self.window.configure(bg=BG)
            self.window.wm_overrideredirect(True)
            self.window.wm_geometry(f"+{x}+{y}")
            tk.Label(self.window, text=self.text, bg=PANEL_HI, fg=TEXT,
                     font=("Segoe UI", 9), padx=12, pady=8,
                     highlightbackground=BORDER, highlightthickness=1).pack()
        except tk.TclError:
            self.window = None

    def _hide(self, _event=None):
        if self.window is not None:
            try:
                self.window.destroy()
            except tk.TclError:
                pass
            self.window = None


class FIMDashboard:
    # Eski nomlar saqlanadi — boshqa kodning murojaatlari o'zgarmaydi.
    BG = BG
    TOPBAR_BG = TOPBAR_BG
    INPUT_BG = INPUT_BG
    TABLE_HEAD_BG = TABLE_HEAD_BG
    PANEL = PANEL
    PANEL_ALT = PANEL_ALT
    PANEL_HI = PANEL_HI
    BORDER = BORDER
    BORDER_HI = BORDER_HI
    TEXT = TEXT
    MUTED = MUTED
    FAINT = FAINT
    ACCENT = ACCENT
    ACCENT_HI = ACCENT_HI
    ACCENT_LO = ACCENT_LO
    BLUE = BLUE
    BLUE_LO = BLUE_LO
    AMBER = AMBER
    AMBER_LO = AMBER_LO
    VIOLET = VIOLET
    VIOLET_LO = VIOLET_LO
    RED = RED
    RED_LO = RED_LO
    ORANGE = ORANGE
    WHITE = WHITE
    SELECTED = SELECTED
    PRIMARY_TEXT = PRIMARY_TEXT
    RED_HI = RED_HI
    CRITICAL_BG = CRITICAL_BG
    INFO_TEXT = INFO_TEXT
    WARNING_BG = WARNING_BG
    SHADOW_BG = SHADOW_BG
    PULSE_MID = PULSE_MID
    PULSE_LOW = PULSE_LOW
    CRITICAL_FG = CRITICAL_FG
    HIGH_FG = HIGH_FG
    S1 = S1
    S2 = S2
    S3 = S3
    S4 = S4
    S5 = S5
    S6 = S6
    R_SM = R_SM
    R_MD = R_MD
    R_LG = R_LG
    FONT = FONT
    FONT_SEMI = FONT_SEMI
    FONT_MONO = FONT_MONO
    T_DISPLAY = T_DISPLAY
    T_TITLE = T_TITLE
    T_H2 = T_H2
    T_BODY = T_BODY
    T_SMALL = T_SMALL
    T_CAPTION = T_CAPTION
    T_MONO = T_MONO

    def __init__(self, database: Database) -> None:
        self.database = database
        self._enable_dpi_awareness()
        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title("Integrex — Fayl yaxlitligi nazorati")
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        window_width = min(1380, screen_width - 80)
        window_height = min(980, screen_height - 80)
        window_x = max(0, (screen_width - window_width) // 2)
        window_y = max(0, (screen_height - window_height) // 2)
        self.root.geometry(f"{window_width}x{window_height}+{window_x}+{window_y}")
        self.root.minsize(1100, 700)
        self.root.configure(bg=self.BG)
        self.folder = tk.StringVar(value="")
        self.status = tk.StringVar(value="Tayyor — kuzatish uchun jild tanlang")
        self.monitor: FileMonitor | None = None
        self.alert_manager = AlertManager(cooldown_seconds=30.0)
        self.backup_store = BackupStore()
        self._event_rows: dict[int, dict[str, object]] = {}
        self._active_alert: tk.Toplevel | None = None
        self.background_status = tk.StringVar(value="Fon kuzatuvi: tekshirilmoqda")
        self._background_was_active = False
        self._background_stop_requested = False
        self._background_failure_reported = False
        self._background_start_requested_at: float | None = None
        self._local_monitor_failure_reported = False
        self._autostart_enabled = False
        self._baseline_valid = False
        self._journal_valid = False
        self._baseline_count = 0
        self._event_count = 0
        self._build_styles()
        self._build_layout()
        self._refresh_events()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.update_idletasks()
        self._apply_dark_titlebar()
        self.root.deiconify()
        self.root.after(350, self._pulse)
        self.root.after(1200, self._poll_background_status)

    @staticmethod
    def _enable_dpi_awareness() -> None:
        """Windows'da oynani yuqori aniqlikdagi DPI rejimida ochishga urinadi."""
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    def _apply_dark_titlebar(self) -> None:
        """Windows 11 sarlavha panelini qorong'i qilish; qo'llanmasa xatosiz o'tkazib yuboriladi."""
        try:
            import ctypes
            hwnd = ctypes.windll.user32.GetParent(self.root.winfo_id())
            value = ctypes.c_int(1)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, 20, ctypes.byref(value), ctypes.sizeof(value)
            )
        except Exception:
            pass

    def _pulse(self, step: int = 0) -> None:
        """Kuzatuv faol bo'lganda holat nuqtasini yengil jonlantiradi."""
        try:
            if not self.root.winfo_exists():
                return
            colors = (self.ACCENT, self.PULSE_MID, self.PULSE_LOW, self.PULSE_MID)
            active = self.monitor is not None or self._background_was_active
            color = colors[step % len(colors)] if active else self.FAINT
            self.status_dot.configure(fg=color)
            if hasattr(self, "topbar_dot") and self.topbar_dot.winfo_exists():
                self.topbar_dot.configure(fg=color if active else self.ACCENT)
            self.root.after(350, lambda: self._pulse(step + 1))
        except tk.TclError:
            return

    def _build_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=self.T_BODY, background=self.BG, foreground=self.TEXT)

        style.configure(
            "Treeview", background=self.PANEL, fieldbackground=self.PANEL,
            foreground=self.TEXT, rowheight=36, borderwidth=0,
            bordercolor=self.BORDER, lightcolor=self.PANEL, darkcolor=self.PANEL,
            font=self.T_MONO, relief="flat", padding=(10, 0),
        )
        style.configure(
            "Treeview.Heading", background=self.TABLE_HEAD_BG, foreground=self.MUTED,
            font=(self.FONT_SEMI, 9), relief="flat", padding=(10, 10),
        )
        style.map(
            "Treeview",
            background=[("selected", self.PANEL_HI)],
            foreground=[("selected", self.TEXT)],
        )
        style.map(
            "Treeview.Heading",
            background=[("active", self.PANEL_ALT)],
            foreground=[("active", self.TEXT)],
        )

        style.configure(
            "TButton", padding=(self.S3, self.S2), background=self.PANEL_ALT,
            foreground=self.TEXT, borderwidth=1, relief="solid",
            focusthickness=1, focuscolor=self.ACCENT, font=self.T_CAPTION,
        )
        style.map(
            "TButton",
            background=[("pressed", self.BORDER), ("active", self.PANEL_HI),
                        ("disabled", self.BG)],
            foreground=[("disabled", self.FAINT)],
        )
        style.configure(
            "Tool.TButton", padding=(self.S3, self.S2), background=self.PANEL_ALT,
            foreground=self.TEXT, borderwidth=1, relief="solid",
            focusthickness=1, focuscolor=self.ACCENT, font=self.T_CAPTION,
        )
        style.map(
            "Tool.TButton",
            background=[("pressed", self.BORDER), ("active", self.PANEL_HI),
                        ("disabled", self.BG)],
            foreground=[("disabled", self.FAINT)],
        )
        style.configure(
            "Accent.TButton", background=self.ACCENT, foreground=self.PRIMARY_TEXT,
            font=self.T_CAPTION, padding=(self.S4, self.S3), borderwidth=0,
        )
        style.map(
            "Accent.TButton",
            background=[("pressed", self.PULSE_LOW), ("active", self.ACCENT_HI),
                        ("disabled", self.PANEL_ALT)],
            foreground=[("disabled", self.FAINT)],
        )
        style.configure(
            "Danger.TButton", background=self.RED_LO, foreground=self.RED,
            font=self.T_CAPTION, padding=(self.S4, self.S3), borderwidth=1,
            relief="solid",
        )
        style.map(
            "Danger.TButton",
            background=[("pressed", self.CRITICAL_BG), ("active", self.RED_HI),
                        ("disabled", self.BG)],
            foreground=[("disabled", self.FAINT)],
        )

        style.configure(
            "TEntry", fieldbackground=self.INPUT_BG, foreground=self.TEXT,
            insertcolor=self.TEXT, padding=self.S3, borderwidth=1,
        )
        style.map("TEntry", fieldbackground=[("focus", self.INPUT_BG)])
        self.root.option_add("*TCombobox*Listbox.background", self.PANEL)
        self.root.option_add("*TCombobox*Listbox.foreground", self.TEXT)
        self.root.option_add("*TCombobox*Listbox.selectBackground", self.PANEL_HI)
        style.configure(
            "TCombobox", fieldbackground=self.INPUT_BG,
            background=self.PANEL_ALT, foreground=self.TEXT,
            arrowcolor=self.MUTED, padding=(10, 7), font=self.T_BODY,
        )
        style.configure(
            "TCombobox", bordercolor=self.BORDER,
            lightcolor=self.BORDER, darkcolor=self.BORDER,
        )
        style.map(
            "TCombobox",
            fieldbackground=[
                ("disabled", self.BG), ("readonly", self.INPUT_BG),
                ("focus", self.INPUT_BG), ("active", self.INPUT_BG),
            ],
            background=[
                ("disabled", self.BG), ("readonly", self.PANEL_ALT),
                ("focus", self.PANEL_HI), ("active", self.PANEL_HI),
            ],
            foreground=[("disabled", self.MUTED), ("readonly", self.TEXT)],
            bordercolor=[("focus", self.BLUE)],
            lightcolor=[("focus", self.BLUE)],
            darkcolor=[("focus", self.BLUE)],
        )
        style.configure(
            "TScrollbar", background=self.BORDER, troughcolor=self.PANEL,
            bordercolor=self.BORDER, arrowcolor=self.MUTED,
        )
        style.map(
            "TScrollbar",
            background=[("active", self.MUTED)],
            arrowcolor=[("active", self.TEXT), ("disabled", self.FAINT)],
        )
        style.configure(
            "Vertical.TScrollbar", background=self.BORDER, troughcolor=self.PANEL,
            bordercolor=self.BORDER, arrowcolor=self.MUTED, width=11,
        )
        style.configure(
            "Horizontal.TScrollbar", background=self.BORDER, troughcolor=self.PANEL,
            bordercolor=self.BORDER, arrowcolor=self.MUTED,
        )
        style.configure("TNotebook", background=self.BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab", background=self.PANEL_ALT, foreground=self.MUTED,
            padding=(self.S3, self.S2), font=self.T_CAPTION,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", self.PANEL), ("active", self.PANEL_HI)],
            foreground=[("selected", self.ACCENT), ("active", self.TEXT)],
        )

    def _style_status(self, *_args) -> None:
        message = self.status.get().lower()
        if any(word in message for word in ("xato", "buzildi", "ishonchsiz", "to'xtadi")):
            color = self.RED
        elif any(word in message for word in ("tasdiqlandi", "muvaffaqiyatli", "saqlandi", "bajarildi")):
            color = self.ACCENT
        else:
            color = self.MUTED
        try:
            self.status_label.configure(fg=color)
            self.root.after(
                3000,
                lambda: self.status_label.configure(fg=self.MUTED)
                if self.status_label.winfo_exists() and self.status.get().lower() == message else None,
            )
        except tk.TclError:
            return

    def _themed_dialog(self, title: str, message: str, kind: str = "info",
                       buttons: tuple[str, ...] = ("Tushunarli",),
                       danger: bool = False) -> str | None:
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.configure(bg=self.BG)
        dialog.transient(self.root)
        dialog.resizable(False, False)
        dialog.geometry("560x240")
        accent = {"info": self.BLUE, "warn": self.AMBER,
                  "error": self.RED, "danger": self.RED}.get(kind, self.BLUE)
        card = RoundedCard(dialog, self.PANEL, self.BORDER, self.R_LG, self.S5)
        card.pack(fill="both", expand=True, padx=self.S5, pady=self.S5)
        tk.Label(card.inner, text=title, bg=self.PANEL, fg=accent,
                 font=(self.FONT_SEMI, 12)).pack(anchor="w")
        tk.Label(card.inner, text=message, bg=self.PANEL, fg=self.TEXT,
                 font=self.T_BODY, wraplength=450, justify="left").pack(
                     anchor="w", pady=(self.S2, self.S5))
        result = {"value": None}
        row = tk.Frame(card.inner, bg=self.PANEL)
        row.pack(anchor="e")
        controls = []
        def finish(value):
            result["value"] = value
            dialog.destroy()
        for index, label in enumerate(buttons):
            variant = ("danger" if danger or kind == "danger" else "primary") if index == 0 else "secondary"
            control = RoundedButton(row, label, lambda choice=label: finish(choice),
                                    variant=variant, font=self.T_CAPTION)
            control.pack(side="left", padx=(self.S2, 0))
            controls.append(control)
        cancel_value = buttons[-1] if buttons else None
        dialog.protocol("WM_DELETE_WINDOW", lambda: finish(cancel_value))
        dialog.bind("<Escape>", lambda _event: finish(cancel_value))
        dialog.update_idletasks()
        # Uzun xabarlar ham kesilmasligi uchun dialog balandligini mazmunga moslaymiz.
        requested_height = card.inner.winfo_reqheight() + self.S5 * 2 + self.S4 * 2
        height = max(220, min(520, requested_height))
        dialog.geometry(f"560x{height}")
        dialog.update_idletasks()
        width = dialog.winfo_width()
        height = dialog.winfo_height()
        x = self.root.winfo_rootx() + max(0, (self.root.winfo_width() - width) // 2)
        y = self.root.winfo_rooty() + max(0, (self.root.winfo_height() - height) // 2)
        dialog.geometry(f"+{x}+{y}")
        dialog.grab_set()
        if kind == "danger" and len(controls) > 1:
            controls[-1].focus_set()
        elif controls:
            controls[0].focus_set()
        dialog.wait_window()
        return result["value"]

    def _show_info(self, title, message, **_kwargs):
        return self._themed_dialog(title, str(message), "info")

    def _show_warning(self, title, message, **_kwargs):
        return self._themed_dialog(title, str(message), "warn")

    def _show_error_dialog(self, title, message, **_kwargs):
        return self._themed_dialog(title, str(message), "error")

    def _ask_yesno(self, title, message, danger=False, **_kwargs) -> bool:
        kind = "danger" if danger else "warn"
        return self._themed_dialog(
            title, str(message), kind,
            buttons=("Davom etish", "Bekor qilish"), danger=danger,
        ) == "Davom etish"

    def _make_panel_card(self, parent: tk.Widget, title: str, subtitle: str,
                         pill_text: str, pill_fg: str, pill_bg: str,
                         pill_border: str = "") -> tuple[RoundedCard, tk.Frame, StatusPill]:
        """Sarlavha, holat nishoni va ajratkich chiziqli karta yaratadi."""
        card = RoundedCard(parent, bg_card=self.PANEL, border=self.BORDER,
                           radius=self.R_LG, pad=0, inset=1)
        inner = card.inner
        header = tk.Frame(inner, bg=self.PANEL, padx=14, pady=9)
        header.pack(fill="x")
        title_box = tk.Frame(header, bg=self.PANEL)
        title_box.pack(side="left", fill="x", expand=True)
        tk.Label(title_box, text=title, bg=self.PANEL, fg=self.TEXT,
                 font=self.T_H2).pack(anchor="w")
        tk.Label(title_box, text=subtitle, bg=self.PANEL, fg=self.MUTED,
                 font=self.T_SMALL).pack(anchor="w", pady=(1, 0))
        pill = StatusPill(header, pill_text, foreground=pill_fg,
                          background=pill_bg, border=pill_border)
        pill.pack(side="right", anchor="center")
        tk.Frame(inner, bg=self.BORDER, height=1).pack(fill="x")
        body = tk.Frame(inner, bg=self.PANEL, padx=14, pady=10)
        body.pack(fill="both", expand=True)
        return card, body, pill

    @staticmethod
    def _add_kv_row(parent: tk.Widget, label_text: str, value_text: str,
                    value_color: str = TEXT, top_pad: int = 0) -> tk.Label:
        row = tk.Frame(parent, bg=parent.cget("bg"))
        row.pack(fill="x", pady=(top_pad, 5))
        tk.Label(row, text=label_text, bg=parent.cget("bg"), fg=MUTED,
                 font=T_SMALL).pack(side="left")
        val = tk.Label(row, text=value_text, bg=parent.cget("bg"), fg=value_color,
                       font=T_CAPTION)
        val.pack(side="right")
        return val

    def _build_layout(self) -> None:
        # 1. Yuqori boshqaruv paneli (Topbar) — aylantirishdan tashqarida qat'iy turadi.
        topbar = tk.Frame(self.root, bg=self.TOPBAR_BG, height=60)
        topbar.pack(side="top", fill="x")
        topbar.pack_propagate(False)
        tk.Frame(self.root, bg=self.BORDER, height=1).pack(side="top", fill="x")

        topbar_inner = tk.Frame(topbar, bg=self.TOPBAR_BG)
        topbar_inner.pack(fill="both", expand=True, padx=22)

        brand = tk.Frame(topbar_inner, bg=self.TOPBAR_BG)
        brand.pack(side="left", fill="y", pady=9)
        mark = tk.Canvas(brand, width=42, height=42, bg=self.TOPBAR_BG, highlightthickness=0)
        mark.pack(side="left", padx=(0, 12))
        round_rect(mark, 1, 1, 41, 41, 11, fill=self.ACCENT_LO, outline=self.ACCENT, width=1)
        mark.create_polygon(
            21, 7, 32, 12, 30, 25, 21, 35, 12, 25, 10, 12,
            fill=self.ACCENT, outline="",
        )
        mark.create_line(16, 21, 20, 25, 27, 17, fill=self.PRIMARY_TEXT,
                         width=2, capstyle="round", joinstyle="round")
        name_block = tk.Frame(brand, bg=self.TOPBAR_BG)
        name_block.pack(side="left", anchor="w")
        tk.Label(name_block, text="Integrex", bg=self.TOPBAR_BG, fg=self.TEXT,
                 font=("Segoe UI Semibold", 14)).pack(anchor="w")
        tk.Label(name_block, text="Fayl yaxlitligi nazorati · SHA-256 / HMAC",
                 bg=self.TOPBAR_BG, fg=self.MUTED, font=self.T_SMALL).pack(anchor="w", pady=(1, 0))

        topbar_center = tk.Frame(topbar_inner, bg=self.TOPBAR_BG)
        topbar_center.pack(side="left", padx=(28, 0))
        self.topbar_dot = tk.Label(topbar_center, text="●", bg=self.TOPBAR_BG,
                                   fg=self.ACCENT, font=self.T_SMALL)
        self.topbar_dot.pack(side="left", padx=(0, 6))
        self.topbar_status_label = tk.Label(
            topbar_center, text="Monitoring tizimi tayyor",
            bg=self.TOPBAR_BG, fg=self.MUTED, font=self.T_BODY,
        )
        self.topbar_status_label.pack(side="left")

        topbar_actions = tk.Frame(topbar_inner, bg=self.TOPBAR_BG)
        topbar_actions.pack(side="right", anchor="center")
        RoundedButton(topbar_actions, "▶  Kuzatuvni boshlash", self._start_monitor,
                      variant="primary", height=36, padx=16).pack(side="right", padx=(8, 0))
        RoundedButton(topbar_actions, "Yaxlitlik · F8", self._verify_integrity,
                      variant="secondary", height=36, padx=14).pack(side="right", padx=(8, 0))
        help_btn = RoundedButton(topbar_actions, "?  Yordam · F1", self._show_help,
                                 variant="ghost", height=36, padx=14)
        help_btn.configure(bg=self.TOPBAR_BG)
        help_btn.pack(side="right")

        # 2. Pastki holat paneli (App footer) — aylantiriladigan maydondan mustaqil turadi.
        footer = tk.Frame(self.root, bg=self.TOPBAR_BG, height=36)
        footer.pack(side="bottom", fill="x")
        footer.pack_propagate(False)
        tk.Frame(self.root, bg=self.BORDER, height=1).pack(side="bottom", fill="x")
        footer_inner = tk.Frame(footer, bg=self.TOPBAR_BG)
        footer_inner.pack(fill="both", expand=True, padx=24)
        self.status_dot = tk.Label(footer_inner, text="●", bg=self.TOPBAR_BG, fg=self.ACCENT,
                                   font=self.T_SMALL)
        self.status_dot.pack(side="left", padx=(0, 6))
        self.status_label = tk.Label(
            footer_inner, textvariable=self.status, bg=self.TOPBAR_BG, fg=self.MUTED,
            font=self.T_SMALL,
        )
        self.status_label.pack(side="left")
        self.status.trace_add("write", self._style_status)
        ttk.Separator(footer_inner, orient="vertical").pack(side="left", fill="y", padx=12, pady=8)
        self.background_status_label = tk.Label(
            footer_inner, textvariable=self.background_status, bg=self.TOPBAR_BG,
            fg=self.MUTED, font=self.T_CAPTION,
        )
        self.background_status_label.pack(side="left")
        tk.Label(footer_inner, text="Integrex · Fayl yaxlitligi nazorati · v0.3.0",
                 bg=self.TOPBAR_BG, fg=self.FAINT, font=(self.FONT_MONO, 9)).pack(side="right")

        # 3. Asosiy tarkib: kichik ekranlarda vertikal aylantiriladi.
        viewport = tk.Frame(self.root, bg=self.BG)
        viewport.pack(fill="both", expand=True)
        content_canvas = tk.Canvas(
            viewport, bg=self.BG, highlightthickness=0, bd=0,
        )
        content_scroll = ttk.Scrollbar(
            viewport, orient="vertical", command=content_canvas.yview,
        )
        content_canvas.configure(yscrollcommand=content_scroll.set)
        content_canvas.grid(row=0, column=0, sticky="nsew")
        content_scroll.grid(row=0, column=1, sticky="ns")
        viewport.grid_rowconfigure(0, weight=1)
        viewport.grid_columnconfigure(0, weight=1)
        content = tk.Frame(content_canvas, bg=self.BG)
        content_window = content_canvas.create_window(
            (0, 0), window=content, anchor="nw",
        )
        self._scrollbar_visible = True
        self._scroll_sync_pending = False

        def _sync_content_region(_event=None):
            if self._scroll_sync_pending:
                return
            self._scroll_sync_pending = True

            def _apply_content_region():
                self._scroll_sync_pending = False
                content_height = content.winfo_reqheight()
                viewport_height = content_canvas.winfo_height()
                if self._scrollbar_visible:
                    should_show_scrollbar = content_height >= viewport_height
                else:
                    should_show_scrollbar = content_height > viewport_height + 4
                if should_show_scrollbar != self._scrollbar_visible:
                    self._scrollbar_visible = should_show_scrollbar
                    if should_show_scrollbar:
                        content_scroll.grid()
                    else:
                        content_scroll.grid_remove()
                content_canvas.itemconfigure(
                    content_window, width=content_canvas.winfo_width(),
                    height=max(viewport_height, content_height),
                )
                content_canvas.configure(scrollregion=content_canvas.bbox("all"))

            content_canvas.after_idle(_apply_content_region)

        def _fit_content_width(event):
            content_canvas.itemconfigure(content_window, width=event.width)
            _sync_content_region()

        content.bind("<Configure>", _sync_content_region)
        content_canvas.bind("<Configure>", _fit_content_width)

        def _route_mousewheel(event):
            try:
                if event.widget.winfo_toplevel() is not self.root:
                    return
            except (AttributeError, tk.TclError):
                return
            widget = event.widget
            over_table = False
            while widget is not None:
                if hasattr(self, "table") and widget is self.table:
                    over_table = True
                    break
                widget = getattr(widget, "master", None)
            if over_table:
                if getattr(event, "num", None) == 4:
                    delta = -1
                elif getattr(event, "num", None) == 5:
                    delta = 1
                else:
                    delta = -1 if getattr(event, "delta", 0) > 0 else 1
                self.table.yview_scroll(delta, "units")
            else:
                delta = getattr(event, "delta", 0)
                if delta:
                    content_canvas.yview_scroll(int(-delta / 120), "units")
                elif getattr(event, "num", None) == 4:
                    content_canvas.yview_scroll(-1, "units")
                elif getattr(event, "num", None) == 5:
                    content_canvas.yview_scroll(1, "units")
            return "break"

        self.root.bind_all("<MouseWheel>", _route_mousewheel, add="+")
        self.root.bind_all("<Button-4>", _route_mousewheel, add="+")
        self.root.bind_all("<Button-5>", _route_mousewheel, add="+")

        shell = tk.Frame(content, bg=self.BG)
        shell.pack(fill="both", expand=True, padx=22, pady=12)
        shell.grid_columnconfigure(0, weight=1)
        shell.grid_rowconfigure(0, weight=0)
        shell.grid_rowconfigure(1, weight=0)
        shell.grid_rowconfigure(2, weight=0)
        shell.grid_rowconfigure(3, weight=1, minsize=340)
        shell.grid_rowconfigure(4, weight=0)

        # Sahifa sarlavhasi
        page_head = tk.Frame(shell, bg=self.BG)
        page_head.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        head_left = tk.Frame(page_head, bg=self.BG)
        head_left.pack(side="left", fill="x", expand=True)
        tk.Label(head_left, text="BOSHQARUV PANELI", bg=self.BG, fg=self.ACCENT,
                 font=("Segoe UI Semibold", 8)).pack(anchor="w")
        tk.Label(head_left, text="Fayllar yaxlitligi monitoringi", bg=self.BG, fg=self.TEXT,
                 font=("Segoe UI Semibold", 16)).pack(anchor="w", pady=(1, 1))
        tk.Label(head_left, text="Muhim fayllar holatini kuzatish, o'zgarishlarni aniqlash va xavfsiz zaxiradan tiklash.",
                 bg=self.BG, fg=self.MUTED, font=self.T_SMALL).pack(anchor="w")
        head_right = tk.Frame(page_head, bg=self.BG)
        head_right.pack(side="right", anchor="center")
        rounded_badge(head_right, "Windows 11", self.BLUE, self.BLUE_LO, self.BG).pack(side="right", padx=(8, 0))
        self.header_status_pill = StatusPill(
            head_right, "●  Tizim faoliyatga tayyor",
            foreground=self.ACCENT, background=self.ACCENT_LO, border="#225e54",
        )
        self.header_status_pill.pack(side="right")

        # 4 ta KPI ko'rsatkich kartalari
        cards = tk.Frame(shell, bg=self.BG)
        cards.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        self._metric_cards = []
        for column in range(4):
            cards.grid_columnconfigure(column, weight=1, uniform="metric")
        cards.bind("<Configure>", lambda event: self._reflow_metrics(event, cards))
        self.metric_files = self._metric(cards, "ETALON FAYLLAR", "0", "Joriy kuzatuv ro'yxati", self.ACCENT, "▤", self.ACCENT_LO, 0)
        self.metric_events = self._metric(cards, "JAMI HODISALAR", "0", "Nazorat jurnali yozuvlari", self.BLUE, "⌁", self.BLUE_LO, 1)
        self.metric_integrity = self._metric(cards, "BAZA YAXLITLIGI", "Tekshirilmagan", "HMAC-SHA256 tasdiq", self.AMBER, "✓", self.AMBER_LO, 2)
        self.metric_state = self._metric(cards, "KUZATUV HOLATI", "O'chiq", "Haqiqiy vaqt va fon", self.VIOLET, "◉", self.VIOLET_LO, 3)

        # 3 ustunli boshqaruv bo'limlari (tor oynada 2 + 1 ga moslashadi)
        control_grid = tk.Frame(shell, bg=self.BG)
        control_grid.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        self._control_cards = []
        control_grid.bind("<Configure>", lambda event: self._reflow_controls(event, control_grid))

        # 1-karta: Kuzatuv manbasi
        src_card, src_body, _src_pill = self._make_panel_card(
            control_grid, "Kuzatuv manbasi", "Tekshiriladigan katalog",
            "Papka", self.BLUE, self.BLUE_LO, "#243f6b",
        )
        self._control_cards.append(src_card)
        tk.Label(src_body, text="Joriy kuzatuv yo'li", bg=self.PANEL, fg=self.MUTED,
                 font=self.T_SMALL).pack(anchor="w")
        path_entry = RoundedEntry(src_body, textvariable=self.folder, font=self.T_MONO, bg_fill=self.INPUT_BG)
        path_entry.pack(fill="x", pady=(6, 12))
        self.card_files_count = self._add_kv_row(src_body, "Etalon fayllar", "0 ta", self.TEXT)
        self._add_kv_row(src_body, "Ish tartibi", "1. Jild  →  2. Etalon  →  3. Kuzatuv", self.MUTED)
        src_btns = tk.Frame(src_body, bg=self.PANEL)
        src_btns.pack(fill="x", pady=(6, 0))
        RoundedButton(src_btns, "Jildni tanlash  ↗", self._choose_folder,
                      variant="secondary", height=36).pack(side="left", padx=(0, 8))
        RoundedButton(src_btns, "Etalon yaratish", self._scan_baseline,
                      variant="secondary", height=36).pack(side="left")

        # 2-karta: Kuzatuv boshqaruvi
        mon_card, mon_body, self.card_monitor_pill = self._make_panel_card(
            control_grid, "Kuzatuv boshqaruvi", "Oyna va fon monitoringi",
            "O'chiq", self.MUTED, self.PANEL_ALT, self.BORDER,
        )
        self._control_cards.append(mon_card)
        self.card_monitor_state = self._add_kv_row(mon_body, "Oyna kuzatuvi", "O'chiq", self.MUTED)
        self.card_bg_state = self._add_kv_row(mon_body, "Fon kuzatuvi", "O'chiq", self.MUTED)
        self.card_autostart_state = self._add_kv_row(mon_body, "Windows avtomatik boshlash", "O'chiq", self.MUTED)
        mon_row1 = tk.Frame(mon_body, bg=self.PANEL)
        mon_row1.pack(fill="x", pady=(6, 8))
        RoundedButton(mon_row1, "▶  Boshlash", self._start_monitor,
                      variant="primary", height=34, padx=12).pack(side="left", padx=(0, 6))
        RoundedButton(mon_row1, "■  To'xtatish", self._stop_monitor,
                      variant="danger", height=34, padx=12).pack(side="left", padx=(0, 6))
        self.autostart_button = RoundedButton(
            mon_row1, "Avtomatik: O'chiq",
            self._toggle_autostart, variant="secondary", height=34, padx=10,
        )
        self.autostart_button.pack(side="left")
        mon_row2 = tk.Frame(mon_body, bg=self.PANEL)
        mon_row2.pack(fill="x")
        RoundedButton(mon_row2, "Fon: Boshlash", self._start_background,
                      variant="secondary", height=34, padx=12).pack(side="left", padx=(0, 6))
        RoundedButton(mon_row2, "Fon: To'xtatish", self._stop_background,
                      variant="danger", height=34, padx=12).pack(side="left", padx=(0, 6))
        self._tooltips = [Tooltip(
            self.autostart_button,
            "Windows tizimiga kirilganda fon kuzatuvini avtomatik boshlaydi.",
        )]
        self._refresh_autostart_button()
        RoundedButton(mon_row2, "Qaydlar ↗", self._open_worker_log,
                      variant="ghost", height=34, padx=12).pack(side="left")

        # 3-karta: Yaxlitlik va zaxira
        sec_card, sec_body, self.card_integrity_pill = self._make_panel_card(
            control_grid, "Yaxlitlik va zaxira", "HMAC-SHA256 · DPAPI himoya",
            "Tekshiruv", self.AMBER, self.AMBER_LO, "#5c4a21",
        )
        self._control_cards.append(sec_card)
        self.card_integrity_state = self._add_kv_row(sec_body, "Baza va jurnal", "Tekshirilmagan", self.AMBER)
        self._add_kv_row(sec_body, "Kriptografiya", "SHA-256 · HMAC · DPAPI", self.TEXT)
        backup_note = self._add_kv_row(sec_body, "Zaxira tarkibi", "Baza, DPAPI kaliti, guard", self.MUTED)
        self._tooltips.append(Tooltip(
            backup_note,
            "Zaxira tarkibi: ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisi.",
        ))
        sec_row1 = tk.Frame(sec_body, bg=self.PANEL)
        sec_row1.pack(fill="x", pady=(6, 8))
        RoundedButton(sec_row1, "Yaxlitlikni tekshirish", self._verify_integrity,
                      variant="secondary", height=34, padx=12).pack(side="left", padx=(0, 6))
        RoundedButton(sec_row1, "Himoyalangan zaxira", self._export_secure_backup,
                      variant="secondary", height=34, padx=12).pack(side="left")
        sec_row2 = tk.Frame(sec_body, bg=self.PANEL)
        sec_row2.pack(fill="x")
        RoundedButton(sec_row2, "Zaxira arxivini tekshirish · F9", self._verify_secure_backup,
                      variant="ghost", height=34, padx=12).pack(side="left")

        # 4. Xavfsizlik hodisalari jadvali kartasi
        section = RoundedCard(
            shell, bg_card=self.PANEL, border=self.BORDER,
            radius=self.R_LG, pad=0, inset=1,
        )
        section.grid(row=3, column=0, sticky="nsew", pady=(0, 16))
        section_content = section.inner

        log_header = tk.Frame(section_content, bg=self.PANEL, padx=18, pady=14)
        log_header.pack(fill="x")
        log_header.grid_columnconfigure(0, weight=1)
        log_header.grid_columnconfigure(1, weight=0)
        title_group = tk.Frame(log_header, bg=self.PANEL)
        title_group.grid(row=0, column=0, sticky="w")
        tk.Label(title_group, text="Xavfsizlik hodisalari", bg=self.PANEL, fg=self.TEXT,
                 font=self.T_H2).pack(anchor="w")
        tk.Label(title_group, text="Aniqlangan o'zgarishlar va tizim hodisalari jurnali",
                 bg=self.PANEL, fg=self.MUTED, font=self.T_SMALL).pack(anchor="w", pady=(2, 0))

        action_row = tk.Frame(log_header, bg=self.PANEL)
        action_row.grid(row=0, column=1, sticky="e")

        def _reflow_log_header(event):
            if event.width < 1140:
                action_row.grid_configure(row=1, column=0, sticky="w", pady=(10, 0))
            else:
                action_row.grid_configure(row=0, column=1, sticky="e", pady=(0, 0))

        log_header.bind("<Configure>", _reflow_log_header)
        self.event_search = tk.StringVar(value="")
        self.risk_filter = tk.StringVar(value="Barcha darajalar")
        search = RoundedEntry(action_row, textvariable=self.event_search, width=22, bg_fill=self.INPUT_BG)
        self.search_entry = search
        tk.Frame.configure(search, height=34)
        search._canvas.configure(height=34)
        search.entry.configure(font=(self.FONT, 10))
        search.pack(side="left", padx=(0, 8))
        self._search_placeholder = "Hodisani izlash..."
        search.insert(0, self._search_placeholder)
        search.configure(foreground=self.FAINT)

        def _search_focus_in(_event=None):
            if search.get() == self._search_placeholder:
                search.delete(0, "end")
                search.configure(foreground=self.TEXT)

        def _search_focus_out(_event=None):
            if not search.get().strip():
                search.insert(0, self._search_placeholder)
                search.configure(foreground=self.FAINT)
                self._refresh_events()

        search.bind("<FocusIn>", _search_focus_in)
        search.bind("<FocusOut>", _search_focus_out)
        search.bind("<KeyRelease>", lambda _event: self._refresh_events())
        risk_select = ttk.Combobox(
            action_row, textvariable=self.risk_filter, state="readonly", width=15,
            values=("Barcha darajalar", "JIDDIY", "YUQORI", "O'RTA", "PAST", "ANIQLANMAGAN")
        )
        risk_select.configure(height=6)
        risk_select.pack(side="left", padx=(0, 8))
        risk_select.bind("<<ComboboxSelected>>", lambda _event: self._refresh_events())
        RoundedButton(action_row, "Qayta yuklash", self._refresh_events,
                      variant="secondary", height=34, padx=12).pack(side="left", padx=(0, 8))
        RoundedButton(action_row, "Tanlangan faylni tiklash", self._restore_selected_event,
                      variant="danger", height=34, padx=12).pack(side="left", padx=(0, 8))
        RoundedButton(action_row, "Hisobot (CSV)", self._export,
                      variant="ghost", height=34, padx=12).pack(side="left")

        tk.Frame(section_content, bg=self.BORDER, height=1).pack(fill="x")

        table_wrap = tk.Frame(section_content, bg=self.PANEL, height=290)
        table_wrap.pack_propagate(False)
        table_wrap.pack(fill="both", expand=True)
        columns = ("event_id", "time", "type", "risk", "path", "hash")
        self.table = ttk.Treeview(table_wrap, columns=columns, show="headings",
                                  selectmode="browse", height=8)
        headings = [
            ("event_id", "Raqam", 0), ("time", "SANA VA VAQT", 270), ("type", "HODISA TURI", 340),
            ("risk", "XAVF DARAJASI", 130), ("path", "FAYL MANZILI", 360),
            ("hash", "SHA-256", 300)
        ]
        for column, title, width in headings:
            self.table.heading(column, text=title, anchor="w")
            min_width = (
                0 if column == "event_id" else
                160 if column == "hash" else
                240 if column == "path" else
                120 if column == "risk" else
                250 if column == "time" else
                250 if column == "type" else 85
            )
            self.table.column(
                column, width=width, minwidth=min_width,
                anchor="w", stretch=column in {"path", "hash"},
            )
        y_scroll = ttk.Scrollbar(table_wrap, orient="vertical", command=self.table.yview)
        x_scroll = ttk.Scrollbar(table_wrap, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        table_wrap.grid_rowconfigure(0, weight=1)
        table_wrap.grid_columnconfigure(0, weight=1)
        self.empty_events = tk.Label(
            table_wrap, text="Hozircha hodisa yo'q. Jild tanlang va kuzatuvni boshlang.",
            bg=self.PANEL, fg=self.MUTED, font=self.T_BODY, justify="center",
        )
        self.empty_events.place(relx=0.5, rely=0.5, anchor="center")
        self.table.tag_configure("even", background=self.PANEL)
        self.table.tag_configure("odd", background=ROW_ALT)
        self.table.tag_configure("critical", foreground=self.CRITICAL_FG)
        self.table.tag_configure("high", foreground=self.HIGH_FG)
        self.table.tag_configure("medium", foreground=self.AMBER)
        self.table.tag_configure("low", foreground=self.BLUE)
        self.table.tag_configure("unknown", foreground=self.MUTED)
        self.table.tag_configure("even", font=self.T_MONO)
        self.table.tag_configure("odd", font=self.T_MONO)
        self.table.bind("<Double-1>", self._show_selected_event)
        self.table.bind("<Button-3>", self._show_event_context_menu)

        tk.Frame(section_content, bg=self.BORDER, height=1).pack(fill="x")
        table_footer = tk.Frame(section_content, bg=self.PANEL, padx=18, pady=10)
        table_footer.pack(fill="x")
        self.table_footer_left = tk.Label(
            table_footer, text="Jami: 0 ta hodisa", bg=self.PANEL, fg=self.MUTED, font=self.T_SMALL,
        )
        self.table_footer_left.pack(side="left")
        tk.Label(
            table_footer,
            text="Ikki marta bosish: tafsilotlar · O'ng tugma: nusxalash va tiklash · Esc: filtrni tozalash",
            bg=self.PANEL, fg=self.FAINT, font=self.T_SMALL,
        ).pack(side="right")

        # 5. Pastki ma'lumotlar qatori (2 ustunli qo'shimcha kartalar)
        bottom_grid = tk.Frame(shell, bg=self.BG)
        bottom_grid.grid(row=4, column=0, sticky="ew")
        bottom_grid.grid_columnconfigure(0, weight=1, uniform="bottom")
        bottom_grid.grid_columnconfigure(1, weight=1, uniform="bottom")

        info_card, info_body, _info_pill = self._make_panel_card(
            bottom_grid, "Himoya qatlamlari", "Integrex xavfsizlik mexanizmlari",
            "Faol himoya", self.ACCENT, self.ACCENT_LO, "#225e54",
        )
        info_card.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        for line in (
            "Fayl mazmuni 1 MiB bo'laklarda SHA-256 bilan tekshiriladi; ramziy havola va reparse manzillar rad etiladi.",
            "Etalon yozuvlari va nazorat jurnali HMAC-SHA256 zanjiri hamda tashqi .event.guard belgisi bilan himoyalanadi.",
            "Maxfiy kalit Windows DPAPI orqali joriy foydalanuvchiga bog'lanadi; zaxira fayllari atomik tiklanadi.",
        ):
            row = tk.Frame(info_body, bg=self.PANEL)
            row.pack(fill="x", pady=(0, 8))
            tk.Label(row, text="●", bg=self.PANEL, fg=self.ACCENT, font=("Segoe UI", 8)).pack(side="left", anchor="n", padx=(0, 8), pady=(2, 0))
            tk.Label(row, text=line, bg=self.PANEL, fg=self.MUTED, font=self.T_SMALL,
                     justify="left", anchor="w", wraplength=540).pack(side="left", fill="x", expand=True)

        keys_card, keys_body, _keys_pill = self._make_panel_card(
            bottom_grid, "Tezkor boshqaruv tugmalari", "Klaviatura yorliqlari",
            "F1 – F9", self.BLUE, self.BLUE_LO, "#243f6b",
        )
        keys_card.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        shortcuts = [
            ("F1 / ?", "Qo'llanmani ochish"),
            ("F2 / Ctrl+Shift+S", "Etalon yaratish"),
            ("F6 / Shift+F6", "Oyna kuzatuvi"),
            ("F7 / Shift+F7", "Fon kuzatuvi"),
            ("F8", "Yaxlitlikni tekshirish"),
            ("F9 / Ctrl+Shift+B", "Zaxira arxivi"),
            ("Ctrl+F / Esc", "Izlash va tozalash"),
            ("Ctrl+R", "Faylni tiklash"),
        ]
        keys_grid = tk.Frame(keys_body, bg=self.PANEL)
        keys_grid.pack(fill="both", expand=True)
        keys_grid.grid_columnconfigure(0, weight=1, uniform="sc")
        keys_grid.grid_columnconfigure(1, weight=1, uniform="sc")
        for idx, (hotkey, desc) in enumerate(shortcuts):
            r, c = divmod(idx, 2)
            cell = tk.Frame(keys_grid, bg=self.PANEL)
            cell.grid(row=r, column=c, sticky="ew", padx=(0 if c == 0 else 10, 0), pady=(0, 6))
            tk.Label(cell, text=hotkey, bg=self.PANEL_ALT, fg=self.TEXT,
                     font=(self.FONT_MONO, 8), padx=6, pady=2).pack(side="left")
            tk.Label(cell, text=desc, bg=self.PANEL, fg=self.MUTED,
                     font=self.T_SMALL).pack(side="left", padx=(8, 0))

        self.root.bind("<F1>", lambda _event: self._show_help())
        self.root.bind("<F2>", lambda _event: self._scan_baseline())
        self.root.bind("<F5>", lambda _event: self._refresh_events())
        self.root.bind("<F6>", lambda _event: self._start_monitor())
        self.root.bind("<Shift-F6>", lambda _event: self._stop_monitor())
        self.root.bind("<F7>", lambda _event: self._start_background())
        self.root.bind("<Shift-F7>", lambda _event: self._stop_background())
        self.root.bind("<F8>", lambda _event: self._verify_integrity())
        self.root.bind("<F9>", lambda _event: self._verify_secure_backup())
        self.root.bind("<Control-f>", lambda _event: search.focus_set())
        self.root.bind("<Control-l>", lambda _event: search.focus_set())
        self.root.bind("<Control-a>", self._select_all_search)
        self.root.bind("<Control-e>", lambda _event: self._export())
        self.root.bind("<Control-r>", lambda event: self._shortcut_if_not_typing(event, self._restore_selected_event))
        self.root.bind("<Control-c>", self._copy_path_shortcut)
        self.root.bind("<Control-Shift-C>", self._copy_hash_shortcut)
        self.root.bind("<Control-Shift-S>", lambda event: self._shortcut_if_not_typing(event, self._scan_baseline))
        self.root.bind("<Control-Shift-B>", lambda event: self._shortcut_if_not_typing(event, self._export_secure_backup))
        self.root.bind("<Escape>", lambda _event: self._clear_event_filters())

        self._update_metrics()

    @staticmethod
    def _event_label(event_type: str) -> str:
        labels = {
            "CREATED": "Yangi fayl yaratildi",
            "MODIFIED": "Fayl o'zgartirildi",
            "DELETED": "Fayl o'chirildi",
            "MOVED": "Fayl joyi o'zgartirildi",
            "DIRECTORY_DELETED": "Ichki jild o'chirildi",
            "DIRECTORY_MOVED": "Jild joyi o'zgartirildi",
            "RESTORED": "Fayl qayta tiklandi",
            "BACKUP_EXPORTED": "Himoyalangan zaxira arxivi saqlandi",
            "BACKUP_VERIFIED": "Himoyalangan zaxira arxivi tekshirildi",
            "BASELINE_CREATED": "Etalon yaratildi",
            "MONITOR_STARTED": "Oyna kuzatuvi boshlandi",
            "MONITOR_STOPPED": "Oyna kuzatuvi to'xtatildi",
            "BACKGROUND_START_REQUESTED": "Fon kuzatuvini boshlash so'raldi",
            "BACKGROUND_STARTED": "Fon kuzatuvi boshlandi",
            "BACKGROUND_STOP_REQUESTED": "Fon kuzatuvini to'xtatish so'raldi",
            "BACKGROUND_STOPPED": "Fon kuzatuvi to'xtatildi",
            "AUTOSTART_ENABLED": "Avtomatik boshlash yoqildi",
            "AUTOSTART_DISABLED": "Avtomatik boshlash o'chirildi",
            "ERROR": "Dastur xatoligi",
            "RETRY": "Qayta urinish",
            "MOVED_PENDING": "Ko'chirish tekshirilmoqda",
            "SECURITY_ERROR": "Xavfsizlik qoidasi buzildi",
            "BASELINE_TAMPERED": "Etalon ma'lumotlari buzilgan",
            "JOURNAL_INTEGRITY_ERROR": "Nazorat jurnali yaxlitligi buzilgan",
            "DATABASE_TAMPERED": "Ma'lumotlar bazasi o'zgartirilgan",
            "EVENT_GUARD_ERROR": "Jurnal himoyasi xatoligi",
            "UNKNOWN": "Noma'lum hodisa",
        }
        return labels.get(str(event_type or "UNKNOWN").upper(), "BOShQA HODISA")

    @staticmethod
    def _risk_label(risk: str) -> str:
        return {"KRITIK": "JIDDIY", "O'RTA": "O'RTA", "NOMA'LUM": "ANIQLANMAGAN"}.get(risk, risk)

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

    def _record_ui_action(self, event_type: str, path: str, details: str) -> None:
        try:
            self.database.add_event(event_type, path, details=f"{details}; {self._operator_context()}")
            self._refresh_events()
            self._update_metrics()
        except Exception as exc:
            self.status.set(f"Amal bajarildi, ammo nazorat jurnaliga yozilmadi: {exc}")
            self._show_warning(
                "Nazorat jurnaliga yozilmadi",
                f"Amal bajarildi, lekin uning qaydi saqlanmadi. Jurnal yaxlitligini tekshiring.\n\n{exc}",
                parent=self.root,
            )

    def _show_help(self) -> None:
        """Dastur ichidagi batafsil, bo'limlarga ajratilgan o'zbekcha qo'llanma."""
        window = tk.Toplevel(self.root)
        window.title("Foydalanish qo'llanmasi — FIM")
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

        hero = tk.Frame(window, bg=self.PANEL, padx=self.S5, pady=self.S4)
        hero.pack(fill="x", padx=self.S5, pady=(self.S5, self.S3))
        tk.Label(hero, text="FIM  /  Foydalanish qo'llanmasi",
                 bg=self.PANEL, fg=self.ACCENT,
                 font=self.T_H2).pack(anchor="w")
        tk.Label(hero, text="Fayllaringiz yaxlitligini nazorat qiling",
                 bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI Semibold", 20)).pack(anchor="w", pady=(self.S2, self.S1))
        tk.Label(hero, text="Bosqichma-bosqich yo'riqnoma, tugmalar izohi, xavfsizlik tavsiyalari va muammolar yechimi.",
                 bg=self.PANEL, fg=self.MUTED,
                 font=self.T_SMALL, wraplength=930, justify="left").pack(anchor="w")

        body = tk.Frame(window, bg=self.BG)
        body.pack(fill="both", expand=True, padx=self.S5, pady=(0, self.S5))
        notebook = ttk.Notebook(body)
        notebook.pack(fill="both", expand=True)

        pages = [
            ("Boshlash", [
                ("Dastur nima qiladi?",
                 "FIM tanlangan jilddagi fayllarni tekshiradi, ularning SHA-256 xeshlarini etalon sifatida saqlaydi va keyingi o'zgarishlarni aniqlaydi. Fayl o'zgartirilsa, o'chirilsa yoki joyi almashtirilsa, hodisa nazorat jurnaliga yoziladi. Dastur o'zgarishni o'zi bloklamaydi."),
                ("1-qadam — jild tanlash",
                 "«Jildni tanlash» tugmasini bosing va kuzatmoqchi bo'lgan jildni belgilang. Shaxsiy hujjatlar yoki loyiha jildi kabi kerakli manzilni tanlang. Windows tizimining himoyalangan jildlari uchun administrator ruxsati talab qilinishi mumkin."),
                ("2-qadam — etalon yaratish",
                 "«Etalon yaratish» tugmasini bosing. Dastur jild ichidagi fayllarni tekshiradi, har birining SHA-256 xeshini hisoblaydi va mazmunini tiklash uchun zaxira omboriga saqlaydi. Tekshiruv xatosiz tugamaguncha avvalgi etalon o'zgarmaydi. Jarayon davomida fayllarni tahrirlamang."),
                ("3-qadam — kuzatuvni boshlash",
                 "«Kuzatuvni boshlash» tugmasini bosing. Dastur jilddagi yangi, o'zgargan, o'chirilgan yoki ko'chirilgan fayllarni haqiqiy vaqtda kuzatadi. Bu usul dastur oynasi ochiq turganida ishlaydi. Oyna yopilganda shu oynaga bog'langan kuzatuv to'xtaydi."),
                ("Tavsiya etilgan tartib",
                 "Har bir yangi jild uchun: jildni tanlang → etalon yarating → etalon yaxlitligini tekshiring → kuzatuvni boshlang. Jildning mazmunini ataylab yangilaganingizdan keyingina yangi etalon yarating.")
            ]),
            ("Boshqaruv", [
                ("Jildni tanlash",
                 "Kuzatiladigan jildni tanlaydi. Tanlangan manzil yuqoridagi yo'l maydonida ko'rinadi. Boshqa jildni tanlash avvalgi etalonni avtomatik almashtirmaydi."),
                ("Etalon yaratish",
                 "Tanlangan jilddagi fayllarning boshlang'ich holatini hisoblaydi va himoyalangan etalon bazasiga yozadi. Shu bilan birga fayllarning tiklash nusxalari ham tayyorlanadi. Bu amalni faqat jildning ayni holati ishonchli ekaniga amin bo'lganingizda bajaring."),
                ("Kuzatuvni boshlash / to'xtatish",
                 "Birinchi tugma haqiqiy vaqtdagi kuzatuvni ishga tushiradi. Ikkinchisi faqat shu dastur oynasidagi kuzatuvni to'xtatadi; alohida fon jarayonini to'xtatmaydi."),
                ("Fon kuzatuvini boshlash / to'xtatish",
                 "Fon jarayoni dastur oynasidan mustaqil ishlaydi. Oynani yopsangiz ham davom etadi. To'xtatish tugmasi unga xavfsiz to'xtash buyrug'ini yuboradi."),
                ("Windows bilan avtomatik boshlash",
                 "Windows foydalanuvchisi tizimga kirganida fon jarayonini ishga tushiradigan vazifani rejalashtirgichga qo'shadi. Buning uchun avval etalon yaratilgan va aynan shu jild tanlangan bo'lishi kerak."),
                ("Avtomatik boshlashni o'chirish",
                 "Avval yaratilgan avtomatik boshlash vazifasini olib tashlaydi. Bu fon jarayonini darhol to'xtatmaydi; zarur bo'lsa, fon kuzatuvini to'xtatish tugmasini ham bosing."),
                ("Fon qaydlarini ochish",
                 "Fon jarayoni yozgan texnik qaydlar faylini ochadi. Xatolik yuz bersa, mutaxassisga ushbu qaydlar yordam berishi mumkin."),
                ("Jadval hisobotini saqlash",
                 "Nazorat jurnalidagi hodisalarni jadval fayli ko'rinishida saqlaydi. Faylni elektron jadval dasturida ochish mumkin.")
            ]),
            ("Hodisalar", [
                ("Nazorat jadvali",
                 "Jadvalda hodisa vaqti, turi, xavf darajasi, fayl manzili va yangi SHA-256 xeshi ko'rsatiladi. Qator ustiga ikki marta bosilsa, hodisaning batafsil ma'lumoti ochiladi."),
                ("Izlash va saralash",
                 "Izlash maydoniga fayl nomi, manzil, hodisa turi yoki xeshning bir qismini kiriting. Xavf darajasi ro'yxati orqali faqat kerakli darajadagi hodisalarni ko'ring. «Qayta yuklash» jadvalni yangilaydi."),
                ("JIDDIY",
                 "Etalon, ma'lumotlar bazasi, xavfsizlik kaliti yoki nazorat jurnali yaxlitligiga tahdid aniqlanganini bildiradi. Bunday holatda tiklash va yangi kuzatuvni boshlashdan oldin sababini aniqlang."),
                ("YUQORI",
                 "Kuzatilayotgan fayl o'zgartirilgan, o'chirilgan yoki joyi almashtirilgan. Hodisani ochib, manzil va xeshlarni tekshiring. O'zgarish sizga tegishli bo'lmasa, faylni ishonchli zaxiradan tiklashni ko'rib chiqing."),
                ("O'RTA",
                 "Qayta urinish yoki vaqtinchalik muammo kabi e'tibor talab qiladigan, ammo darhol jiddiy xavf bo'lmagan hodisa."),
                ("PAST",
                 "Yangi fayl yaratilishi yoki foydalanuvchi tasdig'i bilan muvaffaqiyatli tiklash kabi odatiy hodisa."),
                ("Ogohlantirishlar",
                 "JIDDIY va YUQORI darajadagi hodisalar ekranda alohida ogohlantirish sifatida chiqadi. Bir xil hodisa qayta-qayta takrorlansa, foydalanuvchini ortiqcha bezovta qilmaslik uchun qisqa muddat ichida takroriy ogohlantirish cheklanadi.")
            ]),
            ("Tiklash", [
                ("Tiklashdan oldin",
                 "Tiklash faqat etalon yaratilgan paytda zaxiraga olingan fayllar uchun ishlaydi. Tanlangan jild etalon bilan mos bo'lishi, nazorat jurnali ishonchli bo'lishi va zaxira nusxasining SHA-256 xeshi to'g'ri chiqishi shart."),
                ("Tiklash tartibi",
                 "1) Nazorat jadvalidan o'zgargan, o'chirilgan yoki ko'chirilgan fayl hodisasini tanlang. 2) «Tanlangan faylni tiklash» tugmasini bosing. 3) Ko'rsatilgan manzilni tekshiring. 4) Tasdiqlash oynasida «Ha» desangiz, zaxira nusxasi faylga qayta yoziladi. 5) Amal alohida «Fayl qayta tiklandi» hodisasi sifatida jurnalga qo'shiladi."),
                ("Muhim ogohlantirish",
                 "Tiklash faylning hozirgi mazmunini almashtiradi. Agar hozirgi mazmun ham kerak bo'lsa, avval uni boshqa joyga nusxalang. Dastur faqat kuzatilayotgan jild ichiga tiklaydi; tashqi manzilga tiklashga ruxsat bermaydi."),
                ("Zaxira nusxalari qayerda?",
                 "Zaxiralar Windows foydalanuvchi profilidagi %LOCALAPPDATA%\\FIM\\backups jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozircha eski nusxalarni avtomatik tozalash yo'q; diskdagi bo'sh joyni nazorat qiling. Bu alohida disk yoki masofaviy zaxira o'rnini bosmaydi.")
            ]),
            ("Fon", [
                ("Oyna ichidagi kuzatuv va fon kuzatuvi farqi",
                 "Oyna ichidagi kuzatuv dastur oynasi bilan birga ishlaydi. Fon kuzatuvi esa alohida jarayonda ishlaydi va oyna yopilgandan keyin ham davom etadi."),
                ("Fon jarayonini ishga tushirish",
                 "Avval kerakli jildni tanlang va shu jild uchun etalon yarating. So'ng «Fon kuzatuvini boshlash» tugmasini bosing. Dastur etalon imzosini va jild mosligini tekshirmasdan fon jarayonini ishga tushirmaydi."),
                ("Windows kirishida avtomatik boshlash",
                 "«Windows bilan avtomatik boshlash» tugmasi foydalanuvchi tizimga kirganda ishga tushadigan vazifani yaratadi. Bu Windows xizmati emas; foydalanuvchi tizimga kirishi kerak. Vazifani o'chirish uchun «Avtomatik boshlashni o'chirish» tugmasidan foydalaning."),
                ("Fon jarayonini to'xtatish",
                 "«Fon kuzatuvini to'xtatish» tugmasini bosing. Jarayonga xavfsiz to'xtash belgisi yuboriladi. To'xtaganiga ishonch hosil qilish uchun fon qaydlarini tekshirishingiz mumkin.")
            ]),
            ("Atamalar", [
                ("SHA-256 xeshi",
                 "Fayl mazmunidan hisoblanadigan raqamli iz. Fayl mazmuni o'zgarsa, xesh ham odatda o'zgaradi. Xesh faylning o'zini tiklamaydi; u o'zgarishni aniqlash va nusxani tekshirish uchun ishlatiladi."),
                ("Etalon",
                 "Fayllarning ishonchli deb qabul qilingan boshlang'ich holati. Keyingi holatlar shu ma'lumot bilan solishtiriladi."),
                ("HMAC-SHA256",
                 "Maxfiy kalit yordamida etalon va nazorat jurnalining o'zgartirilmaganini tekshiruvchi raqamli tasdiq. Windows DPAPI kalitni joriy foydalanuvchi profiliga bog'lab himoyalashga yordam beradi."),
                ("Nazorat jurnali",
                 "Dastur aniqlagan hodisalar ketma-ketligi. Yozuvlar HMAC zanjiri bilan bog'lanadi. Jurnal yaxlitligi buzilgan bo'lsa, dastur ishonchsiz ma'lumotga tayangan holda tiklashni bloklaydi."),
                ("Zaxira nusxasi",
                 "Etalon yaratilgan vaqtdagi fayl mazmunining alohida saqlangan nusxasi. Tiklashdan oldin uning xeshi qayta tekshiriladi."),
                ("Haqiqiy vaqtdagi kuzatuv",
                 "Fayl tizimida sodir bo'layotgan hodisalarni kutmasdan aniqlashga mo'ljallangan kuzatuv usuli."),
                ("Himoya chegarasi",
                 "Dastur o'zgarishlarni aniqlaydi va qayd etadi, lekin zararli dasturni to'xtatmaydi. Joriy zaxira ombori shu kompyuter va foydalanuvchi profilida joylashadi. Mahalliy administrator yoki shu foydalanuvchi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.")
            ]),
            ("Yechimlar", [
                ("Jildni tanlab bo'lmayapti",
                 "Jild mavjudligini va unga kirish huquqingiz borligini tekshiring. Windows himoyalangan jildi bo'lsa, dasturni administrator sifatida ishga tushirish talab qilinishi mumkin. Belgili havola yoki maxsus yo'naltiruvchi jildlar xavfsizlik sababli qabul qilinmaydi."),
                ("Etalon yaratish xato bilan tugadi",
                 "Xato oynasidagi manzil va sababni o'qing. Fayl ochiq yoki band bo'lishi, ruxsat yetishmasligi yoki tekshiruv vaqtida o'zgarishi mumkin. Muammoni bartaraf etib, etalon yaratishni qayta bajaring. Chala natija eski etalonni almashtirmaydi."),
                ("Fon kuzatuvi boshlanmayapti",
                 "Etalon mavjudligi, uning yaxlitligi va tanlangan jild mosligini tekshiring. Fon jarayoni allaqachon ishlayotgan bo'lishi ham mumkin. Fon qaydlarini ochib, oxirgi xabarni ko'ring."),
                ("Faylni tiklab bo'lmayapti",
                 "Etalon uchun zaxira nusxasi mavjudligini tekshiring. Jild yo'li etalon yaratilgan manzil bilan bir xil bo'lishi kerak. Nazorat jurnali yaxlitligi buzilgan bo'lsa, tiklash xavfsizlik sababli bloklanadi."),
                ("Jadvalda hodisa ko'rinmayapti",
                 "Izlash maydonini tozalang, xavf darajasini «Barcha darajalar»ga qaytaring va «Qayta yuklash»ni bosing."),
                ("Yordam kerak",
                 "Muammoni takrorlash ketma-ketligini yozib oling va fon qaydlari faylini saqlang. Maxfiy fayllar mazmunini yoki shaxsiy ma'lumotlarni begonalarga yubormang.")
            ]),
            ("Tezkor", [
                ("F1 — qo'llanmani ochish",
                 "Istalgan vaqtda F1 tugmasini bosing yoki yuqori o'ng burchakdagi «?» tugmasini tanlang."),
                ("F2 — etalon yaratish",
                 "Tanlangan jild uchun fayllar etalonini qayta yaratadi. Ishonchli jild ekanini tekshirmasdan bosmang."),
                ("F5 — jadvalni yangilash",
                 "Nazorat jurnalidagi so'nggi hodisalarni qayta yuklaydi."),
                ("F6 / Shift + F6 — oyna kuzatuvi",
                 "F6 kuzatuvni boshlaydi, Shift + F6 esa oyna ichidagi kuzatuvni to'xtatadi."),
                ("F7 / Shift + F7 — fon kuzatuvi",
                 "F7 fon kuzatuvini boshlaydi, Shift + F7 esa unga xavfsiz to'xtatish buyrug'ini yuboradi."),
                ("F8 — yaxlitlikni tekshirish",
                 "Etalonning HMAC imzosini, nazorat jurnalining HMAC zanjirini va alohida himoya belgisini tekshiradi. Muammo topilsa, yozuvlar o'zgartirilmaydi."),
                ("F9 — zaxira arxivini tekshirish",
                 "Tanlangan .fimbackup arxivining HMAC imzosini, fayl xeshlarini, DPAPI kalitini va ichidagi ma'lumotlar bazasini tekshiradi. Arxiv ichidagi fayllarni tiklamaydi yoki o'zgartirmaydi."),
                ("Ctrl + F — izlash",
                 "Hodisalarni izlash maydoniga o'tadi."),
                ("Ctrl + L — izlash maydoni",
                 "Izlash maydoniga fokusni o'tkazadi."),
                ("Ctrl + A — barchasini tanlash",
                 "Izlash maydoni fokusda bo'lsa, undagi barcha matnni tanlaydi."),
                ("Ctrl + E — hisobot",
                 "Jadval hisobotini saqlash oynasini ochadi."),
                ("Ctrl + R — tiklash",
                 "Tanlangan mos hodisa bo'yicha faylni tiklash amalini boshlaydi; avval rozilik so'raladi."),
                ("Ctrl + C — manzil nusxasi",
                 "Tanlangan hodisaning fayl manzilini vaqtinchalik buferga nusxalaydi."),
                ("Ctrl + Shift + C — xesh nusxasi",
                 "Tanlangan hodisaning SHA-256 xeshini vaqtinchalik buferga nusxalaydi."),
                ("Ctrl + Shift + S — etalon",
                 "Tanlangan jild uchun yangi etalon yaratishni boshlaydi; avvalgi etalon yangilanishi mumkin."),
                ("Ctrl + Shift + B — himoyalangan zaxira",
                 "Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisini imzolangan arxivga saqlaydi. Arxivni boshqa Windows foydalanuvchisida ochib bo'lmaydi."),
                ("Sichqonchaning o'ng tugmasi",
                 "Hodisa ustida bosilganda nusxalash, tafsilotlarni ochish va tiklash buyruqlarini ko'rsatadi."),
                ("Esc — filtrlarni tozalash",
                 "Izlash matni va xavf darajasi filtrini boshlang'ich holatga qaytaradi."),
                ("Ikki marta bosish",
                 "Tanlangan hodisaning batafsil ma'lumotlarini ochadi.")
            ])
        ]

        for page_title, sections in pages:
            page = tk.Frame(notebook, bg=self.PANEL)
            notebook.add(page, text=page_title)
            text_frame = tk.Frame(page, bg=self.PANEL)
            text_frame.pack(fill="both", expand=True, padx=self.S3, pady=self.S3)
            content = tk.Text(
                text_frame, wrap="word", bg=self.PANEL, fg=self.TEXT,
                insertbackground=self.TEXT, relief="flat", bd=0,
                padx=self.S4, pady=self.S4, spacing1=3, spacing3=8,
                font=("Segoe UI", 10), cursor="arrow",
                selectbackground=self.BORDER_HI, selectforeground=TEXT,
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
        footer.pack(fill="x", padx=self.S4, pady=(0, 16))
        tk.Label(footer, text="Qo'llanmani istalgan vaqtda F1 tugmasi orqali ochishingiz mumkin.",
                 bg=self.BG, fg=self.MUTED, font=self.T_SMALL).pack(side="left")
        RoundedButton(footer, "Yopish", window.destroy, variant="secondary", height=36).pack(side="right")

    def _reflow_metrics(self, event, parent) -> None:
        columns = 2 if event.width < 900 else 4
        for column in range(4):
            parent.grid_columnconfigure(
                column, weight=1 if column < columns else 0,
                uniform="metric" if column < columns else "",
            )
        for index, card in enumerate(self._metric_cards):
            row, column = divmod(index, columns)
            card.grid_configure(
                row=row, column=column, sticky="nsew",
                padx=(0 if column == 0 else 7,
                      7 if column < columns - 1 else 0),
                pady=(0, 8 if columns == 2 and row == 0 else 0),
            )

    def _reflow_controls(self, event, parent) -> None:
        if len(self._control_cards) != 3:
            return
        src_card, mon_card, sec_card = self._control_cards
        if event.width < 1220:
            for col in range(3):
                parent.grid_columnconfigure(
                    col, weight=1 if col < 2 else 0,
                    uniform="ctrl" if col < 2 else "",
                )
            src_card.grid_configure(row=0, column=0, columnspan=1, sticky="nsew", padx=(0, 7), pady=(0, 14))
            mon_card.grid_configure(row=0, column=1, columnspan=1, sticky="nsew", padx=(7, 0), pady=(0, 14))
            sec_card.grid_configure(row=1, column=0, columnspan=2, sticky="nsew", padx=(0, 0), pady=(0, 0))
        else:
            for col in range(3):
                parent.grid_columnconfigure(col, weight=1, uniform="ctrl")
            src_card.grid_configure(row=0, column=0, columnspan=1, sticky="nsew", padx=(0, 7), pady=(0, 0))
            mon_card.grid_configure(row=0, column=1, columnspan=1, sticky="nsew", padx=(7, 7), pady=(0, 0))
            sec_card.grid_configure(row=0, column=2, columnspan=1, sticky="nsew", padx=(7, 0), pady=(0, 0))

    def _metric(self, parent: tk.Widget, title: str, value: str, subtitle: str,
                accent: str, icon_glyph: str, icon_bg: str, column: int) -> tk.Label:
        card = RoundedCard(parent, bg_card=self.PANEL, border=self.BORDER,
                           radius=self.R_LG, pad=0, inset=1)
        card.grid(row=0, column=column, sticky="nsew",
                  padx=(0 if column == 0 else 7, 7 if column < 3 else 0),
                  pady=(0, 0))
        self._metric_cards.append(card)
        inner = card.inner
        body = tk.Frame(inner, bg=self.PANEL, padx=14, pady=10)
        body.pack(fill="both", expand=True)

        top = tk.Frame(body, bg=self.PANEL)
        top.pack(fill="x")
        tk.Label(top, text=title, bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(side="left", anchor="center")

        icon_box = tk.Canvas(top, width=26, height=26, bg=self.PANEL, highlightthickness=0)
        icon_box.pack(side="right")
        round_rect(icon_box, 1, 1, 25, 25, 8, fill=icon_bg, outline="")
        icon_box.create_text(13, 13, text=icon_glyph, fill=accent, font=("Segoe UI Semibold", 10))

        label = tk.Label(body, text=value, bg=self.PANEL, fg=self.TEXT,
                         font=self.T_DISPLAY, anchor="w")
        label.pack(fill="x", pady=(4, 2))
        note = tk.Label(body, text=subtitle, bg=self.PANEL, fg=self.MUTED,
                        font=self.T_SMALL, anchor="w")
        note.pack(fill="x")

        for widget in (card, inner, body, top, icon_box, label, note):
            widget.bind("<Enter>", lambda _event, target=card, c=accent: target.set_border(c), add="+")
            widget.bind("<Leave>", lambda _event, target=card: target.set_border(self.BORDER), add="+")
        return label

    def _sync_state_displays(self) -> None:
        """Topbar, sarlavha va boshqaruv kartalaridagi jonli holat yorliqlarini yangilaydi."""
        window_active = self.monitor is not None
        bg_active = self._background_was_active
        any_active = window_active or bg_active
        valid = self._baseline_valid and self._journal_valid

        if hasattr(self, "card_files_count"):
            self.card_files_count.configure(
                text=f"{self._baseline_count} ta" if self._baseline_valid else "XATO",
                fg=self.TEXT if self._baseline_valid else self.RED,
            )

        if hasattr(self, "card_monitor_state"):
            if window_active:
                self.card_monitor_state.configure(text="Faol (oyna)", fg=self.ACCENT)
            elif self._local_monitor_failure_reported:
                self.card_monitor_state.configure(text="To'xtagan", fg=self.RED)
            else:
                self.card_monitor_state.configure(text="O'chiq", fg=self.MUTED)

        if hasattr(self, "card_monitor_pill"):
            if any_active:
                self.card_monitor_pill.set_state("●  Faol", self.ACCENT, self.ACCENT_LO, "#225e54")
            elif self._local_monitor_failure_reported or self._background_failure_reported:
                self.card_monitor_pill.set_state("●  XATO", self.RED, self.RED_LO, "#5a2433")
            else:
                self.card_monitor_pill.set_state("O'chiq", self.MUTED, self.PANEL_ALT, self.BORDER)

        if hasattr(self, "card_integrity_state"):
            self.card_integrity_state.configure(
                text="Ishonchli" if valid else "XATO",
                fg=self.ACCENT if valid else self.RED,
            )
        if hasattr(self, "card_integrity_pill"):
            if valid:
                self.card_integrity_pill.set_state("✓  Ishonchli", self.ACCENT, self.ACCENT_LO, "#225e54")
            else:
                self.card_integrity_pill.set_state("!  Tekshiring", self.RED, self.RED_LO, "#5a2433")

        if hasattr(self, "header_status_pill"):
            if not valid:
                self.header_status_pill.set_state("●  Yaxlitlikda xato", self.RED, self.RED_LO, "#5a2433")
            elif any_active:
                self.header_status_pill.set_state("●  Kuzatuv faol", self.ACCENT, self.ACCENT_LO, "#225e54")
            else:
                self.header_status_pill.set_state("●  Tizim faoliyatga tayyor", self.ACCENT, self.ACCENT_LO, "#225e54")

        if hasattr(self, "topbar_status_label"):
            if not valid:
                self.topbar_status_label.configure(text="Baza yoki jurnal tekshiruvi talab qilinadi", fg=self.RED)
            elif window_active and bg_active:
                self.topbar_status_label.configure(text="Oyna va fon kuzatuvi faol", fg=self.ACCENT)
            elif window_active:
                self.topbar_status_label.configure(text="Haqiqiy vaqt kuzatuvi faol", fg=self.ACCENT)
            elif bg_active:
                self.topbar_status_label.configure(text="Fon kuzatuvi faol", fg=self.ACCENT)
            else:
                self.topbar_status_label.configure(text="Monitoring tizimi tayyor", fg=self.MUTED)

    def _choose_folder(self) -> None:
        selected = filedialog.askdirectory(title="Kuzatiladigan jildni tanlang")
        if not selected:
            return
        current = self.folder.get().strip()
        if current and os.path.normcase(os.path.abspath(current)) != os.path.normcase(os.path.abspath(selected)):
            if self.monitor is not None:
                if not self._ask_yesno(
                    "Kuzatuvni almashtirish",
                    "Jildni almashtirsangiz, hozirgi oyna ichidagi kuzatuv to'xtaydi. Davom etasizmi?",
                    parent=self.root,
                ):
                    return
                self.monitor.stop()
                self.monitor = None
                self.metric_state.config(text="O'chiq", fg=self.MUTED)
            try:
                background_active, _pid = background_worker_status()
            except Exception:
                background_active = False
            if background_active:
                self._show_info(
                    "Fon kuzatuvi haqida",
                    "Alohida fon jarayoni avvalgi jildni kuzatishda davom etadi. Yangi jild uchun uni to'xtatib, qayta ishga tushiring.",
                    parent=self.root,
                )
        self.folder.set(selected)
    def _scan_baseline(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            self._show_info("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            self._show_warning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            self._show_warning("Jildga kirish imkoni yo'q", access_error or "Jildni o'qib bo'lmadi.")
            return
        if not self.database.verify_event_integrity():
            self._show_error_dialog("Nazorat jurnali ishonchsiz", "Nazorat jurnali yaxlitligi tasdiqlanmadi. Avval jurnal muammosini hal qiling.")
            return
        try:
            existing_count = self.database.count_baseline()
            has_existing_root = self.database.verify_baseline_root(folder)
        except Exception as exc:
            self._show_error(f"Etalon holatini tekshirib bo'lmadi: {exc}")
            return
        if (existing_count or has_existing_root) and not self._ask_yesno(
            "Etalonni yangilashni tasdiqlang",
            f"Yangi etalon avvalgi ishonchli holatni almashtiradi.\n\nJild: {folder}\nMavjud etalon fayllari: {existing_count}\n\nJilddagi joriy fayllar ishonchli ekanini tekshirdingizmi?",
            danger=True, parent=self.root,
        ):
            return
        self.status.set("Jild tekshirilmoqda…")
        def worker() -> None:
            try:
                hashes, errors = scan_directory_detailed(folder)
                if errors:
                    details = "\n".join(f"{item.path}: {item.error}" for item in errors[:20])
                    extra = f"\n... yana {len(errors) - 20} ta xato" if len(errors) > 20 else ""
                    raise RuntimeError(
                        f"Tekshirish to'liq bajarilmadi ({len(errors)} ta xato). "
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
                        raise RuntimeError(f"Fayl etalonga yozilishidan oldin o'zgardi: {path}. Qayta tekshiring.")
                    records.append({"path": path, "sha256": digest,
                                    "size": after.st_size, "mtime_ns": after.st_mtime_ns})
                # Baseline imzolanishidan oldin tekshirilgan mazmun zaxiraga olinadi.
                # Zaxiralash xatosi bo'lsa, eski baseline o'zgarmaydi.
                for record in records:
                    self.backup_store.store_file(record["path"], record["sha256"])
                self.database.replace_baseline(records, root=folder)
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
        self.status.set(f"Tekshirish tugadi: {count} ta fayl; xatolar yo'q")
        self._update_metrics()
        self._refresh_events()
        if audit_warning:
            self._show_warning(
                "Etalon yaratildi, ammo jurnal qaydi saqlanmadi",
                f"Etalon yaratildi, lekin nazorat jurnaliga yozilmadi.\n\n{audit_warning}",
                parent=self.root,
            )
        else:
            self._show_info(
                "Tekshiruv yakunlandi",
                f"{count} ta fayl etalon va tekshirilgan zaxira nusxalariga saqlandi. Xatolar: 0.",
                parent=self.root,
            )

    def _start_monitor(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            self._show_info("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            self._show_warning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            self._show_warning("Jildga kirish imkoni yo'q", access_error or "Jildni o'qib bo'lmadi.")
            return
        try:
            if self.monitor:
                self.monitor.stop()
            self.monitor = FileMonitor(folder, self.database,
                                       callback=lambda event: self.root.after(0, self._on_event, event))
            self.monitor.start()
            self._record_ui_action("MONITOR_STARTED", folder, "Oyna ichidagi fayl kuzatuvi foydalanuvchi tomonidan boshlandi")
            self._local_monitor_failure_reported = False
            self.metric_state.config(text="Faol", fg=self.ACCENT)
            self.status.set("Haqiqiy vaqtdagi kuzatuv faol. Bu rejim dastur oynasi ochiq turganida ishlaydi.")
            self._sync_state_displays()
        except Exception as exc:
            if self.monitor is not None:
                try:
                    self.monitor.stop()
                except Exception:
                    pass
                self.monitor = None
            self.metric_state.config(text="XATO", fg=self.RED)
            self._sync_state_displays()
            self._show_error(str(exc))

    def _stop_monitor(self) -> None:
        if self.monitor:
            self.monitor.stop()
            self.monitor = None
            self._record_ui_action("MONITOR_STOPPED", self.folder.get().strip() or "FIM", "Oyna ichidagi fayl kuzatuvi foydalanuvchi tomonidan to'xtatildi")
        self.metric_state.config(text="O'chiq", fg=self.TEXT)
        self.status.set("Kuzatuv to'xtatildi")
        self._sync_state_displays()

    def _on_event(self, event: dict[str, str | None]) -> None:
        self._refresh_events()
        self._update_metrics()
        event_type = str(event.get("event_type") or "UNKNOWN")
        if event_type == "JOURNAL_INTEGRITY_ERROR" or (
            event_type == "SECURITY_ERROR" and self.monitor is not None and self.monitor._closed
        ):
            self._local_monitor_failure_reported = True
            self.metric_state.config(text="XATO", fg=self.RED)
            self._sync_state_displays()
        path = str(event.get("path") or "")
        self.status.set(f"Yangi hodisa aniqlandi: {self._event_label(event_type)} — {path}")
        alert = self.alert_manager.evaluate(event)
        if alert is not None:
            self._show_alert(alert.title, alert.message, alert.severity)

    def _show_alert(self, title: str, message: str, severity: str) -> None:
        """Takrorlanmaydigan, modal bo'lmagan xavfsizlik ogohlantirishi."""
        if not self.root.winfo_exists():
            return
        if self._active_alert is not None:
            try:
                if self._active_alert.winfo_exists():
                    self._active_alert.destroy()
            except tk.TclError:
                pass
        palette = {
            "KRITIK": (self.CRITICAL_FG, self.RED),
            "YUQORI": (self.WARNING_BG, self.HIGH_FG),
        }
        background, accent = palette.get(severity, (self.SHADOW_BG, self.ACCENT))
        popup = tk.Toplevel(self.root)
        self._active_alert = popup
        popup.title("Xavfsizlik ogohlantirishi")
        popup.configure(bg=self.BG)
        popup.resizable(False, False)
        popup.transient(self.root)
        popup.attributes("-topmost", True)
        frame = tk.Frame(popup, bg=self.PANEL, padx=self.S5, pady=self.S5)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text=f"{self._risk_label(severity)} XAVF", bg=self.PANEL, fg=accent,
                 font=(self.FONT_SEMI, 12)).pack(anchor="w")
        tk.Label(frame, text=title, bg=self.PANEL, fg=self.TEXT,
                 font=(self.FONT_SEMI, 12)).pack(anchor="w", pady=(self.S2, self.S2))
        tk.Label(frame, text=message, bg=self.PANEL, fg=self.MUTED,
                 font=self.T_SMALL, justify="left", wraplength=420).pack(anchor="w")
        RoundedButton(frame, "Yopish", popup.destroy, variant="secondary", height=36).pack(anchor="e", pady=(self.S3, 0))
        popup.update_idletasks()
        width, height = popup.winfo_width(), popup.winfo_height()
        x = self.root.winfo_rootx() + max(20, self.root.winfo_width() - width - 28)
        y = self.root.winfo_rooty() + 70
        popup.geometry(f"+{x}+{y}")
        popup.after(8000, lambda: popup.destroy() if popup.winfo_exists() else None)

    def _refresh_events(self) -> None:
        for item in self.table.get_children():
            self.table.delete(item)
        try:
            events = self.database.get_events(150)
        except Exception as exc:
            self.empty_events.configure(text="Nazorat jurnalini o'qib bo'lmadi.")
            self.empty_events.place(relx=0.5, rely=0.5, anchor="center")
            return
        self._event_rows = {}
        query = self.event_search.get().strip().lower() if hasattr(self, "event_search") else ""
        if query == "hodisani izlash...":
            query = ""
        selected_risk_label = self.risk_filter.get() if hasattr(self, "risk_filter") else "Barcha darajalar"
        selected_risk = {
            "JIDDIY": "KRITIK", "YUQORI": "YUQORI", "O'RTA": "O'RTA",
            "PAST": "PAST", "ANIQLANMAGAN": "NOMA'LUM",
        }.get(selected_risk_label, selected_risk_label)
        visible_count = 0
        for event in events:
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
                                   str(event.get("details") or ""))).lower()
            if query and query not in searchable:
                continue
            risk_tag = {
                "KRITIK": "critical", "YUQORI": "high",
                "O'RTA": "medium", "PAST": "low",
            }.get(risk, "unknown")
            event_id = int(event.get("id") or 0)
            self._event_rows[event_id] = event
            display_digest = f"{digest[:18]}…" if len(str(digest)) > 18 else digest
            self.table.insert("", "end", values=(
                event_id, created_at, event_type_label, f"●  {risk_label}", path, display_digest
            ), tags=(risk_tag, "odd" if visible_count % 2 else "even"))
            visible_count += 1
        if visible_count == 0:
            self.empty_events.configure(
                text="Hozircha hodisa yo'q. Jild tanlang va kuzatuvni boshlang."
                if not events else "Izlash yoki xavf darajasi bo'yicha natija topilmadi."
            )
            self.empty_events.place(relx=0.5, rely=0.5, anchor="center")
        else:
            self.empty_events.place_forget()
        if hasattr(self, "table_footer_left"):
            total_loaded = len(events)
            if total_loaded == 0:
                self.table_footer_left.configure(text="Jami: 0 ta hodisa")
            elif visible_count == total_loaded:
                self.table_footer_left.configure(text=f"Jami: {total_loaded} ta hodisa ko'rsatilmoqda")
            else:
                self.table_footer_left.configure(text=f"Filtr natijasi: {visible_count} / {total_loaded} ta hodisa")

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
            self.status.set("Nusxa olish uchun hodisani tanlang")
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        try:
            event_id = int(values[0])
        except (TypeError, ValueError):
            return
        event = self._event_rows.get(event_id, {})
        value = str(event.get("new_sha256") or values[5] or "")
        if not value or value == "—":
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.status.set("To'liq SHA-256 xeshi buferga nusxalandi")

    def _show_event_context_menu(self, event) -> None:
        row = self.table.identify_row(event.y)
        if not row:
            return
        self.table.selection_set(row)
        menu = tk.Menu(self.root, tearoff=False, bg=self.PANEL_ALT, fg=self.TEXT,
                       activebackground=self.BORDER_HI, activeforeground=TEXT)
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
        self.risk_filter.set("Barcha darajalar")
        self._refresh_events()

    def _show_selected_event(self, _event=None) -> None:
        selection = self.table.selection()
        if not selection:
            return
        values = self.table.item(selection[0], "values")
        if not values or values[2] == "HODISA TOPILMADI":
            return
        try:
            event = self._event_rows.get(int(values[0]), {})
        except (TypeError, ValueError):
            event = {}
        detail_values = list(values)
        detail_values[5] = event.get("new_sha256") or values[5]
        labels = ("Hodisa raqami", "Vaqt", "Hodisa turi", "Xavf darajasi", "Fayl manzili", "Yangi SHA-256 xeshi")
        details = "\n\n".join(
            f"{label}:\n{value}" for label, value in zip(labels, detail_values)
        )
        extra = (
            ("Oldingi SHA-256 xeshi", event.get("old_sha256") or "—"),
            ("Jurnal yaxlitligi", event.get("integrity_status") or "Aniqlanmagan"),
            ("Izoh", event.get("details") or "Qo'shimcha izoh yo'q"),
        )
        details += "\n\n" + "\n\n".join(
            f"{label}:\n{value}" for label, value in extra
        )
        self._show_info("Hodisa tafsilotlari", details, parent=self.root)

    def _restore_selected_event(self) -> None:
        selection = self.table.selection()
        if not selection:
            self._show_info("Hodisa tanlanmagan", "Tiklash uchun nazorat jadvalidan hodisani tanlang.")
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
            self._show_warning("Hodisa topilmadi", "Jadvalni qayta yuklang va hodisani yana tanlang.")
            return
        event_type = str(event.get("event_type") or "")
        if event_type not in {"MODIFIED", "DELETED", "MOVED"}:
            self._show_warning(
                "Tiklash mumkin emas",
                "Faqat o'zgartirilgan, o'chirilgan yoki ko'chirilgan faylni tiklash mumkin."
            )
            return
        path = str(event.get("path") or "")
        try:
            baseline = self.database.get_baseline(path)
        except Exception as exc:
            self._show_error(f"Etalon ma'lumotini o'qib bo'lmadi: {exc}")
            return
        old_digest = str((baseline or {}).get("sha256") or "")
        folder = self.folder.get().strip()
        if not path or not old_digest or not folder:
            self._show_warning("Etalon ma'lumoti yetarli emas", "Oldingi xesh yoki kuzatiladigan jild aniqlanmadi.")
            return
        if not self.database.verify_baseline_root(folder):
            self._show_warning("Jild mos emas", "Tanlangan jild ushbu etalon bilan mos emas.")
            return
        if not self.database.verify_event_integrity():
            self._show_error_dialog("Nazorat jurnali ishonchsiz", "Tiklash taqiqlandi: avval nazorat jurnalining HMAC yaxlitligini tekshirish zarur.")
            return
        if not self.backup_store.has_snapshot(old_digest):
            self._show_error_dialog("Zaxira nusxasi topilmadi", "Ushbu etalon uchun tekshirilgan zaxira nusxasi mavjud emas.")
            return
        confirmed = self._ask_yesno(
            "Faylni tiklashga rozilik bering",
            f"Quyidagi fayl etalonda saqlangan avvalgi holatiga qaytariladi:\n\n{path}\n\n"
            "Faylning hozirgi mazmuni zaxira nusxasi bilan almashtiriladi. Davom etishga rozimisiz?",
            danger=True, parent=self.root,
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
                    details=f"Foydalanuvchi roziligi bilan etalon nusxasi tiklandi; dastlabki hodisa raqami={event_id}; {self._operator_context()}",
                )
            except Exception as audit_error:
                self._show_warning(
                    "Fayl tiklandi, ammo nazorat jurnaliga yozishda xato yuz berdi",
                    f"Fayl tiklandi: {restored}\nNazorat jurnaliga yozishda xato: {audit_error}",
                    parent=self.root,
                )
                self._refresh_events()
                return
            self._refresh_events()
            self._update_metrics()
            self._show_info("Tiklash yakunlandi", f"Fayl etalondagi holatiga qaytarildi:\n{restored}", parent=self.root)
        except Exception as exc:
            self._show_error(f"Faylni tiklab bo'lmadi: {exc}")

    def _poll_background_status(self) -> None:
        """Fon jarayoni sog'lig'ini muntazam tekshiradi va kutilmagan to'xtashni qayd etadi."""
        if self.monitor is not None:
            observer = self.monitor._observer
            if self.monitor._closed or observer is None or not observer.is_alive():
                self.monitor.stop()
                self.monitor = None
                self.metric_state.config(text="TO'XTAGAN", fg=self.RED)
                if not self._local_monitor_failure_reported:
                    self._local_monitor_failure_reported = True
                    details = "Oyna ichidagi fayl kuzatuvi kutilmaganda to'xtadi. Etalon va nazorat jurnali yaxlitligini tekshiring."
                    try:
                        self.database.add_event("ERROR", self.folder.get().strip() or "FIM", details=details)
                        self._refresh_events()
                        self._update_metrics()
                    except Exception:
                        pass
                    self._show_warning("Fayl kuzatuvi to'xtadi", details, parent=self.root)
        try:
            active, pid = background_worker_status()
            if active:
                suffix = f" · PID {pid}" if pid else ""
                self.background_status.set(f"Fon kuzatuvi: FAOL{suffix}")
                self.background_status_label.config(fg=self.ACCENT)
                if hasattr(self, "card_bg_state"):
                    self.card_bg_state.configure(text=f"Faol{suffix}", fg=self.ACCENT)
                self._background_was_active = True
                self._background_start_requested_at = None
                self._background_stop_requested = False
                self._background_failure_reported = False
            else:
                self.background_status.set("Fon kuzatuvi: O'CHIQ")
                self.background_status_label.config(fg=self.MUTED)
                if hasattr(self, "card_bg_state"):
                    self.card_bg_state.configure(text="O'chiq", fg=self.MUTED)
                if self._background_was_active:
                    self._background_was_active = False
                    if not self._background_stop_requested and not self._background_failure_reported:
                        self._background_failure_reported = True
                        details = "Fon kuzatuvi kutilmaganda to'xtadi. Fon qaydlarini tekshiring va etalon yaxlitligini tasdiqlang."
                        try:
                            self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                            self._refresh_events()
                            self._update_metrics()
                        except Exception:
                            pass
                        self._show_warning("Fon kuzatuvi to'xtadi", details, parent=self.root)
                if (
                    self._background_start_requested_at is not None
                    and not self._background_stop_requested
                    and not self._background_failure_reported
                    and time.monotonic() - self._background_start_requested_at >= 10.0
                ):
                    self._background_start_requested_at = None
                    self._background_failure_reported = True
                    details = "Fon kuzatuvi 10 soniya ichida ishga tushmadi. Fon qaydlarini tekshiring."
                    try:
                        self.database.add_event("ERROR", str(WORKER_LOG), details=details)
                        self._refresh_events()
                        self._update_metrics()
                    except Exception:
                        pass
                    self._show_warning("Fon kuzatuvi ishga tushmadi", details, parent=self.root)
                self._background_stop_requested = False
            if active or self.monitor is not None:
                self.metric_state.config(text="Faol", fg=self.ACCENT)
            elif self.metric_state.cget("text") not in {"XATO", "TO'XTAGAN"}:
                self.metric_state.config(text="O'chiq", fg=self.MUTED)
            self._sync_state_displays()
        except Exception as exc:
            self.background_status.set("Fon kuzatuvi: HOLAT ANIQLANMADI")
            self.background_status_label.config(fg=self.AMBER)
            if hasattr(self, "card_bg_state"):
                self.card_bg_state.configure(text="Aniqlanmadi", fg=self.AMBER)
            self.status.set(f"Fon holatini tekshirishda xato: {exc}")
        try:
            if self.root.winfo_exists():
                self.root.after(3000, self._poll_background_status)
        except tk.TclError:
            return

    def _update_metrics(self) -> None:
        try:
            baseline_count = self.database.count_baseline()
            baseline_valid = True
            self._baseline_count = baseline_count
            self.metric_files.config(text=str(baseline_count), fg=self.TEXT)
        except Exception:
            baseline_valid = False
            self._baseline_count = 0
            self.metric_files.config(text="—", fg=self.RED)
        try:
            event_count = self.database.count_events()
            journal_valid = True
            self._event_count = event_count
            self.metric_events.config(text=str(event_count), fg=self.TEXT)
        except Exception:
            journal_valid = False
            self._event_count = 0
            self.metric_events.config(text="XATO", fg=self.RED)
        self._baseline_valid = baseline_valid
        self._journal_valid = journal_valid
        valid = baseline_valid and journal_valid
        self.metric_integrity.config(text="Ishonchli" if valid else "XATO",
                                     fg=self.ACCENT if valid else self.RED)
        monitor_active = self.monitor is not None or self._background_was_active
        self.metric_state.config(fg=self.ACCENT if monitor_active else self.MUTED)
        self._sync_state_displays()

    def _verify_integrity(self) -> None:
        try:
            baseline_count = self.database.count_baseline()
            baseline_valid = True
            self._baseline_count = baseline_count
            self.metric_files.config(text=str(baseline_count), fg=self.TEXT)
        except Exception:
            baseline_valid = False
            self._baseline_count = 0
            self.metric_files.config(text="—", fg=self.RED)
        try:
            event_count = self.database.count_events()
            journal_valid = True
            self._event_count = event_count
            self.metric_events.config(text=str(event_count), fg=self.TEXT)
        except Exception:
            journal_valid = False
            self._event_count = 0
            self.metric_events.config(text="XATO", fg=self.RED)
        self._baseline_valid = baseline_valid
        self._journal_valid = journal_valid
        self.metric_integrity.config(
            text="Ishonchli" if baseline_valid and journal_valid else "XATO",
            fg=self.ACCENT if baseline_valid and journal_valid else self.RED,
        )
        self._sync_state_displays()
        if baseline_valid and journal_valid:
            self.status.set("Etalon va nazorat jurnali yaxlitligi tasdiqlandi")
            self._show_info(
                "Yaxlitlik tasdiqlandi",
                "Etalon HMAC imzosi, nazorat jurnalining HMAC zanjiri va alohida himoya belgisi to'g'ri.",
                parent=self.root,
            )
        else:
            self.status.set("Yaxlitlik tekshiruvida xato aniqlandi")
            self._show_error_dialog(
                "Yaxlitlik tasdiqlanmadi",
                "Etalon yoki nazorat jurnalining himoyasi tekshiruvdan o'tmadi. Yangi etalon yaratish yoki kuzatuvni davom ettirishdan oldin muammoni tekshiring.",
                parent=self.root,
            )

    def _verify_secure_backup(self) -> None:
        source = filedialog.askopenfilename(
            title="Tekshiriladigan himoyalangan zaxira arxivini tanlang",
            filetypes=[("FIM himoyalangan zaxirasi", "*.fimbackup")],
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
            original_path = str(payload.get("original_database_path") or "Manzil ko'rsatilmagan")
            file_count = len(payload.get("files", {}))
            self._show_info(
                "Zaxira arxivi ishonchli",
                f"Arxivning barcha tekshiruvlari muvaffaqiyatli o'tdi.\n\n"
                f"Yaratilgan vaqt: {created_at}\n"
                f"Arxiv fayllari: {file_count} ta\n"
                f"Asl ma'lumotlar bazasi: {original_path}",
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(f"Zaxira arxivi ishonchli emas yoki tekshirib bo'lmadi: {exc}")

    def _export_secure_backup(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Himoyalangan zaxira nusxasini saqlash",
            defaultextension=".fimbackup",
            filetypes=[("FIM himoyalangan zaxirasi", "*.fimbackup")],
            initialfile="FIM-himoyalangan-zaxira.fimbackup",
        )
        if not destination:
            return
        try:
            archive = self.database.export_secure_backup(destination)
            self._record_ui_action(
                "BACKUP_EXPORTED", str(archive),
                "Ma'lumotlar bazasi, DPAPI kaliti va jurnal himoya belgisi alohida arxivga saqlandi",
            )
            self._show_info(
                "Himoyalangan zaxira tayyor",
                f"Zaxira arxivi saqlandi:\n{archive}\n\nArxivni faqat shu Windows foydalanuvchisi ochishi mumkin.",
                parent=self.root,
            )
        except Exception as exc:
            self._show_error(f"Himoyalangan zaxira yaratilmadi: {exc}")

    def _export(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Hisobotni saqlash", defaultextension=".csv",
            filetypes=[("Jadval fayli (CSV)", "*.csv")], initialfile="xavfsizlik_hisoboti.csv")
        if destination:
            try:
                ReportExporter(self.database).export_csv(destination)
                self._show_info("Hisobot tayyor", f"Hisobot saqlandi:\n{destination}")
            except Exception as exc:
                self._show_error(str(exc))

    def _show_error(self, error: str) -> None:
        self.status.set("Xatolik yuz berdi")
        self._show_error_dialog("Dastur xatoligi", error)

    def _start_background(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            self._show_info("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        warning = protected_path_warning(folder)
        if warning:
            self._show_warning("Administrator ruxsati kerak", warning)
            return
        accessible, access_error = check_directory_access(folder)
        if not accessible:
            self._show_warning("Jildga kirish imkoni yo'q", access_error or "Jildni o'qib bo'lmadi.")
            return
        ok, message = start_background_worker(folder)
        if ok:
            self._background_stop_requested = False
            self._background_failure_reported = False
            self._background_start_requested_at = time.monotonic()
            self._record_ui_action("BACKGROUND_START_REQUESTED", folder, "Alohida fon kuzatuvini ishga tushirish buyrug'i yuborildi")
        self.status.set(message)
        (self._show_info if ok else self._show_warning)("Fon kuzatuvi", message)

    def _stop_background(self) -> None:
        ok, message = stop_background_worker()
        if ok:
            self._background_stop_requested = True
            self._background_start_requested_at = None
            self._record_ui_action("BACKGROUND_STOP_REQUESTED", self.folder.get().strip() or "FIM", "Fon kuzatuviga to'xtash buyrug'i yuborildi")
        self.status.set(message)
        self._show_info("Fon kuzatuvi", message)

    def _refresh_autostart_button(self) -> None:
        enabled = is_logon_task_installed()
        self._autostart_enabled = enabled
        state_label = "Yoqiq" if enabled else "O'chiq"
        if hasattr(self, "autostart_button"):
            self.autostart_button.set_text(f"Avtomatik: {state_label}")
            self.autostart_button.set_variant("secondary")
        if hasattr(self, "card_autostart_state"):
            self.card_autostart_state.configure(
                text=state_label,
                fg=self.ACCENT if enabled else self.MUTED,
            )

    def _toggle_autostart(self) -> None:
        if is_logon_task_installed():
            self._remove_autostart()
        else:
            self._install_autostart()
        self._refresh_autostart_button()

    def _install_autostart(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            self._show_info("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        if not self.database.verify_baseline_integrity() or not self.database.verify_baseline_root(folder):
            self._show_warning("Etalon mos emas", "Avval aynan shu jild uchun to'liq etalon yarating.")
            return
        ok, message = install_logon_task(folder)
        if ok:
            self._record_ui_action("AUTOSTART_ENABLED", folder, "Windows tizimiga kirishda avtomatik boshlash vazifasi yaratildi")
        self.status.set(message)
        (self._show_info if ok else self._show_warning)("Avtomatik boshlash", message)
        self._refresh_autostart_button()

    def _remove_autostart(self) -> None:
        ok, message = remove_logon_task()
        if ok:
            self._record_ui_action("AUTOSTART_DISABLED", self.folder.get().strip() or "FIM", "Avtomatik boshlash vazifasi olib tashlandi")
        self.status.set(message)
        (self._show_info if ok else self._show_warning)("Avtomatik boshlash", message)
        self._refresh_autostart_button()

    def _open_worker_log(self) -> None:
        if not WORKER_LOG.is_file():
            self._show_info("Fon qaydlari", "Hozircha fon kuzatuvi qaydlar fayli yaratilmagan.")
            return
        try:
            os.startfile(str(WORKER_LOG))
        except OSError as exc:
            self._show_error(f"Fon qaydlarini ochib bo'lmadi: {exc}")

    def _on_close(self) -> None:
        self._stop_monitor()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()