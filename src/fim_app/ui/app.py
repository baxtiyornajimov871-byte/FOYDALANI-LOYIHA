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
from fim_app.core.alerts import AlertManager
from fim_app.core.backups import BackupStore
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
        self.root.title("FIM | Fayl yaxlitligi nazorati")
        self.root.geometry("1380x900")
        self.root.minsize(1080, 720)
        self.root.configure(bg=self.BG)
        self.folder = tk.StringVar(value="")
        self.status = tk.StringVar(value="Tayyor — kuzatish uchun jild tanlang")
        self.monitor: FileMonitor | None = None
        self.alert_manager = AlertManager(cooldown_seconds=30.0)
        self.backup_store = BackupStore()
        self._event_rows: dict[int, dict[str, object]] = {}
        self._active_alert: tk.Toplevel | None = None
        self._build_styles()
        self._build_layout()
        self._refresh_events()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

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
        # Main shell
        shell = tk.Frame(self.root, bg=self.BG)
        shell.pack(fill="both", expand=True, padx=26, pady=22)

        # Brand / top bar
        header = tk.Frame(shell, bg=self.BG)
        header.pack(fill="x", pady=(0, 20))
        brand = tk.Frame(header, bg=self.BG)
        brand.pack(side="left", fill="y")
        mark = tk.Frame(brand, bg="#123b38", width=48, height=48)
        mark.pack(side="left", padx=(0, 13))
        mark.pack_propagate(False)
        tk.Label(mark, text="F", bg="#123b38", fg=self.ACCENT,
                 font=("Segoe UI Semibold", 25)).pack(expand=True)
        name_block = tk.Frame(brand, bg=self.BG)
        name_block.pack(side="left", anchor="w")
        tk.Label(name_block, text="FAYL YAXLITLIGI NAZORATI", bg=self.BG, fg=self.TEXT,
                 font=("Segoe UI Semibold", 17)).pack(anchor="w")
        tk.Label(name_block, text="Fayllar yaxlitligini kuzatish  /  SHA-256",
                 bg=self.BG, fg=self.MUTED, font=("Segoe UI", 9)).pack(anchor="w", pady=(3, 0))
        top_right = tk.Frame(header, bg=self.BG)
        top_right.pack(side="right", anchor="center")
        tk.Label(top_right, text="●  WINDOWS 11 MUHITI", bg=self.BG, fg=self.ACCENT,
                 font=("Segoe UI Semibold", 9)).pack(side="right", padx=(12, 0))
        tk.Label(top_right, text="MAHALLIY HIMOYA", bg=self.PANEL_ALT, fg=self.MUTED,
                 padx=12, pady=7, font=("Segoe UI Semibold", 8)).pack(side="right")
        help_area = tk.Frame(top_right, bg=self.BG)
        help_area.pack(side="right", padx=(0, 10))
        help_circle = tk.Canvas(
            help_area, width=42, height=42, bg=self.BG,
            highlightthickness=0, cursor="hand2", takefocus=True,
        )
        help_circle.pack(side="left")
        help_shape = help_circle.create_oval(
            2, 2, 40, 40, fill=self.PANEL_ALT, outline=self.BORDER, width=1
        )
        help_text = help_circle.create_text(
            21, 20, text="?", fill=self.ACCENT,
            font=("Segoe UI Semibold", 18),
        )
        help_circle.bind("<Button-1>", lambda _event: self._show_help())
        help_circle.bind("<Return>", lambda _event: self._show_help())
        help_circle.bind("<space>", lambda _event: self._show_help())
        help_circle.bind("<Enter>", lambda _event: help_circle.itemconfigure(help_shape, fill="#1d344b"))
        help_circle.bind("<Leave>", lambda _event: help_circle.itemconfigure(help_shape, fill=self.PANEL_ALT))
        tk.Label(help_area, text="Yordam  ·  F1", bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 8)).pack(side="left", padx=(5, 0))

        # Metric cards
        cards = tk.Frame(shell, bg=self.BG)
        cards.pack(fill="x", pady=(0, 18))
        for column in range(4):
            cards.grid_columnconfigure(column, weight=1, uniform="metric")
        self.metric_files = self._metric(cards, "ETALON FAYLLAR", "0", "ETALON", self.ACCENT, 0)
        self.metric_events = self._metric(cards, "JAMI HODISALAR", "0", "NAZORAT JURNALI", "#75a7ff", 1)
        self.metric_integrity = self._metric(cards, "BAZA YAXLITLIGI", "Tekshirilmagan", "HMAC-SHA256", "#e8bd62", 2)
        self.metric_state = self._metric(cards, "KUZATUV HOLATI", "O'chiq", "HAQIQIY VAQT", "#b69cff", 3)

        # Folder and action panel
        controls = tk.Frame(shell, bg=self.PANEL, highlightbackground=self.BORDER,
                            highlightthickness=1)
        controls.pack(fill="x", pady=(0, 18))
        control_head = tk.Frame(controls, bg=self.PANEL)
        control_head.pack(fill="x", padx=18, pady=(16, 10))
        tk.Label(control_head, text="KUZATUVNI BOSHQARISH", bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI Semibold", 10)).pack(side="left")
        tk.Label(control_head, text="1. JILD TANLANG   2. ETALON YARATING   3. KUZATUVNI BOSHLANG",
                 bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI", 8)).pack(side="right")
        path_row = tk.Frame(controls, bg=self.PANEL)
        path_row.pack(fill="x", padx=18, pady=(0, 12))
        tk.Label(path_row, text="JILD MANZILI", bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(side="left", padx=(0, 12))
        ttk.Entry(path_row, textvariable=self.folder).pack(side="left", fill="x", expand=True)
        ttk.Button(path_row, text="Jildni tanlash  ↗", command=self._choose_folder).pack(side="left", padx=(9, 0))

        actions = tk.Frame(controls, bg=self.PANEL)
        actions.pack(fill="x", padx=18, pady=(0, 14))
        ttk.Button(actions, text="①  Etalon yaratish", style="Accent.TButton",
                   command=self._scan_baseline).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="▶  Kuzatuvni boshlash",
                   command=self._start_monitor).pack(side="left", padx=4)
        ttk.Button(actions, text="■  Kuzatuvni to'xtatish", style="Danger.TButton",
                   command=self._stop_monitor).pack(side="left", padx=4)
        ttk.Separator(controls, orient="horizontal").pack(fill="x", padx=18, pady=(0, 12))
        background_head = tk.Frame(controls, bg=self.PANEL)
        background_head.pack(fill="x", padx=18, pady=(0, 8))
        tk.Label(background_head, text="FONDA KUZATISH VA AVTOMATLASHTIRISH",
                 bg=self.PANEL, fg=self.MUTED,
                 font=("Segoe UI Semibold", 8)).pack(side="left")
        background_line = tk.Frame(controls, bg=self.PANEL)
        background_line.pack(fill="x", padx=18, pady=(0, 16))
        ttk.Button(background_line, text="Fon kuzatuvini boshlash",
                   command=self._start_background).pack(side="left", padx=(0, 7))
        ttk.Button(background_line, text="Fon kuzatuvini to'xtatish",
                   style="Danger.TButton", command=self._stop_background).pack(side="left", padx=7)
        ttk.Button(background_line, text="Windows bilan avtomatik boshlash +",
                   command=self._install_autostart).pack(side="left", padx=7)
        ttk.Button(background_line, text="Avtomatik boshlashni o'chirish",
                   command=self._remove_autostart).pack(side="left", padx=7)
        ttk.Button(background_line, text="Fon qaydlarini ochish ↗",
                   command=self._open_worker_log).pack(side="right")

        # Audit log panel
        section = tk.Frame(shell, bg=self.PANEL, highlightbackground=self.BORDER,
                           highlightthickness=1)
        section.pack(fill="both", expand=True)
        log_header = tk.Frame(section, bg=self.PANEL)
        log_header.pack(fill="x", padx=17, pady=(15, 12))
        title_group = tk.Frame(log_header, bg=self.PANEL)
        title_group.pack(side="left")
        tk.Label(title_group, text="XAVFSIZLIK HODISALARI", bg=self.PANEL, fg=self.TEXT,
                 font=("Segoe UI Semibold", 11)).pack(anchor="w")
        tk.Label(title_group, text="Tizimda aniqlangan so'nggi o'zgarishlar",
                 bg=self.PANEL, fg=self.MUTED, font=("Segoe UI", 8)).pack(anchor="w", pady=(3, 0))
        tools = tk.Frame(log_header, bg=self.PANEL)
        tools.pack(side="right")
        self.event_search = tk.StringVar(value="")
        self.risk_filter = tk.StringVar(value="Barcha darajalar")
        search = ttk.Entry(tools, textvariable=self.event_search, width=25)
        search.pack(side="left", padx=(0, 8))
        search.insert(0, "Hodisani izlash...")
        search.bind("<FocusIn>", lambda _event: search.delete(0, "end")
                    if search.get() == "Hodisani izlash..." else None)
        search.bind("<KeyRelease>", lambda _event: self._refresh_events())
        risk_select = ttk.Combobox(
            tools, textvariable=self.risk_filter, state="readonly", width=14,
            values=("Barcha darajalar", "JIDDIY", "YUQORI", "O'RTA", "PAST", "ANIQLANMAGAN")
        )
        risk_select.pack(side="left", padx=(0, 7))
        risk_select.bind("<<ComboboxSelected>>", lambda _event: self._refresh_events())
        ttk.Button(tools, text="Qayta yuklash", command=self._refresh_events).pack(side="left", padx=(0, 7))
        ttk.Button(tools, text="Tanlangan faylni tiklash", command=self._restore_selected_event).pack(side="left", padx=(0, 7))
        ttk.Button(tools, text="Jadval hisobotini saqlash", command=self._export).pack(side="left")

        table_wrap = tk.Frame(section, bg=self.PANEL)
        table_wrap.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        columns = ("event_id", "time", "type", "risk", "path", "hash")
        self.table = ttk.Treeview(table_wrap, columns=columns, show="headings",
                                  selectmode="browse")
        headings = [
            ("event_id", "RAQAM", 0), ("time", "SANA VA VAQT", 150), ("type", "HODISA TURI", 145),
            ("risk", "XAVF DARAJASI", 115), ("path", "FAYL MANZILI", 480),
            ("hash", "SHA-256", 260)
        ]
        for column, title, width in headings:
            self.table.heading(column, text=title)
            self.table.column(column, width=width, minwidth=0 if column == "event_id" else (85 if column != "path" else 180),
                              anchor="w", stretch=column == "path")
        y_scroll = ttk.Scrollbar(table_wrap, orient="vertical", command=self.table.yview)
        x_scroll = ttk.Scrollbar(table_wrap, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        table_wrap.grid_rowconfigure(0, weight=1)
        table_wrap.grid_columnconfigure(0, weight=1)
        self.table.tag_configure("critical", foreground="#ff7188", background="#281b2a")
        self.table.tag_configure("high", foreground="#ff9b72")
        self.table.tag_configure("medium", foreground="#e8bd62")
        self.table.tag_configure("low", foreground=self.ACCENT)
        self.table.tag_configure("unknown", foreground=self.MUTED)
        self.table.bind("<Double-1>", self._show_selected_event)
        self.root.bind("<F1>", lambda _event: self._show_help())
        self.root.bind("<F5>", lambda _event: self._refresh_events())
        self.root.bind("<Control-f>", lambda _event: search.focus_set())
        self.root.bind("<Control-e>", lambda _event: self._export())
        self.root.bind("<Escape>", lambda _event: self._clear_event_filters())

        # Bottom status strip
        footer = tk.Frame(shell, bg=self.BG)
        footer.pack(fill="x", pady=(12, 0))
        self.status_dot = tk.Label(footer, text="●", bg=self.BG, fg=self.ACCENT,
                                   font=("Segoe UI", 9))
        self.status_dot.pack(side="left", padx=(1, 7))
        tk.Label(footer, textvariable=self.status, bg=self.BG, fg=self.MUTED,
                 font=("Segoe UI", 9)).pack(side="left")
        tk.Label(footer, text="FOYDALANISH LOYIHA  •  FIM",
                 bg=self.BG, fg="#5d718d", font=("Segoe UI Semibold", 8)).pack(side="right")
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
        return labels.get(str(event_type or "UNKNOWN").upper(), str(event_type))

    @staticmethod
    def _risk_label(risk: str) -> str:
        return {"KRITIK": "JIDDIY", "NOMA'LUM": "ANIQLANMAGAN"}.get(risk, risk)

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

        hero = tk.Frame(window, bg="#123b38", padx=24, pady=19)
        hero.pack(fill="x", padx=18, pady=(18, 12))
        tk.Label(hero, text="FIM  /  FOYDALANISH QO'LLANMASI",
                 bg="#123b38", fg=self.ACCENT,
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(hero, text="Fayllaringiz yaxlitligini nazorat qiling",
                 bg="#123b38", fg="#ffffff",
                 font=("Segoe UI Semibold", 20)).pack(anchor="w", pady=(6, 4))
        tk.Label(hero, text="Bosqichma-bosqich yo'riqnoma, tugmalar izohi, xavfsizlik tavsiyalari va muammolar yechimi.",
                 bg="#123b38", fg="#c3d9d5",
                 font=("Segoe UI", 9), wraplength=930, justify="left").pack(anchor="w")

        body = tk.Frame(window, bg=self.BG)
        body.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        notebook = ttk.Notebook(body)
        notebook.pack(fill="both", expand=True)

        pages = [
            ("Tez boshlash", [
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
            ("Tugmalar izohi", [
                ("Jildni tanlash",
                 "Kuzatiladigan jildni tanlaydi. Tanlangan manzil yuqoridagi yo'l maydonida ko'rinadi. Boshqa jildni tanlash avvalgi etalonni avtomatik almashtirmaydi."),
                ("Etalon yaratish",
                 "Tanlangan jilddagi fayllarning boshlang'ich holatini hisoblaydi va himoyalangan etalon bazasiga yozadi. Shu bilan birga fayllarning tiklash nusxalari ham tayyorlanadi. Bu amalni faqat jildning ayni holati ishonchli ekaniga amin bo'lganingizda bajaring."),
                ("Kuzatuvni boshlash / to'xtatish",
                 "Birinchi tugma haqiqiy vaqtdagi kuzatuvni ishga tushiradi. Ikkinchisi faqat shu dastur oynasidagi kuzatuvni to'xtatadi; alohida fon jarayonini to'xtatmaydi."),
                ("Fonda kuzatishni boshlash / to'xtatish",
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
            ("Hodisalar va xavf", [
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
            ("Faylni tiklash", [
                ("Tiklashdan oldin",
                 "Tiklash faqat etalon yaratilgan paytda zaxiraga olingan fayllar uchun ishlaydi. Tanlangan jild etalon bilan mos bo'lishi, nazorat jurnali ishonchli bo'lishi va zaxira nusxasining SHA-256 xeshi to'g'ri chiqishi shart."),
                ("Tiklash tartibi",
                 "1) Nazorat jadvalidan o'zgargan, o'chirilgan yoki ko'chirilgan fayl hodisasini tanlang. 2) «Tanlangan faylni tiklash» tugmasini bosing. 3) Ko'rsatilgan manzilni tekshiring. 4) Tasdiqlash oynasida «Ha» desangiz, zaxira nusxasi faylga qayta yoziladi. 5) Amal alohida «Fayl qayta tiklandi» hodisasi sifatida jurnalga qo'shiladi."),
                ("Muhim ogohlantirish",
                 "Tiklash faylning hozirgi mazmunini almashtiradi. Agar hozirgi mazmun ham kerak bo'lsa, avval uni boshqa joyga nusxalang. Dastur faqat kuzatilayotgan jild ichiga tiklaydi; tashqi manzilga tiklashga ruxsat bermaydi."),
                ("Zaxira nusxalari qayerda?",
                 "Zaxiralar Windows foydalanuvchi profilidagi %LOCALAPPDATA%\\FIM\\backups jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozircha eski nusxalarni avtomatik tozalash yo'q; diskdagi bo'sh joyni nazorat qiling. Bu alohida disk yoki masofaviy zaxira o'rnini bosmaydi.")
            ]),
            ("Fon rejimi", [
                ("Oyna ichidagi kuzatuv va fon kuzatuvi farqi",
                 "Oyna ichidagi kuzatuv dastur oynasi bilan birga ishlaydi. Fon kuzatuvi esa alohida jarayonda ishlaydi va oyna yopilgandan keyin ham davom etadi."),
                ("Fon jarayonini ishga tushirish",
                 "Avval kerakli jildni tanlang va shu jild uchun etalon yarating. So'ng «Fon kuzatuvini boshlash» tugmasini bosing. Dastur etalon imzosini va jild mosligini tekshirmasdan fon jarayonini ishga tushirmaydi."),
                ("Windows kirishida avtomatik boshlash",
                 "«Windows bilan avtomatik boshlash» tugmasi foydalanuvchi tizimga kirganda ishga tushadigan vazifani yaratadi. Bu Windows xizmati emas; foydalanuvchi tizimga kirishi kerak. Vazifani o'chirish uchun «Avtomatik boshlashni o'chirish» tugmasidan foydalaning."),
                ("Fon jarayonini to'xtatish",
                 "«Fon kuzatuvini to'xtatish» tugmasini bosing. Jarayonga xavfsiz to'xtash belgisi yuboriladi. To'xtaganiga ishonch hosil qilish uchun fon qaydlarini tekshirishingiz mumkin.")
            ]),
            ("Atamalar va xavfsizlik", [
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
            ("Muammolar yechimi", [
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
            ("Tezkor tugmalar", [
                ("F1 — qo'llanmani ochish",
                 "Istalgan vaqtda F1 tugmasini bosing yoki yuqori o'ng burchakdagi «?» tugmasini tanlang."),
                ("F5 — jadvalni yangilash",
                 "Nazorat jurnalidagi so'nggi hodisalarni qayta yuklaydi."),
                ("Ctrl + F — izlash",
                 "Hodisalarni izlash maydoniga o'tadi."),
                ("Ctrl + E — hisobot",
                 "Jadval hisobotini saqlash oynasini ochadi."),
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
        tk.Label(footer, text="Qo'llanmani istalgan vaqtda F1 tugmasi orqali ochishingiz mumkin.",
                 bg=self.BG, fg=self.MUTED, font=("Segoe UI", 9)).pack(side="left")
        ttk.Button(footer, text="Yopish", command=window.destroy).pack(side="right")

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
        if selected:
            self.folder.set(selected)

    def _scan_baseline(self) -> None:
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
            messagebox.showwarning("Jildga kirish imkoni yo'q", access_error or "Jildni o'qib bo'lmadi.")
            return
        self.status.set("Jild tekshirilmoqda…")
        def worker() -> None:
            try:
                hashes, errors = scan_directory_detailed(folder)
                if errors:
                    details = "\\n".join(f"{item.path}: {item.error}" for item in errors[:20])
                    extra = f"\\n... yana {len(errors) - 20} ta xato" if len(errors) > 20 else ""
                    raise RuntimeError(
                        f"Tekshirish to'liq bajarilmadi ({len(errors)} ta xato). "
                        "Avvalgi etalon saqlab qolindi; chala natija yozilmadi.\\n\\n"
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
                self.root.after(0, lambda: self._scan_done(len(records), len(errors)))
            except Exception as exc:
                self.root.after(0, lambda error=str(exc): self._show_error(error))
        threading.Thread(target=worker, daemon=True).start()

    def _scan_done(self, count: int, errors: int) -> None:
        self.status.set(f"Tekshirish tugadi: {count} ta fayl; xatolar yo'q")
        self._update_metrics()
        self._refresh_events()
        messagebox.showinfo("Tekshiruv yakunlandi",
                            f"{count} ta fayl etalon va tekshirilgan zaxira nusxalariga saqlandi. Xatolar: 0.")

    def _start_monitor(self) -> None:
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
            messagebox.showwarning("Jildga kirish imkoni yo'q", access_error or "Jildni o'qib bo'lmadi.")
            return
        try:
            if self.monitor:
                self.monitor.stop()
            self.monitor = FileMonitor(folder, self.database,
                                       callback=lambda event: self.root.after(0, self._on_event, event))
            self.monitor.start()
            self.metric_state.config(text="Faol", fg=self.ACCENT)
            self.status.set("Haqiqiy vaqtdagi kuzatuv faol. Bu rejim dastur oynasi ochiq turganida ishlaydi.")
        except Exception as exc:
            self._show_error(str(exc))

    def _stop_monitor(self) -> None:
        if self.monitor:
            self.monitor.stop()
            self.monitor = None
        self.metric_state.config(text="O'chiq", fg=self.TEXT)
        self.status.set("Kuzatuv to'xtatildi")

    def _on_event(self, event: dict[str, str | None]) -> None:
        self._refresh_events()
        self._update_metrics()
        event_type = str(event.get("event_type") or "UNKNOWN")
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
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        tk.Label(frame, text=title, bg=background, fg=self.TEXT,
                 font=("Segoe UI Semibold", 12)).pack(anchor="w", pady=(5, 7))
        tk.Label(frame, text=message, bg=background, fg=self.MUTED,
                 font=("Segoe UI", 9), justify="left", wraplength=420).pack(anchor="w")
        ttk.Button(frame, text="Yopish", command=popup.destroy).pack(anchor="e", pady=(12, 0))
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
            self.table.insert("", "end", values=(0, "—", "JURNAL XATOSI", "JIDDIY", "Jurnalni o'qib bo'lmadi: " + str(exc), "—"), tags=("critical",))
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
            self.table.insert("", "end", values=(
                event_id, created_at, event_type_label, risk_label, path, digest
            ), tags=(risk_tag,))
            visible_count += 1
        if visible_count == 0:
            self.table.insert("", "end", values=(
                0, "—", "HODISA TOPILMADI", "—",
                "Izlash yoki xavf darajasi bo'yicha natija topilmadi", "—"
            ), tags=("unknown",))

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
            ("Izoh", event.get("details") or "Qo'shimcha izoh yo'q"),
        )
        details += "\n\n" + "\n\n".join(
            f"{label}:\n{value}" for label, value in extra
        )
        messagebox.showinfo("Hodisa tafsilotlari", details, parent=self.root)

    def _restore_selected_event(self) -> None:
        selection = self.table.selection()
        if not selection:
            messagebox.showinfo("Hodisa tanlanmagan", "Tiklash uchun nazorat jadvalidan hodisani tanlang.")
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
            messagebox.showwarning("Etalon ma'lumoti yetarli emas", "Oldingi xesh yoki kuzatiladigan jild aniqlanmadi.")
            return
        if not self.database.verify_baseline_root(folder):
            messagebox.showwarning("Jild mos emas", "Tanlangan jild ushbu etalon bilan mos emas.")
            return
        if not self.database.verify_event_integrity():
            messagebox.showerror("Nazorat jurnali ishonchsiz", "Tiklash taqiqlandi: avval nazorat jurnalining HMAC yaxlitligini tekshirish zarur.")
            return
        if not self.backup_store.has_snapshot(old_digest):
            messagebox.showerror("Zaxira nusxasi topilmadi", "Ushbu etalon uchun tekshirilgan zaxira nusxasi mavjud emas.")
            return
        confirmed = messagebox.askyesno(
            "Faylni tiklashga rozilik bering",
            f"Quyidagi fayl etalonda saqlangan avvalgi holatiga qaytariladi:\n\n{path}\n\n"
            "Faylning hozirgi mazmuni zaxira nusxasi bilan almashtiriladi. Davom etishga rozimisiz?",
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
                    details=f"Foydalanuvchi roziligi bilan etalon nusxasi tiklandi; dastlabki hodisa raqami={event_id}",
                )
            except Exception as audit_error:
                messagebox.showwarning(
                    "Fayl tiklandi, ammo nazorat jurnaliga yozishda xato yuz berdi",
                    f"Fayl tiklandi: {restored}\nNazorat jurnaliga yozishda xato: {audit_error}",
                    parent=self.root,
                )
                self._refresh_events()
                return
            self._refresh_events()
            self._update_metrics()
            messagebox.showinfo("Tiklash yakunlandi", f"Fayl etalondagi holatiga qaytarildi:\n{restored}", parent=self.root)
        except Exception as exc:
            self._show_error(f"Faylni tiklab bo'lmadi: {exc}")

    def _update_metrics(self) -> None:
        valid = self.database.verify_baseline_integrity()
        try:
            count = len(self.database.get_all_baseline()) if valid else "—"
        except Exception:
            count, valid = "—", False
        self.metric_files.config(text=str(count))
        try:
            self.metric_events.config(text=str(self.database.count_events()))
        except Exception:
            self.metric_events.config(text="XATO", fg=self.RED)
        self.metric_integrity.config(text="Ishonchli" if valid else "XATO",
                                     fg=self.ACCENT if valid else self.RED)

    def _export(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Hisobotni saqlash", defaultextension=".csv",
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
            messagebox.showwarning("Jildga kirish imkoni yo'q", access_error or "Jildni o'qib bo'lmadi.")
            return
        ok, message = start_background_worker(folder)
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Fon kuzatuvi", message)

    def _stop_background(self) -> None:
        ok, message = stop_background_worker()
        self.status.set(message)
        messagebox.showinfo("Fon kuzatuvi", message)

    def _install_autostart(self) -> None:
        folder = self.folder.get().strip()
        if not folder:
            messagebox.showinfo("Jild tanlanmagan", "Avval kuzatiladigan jildni tanlang.")
            return
        if not self.database.verify_baseline_integrity() or not self.database.verify_baseline_root(folder):
            messagebox.showwarning("Etalon mos emas", "Avval aynan shu jild uchun to'liq etalon yarating.")
            return
        ok, message = install_logon_task(folder)
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boshlash", message)

    def _remove_autostart(self) -> None:
        ok, message = remove_logon_task()
        self.status.set(message)
        (messagebox.showinfo if ok else messagebox.showwarning)("Avtomatik boshlash", message)

    def _open_worker_log(self) -> None:
        if not WORKER_LOG.is_file():
            messagebox.showinfo("Fon qaydlari", "Hozircha fon kuzatuvi qaydlar fayli yaratilmagan.")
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
