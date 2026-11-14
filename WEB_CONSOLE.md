# INTEGRIX Web Console

INTEGRIX Windows ilovasi uchun moslashuvchan brauzer boshqaruv paneli.

## Render sozlamalari

- Branch: `feature/advanced-threat-detection`
- Root directory: repository root
- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app --bind 0.0.0.0:$PORT`
- Health check path: `/health`
- Python: `3.13.2`

## Ommaviy ko‘rish rejimi

- Web panel foydalanuvchi talabiga ko‘ra parolsiz ochiladi.
- `GET /api/state` faqat umumiy hisoblagichlar, xavf darajalari va holatlarni qaytaradi.
- Fayl nomlari, to‘liq manzillar, SHA-256 xeshlari, kompyuter nomi, agent identifikatori va hodisa tafsilotlari ommaviy javobdan yashiriladi.
- Ommaviy panel maxfiy audit jurnali yoki masofadan boshqarish kanali hisoblanmaydi.

## Windows agent ko‘prigi

`POST /api/agent/report` faqat alohida token bilan qabul qilinadi. Render → INTEGRIX → Environment bo‘limida `INTEGRIX_AGENT_TOKEN` nomli kuchli, tasodifiy maxfiy qiymat belgilanmaguncha endpoint `503` qaytaradi.

Agent HTTPS orqali quyidagi sarlavhani yuborishi kerak:

`Authorization: Bearer <INTEGRIX_AGENT_TOKEN>`

Hisobot JSON maydonlari:

- `agent_id`, `host`, `platform`, `version`
- `metrics`: fayllar, hodisalar, tekshiruvlar va zaxiralar soni
- `monitoring`: faol holat va kuzatuv manbalari
- `integrity`: etalon yaxlitligi va tekshiruv natijalari
- `events`: so‘nggi hodisalar
- `files`: etalon fayllari

Serverdagi oxirgi snapshot hozircha jarayon xotirasida saqlanadi; bu doimiy audit ombori emas. Windows agentning HTTPS yuborish qismi hali ulanmagan. Maxfiy fayl manzillari va xeshlarni yuborishdan oldin agent autentifikatsiyasi, ma’lumotlarni saqlash muddati, uzilishdan keyingi qayta yuborish va TLS oqimi alohida sinovdan o‘tkazilishi shart. Masofaviy buyruq bajarish funksiyasi yoqilmagan.
