# INTEGRIX — Veb boshqaruv markazi

INTEGRIX veb-paneli Windows dasturining boshqaruv va kuzatuv qismi. Veb va Windows ko‘rinishlari bitta mahsulotning moslashtirilgan interfeyslaridir.

## Asosiy arxitektura

- **GitHub** — barcha asl kod, SQL migratsiyalar, testlar va hujjatlarning yagona manbasi.
- **Vercel** — GitHub'dagi feature/advanced-threat-detection tarmog‘idan avtomatik tarqatiladigan Flask veb-serveri va sayt.
- **Supabase** — doimiy PostgreSQL ombori, agentlar, litsenziyalar, hisobotlar, hodisalar, himoyalangan fayl metama’lumotlari va buyruqlar navbati.
- **VS Code** — Windows dasturini mahalliy yig‘ish va sinash muhiti. GitHub Actions Windows yig‘ish jarayoni uchun ishlatilmaydi.

Supabase GitHub kodining nusxasi emas: uning sxemasi va migratsiyalari GitHub'da saqlanadi, bajarilgan migratsiyalar esa Supabase bazasiga qo‘llanadi.

## Vercel muhit o‘zgaruvchilari

Quyidagi qiymatlar Vercel → integrix → Settings → Environment Variables ichida Production, Preview va Development uchun sozlanadi:

| Nomi | Vazifasi |
|---|---|
| SUPABASE_URL | Supabase loyiha manzili |
| SUPABASE_PUBLISHABLE_KEY | Supabase Auth uchun ommaviy kalit |
| SUPABASE_SECRET_KEY | Faqat serverda ishlatiladigan maxfiy kalit; brauzerga yoki GitHub'ga qo‘yilmaydi |
| SUPABASE_SERVICE_ROLE_KEY | Eski loyiha kaliti ishlatilsa, SUPABASE_SECRET_KEY o‘rniga qo‘llanadi |
| INTEGRIX_SESSION_SECRET | Flask sessiyalarini imzolash uchun maxfiy kalit |
| INTEGRIX_ADMIN_EMAILS | Veb boshqaruvga ruxsat berilgan elektron pochta manzillari, vergul bilan ajratiladi |
| INTEGRIX_AGENT_TOKEN | Windows agent hisobotlari uchun maxfiy Bearer token |

SUPABASE_SECRET_KEY (yoki eski loyiha uchun SUPABASE_SERVICE_ROLE_KEY) Supabase Dashboard → Project Settings → API Keys bo‘limidagi maxfiy server kalitidan olinadi. Uni GitHub, HTML, JavaScript, ommaviy muhit o‘zgaruvchilari yoki chatga joylashtirmang.

## Boshqaruvchining kirishi

1. Supabase Dashboard → Authentication → Users bo‘limida boshqaruvchi foydalanuvchi yaratiladi.
2. Uning elektron pochta manzili INTEGRIX_ADMIN_EMAILS ga qo‘shiladi.
3. Veb-panel /login orqali Supabase Auth bilan tekshiradi.
4. Himoyalangan sahifalar va API sessiya bo‘lmasa ochilmaydi.
5. Kirish formasi CSRF token bilan himoyalangan; sessiya cookie HttpOnly, Secure, SameSite=Lax sozlamalarida ishlaydi.

Ommaviy ro‘yxatdan o‘tish yo‘li yo‘q. Boshqaruvchi hisoblar faqat loyiha egasi tomonidan yaratiladi.

## Windows agent bilan ulanish

Windows agent INTEGRIX_AGENT_TOKEN qiymatini mahalliy xavfsiz muhitdan olishi va quyidagi manzilga HTTPS orqali hisobot yuborishi kerak:

POST https://integrix-pi.vercel.app/api/agent/report

Sarlavha:

Authorization: Bearer <INTEGRIX_AGENT_TOKEN>

Windows kompyuterda tokenni terminal tarixiga yozmasdan saqlash uchun PowerShell'da Set-ExecutionPolicy -Scope Process Bypass -Force buyrug‘ini, so‘ng .\\scripts\\configure_web_agent.ps1 skriptini ishga tushiring. Skript tokenni yashirin kiritishni so‘raydi va faqat joriy Windows foydalanuvchisining muhit o‘zgaruvchilariga yozadi. So‘ng INTEGRIX dasturini to‘liq yopib qayta oching.

Mahalliy dastur quyidagi qiymatlarni o‘qiydi:
- INTEGRIX_WEB_API_URL=https://integrix-pi.vercel.app
- INTEGRIX_AGENT_TOKEN=<Vercel'dagi aynan shu maxfiy qiymat>

Agent hisobotni har 60 soniyada yuboradi. Fon monitoringi ishga tushganda hisobot yuborish alohida Windows fon jarayoniga o‘tadi; asosiy oyna yopilsa ham fon kuzatuvi bilan birga davom etadi. Fon jarayoni to‘xtaganda yakuniy holat ham serverga yuboriladi. Fayl tarkibi, SHA-256 xeshlari, to‘liq fayl yo‘llari va shaxsiy hodisa tafsilotlari serverga uzatilmaydi. Fayl yo‘li o‘rniga mahalliy hisoblangan SHA-256 identifikatori yuboriladi; serverda faqat shu identifikator va xavfsiz metama’lumot saqlanadi.

## API yo‘llari

| Yo‘l | Ruxsat |
|---|---|
| GET /health | Xizmat holati, maxfiy qiymatlarsiz |
| GET /login | Kirish sahifasi |
| POST /login | Supabase Auth orqali tekshirish |
| POST /logout | CSRF himoyali chiqish |
| GET /api/state | Faqat tizimga kirgan boshqaruvchi |
| POST /api/commands | Faqat tizimga kirgan boshqaruvchi |
| POST /api/agent/report | Agent Bearer tokeni |
| GET /api/agent/commands | Agent Bearer tokeni |
| POST /api/agent/commands/{id}/result | Agent Bearer tokeni |

## Supabase ma’lumotlar bazasi

supabase/migrations/ ichidagi migratsiyalar GitHub'da saqlanadi. Barcha integrix_* jadvallarida RLS yoqilgan; anon va authenticated rollariga to‘g‘ridan-to‘g‘ri jadval huquqi berilmagan. Server ma’lumotlarga faqat maxfiy server kaliti orqali murojaat qiladi.

Jadvallar:
- integrix_licenses
- integrix_license_devices
- integrix_agents
- integrix_agent_reports
- integrix_agent_events
- integrix_protected_files
- integrix_agent_commands

## Muhim holat va cheklovlar

- Masofaviy buyruqlar navbati ishlaydi. Hozircha faqat holatni yangilash, etalon/jurnal imzolarini tekshirish hamda fon monitoringini boshlash/to‘xtatish buyruqlari ruxsat etilgan. Zaxirani tiklash kabi xavfli amallar masofadan yopiq.
- Windows agent hisobot yuborish va xavfsiz buyruq javoblarini qaytarish moduli qo‘shilgan, ammo token va server kaliti muhitda sozlanmaguncha jonli ulanish yoqilmaydi.
- Litsenziya berish, qurilmaga biriktirish, bekor qilish va eski tizimdan ma’lumot ko‘chirish faqat eski ma’lumot manbasi aniqlangandan va sinovdan o‘tgandan keyin yakunlangan deb hisoblanadi.
- Vercel serverless jarayoni doimiy xotira ombori emas; barcha doimiy ma’lumotlar Supabase'da saqlanadi.
- Windows Setup.exe faqat VS Code'dagi mahalliy yig‘ish jarayonida yaratiladi.
