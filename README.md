# FIM — Fayl yaxlitligini monitoring qilish tizimi

**Loyiha mavzusi:** Kritik tizim fayllari o'zgarishini kriptografik xesh-funksiyalar yordamida real vaqt rejimida kuzatuvchi File Integrity Monitoring (FIM) dasturini ishlab chiqish.

FIM — tanlangan kataloglardagi fayl o'zgarishlarini SHA-256 orqali aniqlash, hodisalarni qayd etish va baseline ma'lumotlarining yaxlitligini HMAC-SHA256 bilan tekshirish uchun ishlab chiqilayotgan Windows dasturi.

## Hozirgi holat

- SHA-256 fayllarni 1 MiB bo'laklarda o'qiydi; katta fayllar RAM'ga to'liq yuklanmaydi.
- Rekursiv skaner symlink kataloglarni standart holatda kuzatmaydi va o'qish xatolarini alohida qaytara oladi.
- SQLite baseline va hodisalar jadvallarini saqlaydi.
- Baseline o'zgarishlari HMAC-SHA256 bilan imzolanadi; mavjud imzo tekshiruvdan o'tmasa, dastur baseline'ni jim qayta imzolamaydi.
- Watchdog monitoringida debounce va fayl yozilishi tugashini kutish mexanizmi bor.
- O'zbekcha dark desktop dashboard, boshlang'ich skanerlash, monitoring boshqaruvi va CSV eksporti ulandi.
- Ma'lumotlar bazasi Windows'da foydalanuvchining LOCALAPPDATA katalogida saqlanadi.
- Asosiy modullar uchun pytest testlari mavjud.

**Muhim:** GitHub'ga kod joylandi, ammo testlar hali Windows kompyuterida ishga tushirilib tasdiqlanmagan. Ilova oynasi yopilganda mustaqil fon monitoringi va EXE yig'ish hali yakunlanmagan.

## Xavfsizlik chegaralari

1. SHA-256 fayl o'zgarganini aniqlaydi, lekin o'zgarishni bloklamaydi yoki o'z-o'zidan tiklamaydi.
2. HMAC baseline ma'lumotlarining o'zgarganini aniqlaydi. Kalit hozircha foydalanuvchi profilidagi alohida faylda saqlanadi; Windows DPAPI va ACL bilan mustahkamlash hali bajarilishi kerak.
3. Administrator bo'lmagan jarayon himoyalangan tizim kataloglarini to'liq o'qiy olmasligi mumkin. Bunday xatolar yashirilmasligi kerak.
4. Monitoring hozircha ilova ishlayotgan paytda faol. Oyna yopilganda kuzatuvni davom ettirish uchun alohida fon agenti va Windows Task Scheduler integratsiyasi zarur.
5. Katta fayllar bo'laklab xeshlanadi, lekin dastlabki skanerlash vaqti disk tezligi va fayl hajmiga bog'liq.

## Texnologiyalar

| Texnologiya | Vazifasi |
|---|---|
| Python 3.11+ | Asosiy dasturlash tili |
| hashlib / SHA-256 | Fayl xeshini hisoblash |
| Watchdog | Fayl tizimi hodisalari |
| SQLite | Baseline va hodisalar |
| HMAC-SHA256 | Baseline yaxlitligini tekshirish |
| Tkinter / ttk | Desktop interfeys |
| Pytest | Avtomatlashtirilgan testlar |
| PyInstaller | Windows EXE yig'ish |

## O'rnatish

PowerShell'da loyiha papkasida:

```powershell
py -3.13 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
pytest -q
python run.py
```

Agar PowerShell virtual muhit skriptini ishga tushirishni bloklasa, joriy oynada `Set-ExecutionPolicy -Scope Process Bypass` buyrug'idan foydalanish mumkin.

## Loyiha tuzilmasi

- `src/fim_app/core` — xeshlash, skanerlash va monitoring
- `src/fim_app/storage` — SQLite ma'lumotlar bazasi
- `src/fim_app/security` — baseline va Windows xavfsizlik yordamchilari
- `src/fim_app/reports` — hisobot eksporti
- `src/fim_app/ui` — grafik interfeys
- `tests` — avtomatlashtirilgan testlar
- `docs` — arxitektura va sinov hujjatlari

## Keyingi tuzatishlar

1. Windows'da testlarni ishga tushirish va topilgan xatolarni tuzatish.
2. Baseline HMAC kalitini DPAPI/ACL bilan himoyalash.
3. Fon agenti va Windows Task Scheduler orqali ilova oynasi yopilganda monitoringni davom ettirish.
4. Administrator huquqlari va ruxsat berilmagan kataloglar uchun UI ogohlantirishlari.
5. Monitoringning move/delete edge-case holatlarini mustahkamlash.
6. Yakuniy xavfsizlik sinovlari va Windows EXE yig'ish.
