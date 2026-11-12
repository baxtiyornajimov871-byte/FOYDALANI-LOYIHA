# FIM — Fayl yaxlitligini monitoring qilish tizimi

**Loyiha mavzusi:** Kritik tizim fayllari o‘zgarishini kriptografik xesh-funksiyalar yordamida real vaqt rejimida kuzatuvchi File Integrity Monitoring (FIM) dasturini ishlab chiqish.

FIM — tanlangan fayl va papkalardagi yaratilish, o‘zgartirish, o‘chirish hamda nomini o‘zgartirish hodisalarini kuzatadigan Windows ish stoli dasturi. Dastur SHA-256 yordamida fayllarning raqamli xeshini hisoblaydi, avvalgi holat bilan solishtiradi va hodisalarni jurnalga yozadi.

## Maqsad va imkoniyatlar
- Tanlangan papkalarni kuzatuv ro‘yxatiga qo‘shish va olib tashlash.
- Dastlabki holat (baseline) yaratish va SHA-256 xeshlarini saqlash.
- Watchdog orqali fayl tizimi hodisalarini real vaqt rejimida kuzatish.
- Yangi, o‘zgargan, o‘chirilgan va nomi o‘zgargan fayllarni aniqlash.
- Hodisalarni vaqt, yo‘l va hodisa turi bilan SQLite bazasida qayd etish.
- O‘zbek tilidagi zamonaviy dark dashboard.
- Hodisalarni filtrlash va CSV hisobotga eksport qilish.
- Baseline yaxlitligini tekshirish va xatolarni qayd etish.

## Texnologiyalar
| Texnologiya | Vazifasi |
|---|---|
| Python 3.11+ | Asosiy dasturlash tili |
| SHA-256 (hashlib) | Fayl xeshini hisoblash |
| Watchdog | Fayl tizimidagi real vaqt hodisalari |
| SQLite | Baseline va hodisalar bazasi |
| Tkinter / ttk | Grafik interfeys |
| Pytest | Avtomatlashtirilgan testlar |
| PyInstaller | Windows EXE yig‘ish |

## Loyiha tuzilmasi
- src/fim_app/core — xeshlash, skanerlash va monitoring
- src/fim_app/storage — SQLite ma'lumotlar bazasi
- src/fim_app/security — baseline yaxlitligini tekshirish
- src/fim_app/reports — hisobot eksporti
- src/fim_app/ui — o‘zbekcha dark dashboard
- src/fim_app/config — sozlamalar
- tests — avtomatlashtirilgan testlar
- docs — arxitektura va sinov hujjatlari
- data, logs — mahalliy ma'lumotlar va jurnallar

## O‘rnatish
PowerShell'da:
    
    py -3.11 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    python run.py

## Muhim xavfsizlik eslatmalari
- SHA-256 o‘zgarishni aniqlaydi, lekin faylni o‘zi himoyalamaydi.
- Baseline ma'lumotlari ham himoyalanishi kerak. Aks holda tajovuzkor fayl bilan birga baseline'ni ham almashtirishi mumkin.
- Dastur hodisani aniqlaydi; o‘zgarishni avtomatik bloklash yoki faylni tiklash hozircha loyiha doirasiga kirmaydi.
- Dastlab monitoring foydalanuvchi tanlagan papkalarda ishlaydi.

## Ish rejasi
1. Loyiha skeleti va arxitektura.
2. SHA-256 xeshlash va dastlabki skanerlash.
3. SQLite baseline va hodisalar jurnali.
4. Real vaqt monitoringi.
5. Dark dashboard va boshqaruv oynasi.
6. CSV hisobot, testlar va xavfsizlik tekshiruvlari.
7. Windows uchun EXE va loyiha hujjatlari.

**Holat:** boshlang‘ich loyiha tuzilmasi yaratildi; funksiyalar bosqichma-bosqich ishlab chiqiladi.
