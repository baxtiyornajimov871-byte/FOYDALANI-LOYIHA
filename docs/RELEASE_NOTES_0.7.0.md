# INTEGRIX 0.7.0 — versiya qaydlari

## Dastur vazifasi

INTEGRIX Windows kompyuteridagi tanlangan jildlar fayllarining yaxlitligini SHA-256 xeshlar orqali nazorat qiladi, o‘zgarishlarni qayd etadi va foydalanuvchiga xavfsizlik ogohlantirishlarini ko‘rsatadi.

## Asosiy imkoniyatlar

- SHA-256 asosidagi fayl etaloni va haqiqiy vaqt monitoringi.
- HMAC bilan himoyalangan etalon, istisnolar va hodisalar jurnali.
- Windows DPAPI va ACL orqali mahalliy maxfiy kalitlarni himoyalash.
- AES-256-GCM bilan shifrlangan zaxira arxivlari va to‘liq tiklash/rollback.
- Shubhali ko‘p sonli fayl o‘zgarishlarini aniqlash.
- CSV, JSON, HTML va PDF hisobotlari.
- To‘qqiz bo‘limli o‘zbekcha grafik boshqaruv oynasi.
- Fon kuzatuvi va Windows tizimiga kirishda avtomatik boshlash.
- Windows muhiti, arxitektura, administrator holati va jild ruxsatlari diagnostikasi.

## 0.7.0 tayyorlanishidagi muhim yaxshilanishlar

- Sozlamalarda dastur va fon jarayoni qaydlarini xavfsiz ochish.
- Reparse-point va ramziy havola manzillarini tekshirish.
- Windows 11 build va Python arxitekturasini aniqlash.
- Per-Monitor DPI Awareness V2 va moslik fallback'lari.
- Tanlangan jilddagi katalog ro‘yxati bilan birga oddiy fayllarni o‘qish handle'ini ham tekshirish.
- Windows installer'ini standart foydalanuvchi huquqida o‘rnatishga moslash.
- Release EXE va Setup uchun SHA-256 manifest yaratish va qayta tekshirish.

## Xavfsizlik chegaralari

- INTEGRIX fayl o‘zgarishini aniqlaydi; zararli jarayonni avtomatik bloklamaydi.
- Himoyalangan Windows ACL yoki UAC qoidalarini chetlab o‘tmaydi va o‘zgartirmaydi.
- Jarayon nomi/PID faqat Windows Security 4663 auditi sozlanganida ishonchli aniqlanishi mumkin.
- Lokal HMAC himoyasi ma’lumotlar bazasi va uning himoya fayli birgalikda eski nusxaga almashtirilgan holatdagi barcha rollback hujumlarini mustaqil server bo‘lmagan holda kafolatli aniqlamaydi.
- Masofaviy collector asosiy offline ilovaning ishlashi uchun shart emas.

## Release holati

Ushbu hujjat dastur funksiyalarini tavsiflaydi, ammo o‘zi build yoki test muvaffaqiyatli o‘tganini bildirmaydi. EXE/Setup yaratish uchun Windows 11 x64, Python 3.13 x64 va Inno Setup 6 talab qilinadi. Release faqat to‘liq pytest, EXE/Setup build, checksum tekshiruvi va Windows 11 amaliy sinovlari bajarilgandan keyin topshirishga tayyor deb e'lon qilinadi.

## Artefaktlar

- `dist/INTEGRIX.exe`
- `dist/INTEGRIX.exe.sha256`
- `dist/installer/INTEGRIX-Setup-0.7.0.exe`
- `dist/installer/INTEGRIX-Setup-0.7.0.exe.sha256`
- `dist/RELEASE-MANIFEST.json`


## Build va topshirish tayyorgarligi

- Windows build oldi tekshiruvi: zarur manba fayllari, Python 3.13 x64, kamida 3 GB bo‘sh joy va Inno Setup 6 mavjudligini tekshiradi.
- Release manifestida artefakt nomi, hajmi, SHA-256, arxitektura va testlar holati qayd etiladi.
- Testsiz build Setup.exe topshirish release'i sifatida tasdiqlanmaydi.\n- Build natijalari uchun `RELEASE-EVIDENCE.json` avtomatik yaratiladi; u Windows muhiti, commit, Authenticode holati va artefakt xeshlarini qayd etadi.\n- Build testlardan oldin eski EXE/Setup/manifest/dalil fayllarini tozalaydi; test xatosidan keyin eski artefaktlar yangi release deb adashtirilmaydi.
- Taqdimot rejasi, himoya savol-javoblari va topshirish paketi tarkibi bo‘yicha o‘zbekcha hujjatlar qo‘shildi.

**Holat eslatmasi:** hujjatlar va build kontrakti kod darajasida tayyorlanmoqda. Haqiqiy Windows 11 build, pytest natijasi, Setup o‘rnatish va amaliy xavfsizlik sinovlari bajarilgandan keyingina release to‘liq tekshirilgan hisoblanadi.

## Yakuniy build oqimi — qo‘shimcha mustahkamlash

- To‘liq pytest ishga tushirilganda yangi `dist/pytest-results.xml` JUnit hisoboti yoziladi; release dalil fayli testlar soni, xato/muvaffaqiyatsizliklar soni va hisobot SHA-256 qiymatini qayd etadi.
- Portable/debug rejimlarida to‘liq release dalili yaratilmaydi; bu rejimlar topshirish release'i bilan adashtirilmaydi.
