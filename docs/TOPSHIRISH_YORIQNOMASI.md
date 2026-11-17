# INTEGRIX — topshirish va himoya qilish yo‘riqnomasi

## 1. Topshirishdan oldin

1. GitHub'dan `integration/upstream-adaptations-01` branch'ining eng so‘nggi holatini oling.
2. Windows 11 x64 kompyuterda Python 3.13 x64 va Inno Setup 6 o‘rnatilganini tekshiring.
3. `docs/BUILD_WINDOWS.md` bo‘yicha `scripts/build_windows.ps1` ni ishga tushiring.
4. To‘liq testlar muvaffaqiyatli tugaganini tekshiring. Test xatosi bo‘lsa release artefaktlari tayyor deb hisoblanmaydi.
5. `scripts/verify_release.ps1 -RequireInstaller` buyrug‘i bilan EXE, Setup va manifest SHA-256 qiymatlarini tekshiring.
6. `docs/RELEASE_CHECKLIST.md` dagi Windows 11 funksional va xavfsizlik sinovlarini bajaring.
7. Faqat real bajarilgan bandlarni belgilang. Bajarilmagan testni bajarildi deb ko‘rsatmang.

## 2. Topshiriladigan fayllar

- `INTEGRIX-Setup-0.7.0.exe` — asosiy o‘rnatish fayli.
- `INTEGRIX.exe` — ixtiyoriy portable nusxa.
- SHA-256 checksum fayllari va `RELEASE-MANIFEST.json` — artefakt yaxlitligini tekshirish uchun.
- `FOYDALANISH_QOLLANMASI.md` — foydalanuvchi qo‘llanmasi.
- `RELEASE_NOTES_0.7.0.md` — versiya imkoniyatlari va cheklovlari.
- Zarur bo‘lsa, `RELEASE_CHECKLIST.md` — sinovlar natijasi.

## 3. O‘rnatish

1. Setup faylini ishga tushiring.
2. INTEGRIX foydalanuvchi profilidagi Programs jildiga o‘rnatiladi; administrator huquqi talab qilinmasligi kerak.
3. O‘rnatish yakunida INTEGRIX'ni oching.
4. Dastur haqida bo‘limidan Windows muhitini tekshiring.
5. O‘zingiz yaratgan sinov jildida etalon yarating, kuzatuvni boshlang va fayl yaratish/o‘zgartirish/o‘chirish amallarini tekshiring.

## 4. Himoyada tushuntirish uchun

- SHA-256 fayl mazmunidagi o‘zgarishni aniqlaydi.
- HMAC etalon va hodisalar jurnalining soxtalashtirilishini aniqlashga yordam beradi.
- DPAPI maxfiy kalitni joriy Windows foydalanuvchisiga bog‘laydi.
- AES-256-GCM zaxira arxivlarini shifrlaydi va yaxlitligini tekshiradi.
- Watchdog fayl tizimidagi o‘zgarishlarni kuzatadi; davriy solishtirish o‘tkazib yuborilgan xabarlarni aniqlashga yordam beradi.
- INTEGRIX avtomatik antivirus yoki fayl bloklovchi emas; u yaxlitlik monitoringi va hodisalarni qayd etish vositasidir.

## 5. Topshirishdan oldingi taqiqlangan da'volar

- Windows 11 da sinovdan o‘tmagan bo‘lsa, “barcha Windows kompyuterlarda 100% ishlaydi” demang.
- Code-signing sertifikati bilan imzolanmagan faylni “raqamli imzolangan” demang.
- Testlar bajarilmagan bo‘lsa, “barcha testlar muvaffaqiyatli” demang.
- Collector yoki server alohida sozlanmagan bo‘lsa, “jonli masofaviy monitoring ishlayapti” demang.


## 6. Namoyish va sinov dalillari

- `docs/NAMOYISH_SENARIYSI.md` bo‘yicha faqat xavfsiz test jildida namoyish o‘tkazing.
- `docs/SINOV_NATIJALARI_SHABLONI.md` ni haqiqiy Windows kompyuteridagi natijalar bilan to‘ldiring.
- Testlar, Windows build, Setup va checksum natijalarini bitta hisobotda qayd eting.
- Sinov bajarilmagan bo‘lsa, “Bajarilmadi” deb belgilang; natijani taxmin qilmang.
