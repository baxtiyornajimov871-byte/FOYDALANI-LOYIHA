# INTEGRIX — topshirish paketi tarkibi

## 1. Yakuniy topshirish papkasi

Taqdim etishdan oldin quyidagi tuzilmani yarating. Bu tavsiya etilgan papka tuzilmasi; fayllarni faqat real yaratilganidan keyin joylashtiring.

    INTEGRIX-0.7.0-TOPSHIRISH/
    ├── 01-Dastur/
    │   ├── INTEGRIX-Setup-0.7.0.exe
    │   ├── INTEGRIX.exe
    │   ├── RELEASE-MANIFEST.json\n    │   ├── RELEASE-EVIDENCE.json\n    │   ├── pytest-results.xml
    │   ├── INTEGRIX.exe.sha256
    │   └── installer/
    │       └── INTEGRIX-Setup-0.7.0.exe.sha256
    ├── 02-Hujjatlar/
    │   ├── FOYDALANISH_QOLLANMASI.md
    │   ├── RELEASE_NOTES_0.7.0.md
    │   ├── TOPSHIRISH_YORIQNOMASI.md
    │   ├── SINOV_NATIJALARI_SHABLONI.md
    │   ├── NAMOYISH_SENARIYSI.md
    │   ├── HIMOYA_SAVOL_JAVOB.md
    │   └── TAQDIMOT_REJASI.md
    └── 03-Dalillar/
        ├── sinov-hisoboti.pdf
        ├── dashboard.png
        ├── monitoring.png
        ├── hodisalar.png
        ├── xavfsizlik-markazi.png
        └── backup-hisoboti.png

## 2. Majburiy topshirish dalillari
- [ ] EXE va Setup real Windows 11 x64 muhitida yig‘ilgan.
- [ ] To‘liq pytest natijasi saqlangan.
- [ ] RELEASE-MANIFEST.json ichida tests_passed=true.
- [ ] EXE va Setup SHA-256 tekshiruvlari muvaffaqiyatli.\n- [ ] RELEASE-EVIDENCE.json haqiqiy Windows build muhitidan yaratilgan.
- [ ] O‘rnatish, ishga tushirish va uninstall sinovlari bajarilgan.
- [ ] Windows 11 DPI, ruxsatlar va Task Scheduler sinovlari qayd etilgan.
- [ ] Zaxira va to‘liq tiklash sinovlari qayd etilgan.
- [ ] Sinov hisoboti sana, Windows build va commit bilan to‘ldirilgan.
- [ ] Skrinshotlar haqiqiy dasturdan olingan.
- [ ] Himoyadagi barcha da'volar sinov daliliga mos.

## 3. Tarqatishdan oldingi tekshiruv
1. Release papkasini yangi bo‘sh joyga ko‘chiring.
2. scripts/verify_release.ps1 -RequireInstaller buyrug‘ini loyiha ildizida ishga tushiring.
3. Manifest va checksum fayllarini artefaktlar bilan solishtiring.
4. Setup'ni oddiy foydalanuvchi profilida o‘rnating va oching.
5. Sinov hisobotining nusxasini release papkasiga joylang.

## 4. Maxfiy ma'lumotlar
Topshirish paketiga quyidagilarni kiritmang:
- DPAPI/HMAC maxfiy kalitlari;
- remote audit tokenlari va server private key;
- foydalanuvchining shaxsiy hujjatlari yoki ma'lumotlar bazasi;
- ishlab chiqish muhitidagi .venv, vaqtinchalik build fayllari va debug loglar.

## 5. Release dalillari\n\n`RELEASE-EVIDENCE.json` build yakunida manifest va checksum tekshiruvlaridan so‘ng yaratiladi. Unda Windows build, commit, fayl versiyalari, Authenticode holati va artefakt xeshlari qayd etiladi. Qo‘lda bajariladigan sinovlar ataylab `NOT_RECORDED` holatida qoladi; ularni faqat haqiqiy sinovdan keyin alohida hisobotda tasdiqlang.\n\n## 6. Hozirgi holat
Ushbu hujjat topshirish tarkibi uchun shablon. EXE, Setup, sinov hisoboti va skrinshotlar real yaratilmaguncha ularni tayyor deb hisoblamang.

**Muhim:** `RELEASE-EVIDENCE.json` faqat to‘liq testli EXE+Setup release build'da yaratiladi. `-SkipInstaller` yoki testlarni o‘tkazib yuboruvchi debug build topshirish paketi hisoblanmaydi.
