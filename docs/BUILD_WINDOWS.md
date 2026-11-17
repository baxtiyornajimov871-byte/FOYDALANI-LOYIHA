# INTEGRIX — Windows 11 build va release

Ushbu loyiha Windows release artefaktlarini mahalliy Windows 11 x64 kompyuterida yaratadi. GitHub Actions release build uchun talab qilinmaydi.

## Talablar

- Windows 11 x64.
- 64-bit Python 3.13.
- Git for Windows.
- EXE build uchun internet va PyPI paketlarini o'rnatish imkoniyati.
- To‘liq topshirish uchun Inno Setup 6 (joriy foydalanuvchi uchun `%LOCALAPPDATA%\\Programs\\Inno Setup 6` yoki umumiy `Program Files` katalogiga o'rnatilgan bo'lishi mumkin; build skripti ikkala joyni ham qidiradi).
- Virtual muhit, PyInstaller vaqtinchalik fayllari va yakuniy EXE uchun yetarli bo'sh joy.

## Manbani yangilash

PowerShell'da repo katalogiga o'ting:

```powershell
git checkout integration/upstream-adaptations-01
git pull origin integration/upstream-adaptations-01
```

Python versiyasini tekshiring:

```powershell
python --version
python -c "import struct; print(struct.calcsize('P') * 8)"
```

Kutiladigan natija: Python 3.13.x va 64 bit.

## To'liq test va build

PowerShell skript siyosati joriy oynada to'sqinlik qilsa:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

So'ng:

```powershell
.\scripts\build_windows.ps1
```

Skript avval `scripts/check_windows_build.ps1` orqali zarur loyiha fayllari, 64-bit Python 3.13, kamida 3 GB bo‘sh disk joyi va to‘liq release uchun Inno Setup 6 mavjudligini tekshiradi. Shundan keyin 64-bit Python 3.13 va `.venv` muhitini tekshiradi, `.[dev]` dependency'larini o'rnatadi (ReportLab PDF kutubxonasi va Unicode shriftlari ham paketlanadi), to'liq pytest to'plamini ishga tushiradi va testlar muvaffaqiyatli tugagandagina PyInstaller orqali `dist\INTEGRIX.exe` yaratadi. Inno Setup 6 majburiy: topilmasa yoki Setup artefakti yaratilmasa, skript xato bilan to‘xtaydi. EXE va Setup uchun SHA-256 checksum fayllari yoziladi.

Testlardan bittasi muvaffaqiyatsiz bo'lsa, skript EXE yaratishni davom ettirmaydi. Xatoni tuzatib, to'liq skriptni qayta ishga tushiring.

## Ixtiyoriy parametrlar

```powershell
.\scripts\build_windows.ps1 -SkipInstaller
```

Faqat portable EXE kerak bo'lsa installer bosqichini o'tkazadi. Bunday build topshirishga tayyor to‘liq release hisoblanmaydi.

```powershell
.\scripts\build_windows.ps1 -SkipTests -SkipInstaller
```

Faqat ishlab chiqish/debug uchun. Testlarni va Setup.exe bosqichini o'tkazib yuboradi; faqat portable EXE yaratiladi. `-SkipTests` parametrini `-SkipInstaller` siz ishlatish taqiqlangan. Bunday artefakt testdan o'tgan release hisoblanmaydi.

## Artefaktlar

- `dist\INTEGRIX.exe`
- `dist\INTEGRIX.exe.sha256`
- `dist\installer\INTEGRIX-Setup-0.7.0.exe`
- `dist\installer\INTEGRIX-Setup-0.7.0.exe.sha256`

To‘liq release build yakunida `scripts/collect_release_evidence.ps1` manifest va ikkala checksumni qayta tekshirib, Windows versiyasi/build raqami, commit, fayl versiyalari, SHA-256 va Authenticode holatini `dist\\RELEASE-EVIDENCE.json` ga yozadi. `-SkipInstaller` yoki `-SkipTests -SkipInstaller` portable/debug rejimlarida bu dalil fayli ataylab yaratilmaydi. O‘rnatish/uninstall, DPI, ruxsatlar va restore sinovlari avtomatik bajarilmaydi; hisobotda `NOT_RECORDED` bo‘lib qoladi.

Checksum'ni qayta hisoblab solishtiring:

```powershell
Get-FileHash .\dist\INTEGRIX.exe -Algorithm SHA256
Get-Content .\dist\INTEGRIX.exe.sha256
```

Setup checksum'ini ham xuddi shu tartibda tekshiring.

## O'rnatish va smoke test

1. EXE'ni oddiy foydalanuvchi sifatida ishga tushiring.
2. Installer bo'lsa, per-user o'rnatish va uninstall'ni tekshiring.
3. Dastur ochilishi, yopilishi va qayta ochilishini tekshiring.
4. Test katalogida fayl yaratish, o'zgartirish, ko'chirish va o'chirish hodisalarini tekshiring.
5. Etalon yaratish, jurnal yaxlitligi va shifrlangan backup tekshiruvini bajaring.
6. Fon kuzatuvi va Windows logon task'ini tekshiring.
7. DPAPI, ACL, Security 4663/SACL, restore va rollback uchun `docs/RELEASE_CHECKLIST.md` bandlarini bajaring.

## Release xavfsizligi

- EXE/Setup checksum'larini mustaqil solishtiring.
- Ommaviy tarqatishdan oldin ishonchli code-signing sertifikati bilan imzolang va imzoni tekshiring.
- Toza Windows 11 x64 profilida o'rnatish, ishga tushirish, yangilash va uninstall sinovini bajaring.
- Testlar, Windows funksional sinovlari, collector deployment va xavfsizlik tekshiruvlari tugamaguncha build'ni production-ready deb e'lon qilmang.


## Windows 11 va standart foydalanuvchi huquqlari bo‘yicha qo‘lda tekshiruv

Quyidagi tekshiruvlar Windows 11 kompyuterida bajariladi; GitHub Actions talab qilinmaydi.

1. INTEGRIX'ni odatiy standart foydalanuvchi hisobida ishga tushiring. Dastur administrator huquqini o‘zi so‘ramasligi kerak.
2. **Dastur haqida → Windows muhiti mosligi** orqali Windows versiyasi/build raqami, OS arxitekturasi, Python bitligi va administrator holatini ko‘ring.
3. Oddiy, foydalanuvchi o‘qiy oladigan test jildini tanlang va **Tanlangan jild ruxsatlarini tekshirish** tugmasini bosing. Natija oynani muzlatmasdan chiqishi kerak.
4. O‘qish huquqi berilmagan ichki jild mavjud bo‘lgan test daraxtida tekshiruv aniq ruxsat xatosi bilan yakunlanishi kerak; qisman ruxsat berilgan deb ko‘rsatilmasin.
5. Ramziy havola yoki junction orqali ko‘rsatilgan asosiy jild tanlanganda monitoring va fon avtomatik ishga tushishi rad etilishi kerak.
6. Yuqori DPI (125%, 150%, 200%) ekranlarda Per-Monitor DPI Awareness V2 yoki Windows fallback rejimi bilan asosiy oyna va yordamchi oynalar kesilmasdan ochilishi, tugmalar ko‘rinishi kerak.
7. Task Scheduler vazifasini standart foydalanuvchi huquqida yoqing va o‘chiring. Vazifa LIMITED huquq darajasida yaratilishi, administrator huquqi avtomatik talab qilinmasligi kerak.
8. Himoyalangan Windows kataloglariga kirish ruxsati yetarli bo‘lmasa, INTEGRIX UAC'ni chetlab o‘tmasligi yoki ACL'ni o‘zgartirmasligi; foydalanuvchiga aniq xabar berishi kerak.
9. Tekshiruvlardan so‘ng dastur qaydlari va hodisalar jurnalida ruxsat xatolari tushunarli qayd etilganini tekshiring.

**Eslatma:** ushbu ro‘yxat sinov rejasi. Hozircha haqiqiy Windows 11 qurilmasida bajarilgan deb hisoblanmaydi.


## Release manifest va yakuniy checksum tekshiruvi

Build muvaffaqiyatli tugagach, quyidagi fayllar yaratiladi:

- `dist\\INTEGRIX.exe.sha256` — portable dastur checksum'i.
- `dist\\installer\\INTEGRIX-Setup-0.7.0.exe.sha256` — installer checksum'i.
- `dist\\RELEASE-MANIFEST.json` — EXE va Setup nomi, hajmi, SHA-256, versiya, arxitektura va test holati.
- `dist\\pytest-results.xml` — to‘liq pytest natijalarining JUnit hisoboti.\n- `dist\\RELEASE-EVIDENCE.json` — Windows build muhiti, commit, Authenticode holati va artefakt xeshlarini qayd etuvchi avtomatik dalil hisoboti.

Yakuniy tekshiruv:

```powershell
.\\scripts\\verify_release.ps1 -RequireInstaller
```

Manifestni alohida tekshirish:

```powershell
.\\.venv\\Scripts\\python.exe scripts\\create_release_manifest.py --output dist\\RELEASE-MANIFEST.json --verify
```

Manifest xeshi artefaktlar aynan shu build'da yaratilganini tekshirishga yordam beradi; u code-signing sertifikati o‘rnini bosmaydi.


## Windows EXE versiya ma'lumotlari

PyInstaller `INTEGRIX.spec` ichidagi `build/version_info.txt` resursidan foydalanadi. EXE faylining Windows Properties → Details oynasida mahsulot nomi, ishlab chiqaruvchi va 0.7.0.0 versiyasi ko‘rinishi kerak. Bu resurs faylning raqamli imzosi emas.

## Build oldi tekshiruvini alohida bajarish

To‘liq topshirish paketi uchun:

```powershell
.\\scripts\\check_windows_build.ps1 -RequireInstaller
```

Faqat portable/debug build uchun Inno Setup talabi tekshirilmaydi:

```powershell
.\\scripts\\check_windows_build.ps1
```

Tekshiruv loyiha tarkibi, Python versiyasi/bitligi va bo‘sh disk joyini tekshiradi. Bu build yoki Windows runtime sinovi o‘rnini bosmaydi.
