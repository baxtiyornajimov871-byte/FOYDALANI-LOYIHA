# INTEGRIX — Windows 11 build va release

Ushbu loyiha Windows release artefaktlarini mahalliy Windows 11 x64 kompyuterida yaratadi. GitHub Actions release build uchun talab qilinmaydi.

## Talablar

- Windows 11 x64.
- 64-bit Python 3.13.
- Git for Windows.
- EXE build uchun internet va PyPI paketlarini o'rnatish imkoniyati.
- Installer kerak bo'lsa Inno Setup 6 (joriy foydalanuvchi uchun `%LOCALAPPDATA%\\Programs\\Inno Setup 6` yoki umumiy `Program Files` katalogiga o'rnatilgan bo'lishi mumkin; build skripti ikkala joyni ham qidiradi).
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

Skript 64-bit Python 3.13 va `.venv` muhitini tekshiradi, `.[dev]` dependency'larini o'rnatadi, to'liq pytest to'plamini ishga tushiradi va testlar muvaffaqiyatli tugagandagina PyInstaller orqali `dist\INTEGRIX.exe` yaratadi. Inno Setup 6 topilsa `dist\installer\INTEGRIX-Setup-0.7.0.exe` ham yaratiladi. EXE va mavjud installer uchun SHA-256 checksum fayllari yoziladi.

Testlardan bittasi muvaffaqiyatsiz bo'lsa, skript EXE yaratishni davom ettirmaydi. Xatoni tuzatib, to'liq skriptni qayta ishga tushiring.

## Ixtiyoriy parametrlar

```powershell
.\scripts\build_windows.ps1 -SkipInstaller
```

Faqat portable EXE kerak bo'lsa installer bosqichini o'tkazadi.

```powershell
.\scripts\build_windows.ps1 -SkipTests
```

Faqat ishlab chiqish/debug uchun. Testlarni o'tkazib yuboradi; bunday artefakt testdan o'tgan release hisoblanmaydi.

## Artefaktlar

- `dist\INTEGRIX.exe`
- `dist\INTEGRIX.exe.sha256`
- Agar Inno Setup 6 mavjud bo'lsa: `dist\installer\INTEGRIX-Setup-0.7.0.exe`
- Agar installer yaratilgan bo'lsa: `dist\installer\INTEGRIX-Setup-0.7.0.exe.sha256`

Checksum'ni qayta hisoblab solishtiring:

```powershell
Get-FileHash .\dist\INTEGRIX.exe -Algorithm SHA256
Get-Content .\dist\INTEGRIX.exe.sha256
```

Installer mavjud bo'lsa, xuddi shu tekshiruvni installer fayli uchun ham bajaring.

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
