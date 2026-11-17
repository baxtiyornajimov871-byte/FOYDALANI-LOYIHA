# INTEGRIX — Windows o‘rnatuvchi faylini yaratish

Qo‘llab-quvvatlanadigan yig‘ish muhiti: Windows 10/11 x64 va 64 bitli Python 3.13.

## Yig‘ish tartibi

Loyiha asosiy katalogida PowerShell oynasini oching:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\build_windows.ps1
```

Skript quyidagi ishlarni ketma-ket bajaradi:

1. Alohida `.venv` muhitini yaratadi va zarur kutubxonalarni o‘rnatadi.
2. To‘liq avtomatlashtirilgan sinovlar to‘plamini ishga tushiradi.
3. INTEGRIX dastur belgisi faylini yaratadi.
4. Mustaqil ishlaydigan `dist\INTEGRIX.exe` faylini yig‘adi.
5. Inno Setup 6 yordamida `dist\installer\INTEGRIX-Setup-0.7.0.exe` o‘rnatuvchisini yaratadi.
6. EXE va o‘rnatuvchi uchun SHA-256 nazorat yig‘indilarini yozadi.

**To‘liq topshirish yig‘masi uchun Inno Setup 6 majburiy.** U topilmasa yoki Setup fayli yaratilmasa, skript muvaffaqiyatli tugadi deb ko‘rsatmaydi.

Faqat ishlab chiqish vaqtida testlarni ataylab o‘tkazib yuborish:

```powershell
.\scripts\build_windows.ps1 -SkipTests
```

Bu parametr bilan yaratilgan fayl sinovdan o‘tgan release hisoblanmaydi.

Faqat portable EXE yig‘ish:

```powershell
.\scripts\build_windows.ps1 -SkipInstaller
```

Bu ham to‘liq topshirish yig‘masi emas.

## O‘rnatish va ruxsatlar

O‘rnatuvchi joriy foydalanuvchi profili uchun ishlaydi va odatda `%LOCALAPPDATA%\Programs\INTEGRIX` ichiga o‘rnatadi. Administrator huquqini talab qilmaydi. Dastur ham oddiy foydalanuvchi huquqida (`asInvoker`) ishlaydi; Windows UAC himoyasini chetlab o‘tmaydi va o‘ziga yashirincha administrator huquqi bermaydi.

INTEGRIX o‘zining maxfiy ma’lumotlar katalogi va kalit fayllarini himoyalaydi. Windows tizim kataloglariga kirish amaldagi ACL qoidalariga bog‘liq; ruxsat yetarli bo‘lmasa, foydalanuvchi ruxsat berilgan boshqa jildni tanlashi yoki Windows ko‘rsatgan ruxsat jarayonini tasdiqlashi kerak bo‘lishi mumkin.

O‘chirish jarayoni mavjud `%LOCALAPPDATA%\FIM` ma’lumotlar katalogini ataylab saqlab qoladi. Unda SQLite bazasi, DPAPI kalitlari va audit jurnali mavjud. Ushbu katalogni qo‘lda ko‘chirish yoki o‘chirish ishonchli tarixni tiklab bo‘lmasligiga olib kelishi mumkin.

## Yakuniy Windows tekshiruvi

Toza Windows 11 x64 foydalanuvchi profilida quyidagilarni tekshiring:

- Dastur birinchi marta ochilishi, yopilishi va qayta ochilishi.
- Etalon yaratish va haqiqiy vaqtda fayl kuzatuvi.
- Fon kuzatuvi va tizimga kirishda avtomatik boshlash.
- Shifrlangan zaxira nusxasini tekshirish va to‘liq tiklash.
- DPAPI, fayl ruxsatlari (ACL) va Windows Security 4663 hodisalari.
- O‘rnatish, o‘chirish va qayta o‘rnatishdan keyin foydalanuvchi audit ma’lumotlari saqlanishi.

Ommaviy tarqatishdan oldin EXE va Setup fayllarini ishonchli code-signing sertifikati bilan imzolang. Imzosiz fayllar Windows SmartScreen ogohlantirishini ko‘rsatishi mumkin.

Batafsil bosqichlar: [yakuniy validatsiya qo‘llanmasi](../docs/FINAL_VALIDATION_RUNBOOK.md) va [release tekshiruv ro‘yxati](../docs/RELEASE_CHECKLIST.md).
