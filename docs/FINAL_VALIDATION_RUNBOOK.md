# INTEGRIX 0.7.0 — yakuniy validatsiya (5 majburiy + 1 ixtiyoriy bosqich)

Bu runbook kod tayyorligi bilan amalda tekshirilgan release'ni ajratadi. Belgilar faqat dalil saqlangandan keyin qo'yiladi. Sinovlar faqat alohida test katalogi va alohida collector instansiyasida bajariladi; haqiqiy foydalanuvchi ma'lumotlari ustida restore/rollback tajribasi o'tkazilmaydi.

## 1. To'liq pytest

Windows 11 x64, Python 3.13 x64 muhitida repo ildizidan:

```powershell
git checkout integration/upstream-adaptations-01
git pull origin integration/upstream-adaptations-01
.\scripts\build_windows.ps1
```

Skript testlar muvaffaqiyatsiz bo'lsa release EXE yaratishni to'xtatishi kerak. Natijadan pytest jami/pass/fail/skip soni va xato traceback'larini saqlang. Faqat testlar muvaffaqiyatli tugaganidan keyin keyingi bosqichga o'ting.

Alohida diagnostika uchun:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## 2. DPAPI, ACL va Security 4663

- Testni Windows'dagi oddiy, alohida foydalanuvchi profilida bajaring.
- DPAPI bilan yaratilgan backup ayni profil ostida tiklanishini tekshiring.
- Backup nusxasini boshqa Windows profilida ochish rad etilishini tekshiring.
- DB, kalit, cursor va recovery kataloglarining DACL'ini tekshiring: faqat kutilgan joriy foydalanuvchi va SYSTEM huquqlari bo'lishi kerak.
- Alohida sinov katalogi uchun Audit File System policy va SACL sozlang.
- Faylni o'zgartirib, Event Viewer → Windows Logs → Security ichida mos 4663 hodisasini tekshiring.
- Mos hodisa bo'lmagan holatda jarayon nomi/PID taxmin qilinmasligi kerak.

Dalil: Windows versiyasi, foydalanuvchi SID'i, ACL eksporti va 4663 event XML'ini maxfiy yo'llar/tokennarsiz saqlang.

## 3. Restore va rollback uzilish sinovlari

Faqat vaqtinchalik test katalogi va test DB nusxasidan foydalaning.

- Yaxshi backup'dan to'liq restore.
- Install bosqichining har bir nuqtasida xatoni majburan yuzaga keltirish.
- Restore vaqtida jarayonni to'xtatish va qayta ishga tushganda recovery manifest bo'yicha holatni tiklash.
- Rollback muvaffaqiyatli tugashi va rollbackning o'zi xato bergan holatni alohida tekshirish.
- Har bir holatdan so'ng fayllarning SHA-256 qiymatlarini oldindan olingan kutilgan manifest bilan solishtirish.
- Buzilgan header, GCM tag, manifest imzosi va noto'g'ri kalit bilan restore rad etilishini tekshirish.

Sinovdan oldin test katalogining mustaqil nusxasini oling. Asl foydalanuvchi DB yoki real backup'ni ataylab buzib sinamang.

## 4. 1 000+ faylli monitoring va jurnal yuklamasi

- Alohida vaqtinchalik katalogda kamida 1 500 kichik fayl yarating.
- Kuzatish yoqilganida fayllarning bir qismini yarating, o'zgartiring, ko'chiring va o'chiring.
- Queue overflow/reconciliation tiklanishini tekshiring.
- Jurnal o'sib borganda qidiruv, filtrlash, dashboard yangilanishi va yopilishdagi worker drain'ni kuzating.
- Yakunda diskdagi haqiqiy holat va baseline/jurnal holatini solishtiring.
- CPU, RAM, umumiy vaqt, qayd etilmagan yoki takrorlangan hodisalarni yozib boring.

## 5. Ixtiyoriy: masofaviy audit TLS sinovi

- Avval collector'ni localhost yoki alohida sinov hostida ishga tushiring; internetga ochiq qilinmasin.
- Test sertifikati faqat lokal sinov uchun; production'da host nomiga mos ishonchli sertifikat ishlating.
- Secret'ni repozitoriyga yoki buyruq tarixiga yozmang; xavfsiz environment/secret store'dan bering.
- To'g'ri batch, qayta yuborilgan batch, o'zgartirilgan replay, noto'g'ri token/HMAC, TLS sertifikat xatosi, tarmoq uzilishi va collector restart'ni tekshiring.
- Collector qayta ishga tushgach eventlar va HMAC zanjiri saqlanganini tasdiqlang.
- Sinov tugagach vaqtinchalik sertifikat, token va DB'ni xavfsiz o'chiring.

Production deploy uchun alohida host, firewall, service manager, monitoring, rate limit va off-host backup talab qilinadi; lokal TLS testi deployment hisoblanmaydi.

## 6. EXE va Setup build/install/uninstall

`.\scripts\build_windows.ps1` testlar o'tganidan keyin portable EXE yaratadi. Inno Setup 6 majburiy: topilmasa yoki Setup artefakti yaratilmasa, to'liq release build xato bilan to'xtaydi.

- `dist\INTEGRIX.exe` va mavjud Setup faylining SHA-256 checksum'larini tekshiring.
- EXE'ni oddiy foydalanuvchi sifatida ishga tushiring.
- Setup'ni test Windows profiliga o'rnating, dasturni oching/yoping/qayta oching.
- Test fayllar bilan monitoring, backup va audit ko'rinishini tekshiring.
- Uninstall/reinstall'dan keyin `%LOCALAPPDATA%\FIM` ma'lumotlari saqlanishini tasdiqlang.
- Toza Windows 11 x64 profilida yakuniy install/uninstall sinovini takrorlang.
- Ommaviy tarqatishdan oldin trusted code-signing sertifikati bilan imzolang.

## Natija qaydi

Har bir bosqich uchun quyidagilarni yozing:

- Sana/vaqt va Windows build:
- INTEGRIX branch va commit SHA:
- Bosqich raqami:
- PASS / FAIL / BLOCKED:
- Dalil fayllari (log, screenshot, event XML, checksum):
- Xato va tuzatish commit'i:

Mahalliy Windows ilovasini topshirish uchun 1–4 va 6-bosqichlar PASS bo‘lishi kerak. 5-bosqichdagi masofaviy audit collector ixtiyoriy: offline INTEGRIX topshirig‘i uchun server yoki TLS deploy talab qilinmaydi. PR merge qilinmaydi; merge alohida aniq ruxsat talab qiladi.
