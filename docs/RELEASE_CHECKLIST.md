# INTEGRIX 0.7.0 — yakuniy release tekshiruv ro'yxati

Ushbu ro'yxat kod tayyorligini real Windows release bilan aralashtirmaslik uchun yozilgan. Belgilanmagan bandlar bajarilgan deb hisoblanmaydi.

## 1. Mahalliy Windows build

- [ ] `integration/upstream-adaptations-01` branch'ining oxirgi commit'ini oling.
- [ ] 64-bit Python 3.13 o'rnatilganini tekshiring.
- [ ] PowerShell'da `Set-ExecutionPolicy -Scope Process Bypass` bajaring.
- [ ] `.\scripts\build_windows.ps1` ishga tushiring.
- [ ] Pytest to'liq muvaffaqiyatli o'tganini tekshiring; xato bo'lsa EXE/Setup yaratilmasligi kerak.
- [ ] `dist\INTEGRIX.exe` yaratilganini tekshiring.
- [ ] `dist\installer\INTEGRIX-Setup-0.7.0.exe` yaratilganini tekshiring; Setup bo‘lmasa release topshirishga tayyor emas.
- [ ] `dist\RELEASE-MANIFEST.json` va `dist\RELEASE-EVIDENCE.json` tekshiruvdan o‘tganini tasdiqlang.

## 2. Windows 11 funksional sinovlar

- [ ] INTEGRIX oddiy foydalanuvchi sifatida ochiladi; per-user o'rnatish UAC talab qilmaydi.
- [ ] Oddiy foydalanuvchi o‘qiy oladigan Windows himoyalangan katalogi faqat joylashuvi sababli administrator talab qilmaydi; amaldagi ACL tekshiriladi.
- [ ] Haqiqatan ruxsat berilmagan ichki katalogda etalon qisman yozilmaydi; dastur UAC/ACL himoyasini chetlab o‘tmaydi va ruxsatni o‘zboshimchalik bilan o‘zgartirmaydi.
- [ ] Birinchi ochilish, yopish, qayta ochish va bitta instance cheklovi ishlaydi.
- [ ] Yuqori DPI va turli ekran o'lchamlarida oyna to'g'ri joylashadi, logotip ko'rinadi.
- [ ] Tasdiqlangan maketdagi barcha 9 bo‘lim, ranglar, faol menyu belgisi va vertikal aylantirish tekshiriladi.
- [ ] Fayllar ro‘yxatida izlash, 500 tadan sahifalash, gorizontal aylantirish va o‘ng tugma menyusi tekshiriladi.
- [ ] Bitta faylni alohida SHA-256 tekshirish va to‘liq jild solishtiruvi sinovdan o‘tkaziladi.
- [ ] To‘liq solishtirishda yangi/o‘zgargan/o‘chirilgan fayllar qayd etiladi; qisman skan natijasi yozilmaydi va etalon avtomatik yangilanmaydi.
- [ ] Uzoq tekshiruvlar vaqtida progress ko‘rsatkichi ishlaydi, oyna javob beradi va tekshiruv tugamaguncha xavfli amallar bloklanadi.
- [ ] Boshqaruv panelidagi so‘nggi 24 soat yuqori xavfli hodisalar hisoblagichi tekshiriladi.
- [ ] Fayl yaratish, o'zgartirish, append, o'chirish va ko'chirish to'g'ri qayd etiladi.
- [ ] Yangi katalog, ichidagi mavjud fayllar, katalog ko'chishi va o'chishi tekshiriladi.
- [ ] 1 000+ faylli burst, queue overflow, qayta reconciliation va UI yopilishidagi worker drain tekshiriladi.
- [ ] Doimiy yozilayotgan yoki xeshlash vaqtida tinimsiz o‘zgarayotgan faylda qayta urinishlar tugasa, `ERROR` hodisasi yozilishi va to‘liq qayta solishtirish avtomatik boshlanishi tekshiriladi.
- [ ] Kuzatilayotgan root o'chirilishi, boshqa katalog bilan ayni yo'lga almashtirilishi va reparse yo'lga aylanishi xavfsiz to'xtash bilan yakunlanadi.
- [ ] Faqat ACL/permission o'zgarishi alohida hodisa sifatida hozircha qayd etilmasligi hujjatlashtirilgan; bu imkoniyat alohida talab sifatida rejalashtiriladi.

## 3. Windows xavfsizlik sinovlari

- [ ] DPAPI kaliti ayni Windows foydalanuvchisida ochiladi; boshqa profil/kalit bilan tiklash rad etiladi.
- [ ] AES-256-GCM backup shifrlash/tiklash sinovi, buzilgan header/tag, xato kalit va tampering rad etiladi.
- [ ] To'liq restore, har bir protected file install failure, rollback va rollback-failure recovery alohida tekshiriladi.
- [ ] ACL faqat joriy foydalanuvchi va SYSTEM huquqlarini qoldirishini tekshiring.
- [ ] Security 4663 audit policy va tanlangan katalog SACL sozlang; Event Viewer'da hodisani ko'ring.
- [ ] Mos 4663 hodisasi bo'lganda jarayon nomi/PID aniqlanadi; mos hodisa bo'lmasa dastur taxmin qilmaydi.
- [ ] INTEGRIX logon task yaratish, eski FIM task'larini migratsiya qilish va o'chirish tekshiriladi.
- [ ] Avtomatik boshlash holati Windows Task Scheduler'dan haqiqiy o‘qiladi; ruxsat xatosi «O‘chiq» deb ko‘rsatilmaydi.
- [ ] Audit jurnaliga yozish xatosida monitoring to‘xtaydi va JOURNAL_WRITE_ERROR kritik ogohlantirishi ko‘rsatiladi.
- [ ] Setup uninstall/reinstall'dan keyin `%LOCALAPPDATA%\FIM` DB, DPAPI kaliti va audit tarixi saqlanadi.
- [ ] Setup uninstall paytida INTEGRIX va eski FIM logon vazifalari Task Scheduler'dan olib tashlanadi; vazifa qolib ketmaydi.

## 4. Ixtiyoriy masofaviy audit yig‘uvchisi — OFFLINE loyiha uchun shart emas

INTEGRIX’ning asosiy Windows ilovasi mahalliy ishlaydi. Universitet topshirig‘ini bajarish, o‘rnatish va himoya qilish uchun server, internet, Render yoki masofaviy baza talab qilinmaydi. Quyidagi bandlar faqat kelajakda alohida masofaviy audit infratuzilmasi qo‘shilsa qo‘llanadi; ularni asosiy release mezoni deb hisoblamang.


- [ ] Collector alohida host yoki server hisobida joylashtiriladi.
- [ ] Collector DB va `.hmac.key` uchun faqat collector fayllari bo'lgan alohida katalog ishlatiladi.
- [ ] TLS sertifikat/private key haqiqiy, host nomiga mos va private key ACL/mode bilan himoyalangan.
- [ ] Token secret manager yoki xavfsiz environment orqali beriladi; repozitoriyga yozilmaydi.
- [ ] Firewall faqat ishonchli agent manzillarini qabul qiladi; standart bind `127.0.0.1`.
- [ ] To'g'ri batch, takroriy batch, o'zgartirilgan replay, xato HMAC, TLS xato, tarmoq uzilishi va server restart tekshiriladi.
- [ ] Duplicate JSON key, noto'g'ri/timezone'siz timestamp, noto'g'ri device ID, ikki Content-Length, Transfer-Encoding, compressed body va to'liq kelmagan body rad etilishi tekshiriladi.
- [ ] TLS ClientHello/handshake vaqt chegarasi, noto'g'ri sertifikat/private key, parallel worker limiti va server shutdown/restart holatlari tekshiriladi.
- [ ] `max_body_bytes` (1 KiB–1 MiB), worker limiti (1–64), sender batch hajmi (1–100) va timeout noto'g'ri turlar/chegaralarda fail-closed bo'lishi tekshiriladi.
- [ ] Collector DB + integrity key shifrlangan off-host backup qilinadi; mustaqil checkpoint/immutability butun snapshot rollback xavfiga qarshi belgilanadi.
- [ ] Service manager, log rotation/monitoring, rate limit va retention siyosati hosting qatlamida sozlanadi.

## 5. Tarqatish — mahalliy Windows ilovasi

- [ ] EXE va Setup trusted code-signing sertifikati bilan imzolanadi.
- [ ] Build skripti yaratgan `dist\\INTEGRIX.exe.sha256` checksum fayli EXE bilan solishtirib tekshiriladi.
- [ ] Setup faylining `.sha256` checksum faylini ham tekshiring.
- [ ] Release notes tayyorlanadi.
- [ ] Toza Windows 11 x64 profilida Setup o'rnatish va uninstall qayta tekshiriladi.
- [ ] `docs/RELEASE_NOTES_0.7.0.md` va `docs/TOPSHIRISH_YORIQNOMASI.md` topshirish to‘plamiga kiritiladi.
- [ ] Release faqat barcha majburiy bandlar tasdiqlangandan keyin e'lon qilinadi.

## Hozirgi cheklovlar

- GitHub Actions hosted runner'lari oldingi urinishlarda job step'larini boshlamadi; workflow manual-only optional portable testga o'tkazilgan.
- Windows DPAPI, haqiqiy ACL, Security 4663/SACL va installer amaliy sinovi hali mahalliy Windows 11'da bajarilishi kerak.
- Collector alohida deploy qilinadi; repo o'zi server hosting, service manager, to'liq rate limiter/DDoS protection, backup retention yoki code-signing sertifikatini bermaydi.
- Render'dagi web panel hozircha ko‘rish maketi; Windows agent bilan jonli telemetriya ko‘prigi hali ulanmagan. Ommaviy preview'ga haqiqiy fayl manzillari yoki xavfsizlik hodisalarini yubormang; avval agent token autentifikatsiyasi va TLS oqimi to‘liq sinovdan o‘tkazilishi shart.
- Ommaviy `/api/state` faqat maxfiylashtirilgan ko‘rsatkichlarni qaytaradi; to‘liq agent hisobotlari alohida Bearer token bilan himoyalangan. Web preview'ning maxfiylik va token testlari release oldidan bajarilishi shart.
- HTTP worker soni va request body hajmi cheklangan, ammo internetga ochiq deploy uchun reverse proxy/firewall darajasida IP rate limit, connection limits, monitoring va DDoS himoyasi baribir talab qilinadi.
- Process attribution faqat Windows audit/SACL sozlanganida ishlaydi. Faqat ACL o'zgarishlarini monitoring qilish alohida kelgusi imkoniyatdir.


## 6. Yangi build va topshirish hujjatlari

- [ ] `dist\\RELEASE-MANIFEST.json` mavjud va undagi artefakt SHA-256 xeshlari mos.
- [ ] `scripts\\verify_release.ps1 -RequireInstaller` muvaffaqiyatli yakunlandi.
- [ ] `docs/RELEASE_NOTES_0.7.0.md` versiya qaydlari topshirish to‘plamiga qo‘shildi.
- [ ] `docs/TOPSHIRISH_YORIQNOMASI.md` bo‘yicha o‘rnatish va himoya rejasi tayyor.
- [ ] Windows 11 amaliy sinovlari haqiqatan bajarilgan bandlargina belgilandi.


## 7. Sinov dalillari va namoyish

- [ ] `docs/SINOV_NATIJALARI_SHABLONI.md` haqiqiy Windows 11 sinov natijalari bilan to‘ldirildi.
- [ ] `docs/NAMOYISH_SENARIYSI.md` bo‘yicha namoyish test jildida oldindan mashq qilindi.
- [ ] Release manifestida `tests_passed=true` qayd etilgan.
- [ ] Testlar o‘tkazilmagan portable build to‘liq topshirish release'i sifatida taqdim etilmadi.


## 8. Windows fayl metama'lumotlari

- [ ] `INTEGRIX.exe` → Properties → Details oynasida INTEGRIX nomi, BAXTIYOR NAJIMOV ishlab chiqaruvchisi va 0.7.0.0 versiyasi ko‘rinadi.
- [ ] Manifestda `tests_passed=true` faqat to‘liq pytest muvaffaqiyatli tugaganidan keyin yozilgan.
- [ ] Testsiz portable build `-RequireInstaller` release tekshiruvidan o‘tmasligi tasdiqlangan.


## 9. Build oldi va topshirish paketi

- [ ] `scripts/check_windows_build.ps1 -RequireInstaller` muvaffaqiyatli tugadi.
- [ ] Build diski kamida 3 GB bo‘sh joyga ega edi.
- [ ] Release uchun Python 3.13 x64 va Inno Setup 6 tekshirildi.
- [ ] Build logida preflight, pytest, PyInstaller va Inno Setup bosqichlari muvaffaqiyatli tugadi.
- [ ] `docs/TOPSHIRISH_PAKETI_TARKIBI.md` bo‘yicha papka tayyorlandi.
- [ ] `docs/TAQDIMOT_REJASI.md` asosida haqiqiy dastur skrinshotlari bilan slaydlar yaratildi.
- [ ] Sinov hisoboti va dalil fayllari topshirish paketiga joylandi.
- [ ] `RELEASE-EVIDENCE.json` dagi `NOT_RECORDED` bandlari haqiqiy Windows sinovlari bilan tekshirildi yoki bajarilmagan deb ochiq qoldirildi.

- [ ] Portable/debug build ishlatilgan bo‘lsa, uning `RELEASE-EVIDENCE.json` yo‘qligi xato emas; uni to‘liq topshirish release'i deb belgilamang.
