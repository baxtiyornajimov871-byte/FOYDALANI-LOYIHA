# INTEGRIX — Xavfsiz fayl yaxlitligi va tahdidlar monitoringi

**Foydalanish qo‘llanmasi:** [Dasturdan foydalanish bo‘yicha batafsil qo‘llanma](docs/FOYDALANISH_QOLLANMASI.md). Qo‘llanma dastur ichida yuqori o‘ng burchakdagi **?** tugmasi yoki **F1** orqali ham ochiladi.

**Texnik qo‘llanmalar:** [Windows build va release](docs/BUILD_WINDOWS.md) · [Yakuniy release tekshiruv ro‘yxati](docs/RELEASE_CHECKLIST.md) · [0.7.0 versiya qaydlari](docs/RELEASE_NOTES_0.7.0.md) · [Topshirish va himoya yo‘riqnomasi](docs/TOPSHIRISH_YORIQNOMASI.md) · [Namoyish ssenariysi](docs/NAMOYISH_SENARIYSI.md) · [Sinov natijalari shabloni](docs/SINOV_NATIJALARI_SHABLONI.md) · [Himoya savol-javoblari](docs/HIMOYA_SAVOL_JAVOB.md) · [Taqdimot slaydlari rejasi](docs/TAQDIMOT_REJASI.md) · [Topshirish paketi tarkibi](docs/TOPSHIRISH_PAKETI_TARKIBI.md).

## Loyiha haqida

**INTEGRIX** — Windows tizimida tanlangan jildlardagi fayllar yaxlitligini nazorat qilish va shubhali o'zgarishlarni aniqlash dasturi. U fayllarning SHA-256 xeshlarini hisoblaydi, ishonchli boshlang‘ich holatni etalon sifatida saqlaydi va keyingi o‘zgarishlarni aniqlaydi.

Dastur yangi fayl yaratilishi, fayl o‘zgartirilishi, o‘chirilishi yoki joyi almashtirilishini nazorat jurnaliga qayd etadi. Jiddiy va yuqori xavfli hodisalarda foydalanuvchini ogohlantiradi. Etalon yaratilgan paytda saqlangan zaxira nusxasini foydalanuvchi roziligi bilan tiklash imkoniyati mavjud.

## Asosiy imkoniyatlar

- Fayllarni SHA-256 yordamida xeshlash; katta fayllarni xotiraga to‘liq yuklamasdan bo‘laklab tekshirish.
- Jildlarni ichki jildlari bilan birga tekshirish; ramziy havola va maxsus yo‘naltirilgan manzillarni xavfsizlik sababli rad etish.
- Etalon ma'lumotlarini HMAC-SHA256 bilan imzolash va yaxlitligini tekshirish.
- Windows DPAPI orqali maxfiy kalitni joriy foydalanuvchi profiliga bog‘lab himoyalash.
- Fayl va jild yaratilishi, o‘zgarishi, o‘chirilishi va ko‘chirilishini haqiqiy vaqtda kuzatish.
- Hodisalarni o‘zaro imzolangan nazorat jurnalida saqlash.
- JIDDIY, YUQORI, O‘RTA va PAST xavf darajalarini ko‘rsatish.
- Bir xil xavfli hodisalar uchun takroriy ogohlantirishlarni cheklash.
- F10 orqali nisbiy naqshlar bilan fayl va ichki jildlarni istisno qilish; istisnolar etalon skaneri, oyna va fon kuzatuvida bir xil qo'llanadi.
- Istisno sozlamalarini Windows DPAPI bilan himoyalangan HMAC kaliti orqali imzolash; qo'lda o'zgartirilgan qoidalarni rad etish.
- Qisqa vaqt ichida ko‘p sonli turli fayllar o‘zgartirilishi yoki o‘chirilishi kabi to‘lov dasturi alomatlarini aniqlash va JIDDIY ogohlantirish yaratish.
- Fayl tizimi bildirishnomalari o'tkazib yuborilgan holatlarni topish uchun har 15 daqiqada etalon bilan davriy to'liq solishtirish.
- Xavfsizlik markazidan istalgan payt jildni etalon bilan to‘liq solishtirish; o‘zgargan, o‘chirilgan va yangi fayllarni aniqlash, qisman skan natijasini rad etish va etalonni avtomatik yangilamaslik.
- To‘liq solishtirish natijalarini bitta atomik HMAC jurnal tranzaksiyasida yozish; yozish vaqtida etalon imzosi o‘zgarsa, audit yozuvini rad etish.
- Fayllar ro‘yxatini 500 tadan sahifalash, manzil bo‘yicha izlash, fayl manzili va SHA-256 xeshini nusxalash hamda tanlangan faylni alohida tekshirish.
- Boshqaruv panelida so‘nggi 24 soatdagi JIDDIY va YUQORI xavfli hodisalar sonini ko‘rsatish.
- Etalon, fayl va kriptografik tekshiruvlarni fon oqimida bajarish; uzoq amallar vaqtida oynani javob beradigan holatda saqlash.
- Audit jurnaliga hodisa yozib bo‘lmasa, kuzatuvni xavfsizlik sababli to‘xtatish va kritik ogohlantirish ko‘rsatish.
- Etalon yaratilganda fayllarning tekshirilgan zaxira nusxalarini tayyorlash.
- SQLite ma'lumotlar bazasi, DPAPI kaliti, jurnal himoya belgisi va HMAC imzoli istisno sozlamalarini AES-256-GCM bilan shifrlangan `.fimbackup` arxiviga saqlash; shifrlash kaliti DPAPI bilan joriy Windows foydalanuvchisiga bog'lanadi.
- F9 yoki `python run.py --zaxirani-tekshir` buyrug‘i bilan himoyalangan zaxira arxivini tekshirish; tekshiruv arxivdagi DPAPI kalitidan foydalanadi.
- Boshqaruv oynasidagi **Zaxiradan to'liq tiklash** amali bilan SQLite bazasi, DPAPI kaliti, jurnal himoya fayli va istisno sozlamalarini birgalikda qaytarish; xatoda barcha oldingi fayllarni rollback qilishga urinish.
- Joriy baza va jurnal ishonchli bo'lsa, tiklashdan oldin `%LOCALAPPDATA%\\FIM\\recovery` ichida alohida AES-256-GCM favqulodda arxiv yaratish.
- Fon va oyna kuzatuvi kutilmaganda to‘xtashini aniqlash, boshqaruv amallarini nazorat jurnaliga yozish.
- FIM kuzatuv jarayonining PID'i, Windows foydalanuvchisi va kompyuter nomini qayd etish; tashqi dastur PID'ini faqat Security 4663 auditi bilan tasdiqlash.
- Windows Security 4663 va papka SACL auditi oldindan sozlangan bo'lsa, faylga yozish/o'chirish huquqi bilan murojaat qilgan tashqi jarayon nomi va PID'ini hodisaga qo'shish; audit mavjud bo'lmasa, jarayonni taxmin qilmaslik.
- Foydalanuvchi roziligi bilan faylni etalondagi holatiga qaytarish.
- Hodisalar jurnalini CSV, JSON, HTML va mustaqil PDF hisobotlariga eksport qilish.
- HTML hisobotda qidiruv, xavf darajasi va sana filtrlari, hodisalar tarkibi hamda batafsil audit jadvali mavjud. Mustaqil PDF hisobot ReportLab yordamida ilovaning o‘zida yaratiladi; HTML hisobotni ham brauzer orqali PDF sifatida saqlash mumkin.
- Etalon fayllari ro‘yxatini o‘zbekcha ustunlar bilan CSV shaklida saqlash.
- Dastur oynasidan mustaqil fon kuzatuvi va Windows tizimiga kirishda avtomatik boshlash.
- Grafik boshqaruv oynasini Windows named mutex bilan bitta nusxaga cheklash; parallel GUI jarayonlari va tiklash paytidagi DB poygasini oldini olish.
- Fon jarayoni qaydlarini alohida faylda saqlash.
- Himoyalangan Windows jildlari uchun ruxsatlarni tekshirish.

## Dasturdan foydalanish

1. Dastur oynasida kuzatiladigan jildni tanlang.
2. **Etalon yaratish** tugmasini bosing. Fayllar tekshiriladi, etalon yoziladi va zaxira nusxalari tayyorlanadi.
3. **Kuzatuvni boshlash** tugmasini bosing.
4. Hodisalarni jadvalda ko‘ring, izlang va xavf darajasi bo‘yicha saralang.
5. Zarur bo‘lsa, mos hodisani tanlab, **Tanlangan faylni tiklash** tugmasidan foydalaning.
6. Oyna yopilgandan keyin ham kuzatuv davom etishi kerak bo‘lsa, fon kuzatuvini yoqing.

Barcha amallar, tugmalar, xavf darajalari va muammolar yechimi batafsil qo‘llanmada tushuntirilgan.

## O‘rnatish va ishga tushirish

PowerShell oynasida loyiha papkasiga o‘ting va quyidagi buyruqlarni bajaring:

    py -3.13 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    $env:PYTHONPATH = "src"
    python run.py

Sinovlarni qo‘lda ishga tushirish:

    python -m pytest -q

Windows release build (EXE + Setup.exe + SHA-256 manifest):

    .\\scripts\\build_windows.ps1

Tayyor release fayllarini qayta tekshirish:

    .\\scripts\\verify_release.ps1 -RequireInstaller

Agar PowerShell virtual muhit skriptlarini ishga tushirishni bloklasa, joriy oynada quyidagi buyruqdan foydalanish mumkin:

    Set-ExecutionPolicy -Scope Process Bypass

## Saqlanadigan ma'lumotlar

Dastur bazasi, maxfiy kalitlar, fon jarayoni qaydlari va zaxira nusxalari Windows foydalanuvchi profilidagi quyidagi joyda saqlanadi:

**%LOCALAPPDATA%\\FIM**

Zaxira nusxalari **%LOCALAPPDATA%\\FIM\\backups** ichida joylashadi. Bir xil mazmundagi fayllar takroran saqlanmaydi. Hozircha eski zaxiralar va favqulodda tiklash arxivlarini avtomatik tozalash mavjud emas; diskdagi bo‘sh joyni nazorat qiling. Yangi `.fimbackup` arxivlari AES-256-GCM bilan shifrlanadi va HMAC orqali tekshiriladi. Eski shifrlanmagan arxivlar moslik uchun o‘qilishi mumkin; ularni alohida maxfiy saqlang.

## Xavfsizlik chegaralari

1. SHA-256 fayl o‘zgarganini aniqlaydi, ammo o‘zgarishni bloklamaydi.
2. Faylni tiklash faqat avval zaxiralangan nusxa mavjud bo‘lsa va foydalanuvchi aniq rozilik bersa bajariladi.
3. HMAC etalon va nazorat jurnali ma'lumotlarining o‘zgartirilganini aniqlashga yordam beradi. Biroq ma'lumotlar bazasi va uning mahalliy himoya belgisi birgalikda eski nusxaga almashtirilsa, mustaqil masofaviy tasdiq bo‘lmagan holatda barcha qaytarish hujumlarini aniqlash kafolatlanmaydi.
4. DPAPI kalitni joriy Windows foydalanuvchisiga bog‘laydi. Shu foydalanuvchi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
5. Zaxira ombori shu kompyuter va foydalanuvchi profilida joylashadi. U alohida diskdagi yoki masofaviy zaxira o‘rnini bosmaydi.
6. Himoyalangan tizim jildlarini tekshirish uchun administrator ruxsati talab qilinishi mumkin.
7. Fon kuzatuvi alohida jarayonda ishlaydi. Windows tizimiga kirishda avtomatik boshlash vazifasi Windows xizmati hisoblanmaydi.

## Loyiha tuzilishi

- **src/fim_app/core** — xeshlash, tekshirish, kuzatuv, istisnolar, tahdid alomatlarini aniqlash, ogohlantirish, zaxiralash va tiklash.
- **src/fim_app/storage** — SQLite ma'lumotlar bazasi.
- **src/fim_app/security** — etalon imzosi, Windows ruxsatlari va avtomatik boshlash.
- **src/fim_app/reports** — HMAC bilan tekshiriladigan CSV, JSON, HTML va mustaqil PDF hisobotlarini tayyorlash.
- **src/fim_app/ui** — grafik boshqaruv oynasi va ichki qo‘llanma.
- **tests** — avtomatlashtirilgan sinovlar.
- **docs** — arxitektura, sinov rejasi va foydalanish qo‘llanmasi.

## INTEGRIX nomi va ma'lumotlar mosligi

Dastur oynasi, Windows vazifasi, buyruq qatori va yangi o'rnatuvchi **INTEGRIX** nomidan foydalanadi. Eski o'rnatishlardagi ma'lumotlar yo'qolmasligi uchun hozircha `%LOCALAPPDATA%\\FIM` saqlash katalogi o'z joyida qoldirilgan: event-guard imzosi DBning mutlaq yo'liga bog'langan va uni oddiy ko'chirish ishonchli tarixni buzishi mumkin. O'rnatuvchini olib tashlash foydalanuvchi audit bazasi va DPAPI kalitlarini o'chirmaydi.

## Mustaqil ishlash

INTEGRIX Windows ilovasi litsenziya, akkaunt, administrator paneli, internet, server yoki tashqi ma’lumotlar bazasiga ulanmasdan ishlash uchun mo‘ljallangan. Etalon, hodisalar jurnali, kalitlar va zaxira nusxalari kompyuterning o‘zida saqlanadi. O‘rnatilgach, dasturni oddiy foydalanuvchi sifatida ochib ishlatish mumkin. Windows himoyalangan tizim kataloglariga kirish cheklovlari operatsion tizim qoidalariga bog‘liq; odatiy foydalanuvchi jildlarini kuzatish uchun administrator huquqi talab qilinmaydi.

## Windows EXE va Setup yig'ish

64-bit Windows 11'da Python 3.13 bilan:

```powershell
.\scripts\build_windows.ps1
```

Skript testlarni ishga tushiradi, INTEGRIX belgisi, portable `dist\\INTEGRIX.exe` va majburiy `dist\\installer\\INTEGRIX-Setup-0.7.0.exe` yaratadi. Inno Setup 6 topilmasa to‘liq release build xato bilan to‘xtaydi. Batafsil: [Windows release packaging](installer/README.md) va [yakuniy release checklist](docs/RELEASE_CHECKLIST.md). Testlarni o'tkazib yuborish release tasdiqlangan degani emas.

## GitHub va mahalliy build tartibi

GitHub repozitoriyasi kodni saqlash, ko'rib chiqish va versiyalarni boshqarish uchun ishlatiladi. GitHub Actions avtomatik push/PR paytida ishga tushmaydi; ixtiyoriy test faqat qo'lda chaqiriladi va Windows EXE/Setup yaratmaydi.

Windows'dagi asosiy tekshiruv va release build foydalanuvchining kompyuterida, VS Code terminalidagi PowerShell orqali bajariladi:

```powershell
git pull origin integration/upstream-adaptations-01
.\scripts\build_windows.ps1
```

Skript Python 3.13 uchun alohida `.venv` yaratadi, `.[dev]` bog'liqliklarini o'rnatadi, testlarni bajaradi va testlar muvaffaqiyatli bo'lsagina EXE hamda Setup yaratadi. Inno Setup 6 yo'q bo'lsa, to'liq release build muvaffaqiyatsiz tugaydi. Build natijalari `dist\\INTEGRIX.exe` va `dist\\installer\\INTEGRIX-Setup-0.7.0.exe` ichida bo'ladi. GitHub Actions runner yoki billing limiti release build uchun shart emas.

## Ruxsatlar va UAC

INTEGRIX standart holatda joriy foydalanuvchi huquqida ishga tushadi va o'zining foydalanuvchi ma'lumotlari/kalitlariga kerakli ACL'larni avtomatik o'rnatadi. Installer ham faqat joriy foydalanuvchining `%LOCALAPPDATA%\\Programs\\INTEGRIX` katalogiga o'rnatiladi. Windows UAC'ni yashirincha chetlab o'tish yoki administrator huquqini roziliksiz olish mumkin emas; Windows himoyalangan tizim kataloglarini kuzatish uchun administrator tasdig'i yoki boshqa oddiy foydalanuvchi katalogi kerak bo'lishi mumkin.

## Joriy tekshiruv holati

Kod GitHub'ga joylangan. Oxirgi avtomatlashtirilgan sinov urinishlarida bajariladigan bosqichlar ishga tushmagan; shu sababli so‘nggi o‘zgarishlar uchun sinov natijasi hali tasdiqlanmagan. DPAPI, Windows ruxsatlari, fon jarayoni, avtomatik boshlash va grafik oyna Windows 11 muhitida yakuniy tekshiruvdan o‘tkazilishi kerak. Dastur hali yakuniy EXE faylga yig‘ilmagan.


## Yakuniy validatsiya

Mahalliy Windows ilovasi uchun majburiy validatsiya (pytest, DPAPI/ACL/4663, restore/rollback, yuqori yuklamali monitoring va EXE/Setup install/uninstall) hamda ixtiyoriy masofaviy audit sinovi bo‘yicha amaliy tartib: [FINAL_VALIDATION_RUNBOOK.md](docs/FINAL_VALIDATION_RUNBOOK.md). Majburiy bosqichlar dalil bilan tasdiqlanmaguncha release-ready hisoblanmaydi; offline topshiriq uchun collector serveri talab qilinmaydi.


## Windows ruxsatlari

INTEGRIX’ning administrator huquqi, avtomatik ishga tushirish va Windows ACL bilan ishlash chegaralari: [Windows ruxsatlari va avtomatik sozlash](docs/WINDOWS_RUXSATLARI.md).
