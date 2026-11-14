# INTEGRIX — Xavfsiz fayl yaxlitligi va tahdidlar monitoringi

**Foydalaniş qöllanmasi:** [Dasturdan foydalaniş böyiça batafsil qöllanma](docs/FOYDALANISH_QOLLANMASI.md). Qöllanma dastur içida yuqori öng burçakdagi **?** tugmasi yoki **F1** orqali ham oçiladi.

**Texnik qo'llanmalar:** [Masofaviy audit collector'ni joylashtirish](docs/REMOTE_AUDIT_DEPLOYMENT.md) · [Windows build va release](docs/BUILD_WINDOWS.md) · [Yakuniy release tekshiruv ro'yxati](docs/RELEASE_CHECKLIST.md).

## Loyiha haqida

**INTEGRIX** — Windows tizimida tanlangan jildlardagi fayllar yaxlitligini nazorat qilish va shubhali o'zgarishlarni aniqlash dasturi. U fayllarning SHA-256 xeşlarini hisoblaydi, işonçli boşlanğiç holatni etalon sifatida saqlaydi va keyingi özgarişlarni aniqlaydi.

Dastur yangi fayl yaratilişi, fayl özgartirilişi, öçirilişi yoki joyi almaştirilişini nazorat jurnaliga qayd etadi. Jiddiy va yuqori xavfli hodisalarda foydalanuvçini ogohlantiradi. Etalon yaratilgan paytda saqlangan zaxira nusxasini foydalanuvçi roziligi bilan tiklaş imkoniyati mavjud.

## Asosiy imkoniyatlar

- Fayllarni SHA-256 yordamida xeşlaş; katta fayllarni xotiraga töliq yuklamasdan bölaklab tekşiriş.
- Jildlarni içki jildlari bilan birga tekşiriş; ramziy havola va maxsus yönaltirilgan manzillarni xavfsizlik sababli rad etiş.
- Etalon ma'lumotlarini HMAC-SHA256 bilan imzolaş va yaxlitligini tekşiriş.
- Windows DPAPI orqali maxfiy kalitni joriy foydalanuvçi profiliga boğlab himoyalaş.
- Fayl va jild yaratilişi, özgarişi, öçirilişi va köçirilişini haqiqiy vaqtda kuzatiş.
- Hodisalarni özaro imzolangan nazorat jurnalida saqlaş.
- JIDDIY, YUQORI, ÖRTA va PAST xavf darajalarini körsatiş.
- Bir xil xavfli hodisalar uçun takroriy ogohlantirişlarni çeklaş.
- F10 orqali nisbiy naqshlar bilan fayl va ichki jildlarni istisno qiliş; istisnolar etalon skaneri, oyna va fon kuzatuvida bir xil qo'llanadi.
- Istisno sozlamalarini Windows DPAPI bilan himoyalangan HMAC kaliti orqali imzolash; qo'lda o'zgartirilgan qoidalarni rad etish.
- Qisqa vaqt ichida köp sonli turli fayllar özgartirilishi yoki öçirilishi kabi tölov dasturi alomatlarini aniqlash va JIDDIY ogohlantirish yaratish.
- Fayl tizimi bildirishnomalari o'tkazib yuborilgan holatlarni topish uchun har 15 daqiqada etalon bilan davriy to'liq solishtirish.
- Etalon yaratilganda fayllarning tekşirilgan zaxira nusxalarini tayyorlaş.
- SQLite ma'lumotlar bazasi, DPAPI kaliti, jurnal himoya belgisi va HMAC imzoli istisno sozlamalarini AES-256-GCM bilan shifrlangan `.fimbackup` arxiviga saqlash; shifrlash kaliti DPAPI bilan joriy Windows foydalanuvchisiga bog'lanadi.
- F9 yoki `python run.py --zaxirani-tekşir` buyruği bilan himoyalangan zaxira arxivini tekşiriş; tekşiruv arxivdagi DPAPI kalitidan foydalanadi.
- Boshqaruv oynasidagi **Zaxiradan to'liq tiklash** amali bilan SQLite bazasi, DPAPI kaliti, jurnal himoya fayli va istisno sozlamalarini birgalikda qaytarish; xatoda barcha oldingi fayllarni rollback qilishga urinish.
- Joriy baza va jurnal ishonchli bo'lsa, tiklashdan oldin `%LOCALAPPDATA%\\FIM\\recovery` ichida alohida AES-256-GCM favqulodda arxiv yaratish.
- Fon va oyna kuzatuvi kutilmaganda töxtaşini aniqlaş, boşqaruv amallarini nazorat jurnaliga yoziş.
- FIM kuzatuv jarayonining PID'i, Windows foydalanuvchisi va kompyuter nomini qayd etish; tashqi dastur PID'ini faqat Security 4663 auditi bilan tasdiqlash.
- Windows Security 4663 va papka SACL auditi oldindan sozlangan bo'lsa, faylga yozish/o'chirish huquqi bilan murojaat qilgan tashqi jarayon nomi va PID'ini hodisaga qo'shish; audit mavjud bo'lmasa, jarayonni taxmin qilmaslik.
- Foydalanuvçi roziligi bilan faylni etalondagi holatiga qaytariş.
- Jadval hisobotini özbekça ustunlar bilan CSV şaklida saqlaş.
- Dastur oynasidan mustaqil fon kuzatuvi va Windows tizimiga kirişda avtomatik boşlaş.
- Grafik boshqaruv oynasini Windows named mutex bilan bitta nusxaga cheklash; parallel GUI jarayonlari va tiklash paytidagi DB poygasini oldini olish.
- Fon jarayoni qaydlarini alohida faylda saqlaş.
- Himoyalangan Windows jildlari uçun ruxsatlarni tekşiriş.

## Dasturdan foydalaniş

1. Dastur oynasida kuzatiladigan jildni tanlang.
2. **Etalon yaratiş** tugmasini bosing. Fayllar tekşiriladi, etalon yoziladi va zaxira nusxalari tayyorlanadi.
3. **Kuzatuvni boşlaş** tugmasini bosing.
4. Hodisalarni jadvalda köring, izlang va xavf darajasi böyiça saralang.
5. Zarur bölsa, mos hodisani tanlab, **Tanlangan faylni tiklaş** tugmasidan foydalaning.
6. Oyna yopilgandan keyin ham kuzatuv davom etişi kerak bölsa, fon kuzatuvini yoqing.

Barça amallar, tugmalar, xavf darajalari va muammolar yeçimi batafsil qöllanmada tuşuntirilgan.

## Örnatiş va işga tuşiriş

PowerŞell oynasida loyiha papkasiga öting va quyidagi buyruqlarni bajaring:

    py -3.13 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    $env:PYTHONPATH = "src"
    python run.py

Sinovlarni qölda işga tuşiriş:

    python -m pytest -q

Agar PowerŞell virtual muhit skriptlarini işga tuşirişni bloklasa, joriy oynada quyidagi buyruqdan foydalaniş mumkin:

    Set-ExecutionPolicy -Scope Process Bypass

## Saqlanadigan ma'lumotlar

Dastur bazasi, maxfiy kalitlar, fon jarayoni qaydlari va zaxira nusxalari Windows foydalanuvçi profilidagi quyidagi joyda saqlanadi:

**%LOCALAPPDATA%\\FIM**

Zaxira nusxalari **%LOCALAPPDATA%\\FIM\\backups** içida joylaşadi. Bir xil mazmundagi fayllar takroran saqlanmaydi. Hozirça eski zaxiralar va favqulodda tiklash arxivlarini avtomatik tozalaş mavjud emas; diskdagi böş joyni nazorat qiling. Yangi `.fimbackup` arxivlari AES-256-GCM bilan shifrlanadi va HMAC orqali tekshiriladi. Eski shifrlanmagan arxivlar moslik uçun öqilishi mumkin; ularni alohida maxfiy saqlang.

## Xavfsizlik çegaralari

1. SHA-256 fayl özgarganini aniqlaydi, ammo özgarişni bloklamaydi.
2. Faylni tiklaş faqat avval zaxiralangan nusxa mavjud bölsa va foydalanuvçi aniq rozilik bersa bajariladi.
3. HMAC etalon va nazorat jurnali ma'lumotlarining özgartirilganini aniqlaşga yordam beradi. Biroq ma'lumotlar bazasi va uning mahalliy himoya belgisi birgalikda eski nusxaga almaştirilsa, mustaqil masofaviy tasdiq bölmagan holatda barça qaytariş hujumlarini aniqlaş kafolatlanmaydi.
4. DPAPI kalitni joriy Windows foydalanuvçisiga boğlaydi. Şu foydalanuvçi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
5. Zaxira ombori şu kompyuter va foydalanuvçi profilida joylaşadi. U alohida diskdagi yoki masofaviy zaxira örnini bosmaydi.
6. Himoyalangan tizim jildlarini tekşiriş uçun administrator ruxsati talab qilinişi mumkin.
7. Fon kuzatuvi alohida jarayonda işlaydi. Windows tizimiga kirişda avtomatik boşlaş vazifasi Windows xizmati hisoblanmaydi.

## Loyiha tuzilişi

- **src/fim_app/core** — xeşlaş, tekşiriş, kuzatuv, istisnolar, tahdid alomatlarini aniqlash, ogohlantiriş, zaxiralaş va tiklaş.
- **src/fim_app/storage** — SQLite ma'lumotlar bazasi.
- **src/fim_app/security** — etalon imzosi, Windows ruxsatlari va avtomatik boşlaş.
- **src/fim_app/reports** — jadval hisobotlarini tayyorlaş.
- **src/fim_app/ui** — grafik boşqaruv oynasi va içki qöllanma.
- **tests** — avtomatlaştirilgan sinovlar.
- **docs** — arxitektura, sinov rejasi va foydalaniş qöllanmasi.

## INTEGRIX nomi va ma'lumotlar mosligi

Dastur oynasi, Windows vazifasi, buyruq qatori va yangi o'rnatuvchi **INTEGRIX** nomidan foydalanadi. Eski o'rnatishlardagi ma'lumotlar yo'qolmasligi uchun hozircha `%LOCALAPPDATA%\\FIM` saqlash katalogi o'z joyida qoldirilgan: event-guard imzosi DBning mutlaq yo'liga bog'langan va uni oddiy ko'chirish ishonchli tarixni buzishi mumkin. O'rnatuvchini olib tashlash foydalanuvchi audit bazasi va DPAPI kalitlarini o'chirmaydi.

## Masofaviy audit collector

Collector'ni alohida serverda ishga tushirish va agentga ulash bo'yicha [to'liq joylashtirish yo'riqnomasi](docs/REMOTE_AUDIT_DEPLOYMENT.md) mavjud. Collector TLS 1.2+, Bearer/HMAC autentifikatsiya, idempotent qabul, alohida at-rest HMAC zanjiri va imzolangan head checkpoint bilan ishlaydi. Serverni internetga ochishdan oldin firewall, TLS sertifikat, token secret storage, service manager va off-host backup sozlang.

## Windows EXE va Setup yig'ish

64-bit Windows 11'da Python 3.13 bilan:

```powershell
.\scripts\build_windows.ps1
```

Skript testlarni ishga tushiradi, INTEGRIX belgisi, portable `dist\\INTEGRIX.exe` va Inno Setup 6 o'rnatilgan bo'lsa `dist\\installer\\INTEGRIX-Setup-0.6.0.exe` yaratadi. Batafsil: [Windows release packaging](installer/README.md) va [yakuniy release checklist](docs/RELEASE_CHECKLIST.md). Testlarni o'tkazib yuborish release tasdiqlangan degani emas.

## GitHub va mahalliy build tartibi

GitHub repozitoriyasi kodni saqlash, ko'rib chiqish va versiyalarni boshqarish uchun ishlatiladi. GitHub Actions avtomatik push/PR paytida ishga tushmaydi; ixtiyoriy test faqat qo'lda chaqiriladi va Windows EXE/Setup yaratmaydi.

Windows'dagi asosiy tekshiruv va release build foydalanuvchining kompyuterida, VS Code terminalidagi PowerShell orqali bajariladi:

```powershell
git pull origin feature/advanced-threat-detection
.\scripts\build_windows.ps1
```

Skript Python 3.13 uchun alohida `.venv` yaratadi, `.[dev]` bog'liqliklarini o'rnatadi, testlarni bajaradi va testlar muvaffaqiyatli bo'lsagina EXE hamda (Inno Setup 6 mavjud bo'lsa) Setup yaratadi. Build natijalari `dist\\INTEGRIX.exe` va `dist\\installer\\INTEGRIX-Setup-0.6.0.exe` ichida bo'ladi. GitHub Actions runner yoki billing limiti release build uchun shart emas.

## Ruxsatlar va UAC

INTEGRIX standart holatda joriy foydalanuvchi huquqida ishga tushadi va o'zining foydalanuvchi ma'lumotlari/kalitlariga kerakli ACL'larni avtomatik o'rnatadi. Installer ham faqat joriy foydalanuvchining `%LOCALAPPDATA%\\Programs\\INTEGRIX` katalogiga o'rnatiladi. Windows UAC'ni yashirincha chetlab o'tish yoki administrator huquqini roziliksiz olish mumkin emas; Windows himoyalangan tizim kataloglarini kuzatish uchun administrator tasdig'i yoki boshqa oddiy foydalanuvchi katalogi kerak bo'lishi mumkin.

## Joriy tekşiruv holati

Kod GitHub'ga joylangan. Oxirgi avtomatlaştirilgan sinov urinişlarida bajariladigan bosqiçlar işga tuşmagan; şu sababli sönggi özgarişlar uçun sinov natijasi hali tasdiqlanmagan. DPAPI, Windows ruxsatlari, fon jarayoni, avtomatik boşlaş va grafik oyna Windows 11 muhitida yakuniy tekşiruvdan ötkazilişi kerak. Dastur hali yakuniy EXE faylga yiğilmagan.


## Yakuniy validatsiya

Oltita majburiy bosqich (pytest, DPAPI/ACL/4663, restore/rollback, yuqori yuklamali monitoring, TLS collector va EXE/Setup install/uninstall) bo'yicha batafsil amaliy tartib: [FINAL_VALIDATION_RUNBOOK.md](docs/FINAL_VALIDATION_RUNBOOK.md). Har bir bosqich dalil bilan tasdiqlanmaguncha release-ready hisoblanmaydi.
