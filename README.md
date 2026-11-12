# FIM — Fayl yaxlitligini nazorat qilish tizimi

**Foydalanish qo'llanmasi:** [Dasturdan foydalanish bo'yicha batafsil qo'llanma](docs/FOYDALANISH_QOLLANMASI.md). Qo'llanma dastur ichida yuqori o'ng burchakdagi **?** tugmasi yoki **F1** orqali ham ochiladi.

## Loyiha haqida

FIM — Windows tizimida tanlangan jildlardagi fayllar yaxlitligini nazorat qilish dasturi. U fayllarning SHA-256 xeshlarini hisoblaydi, ishonchli boshlang'ich holatni etalon sifatida saqlaydi va keyingi o'zgarishlarni aniqlaydi.

Dastur yangi fayl yaratilishi, fayl o'zgartirilishi, o'chirilishi yoki joyi almashtirilishini nazorat jurnaliga qayd etadi. Jiddiy va yuqori xavfli hodisalarda foydalanuvchini ogohlantiradi. Etalon yaratilgan paytda saqlangan zaxira nusxasini foydalanuvchi roziligi bilan tiklash imkoniyati mavjud.

## Asosiy imkoniyatlar

- Fayllarni SHA-256 yordamida xeshlash; katta fayllarni xotiraga to'liq yuklamasdan bo'laklab tekshirish.
- Jildlarni ichki jildlari bilan birga tekshirish; ramziy havola va maxsus yo'naltirilgan manzillarni xavfsizlik sababli rad etish.
- Etalon ma'lumotlarini HMAC-SHA256 bilan imzolash va yaxlitligini tekshirish.
- Windows DPAPI orqali maxfiy kalitni joriy foydalanuvchi profiliga bog'lab himoyalash.
- Fayl va jild yaratilishi, o'zgarishi, o'chirilishi va ko'chirilishini haqiqiy vaqtda kuzatish.
- Hodisalarni o'zaro imzolangan nazorat jurnalida saqlash.
- JIDDIY, YUQORI, O'RTA va PAST xavf darajalarini ko'rsatish.
- Bir xil xavfli hodisalar uchun takroriy ogohlantirishlarni cheklash.
- Etalon yaratilganda fayllarning tekshirilgan zaxira nusxalarini tayyorlash.
- Foydalanuvchi roziligi bilan faylni etalondagi holatiga qaytarish.
- Jadval hisobotini o'zbekcha ustunlar bilan CSV shaklida saqlash.
- Dastur oynasidan mustaqil fon kuzatuvi va Windows tizimiga kirishda avtomatik boshlash.
- Fon jarayoni qaydlarini alohida faylda saqlash.
- Himoyalangan Windows jildlari uchun ruxsatlarni tekshirish.

## Dasturdan foydalanish

1. Dastur oynasida kuzatiladigan jildni tanlang.
2. **Etalon yaratish** tugmasini bosing. Fayllar tekshiriladi, etalon yoziladi va zaxira nusxalari tayyorlanadi.
3. **Kuzatuvni boshlash** tugmasini bosing.
4. Hodisalarni jadvalda ko'ring, izlang va xavf darajasi bo'yicha saralang.
5. Zarur bo'lsa, mos hodisani tanlab, **Tanlangan faylni tiklash** tugmasidan foydalaning.
6. Oyna yopilgandan keyin ham kuzatuv davom etishi kerak bo'lsa, fon kuzatuvini yoqing.

Barcha amallar, tugmalar, xavf darajalari va muammolar yechimi batafsil qo'llanmada tushuntirilgan.

## O'rnatish va ishga tushirish

PowerShell oynasida loyiha papkasiga o'ting va quyidagi buyruqlarni bajaring:

    py -3.13 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    $env:PYTHONPATH = "src"
    python run.py

Sinovlarni qo'lda ishga tushirish:

    python -m pytest -q

Agar PowerShell virtual muhit skriptlarini ishga tushirishni bloklasa, joriy oynada quyidagi buyruqdan foydalanish mumkin:

    Set-ExecutionPolicy -Scope Process Bypass

## Saqlanadigan ma'lumotlar

Dastur bazasi, maxfiy kalitlar, fon jarayoni qaydlari va zaxira nusxalari Windows foydalanuvchi profilidagi quyidagi joyda saqlanadi:

**%LOCALAPPDATA%\\FIM**

Zaxira nusxalari **%LOCALAPPDATA%\\FIM\\backups** ichida joylashadi. Bir xil mazmundagi fayllar takroran saqlanmaydi. Hozircha eski zaxiralarni avtomatik tozalash mavjud emas; diskdagi bo'sh joyni nazorat qiling.

## Xavfsizlik chegaralari

1. SHA-256 fayl o'zgarganini aniqlaydi, ammo o'zgarishni bloklamaydi.
2. Faylni tiklash faqat avval zaxiralangan nusxa mavjud bo'lsa va foydalanuvchi aniq rozilik bersa bajariladi.
3. HMAC etalon va nazorat jurnali ma'lumotlarining o'zgartirilganini aniqlashga yordam beradi. Biroq ma'lumotlar bazasi va uning mahalliy himoya belgisi birgalikda eski nusxaga almashtirilsa, mustaqil masofaviy tasdiq bo'lmagan holatda barcha qaytarish hujumlarini aniqlash kafolatlanmaydi.
4. DPAPI kalitni joriy Windows foydalanuvchisiga bog'laydi. Shu foydalanuvchi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
5. Zaxira ombori shu kompyuter va foydalanuvchi profilida joylashadi. U alohida diskdagi yoki masofaviy zaxira o'rnini bosmaydi.
6. Himoyalangan tizim jildlarini tekshirish uchun administrator ruxsati talab qilinishi mumkin.
7. Fon kuzatuvi alohida jarayonda ishlaydi. Windows tizimiga kirishda avtomatik boshlash vazifasi Windows xizmati hisoblanmaydi.

## Loyiha tuzilishi

- **src/fim_app/core** — xeshlash, tekshirish, kuzatuv, ogohlantirish, zaxiralash va tiklash.
- **src/fim_app/storage** — SQLite ma'lumotlar bazasi.
- **src/fim_app/security** — etalon imzosi, Windows ruxsatlari va avtomatik boshlash.
- **src/fim_app/reports** — jadval hisobotlarini tayyorlash.
- **src/fim_app/ui** — grafik boshqaruv oynasi va ichki qo'llanma.
- **tests** — avtomatlashtirilgan sinovlar.
- **docs** — arxitektura, sinov rejasi va foydalanish qo'llanmasi.

## Joriy tekshiruv holati

Kod GitHub'ga joylangan. Oxirgi avtomatlashtirilgan sinov urinishlarida bajariladigan bosqichlar ishga tushmagan; shu sababli so'nggi o'zgarishlar uchun sinov natijasi hali tasdiqlanmagan. DPAPI, Windows ruxsatlari, fon jarayoni, avtomatik boshlash va grafik oyna Windows 11 muhitida yakuniy tekshiruvdan o'tkazilishi kerak. Dastur hali yakuniy EXE faylga yig'ilmagan.
