# FIM — Fayl yaxlitligini nazorat qilish tizimi

> **Foydalanish qo'llanmasi:** [FIM dasturidan foydalanish bo'yicha batafsil qo'llanma](docs/FOYDALANISH_QOLLANMASI.md). Dastur ichida ham yuqori o'ng burchakdagi **?** tugmasi yoki **F1** orqali ochiladi.


**Loyiha mavzusi:** Kritik tizim fayllari o'zgarishini kriptografik xesh-funksiyalar yordamida real vaqt rejimida kuzatuvchi File Integrity Monitoring (FIM) dasturini ishlab chiqish.

FIM — tanlangan jildlardagi fayl o'zgarishlarini SHA-256 orqali aniqlash, hodisalarni qayd etish va etalon ma'lumotlarining yaxlitligini HMAC-SHA256 bilan tekshirish uchun ishlab chiqilayotgan Windows dasturi.

## Amalga oshirilgan modullar

- SHA-256 fayllarni 1 MiB bo'laklarda, ochilgan fayl deskriptori orqali o'qiydi; xeshlashdan oldingi/keyingi fayl identifikatori va yo'l holati solishtiriladi, almashtirish yoki o'zgarish aniqlansa natija qabul qilinmaydi. Katta fayllar RAM'ga to'liq yuklanmaydi.
- Rekursiv skaner ramziy havola, Windows ulanish jildi va maxsus yo'naltirilgan manzil katalog/fayllarni standart holatda kuzatmaydi, xeshlash davomida o'zgargan faylni qayta tekshiradi va o'qish xatolarini alohida qaytara oladi.
- SQLite etalon va hodisalar jadvallarini saqlaydi.
- Etalon HMAC-SHA256 bilan imzolanadi; fayl yo'llari, SHA-256, hajm, o'zgartirish vaqti va kuzatiladigan root katalog bitta imzo doirasiga kiritiladi; imzo SQLite security_metadata jadvalida etalon bilan bir tranzaksiyada saqlanadi.
- Etalon HMAC buzilgan yoki kalit yo'q bo'lsa, etalon o'qish va monitoring fail-closed tamoyili bilan bloklanadi; tekshiruv yangi kalit yaratmaydi.
- Yangi hodisalar HMAC zanjiri bilan himoyalanadi; imzolangan jurnal head-anchor'i SQLite'da, uning bir martalik imzolangan guard belgisi esa alohida .event.guard faylida saqlanadi. DB anchor yoki markerlari yo'qolsa, dastur ularni jim qayta yaratmaydi; jurnalga yangi yozuv kiritish bloklanadi. Guard fayli ham DB bilan bir xil kompyuter va foydalanuvchi profilida bo'lgani uchun bu masofaviy yoki administratorga qarshi mustaqil isbot emas. Avvalgi versiyadan qolgan imzosiz yozuvlar boshqaruv oynasida alohida belgilanadi.
- Windows'da HMAC kaliti DPAPI (joriy foydalanuvchi konteksti) bilan himoyalanadi; kalit, ma'lumotlar bazasi va FIM saqlash katalogiga ACL cheklovi qo'llanadi. Fon fon jarayoni mutex API chaqiruvida Windows ctypes argument va qaytish turlari aniq ko'rsatilgan.
- Watchdog monitoringida debounce, fayl yozilishi tugashini kutish, barqarorlashmagan fayllar uchun chegaralangan qayta urinishlar, fayl va katalog create/modify/delete/move hodisalari mavjud. Monitoring ishga tushgach, kuzatuvchi avval faollashadi va keyin boshlang'ich holat etalon bilan solishtiriladi. Debounce navbati 256 ta timer bilan cheklanadi; overflow bo'lsa navbat bo'shagach etalon bilan qayta solishtiriladi.
- Fayl o'chirilganda yoki ko'chirilganda eski etalon yozuvi saqlanadi; hodisa etalonni o'chirib yubormaydi.
- Etalon yaratilishida fayllarning tekshirilgan mazmuni SHA-256 nomli SHA-256 xeshi bo'yicha nomlangan zaxira omboriga atomik saqlanadi; nusxalar takroriy fayllar uchun qayta ishlatiladi va Windows ACL bilan cheklanadi.
- Audit jadvalidan MODIFIED/DELETED/MOVED hodisasini tanlab, foydalanuvchi tasdig'i bilan etalon'dagi ishonchli nusxani tiklash mumkin. Tiklashdan oldin zaxira nusxasining SHA-256 xeshi qayta tekshiriladi, manzil kuzatiladigan root ichida bo'lishi shart va natija atomik almashtiriladi; tiklash amali alohida RESTORED audit hodisasi sifatida yoziladi.
- O'zbekcha dark desktop boshqaruv oynasi hodisalarni KRITIK/YUQORI/O'RTA/PAST xavf darajalariga ajratib ko'rsatadi; CSV hisobotida ham xavf darajasi alohida ustun sifatida beriladi.
- Aqlli ogohlantirish moduli KRITIK va YUQORI xavfli hodisalar uchun modal bo'lmagan bildirishnoma chiqaradi; bir xil hodisa turi, fayl va xesh uchun 30 soniyalik cooldown takroriy signalni kamaytiradi, lekin boshqa xesh bilan yangi o'zgarish alohida ogohlantiriladi. PAST va O'RTA darajalar audit jurnalida qoladi, lekin foydalanuvchini bezovta qilmaydi.
- Himoyalangan Windows kataloglari uchun administrator huquqi tekshiriladi va ogohlantirish ko'rsatiladi.
- Alohida fon jarayoni jarayoni etalon HMAC tekshiruvisiz ishga tushmaydi; Windows named mutex parallel fon jarayoni'larning bir vaqtda faol bo'lishiga yo'l qo'ymaydi; fon jarayoni xatolari LOCALAPPDATA\\FIM\\fon jarayoni.log fayliga yoziladi.
- Dashboard'da Windows vazifalar rejalashtirgichi vazifasini o'rnatish/o'chirish va fon jarayoni logini ochish boshqaruvlari mavjud.
- Qisman skanerlash xatosi aniqlansa, mavjud etalon almashtirilmaydi; to'liq skan talab qilinadi.
- Etalon aynan skan qilingan katalog yo'li bilan HMAC orqali bog'lanadi; DB qatlamining o'zi ham har bir etalon yo'lini shu root ichida ekanini tekshiradi va tashqaridagi yo'lni rad etadi. Boshqa katalogni kuzatish yoki fon jarayoni'ini boshqa katalog bilan ishga tushirish rad etiladi.
- Monitoring hodisa yo'lini root ichida ekanini tekshiradi; fayl va barcha ota kataloglarda ramziy havola/maxsus yo'naltirilgan manzil borligini xeshlashdan oldin hamda keyin tekshiradi. Xavfli yo'l mazmuni qabul qilinmaydi.
- Ichki kataloglarga kirish huquqlari ham rekursiv tekshiriladi.
- jadval hisobotida formula sifatida talqin qilinishi mumkin bo'lgan matn kataklari neytrallanadi.
- Ma'lumotlar bazasi va xavfsizlik fayllari Windows foydalanuvchi profilidagi LOCALAPPDATA ichida saqlanadi.

## Hozirgi tekshiruv holati

Kod va avvalgi imkoniyatlarni qayta tekshiruvchi sinovlar GitHub'ga joylangan. Oxirgi GitHub Actions urinishlari runner ajratilmasdan juda tez muvaffaqiyatsiz yakunlandi (job'da steps yo'q); shu sababli Python testlari umuman bajarilmagan va test natijasi noma'lum. DPAPI, ACL, Windows vazifalar rejalashtirgichi, named mutex, fon jarayoni va GUI Windows 11 / Python 3.13 da muvaffaqiyatli sinovdan o'tdi deb hisoblanmaydi. Dastur hali yakuniy EXE faylga yig'ilmagan.

## Xavfsizlik chegaralari

1. SHA-256 fayl o'zgarganini aniqlaydi, lekin o'zgarishni bloklamaydi yoki o'z-o'zidan tiklamaydi.
2. DPAPI kalitni joriy Windows foydalanuvchisiga bog'laydi. Shu foydalanuvchi huquqiga ega bo'lgan zararli jarayonlardan to'liq himoya kafolatlanmaydi.
3. HMAC jurnal zanjiri va DB ichidagi imzolangan head-anchor yozuvlar o'zgartirish va oddiy tail-truncation holatlarini aniqlaydi. Ammo DB fayli va uning anchor metama'lumotlari birgalikda eski nusxaga almashtirilsa yoki birgalikda o'chirilsa, mustaqil masofaviy anchor bo'lmasa rollbackni to'liq aniqlash kafolatlanmaydi.
4. HMAC etalon ma'lumotlari o'zgarganini aniqlaydi. Etalon'ni qayta yaratish faqat ongli ravishda yangi etalon skanerlash orqali bajarilishi kerak.
5. Administrator bo'lmagan jarayon himoyalangan tizim kataloglarini to'liq o'qiy olmasligi mumkin. Dastur bunday kataloglarni oldindan ogohlantirib bloklaydi.
6. Fon fon jarayoni GUI oynasidan alohida ishlaydi. Windows vazifalar rejalashtirgichi vazifasi foydalanuvchi tizimga kirganda ishga tushadi; bu Windows service emas.
7. Dastur xavfli o'zgarishni avtomatik bloklamaydi. Tiklash faqat avval etalon uchun zaxiralangan fayllarga va foydalanuvchining aniq tasdig'idan keyin bajariladi.

### Zaxira nusxalari bo'yicha eslatma
Zaxira nusxalari `%LOCALAPPDATA%\\FIM\\backups` ichida saqlanadi. Har bir noyob SHA-256 mazmuni bir marta saqlanadi; eski snapshotlar hozircha avtomatik o'chirilmaydi. Shu sababli disk sarfi kuzatilishi kerak. Backup ombori shu kompyuter va foydalanuvchi profilida joylashadi; alohida disk yoki masofaviy o'zgarmas backup bilan teng emas.

## Foydalanilgan texnologiyalar

| Texnologiya | Vazifasi |
|---|---|
| Python 3.11+ | Asosiy dasturlash tili |
| hashlib / SHA-256 | Fayl xeshini hisoblash |
| Watchdog | Fayl tizimi hodisalari |
| SQLite | Etalon va hodisalar |
| HMAC-SHA256 | Etalon yaxlitligini tekshirish |
| Windows DPAPI / ACL | HMAC kalitini himoyalash |
| Tkinter / ttk | Desktop interfeys |
| Windows vazifalar rejalashtirgichi | Login vaqtida fon jarayoni'ini ishga tushirish |
| Pytest / GitHub Actions | Avtomatlashtirilgan sinov |
| PyInstaller | Windows EXE yig'ish |

## O'rnatish va ishga tushirish

PowerShell'da loyiha papkasida:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:PYTHONPATH = "src"
python -m pytest -q
python run.py
```

Agar PowerShell virtual muhit skriptini ishga tushirishni bloklasa, joriy oynada `Set-ExecutionPolicy -Scope Process Bypass` buyrug'idan foydalanish mumkin.

## Yangilashdan keyingi muhim qadam

Yangi versiyada etalon kuzatiladigan katalog yo'li bilan ham imzolanadi. Avvalgi versiyada yaratilgan etalon katalogga bog'lanmagan bo'lishi mumkin; shu sababli yangilagandan keyin boshqaruv oynasi'da kerakli papkani tanlab, **Etalon yaratish** amalini qayta bajaring. Bu etalon bilan birga tiklash uchun zaxira snapshotlarini ham yaratadi. Shundan keyingina monitoring va fon jarayoni'ini yoqing. Bu amalda fayllar o'zgartirilmaydi, faqat yangi etalon yozuvlari yaratiladi.

## Fon kuzatuvi

Dashboard'da kuzatiladigan papkani tanlagandan keyin:
1. **Fon monitoringini yoqish** — GUI'dan alohida fon jarayoni jarayonini ishga tushiradi.
2. **Fon monitoringini to'xtatish** — fon jarayoni'ga xavfsiz to'xtash signali yuboradi.
3. **Windows bilan avtomatik ishga tushirish** — Windows vazifalar rejalashtirgichi'da foydalanuvchi tizimga kirganda fon jarayoni'ni boshlaydigan vazifa yaratadi.

Fon fon jarayoni GUI yopilgandan keyin ham ishlashda davom etadi. Uni to'xtatish uchun boshqaruv oynasi'dagi fon monitoringini to'xtatish tugmasidan foydalaning. Windows vazifalar rejalashtirgichi vazifasini Windows Windows vazifalar rejalashtirgichi oynasidan ham boshqarish mumkin.

## Loyiha papkalari va fayllari

- `src/fim_app/core` — xeshlash, skanerlash, monitoring, aqlli ogohlantirish va backup/tiklash
- `src/fim_app/storage` — SQLite ma'lumotlar bazasi
- `src/fim_app/security` — etalon, Windows huquqlari va Windows vazifalar rejalashtirgichi
- `src/fim_app/background.py` — mustaqil fon jarayoni'i
- `src/fim_app/reports` — hisobot eksporti
- `src/fim_app/ui` — grafik interfeys
- `tests` — avvalgi imkoniyatlarni qayta tekshiruvchi sinovlar
- `docs` — arxitektura va sinov hujjatlari


### Boshqaruv oynasi dizayni
Desktop boshqaruv oynasi qoramtir professional ranglar, aniq vizual ierarxiya va moslashuvchan boshqaruv panellari bilan yangilandi. Yuqori qismda etalon fayllari, hodisalar soni, HMAC yaxlitligi va monitoring holati alohida KPI kartalarida ko'rsatiladi. Monitoring katalogi va asosiy amallar bitta boshqaruv panelida jamlangan; fon jarayoni va Windows avtomatik boshlash amallari ikkinchi qatorda joylashgan. Audit jadvalida xavf darajasi rang bilan ajratiladi, qidiruv maydoni, gorizontal/vertikal scroll va jadval hisobotini saqlash mavjud. Interfeys 1380×900 boshlang'ich o'lchamga, kamida 1080×720 oynaga moslangan. Hodisalar jadvalida xavf darajasi bo'yicha filtr, matnli qidiruv, ikki marta bosib hodisa tafsilotlarini ochish va F5 / Ctrl+F / Ctrl+E / Esc tezkor tugmalari ham mavjud.


## Monitoring yuklamasi va xavfsizlik chegaralari

- Fayl hodisalari uchun kutilayotgan timer/navbat soni 256 ta bilan chegaralangan. Chegara oshsa, audit jurnaliga ERROR yoziladi; navbat bosimi kamaygach etalon bilan avtomatik qayta solishtirish boshlanadi.
- Startup reconciliation alohida daemon oqimida bajariladi; stop() bekor qilish signalini yuboradi, timerlarni bekor qiladi va solishtirish oqimini kutadi. Katta katalogni skanerlashning o'zi darhol to'xtamasligi mumkin.
- Hozirgi jurnal tekshiruvi HMAC zanjirining to'liq ketma-ketligini tekshiradi. Bu xavfsizlikni saqlaydi, lekin jurnal kattalashgan sari tekshiruv xarajati ham oshadi. Tekshiruvni xavfsiz tezlashtirish uchun ishonchli tashqi checkpoint (masalan, boshqa qurilmadagi imzolangan checkpoint xizmati) kerak; faqat lokal keshga tayanish rollback/tamper aniqlashni susaytiradi.
- DPAPI kaliti Windows current-user doirasida himoyalanadi va ACL qo'llanadi. .event.guard hamda SQLite bazasi bir qurilmada qoladi; lokal administrator ikkalasini birgalikda almashtirishi yoki eski nusxaga qaytarishi mumkin. Buni to'liq bartaraf etish uchun mustaqil masofaviy jurnal/checkpoint kerak.
- DPAPI, ACL, named mutex va Windows vazifalar rejalashtirgichi xatti-harakatlarini yakuniy tasdiqlash haqiqiy Windows 11 muhitida alohida integratsion sinovdan o'tkazilishi shart.


### Resurslar va fayl yo'li xavfsizligi
- Watchdog debounce timerlari alohida ishlaydi, ammo xeshlash ishlari 4 ta fon jarayoni bilan cheklanadi; navbat ham 256 ta ish bilan chegaralanadi. Bosim oshsa etalon bilan qayta solishtirish yo'qolgan hodisalarni tiklashga urinadi.
- Monitoring to'xtatilganda kutayotgan xeshlash vazifalari bekor qilinadi, ishlayotgan vazifalar bekor qilish signaliga javob beradi.
- Kuzatiladigan root katalogining o'zi yoki ota yo'llarida ramziy havola/ulanish jildi/maxsus yo'naltirilgan manzil bo'lsa monitoring rad etiladi.
- Windows'da fayl CreateFileW va FILE_FLAG_OPEN_REPARSE_POINT bilan ochilib, handle atributlari tekshiriladi; leaf maxsus yo'naltirilgan manzil mazmuni o'qilmaydi. Fayl identifikatori xeshlashdan oldin va keyin solishtiriladi.
- Rekursiv skaner ramziy havola/ulanish jildi bo'ylab yurishni qo'llab-quvvatlamaydi; follow_ramziy havolas=True xavfsizlik sababli rad etiladi.

- SQLite bazasi ochilishidan oldin uning yo'li maxsus yo'naltirilgan manzil bo'yicha tekshiriladi; Windows'da ma'lumotlar katalogi ACL'i DB birinchi marta ochilishidan oldin cheklanadi.
- Worker PID, stop-signal, log va boshqaruv lock fayllari ramziy havola/maxsus yo'naltirilgan manzil sifatida ishlatilmaydi; boshqaruv fayllariga Windows ACL qo'llanadi.
- CSV hisobot avval noyob vaqtinchalik faylga to'liq yozilib, `fsync` qilinadi va faqat shundan keyin atomik almashtiriladi.
- Windows vazifalar rejalashtirgichi buyruqlari katalog yo'lini qayta tekshiradi va tashqi jarayon uchun 30 soniyalik timeout bilan bajariladi.

- Root ichiga tashqaridan ko'chirilgan kataloglar ham e'tibordan chetda qolmaydi: subtree skan qilinadi va yangi fayllar etalon bilan solishtirish uchun monitoring navbatiga yuboriladi.
