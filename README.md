# FIM — Fayl yaxlitligini monitoring qilish tizimi

**Loyiha mavzusi:** Kritik tizim fayllari o'zgarishini kriptografik xesh-funksiyalar yordamida real vaqt rejimida kuzatuvchi File Integrity Monitoring (FIM) dasturini ishlab chiqish.

FIM — tanlangan kataloglardagi fayl o'zgarishlarini SHA-256 orqali aniqlash, hodisalarni qayd etish va baseline ma'lumotlarining yaxlitligini HMAC-SHA256 bilan tekshirish uchun ishlab chiqilayotgan Windows dasturi.

## Amalga oshirilgan modullar

- SHA-256 fayllarni 1 MiB bo'laklarda, ochilgan fayl deskriptori orqali o'qiydi; xeshlashdan oldingi/keyingi fayl identifikatori va yo'l holati solishtiriladi, almashtirish yoki o'zgarish aniqlansa natija qabul qilinmaydi. Katta fayllar RAM'ga to'liq yuklanmaydi.
- Rekursiv skaner symlink, Windows junction va reparse-point katalog/fayllarni standart holatda kuzatmaydi, xeshlash davomida o'zgargan faylni qayta tekshiradi va o'qish xatolarini alohida qaytara oladi.
- SQLite baseline va hodisalar jadvallarini saqlaydi.
- Baseline HMAC-SHA256 bilan imzolanadi; fayl yo'llari, SHA-256, hajm, o'zgartirish vaqti va kuzatiladigan root katalog bitta imzo doirasiga kiritiladi; imzo SQLite security_metadata jadvalida baseline bilan bir tranzaksiyada saqlanadi.
- Baseline HMAC buzilgan yoki kalit yo'q bo'lsa, baseline o'qish va monitoring fail-closed tamoyili bilan bloklanadi; tekshiruv yangi kalit yaratmaydi.
- Yangi hodisalar HMAC zanjiri bilan himoyalanadi; imzolangan jurnal head-anchor'i SQLite'da, uning bir martalik imzolangan guard belgisi esa alohida .event.guard faylida saqlanadi. DB anchor yoki markerlari yo'qolsa, dastur ularni jim qayta yaratmaydi; jurnalga yangi yozuv kiritish bloklanadi. Guard fayli ham DB bilan bir xil kompyuter va foydalanuvchi profilida bo'lgani uchun bu masofaviy yoki administratorga qarshi mustaqil isbot emas. Avvalgi versiyadan qolgan imzosiz yozuvlar dashboardda alohida belgilanadi.
- Windows'da HMAC kaliti DPAPI (joriy foydalanuvchi konteksti) bilan himoyalanadi; kalit, ma'lumotlar bazasi va FIM saqlash katalogiga ACL cheklovi qo'llanadi. Fon worker mutex API chaqiruvida Windows ctypes argument va qaytish turlari aniq ko'rsatilgan.
- Watchdog monitoringida debounce, fayl yozilishi tugashini kutish, barqarorlashmagan fayllar uchun chegaralangan qayta urinishlar, fayl va katalog create/modify/delete/move hodisalari mavjud. Monitoring ishga tushgach, kuzatuvchi avval faollashadi va keyin boshlang'ich holat baseline bilan solishtiriladi. Debounce navbati 256 ta timer bilan cheklanadi; overflow bo'lsa navbat bo'shagach baseline bilan qayta solishtiriladi.
- Fayl o'chirilganda yoki ko'chirilganda eski baseline yozuvi saqlanadi; hodisa etalonni o'chirib yubormaydi.
- Baseline yaratilishida fayllarning tekshirilgan mazmuni SHA-256 nomli content-addressed zaxira omboriga atomik saqlanadi; nusxalar takroriy fayllar uchun qayta ishlatiladi va Windows ACL bilan cheklanadi.
- Audit jadvalidan MODIFIED/DELETED/MOVED hodisasini tanlab, foydalanuvchi tasdig'i bilan baseline'dagi ishonchli nusxani tiklash mumkin. Tiklashdan oldin backup SHA-256 qayta tekshiriladi, manzil kuzatiladigan root ichida bo'lishi shart va natija atomik almashtiriladi; tiklash amali alohida RESTORED audit hodisasi sifatida yoziladi.
- O'zbekcha dark desktop dashboard hodisalarni KRITIK/YUQORI/O'RTA/PAST xavf darajalariga ajratib ko'rsatadi; CSV hisobotida ham xavf darajasi alohida ustun sifatida beriladi.
- Aqlli ogohlantirish moduli KRITIK va YUQORI xavfli hodisalar uchun modal bo'lmagan bildirishnoma chiqaradi; bir xil hodisa turi, fayl va xesh uchun 30 soniyalik cooldown takroriy signalni kamaytiradi, lekin boshqa xesh bilan yangi o'zgarish alohida ogohlantiriladi. PAST va O'RTA darajalar audit jurnalida qoladi, lekin foydalanuvchini bezovta qilmaydi.
- Himoyalangan Windows kataloglari uchun administrator huquqi tekshiriladi va ogohlantirish ko'rsatiladi.
- Alohida fon worker jarayoni baseline HMAC tekshiruvisiz ishga tushmaydi; Windows named mutex parallel worker'larning bir vaqtda faol bo'lishiga yo'l qo'ymaydi; worker xatolari LOCALAPPDATA\\FIM\\worker.log fayliga yoziladi.
- Dashboard'da Task Scheduler vazifasini o'rnatish/o'chirish va worker logini ochish boshqaruvlari mavjud.
- Qisman skanerlash xatosi aniqlansa, mavjud baseline almashtirilmaydi; to'liq skan talab qilinadi.
- Baseline aynan skan qilingan katalog yo'li bilan HMAC orqali bog'lanadi; DB qatlamining o'zi ham har bir baseline yo'lini shu root ichida ekanini tekshiradi va tashqaridagi yo'lni rad etadi. Boshqa katalogni kuzatish yoki fon worker'ini boshqa katalog bilan ishga tushirish rad etiladi.
- Monitoring hodisa yo'lini root ichida ekanini tekshiradi; fayl va barcha ota kataloglarda symlink/reparse-point borligini xeshlashdan oldin hamda keyin tekshiradi. Xavfli yo'l mazmuni qabul qilinmaydi.
- Ichki kataloglarga kirish huquqlari ham rekursiv tekshiriladi.
- CSV eksportida formula sifatida talqin qilinishi mumkin bo'lgan matn kataklari neytrallanadi.
- Ma'lumotlar bazasi va xavfsizlik fayllari Windows foydalanuvchi profilidagi LOCALAPPDATA ichida saqlanadi.

## Hozirgi tekshiruv holati

Kod va regression testlar GitHub'ga joylangan. Oxirgi GitHub Actions urinishlari runner ajratilmasdan juda tez muvaffaqiyatsiz yakunlandi (job'da steps yo'q); shu sababli Python testlari umuman bajarilmagan va test natijasi noma'lum. DPAPI, ACL, Task Scheduler, named mutex, fon jarayoni va GUI Windows 11 / Python 3.13 da muvaffaqiyatli sinovdan o'tdi deb hisoblanmaydi. EXE hali yakuniy yig'ilmagan.

## Xavfsizlik chegaralari

1. SHA-256 fayl o'zgarganini aniqlaydi, lekin o'zgarishni bloklamaydi yoki o'z-o'zidan tiklamaydi.
2. DPAPI kalitni joriy Windows foydalanuvchisiga bog'laydi. Shu foydalanuvchi huquqiga ega bo'lgan zararli jarayonlardan to'liq himoya kafolatlanmaydi.
3. HMAC jurnal zanjiri va DB ichidagi imzolangan head-anchor yozuvlar o'zgartirish va oddiy tail-truncation holatlarini aniqlaydi. Ammo DB fayli va uning anchor metama'lumotlari birgalikda eski nusxaga almashtirilsa yoki birgalikda o'chirilsa, mustaqil masofaviy anchor bo'lmasa rollbackni to'liq aniqlash kafolatlanmaydi.
4. HMAC baseline ma'lumotlari o'zgarganini aniqlaydi. Baseline'ni qayta yaratish faqat ongli ravishda yangi etalon skanerlash orqali bajarilishi kerak.
5. Administrator bo'lmagan jarayon himoyalangan tizim kataloglarini to'liq o'qiy olmasligi mumkin. Dastur bunday kataloglarni oldindan ogohlantirib bloklaydi.
6. Fon worker GUI oynasidan alohida ishlaydi. Task Scheduler vazifasi foydalanuvchi tizimga kirganda ishga tushadi; bu Windows service emas.
7. Dastur xavfli o'zgarishni avtomatik bloklamaydi. Tiklash faqat avval baseline uchun zaxiralangan fayllarga va foydalanuvchining aniq tasdig'idan keyin bajariladi.

### Zaxira nusxalari bo'yicha eslatma
Zaxira nusxalari `%LOCALAPPDATA%\\FIM\\backups` ichida saqlanadi. Har bir noyob SHA-256 mazmuni bir marta saqlanadi; eski snapshotlar hozircha avtomatik o'chirilmaydi. Shu sababli disk sarfi kuzatilishi kerak. Backup ombori shu kompyuter va foydalanuvchi profilida joylashadi; alohida disk yoki masofaviy immutable backup bilan teng emas.

## Texnologiyalar

| Texnologiya | Vazifasi |
|---|---|
| Python 3.11+ | Asosiy dasturlash tili |
| hashlib / SHA-256 | Fayl xeshini hisoblash |
| Watchdog | Fayl tizimi hodisalari |
| SQLite | Baseline va hodisalar |
| HMAC-SHA256 | Baseline yaxlitligini tekshirish |
| Windows DPAPI / ACL | HMAC kalitini himoyalash |
| Tkinter / ttk | Desktop interfeys |
| Task Scheduler | Login vaqtida fon worker'ini ishga tushirish |
| Pytest / GitHub Actions | Avtomatlashtirilgan sinov |
| PyInstaller | Windows EXE yig'ish |

## O'rnatish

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

Yangi versiyada baseline kuzatiladigan katalog yo'li bilan ham imzolanadi. Avvalgi versiyada yaratilgan baseline katalogga bog'lanmagan bo'lishi mumkin; shu sababli yangilagandan keyin dashboard'da kerakli papkani tanlab, **Baseline yaratish** amalini qayta bajaring. Bu baseline bilan birga tiklash uchun zaxira snapshotlarini ham yaratadi. Shundan keyingina monitoring va fon worker'ini yoqing. Bu amalda fayllar o'zgartirilmaydi, faqat yangi etalon yozuvlari yaratiladi.

## Fon monitoringi

Dashboard'da kuzatiladigan papkani tanlagandan keyin:
1. **Fon monitoringini yoqish** — GUI'dan alohida worker jarayonini ishga tushiradi.
2. **Fon monitoringini to'xtatish** — worker'ga xavfsiz to'xtash signali yuboradi.
3. **Windows bilan avtomatik ishga tushirish** — Task Scheduler'da foydalanuvchi tizimga kirganda worker'ni boshlaydigan vazifa yaratadi.

Fon worker GUI yopilgandan keyin ham ishlashda davom etadi. Uni to'xtatish uchun dashboard'dagi fon monitoringini to'xtatish tugmasidan foydalaning. Task Scheduler vazifasini Windows Task Scheduler oynasidan ham boshqarish mumkin.

## Loyiha tuzilmasi

- `src/fim_app/core` — xeshlash, skanerlash, monitoring, aqlli ogohlantirish va backup/tiklash
- `src/fim_app/storage` — SQLite ma'lumotlar bazasi
- `src/fim_app/security` — baseline, Windows huquqlari va Task Scheduler
- `src/fim_app/background.py` — mustaqil fon worker'i
- `src/fim_app/reports` — hisobot eksporti
- `src/fim_app/ui` — grafik interfeys
- `tests` — regression testlar
- `docs` — arxitektura va sinov hujjatlari


### Interfeys dizayni
Desktop dashboard qoramtir professional ranglar, aniq vizual ierarxiya va moslashuvchan boshqaruv panellari bilan yangilandi. Yuqori qismda baseline fayllari, hodisalar soni, HMAC yaxlitligi va monitoring holati alohida KPI kartalarida ko'rsatiladi. Monitoring katalogi va asosiy amallar bitta boshqaruv panelida jamlangan; fon worker va Windows autostart amallari ikkinchi qatorda joylashgan. Audit jadvalida xavf darajasi rang bilan ajratiladi, qidiruv maydoni, gorizontal/vertikal scroll va CSV eksport mavjud. Interfeys 1380×900 boshlang'ich o'lchamga, kamida 1080×720 oynaga moslangan. Hodisalar jadvalida xavf darajasi bo'yicha filtr, matnli qidiruv, ikki marta bosib hodisa tafsilotlarini ochish va F5 / Ctrl+F / Ctrl+E / Esc tezkor tugmalari ham mavjud.


## Monitoring yuklamasi va xavfsizlik chegaralari

- Fayl hodisalari uchun kutilayotgan timer/navbat soni 256 ta bilan chegaralangan. Chegara oshsa, audit jurnaliga ERROR yoziladi; navbat bosimi kamaygach baseline bilan avtomatik qayta solishtirish boshlanadi.
- Startup reconciliation alohida daemon oqimida bajariladi; stop() bekor qilish signalini yuboradi, timerlarni bekor qiladi va solishtirish oqimini kutadi. Katta katalogni skanerlashning o'zi darhol to'xtamasligi mumkin.
- Hozirgi jurnal tekshiruvi HMAC zanjirining to'liq ketma-ketligini tekshiradi. Bu xavfsizlikni saqlaydi, lekin jurnal kattalashgan sari tekshiruv xarajati ham oshadi. Tekshiruvni xavfsiz tezlashtirish uchun ishonchli tashqi checkpoint (masalan, boshqa qurilmadagi imzolangan checkpoint xizmati) kerak; faqat lokal keshga tayanish rollback/tamper aniqlashni susaytiradi.
- DPAPI kaliti Windows current-user doirasida himoyalanadi va ACL qo'llanadi. .event.guard hamda SQLite bazasi bir qurilmada qoladi; lokal administrator ikkalasini birgalikda almashtirishi yoki eski nusxaga qaytarishi mumkin. Buni to'liq bartaraf etish uchun mustaqil masofaviy jurnal/checkpoint kerak.
- DPAPI, ACL, named mutex va Task Scheduler xatti-harakatlarini yakuniy tasdiqlash haqiqiy Windows 11 muhitida alohida integratsion sinovdan o'tkazilishi shart.


### Resurslar va fayl yo'li xavfsizligi
- Watchdog debounce timerlari alohida ishlaydi, ammo xeshlash ishlari 4 ta worker bilan cheklanadi; navbat ham 256 ta ish bilan chegaralanadi. Bosim oshsa baseline bilan qayta solishtirish yo'qolgan hodisalarni tiklashga urinadi.
- Monitoring to'xtatilganda kutayotgan xeshlash vazifalari bekor qilinadi, ishlayotgan vazifalar bekor qilish signaliga javob beradi.
- Kuzatiladigan root katalogining o'zi yoki ota yo'llarida symlink/junction/reparse-point bo'lsa monitoring rad etiladi.
- Windows'da fayl CreateFileW va FILE_FLAG_OPEN_REPARSE_POINT bilan ochilib, handle atributlari tekshiriladi; leaf reparse-point mazmuni o'qilmaydi. Fayl identifikatori xeshlashdan oldin va keyin solishtiriladi.
- Rekursiv skaner symlink/junction bo'ylab yurishni qo'llab-quvvatlamaydi; follow_symlinks=True xavfsizlik sababli rad etiladi.

- SQLite bazasi ochilishidan oldin uning yo'li reparse-point bo'yicha tekshiriladi; Windows'da ma'lumotlar katalogi ACL'i DB birinchi marta ochilishidan oldin cheklanadi.
- Worker PID, stop-signal, log va boshqaruv lock fayllari symlink/reparse-point sifatida ishlatilmaydi; boshqaruv fayllariga Windows ACL qo'llanadi.
- CSV hisobot avval noyob vaqtinchalik faylga to'liq yozilib, `fsync` qilinadi va faqat shundan keyin atomik almashtiriladi.
- Task Scheduler buyruqlari katalog yo'lini qayta tekshiradi va tashqi jarayon uchun 30 soniyalik timeout bilan bajariladi.

- Root ichiga tashqaridan ko'chirilgan kataloglar ham e'tibordan chetda qolmaydi: subtree skan qilinadi va yangi fayllar baseline bilan solishtirish uchun monitoring navbatiga yuboriladi.
