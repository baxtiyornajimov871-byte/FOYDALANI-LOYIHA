# FIM arxitekturasi

## Ma'lumotlar oqimi
1. Foydalanuvchi kuzatiladigan jildni tanlaydi.
2. Skaner jild va uning ichki jildlarini tekshiradi, xatolarni alohida yig'adi.
3. Birorta fayl yoki katalog o'qilmasa, chala natija etalon o'rniga yozilmaydi.
4. Xesh hisoblash moduli faylni ochilgan fayl tutqichi orqali 1 MiB bo'laklarda SHA-256 qiladi; xeshlashdan oldingi/keyingi deskriptor va yo'l identifikatorlari teng bo'lmasa natija rad etiladi.
5. Etalon yozilishidan oldin har bir faylning mazmuni SHA-256 bo'yicha tekshirilib, SHA-256 bo'yicha nomlangan zaxira omboriga atomik saqlanadi. Zaxiralash xatosi bo'lsa etalon tranzaksiyasi boshlanmaydi.
6. To'liq natija SQLite etalon jadvaliga yoziladi; yo'l, xesh, hajm, o'zgartirilgan vaqt va asosiy jild ma'lumoti HMAC bilan imzolanadi. Imzo shu tranzaksiyada security_metadata jadvaliga yangilanadi.
7. Watchdog kutubxonasi fayl tizimidagi hodisalarni qabul qiladi.
8. Har bir hodisa qayta tekshiriladi, etalon HMAC imzosi va asosiy jild mosligi tekshiriladi, so'ng xesh bilan solishtiriladi.
9. Yangi hodisa avvalgi HMAC bilan bog'lanib imzolanadi; imzolangan jurnal boshining anchor qiymati yangilanadi. Jurnal buzilgan bo'lsa yangi hodisa yozilmaydi.
10. JIDDIY/YUQORI hodisalar deduplikatsiyalangan grafik ogohlantirishni chaqiradi; foydalanuvchi nazorat jadvalidan etalon zaxira nusxasini tasdiq bilan tiklashi mumkin.
11. Fon kuzatuvi alohida jarayonda ishlaydi; xatolar worker.log fayliga yoziladi.

## Xavfsizlik qatlamlari
- SHA-256 fayl tarkibidagi o'zgarishni aniqlaydi.
- Etalon HMAC-SHA256 etalon yozuvlarining yaxlitligini tekshiradi.
- HMAC kaliti Windows DPAPI (joriy foydalanuvchi) orqali himoyalanadi.
- Etalon imzosi va etalon yozuvlari bitta SQLite tranzaksiyasida yangilanadi.
- Etalon imzosi fayl hajmi, mtime va kuzatiladigan katalog root qiymatini ham qamrab oladi.
- grafik boshqaruv oynasi va fon jarayoni faqat imzolangan etalonning asosiy jildi bilan mos katalogni kuzata oladi.
- Kuzatuv moduli hodisa manzilini asosiy jild ichida ekanini tekshiradi; faylning o'zi bilan birga barcha ota kataloglarda ramziy havola yoki maxsus yo'naltirilgan manzil borligini ham tekshiradi. Bunday yo'lning mazmuni xeshlanmaydi. Xeshlashdan oldin va keyin tekshiruv takrorlanadi; bu poyga oynasini qisqartiradi, ammo foydalanuvchi darajasidagi Python yo'l API'lari bilan barcha ota kataloglarni atomik handle zanjiri sifatida ochish kafolatlanmaydi.
- Ichki katalog o'chirilishi yoki ko'chirilishida etalon yo'llari `resolve()` bilan ramziy havola bo'ylab yechilmaydi; taqqoslash normallashtirilgan mutlaq yo'llar bilan bajariladi.
- DB qatlami etalon yozuvlarini ham asosiy jild ichiga cheklaydi; asosiy jilddan tashqaridagi yo'l, asosiy jildning o'zi yoki boshqa diskdagi yo'l qabul qilinmaydi.
- Windows jarayonlararo qulf chaqiruvi ctypes prototiplari bilan aniq tiplangan; monitorning umumiy qayta urinish va xesh keshlari lock bilan himoyalangan.
- Etalon imzosi tekshirilmasa, etalon o'qish va monitoring xavfsizlikni birinchi o'ringa qo'ygan holda bloklanadi.
- Yangi hodisalar oldingi HMAC qiymatiga bog'lanib, zanjir shaklida imzolanadi.
- Jurnal boshining HMAC tayanch imzosi qiymati metadata'da saqlanadi; jurnal oxiridan yozuvlarni o'chirish yoki anchor yo'qolishi tekshiruvni yiqitadi.
- Mavjud jurnal yaxlitligi tekshirilmasdan yangi hodisa qo'shilmaydi.
- Jadval faylidagi formula sifatida bajarilishi mumkin bo'lgan matn oldiga apostrof qo'yiladi.
- Windows kirish ruxsatlari (ACL) FIM saqlash katalogi va DB fayliga qo'llanadi.

## Hodisa turlari
- CREATED — yangi fayl yaratildi.
- MODIFIED — fayl tarkibi o'zgardi.
- DELETED — fayl o'chirildi.
- MOVED — fayl nomi yoki joylashuvi o'zgardi; manba va manzil bitta hodisada bog'lanadi.
- ERROR — faylni o'qish yoki tekshirishda xatolik yuz berdi.
- SECURITY_ERROR — etalon HMAC buzilishi yoki ramziy havola yoki maxsus yo'naltirilgan manzil orqali xavfli yo'l aniqlanishi qayd etildi.
- RESTORED — foydalanuvchi tasdig'i bilan tekshirilgan etalon snapshot faylga tiklandi.

## Ishonchlilik tamoyillari
- Fayllar xotiraga to'liq yuklanmaydi; SHA-256 bo'laklab hisoblanadi.
- Debounce navbati ko'pi bilan 256 ta timer bilan cheklanadi; ortiqcha hodisalar yo'qolib qolmasligi uchun navbat pasaygach etalon bilan qayta solishtirish ishga tushadi.
- Fayl barqarorlashishini kutish 30 soniyagacha davom etadi; barqarorlashmasa chegaralangan kutish oralig'ini bosqichma-bosqich oshirish bilan uch martagacha qayta urinish amalga oshiriladi.
- Skanerlash vaqtida o'zgargan fayl qayta xeshlanadi; UI etalon yozish oldidan xesh va statni yana tekshiradi.
- Katalogga kirish huquqi ichki kataloglar bo'yicha rekursiv tekshiriladi.
- Ruxsat xatolari va fon worker xatolari qayd etiladi.
- Qisman skan etalonni almashtira olmaydi.
- Fayl o'chirilganda yoki ko'chirilganda eski etalon yozuvi saqlanadi.
- Dastur o'zgarishlarni aniqlaydi, ammo avtomatik bloklamaydi yoki tiklamaydi.

## Cheklovlar
- Eski versiyadagi hodisalar HMAC imzosiz bo'lishi mumkin; ular dashboardda alohida belgilanadi.
- Jurnal head-anchor'i DB ichida saqlanadi. DB va anchor metama'lumotlari birgalikda eski nusxaga qaytarilsa, masofaviy mustaqil anchor bo'lmagani uchun rollback to'liq aniqlanishi kafolatlanmaydi.
- Windows vazifalar rejalashtirgichi vazifasi foydalanuvchi tizimga kirganda worker'ni ishga tushiradi; fon jarayoni Windows xizmati emas.


### Audit guard fayli ACL himoyasi
Event journal uchun tashqi `.event.guard` fayli atomik almashtirishdan oldin vaqtinchalik faylga yoziladi va `fsync` qilinadi. Windows tizimida yakuniy guard fayliga ham joriy foydalanuvchi va SYSTEM uchun cheklangan ACL qo'llanadi. Bu guard faylni oddiy foydalanuvchi kontekstidan o'zgartirish xavfini kamaytiradi; administrator huquqiga ega hujumchi yoki DB va guard'ni birgalikda rollback qilishga qarshi mustaqil tashqi checkpoint o'rnini bosmaydi.


### Monitoring hodisalarini deduplikatsiya qilish
Ishga tushishdagi qayta taqqoslash va Watchdog bir xil o'chirish/ko'chirish amalini qayta yuborsa, monitor normallashtirilgan manzil va hodisa tafsilotlari bo'yicha qisqa vaqt oynasida takroriy audit yozuvini bostiradi. Kesh hajmi chegaralangan; bu turli vaqtda sodir bo'lgan haqiqiy o'zgarishlarni doimiy ravishda yashirmaydi.

### Worker start/stop muvofiqlashtirish
Worker launcher start va stop buyruqlarini `worker.control.lock` fayli orqali jarayonlararo qulf bilan ketma-ket bajaradi. Windows'da `msvcrt` kutmasdan olinadigan qulf, boshqa platformalarda `flock` ishlatiladi. Bu STOP_FILE ni start jarayoni tasodifan o'chirib yuborishi mumkin bo'lgan poyga holatini bartaraf etadi; workerning Windows nomlangan jarayonlararo qulf himoyasi qo'shimcha qatlam sifatida saqlanadi.


### Symlink va Windows maxsus yo'naltirilgan manzil filtrlash
Rekursiv skaner standart rejimda ramziy havola fayl/kataloglarni, Windows `FILE_ATTRIBUTE_REPARSE_POINT` belgisiga ega obyektlarni va mavjud bo'lsa junction aniqlash API'si orqali junction'larni kuzatuv daraxtidan chiqaradi. Bu tashqi katalog daraxtiga kutilmagan o'tishni kamaytiradi. Hash engine Windows'da yakuniy faylni ochishdagi maxsus yo'naltirilgan manzil poyga holatini alohida Win32 handle bilan hali to'liq yopmaydi; shu sababli bu filtrlash to'liq TOCTOU kafolati deb talqin qilinmasligi kerak.


### Ko'chirilgan fayl manzilini qayta tekshirish
Ko'chirish hodisasida yangi manzil fayli xeshlashdan oldin va keyin yana ramziy havola yoki maxsus yo'naltirilgan manzil bo'yicha tekshiriladi. Agar xeshlash oralig'ida oddiy fayl link yoki junction bilan almashtirilsa, xesh natijasi qabul qilinmaydi va SECURITY_ERROR qayd etiladi. Bu tekshiruv poyga oynasini qisqartiradi, ammo Windows parent-handle zanjirini atomik ochish kafolatini bermaydi.


## Ish yukini cheklash va Windows handle himoyasi
Monitoring hodisalari debounce timerlaridan so'ng 4 ishchili ThreadPoolExecutor orqali xeshlanadi. Semaphore faol va navbatdagi xeshlash ishlarini 256 taga cheklaydi. Limit oshganda hodisalar tashlab ketilishi mumkinligi auditga yoziladi va navbat pasaygach etalon bilan to'liq reconciliation ishga tushadi. To'xtatish signali barqarorlashish kutishlarini uzadi, navbatdagi vazifalar bekor qilinadi.

Windows'da xesh dvigateli CreateFileW bilan FILE_FLAG_OPEN_REPARSE_POINT ishlatadi va ochilgan handle'dagi FileAttributeTagInfo atributini tekshiradi. Bu leaf ramziy havola yoki maxsus yo'naltirilgan manzilni targetiga ergashmasdan aniqlaydi. Yo'lning ota komponentlari ham xeshlashdan oldin/keyin tekshiriladi; fayl identifikatori handle va yo'l metadata orqali solishtiriladi. Bu user-mode tekshiruvlar poyga oynasini kamaytiradi, lekin barcha parent directory handle'larini atomik zanjir qilib ochishning to'liq kafolati emas.

Skaner ramziy havola/junction bo'ylab yurishni ataylab qo'llab-quvvatlamaydi. follow_ramziy havolas=True chaqiruvi aniq xato bilan rad etiladi, chunki kuzatiladigan root tashqarisiga chiqish monitoring chegarasini buzishi mumkin.


## Saqlash va boshqaruv fayllarining himoyasi
SQLite ulanishi yaratilishidan avval DB fayli va ota kataloglari maxsus yo'naltirilgan manzil bo'yicha tekshiriladi. Windows'da ma'lumotlar katalogining ACL'i birinchi DB ochilishidan oldin joriy foydalanuvchi va SYSTEM bilan cheklanadi. Worker PID/stop/log/lock yo'llari ham maxsus yo'naltirilgan manzildan himoyalanadi. CSV eksport to'liq yozilib `fsync` qilingandan keyingina atomik almashtiriladi; Task Scheduler chaqiruvlari timeout bilan chegaralangan.


Tashqaridan kuzatiladigan asosiy jild ichiga ko'chirilgan katalog uchun subtree xavfsiz skan qilinadi; xatolar bo'lsa to'liq skan muvaffaqiyatli deb belgilanmaydi. Topilgan fayllar etalon bilan solishtirish uchun monitoring navbatiga yuboriladi.


## Aqlli ogohlantirishlar

`core/alerts.py` hodisa turini mavjud xavf klassifikatori orqali baholaydi. Faqat KRITIK va YUQORI darajadagi hodisalar GUI bildirishnomasini keltirib chiqaradi; O'RTA va PAST hodisalar audit jurnalida saqlanadi. Takroriy bildirishnomalar hodisa turi, normallashtirilgan fayl yo'li va xesh fingerprint'i bo'yicha 30 soniya davomida cheklanadi. Yangi xesh bilan qayd etilgan o'zgarish alohida signal bo'lib qoladi. Dashboard bildirishnomasi modal emas va 8 soniyadan keyin avtomatik yopiladi; hodisaning o'zi HMAC bilan himoyalangan audit jurnalida saqlanishda davom etadi.

## Zaxira va tiklash oqimi

`core/backups.py` fayllarni SHA-256 digest bo'yicha nomlangan, content-addressed snapshot sifatida saqlaydi. Bir xil mazmunli fayllar bitta nusxadan foydalanadi. Snapshot yozilishi vaqtinchalik fayl, `fsync`, digest tekshiruvi va atomik rename orqali bajariladi; Windows'da backup kataloglariga ACL qo'llanadi. Tiklash vaqtida digest etalon yozuvidan olinadi (hodisaning vaqtinchalik oldingi xeshidan emas), snapshot qayta xeshlanadi va faqat kuzatiladigan root ichidagi manzilga atomik yoziladi. O'chirilgan ichki katalog bo'lsa, zarur ota kataloglar qayta yaratiladi va maxsus yo'naltirilgan manzil holati yana tekshiriladi. Har bir tiklash alohida RESTORED audit hodisasi bilan qayd etiladi.

Snapshotlar hozircha avtomatik retention bilan o'chirilmaydi. Backup ombori lokal profil ichida joylashadi va mustaqil tashqi/offline nusxa o'rnini bosmaydi.
