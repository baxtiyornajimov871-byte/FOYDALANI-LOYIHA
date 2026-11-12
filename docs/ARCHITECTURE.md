# FIM arxitekturasi

## Ma'lumotlar oqimi
1. Foydalanuvchi kuzatiladigan jildni tanlaydi.
2. Skaner jild va uning ichki jildlarini tekshiradi, xatolarni alohida yig'adi.
3. Birorta fayl yoki jild o'qilmasa, chala natija etalon o'rniga yozilmaydi.
4. Xesh hisoblash moduli faylni ochilgan fayl tutqichi orqali 1 MiB bo'laklarda SHA-256 qiladi; xeshlashdan oldingi/keyingi fayl tutqichi va yo'l identifikatorlari teng bo'lmasa natija rad etiladi.
5. Etalon yozilishidan oldin har bir faylning mazmuni SHA-256 bo'yicha tekshirilib, SHA-256 bo'yicha nomlangan zaxira omboriga atomik saqlanadi. Zaxiralash xatosi bo'lsa etalon tranzaksiyasi boshlanmaydi.
6. To'liq natija SQLite etalon jadvaliga yoziladi; yo'l, xesh, hajm, o'zgartirilgan vaqt va asosiy jild ma'lumoti HMAC bilan imzolanadi. Imzo shu tranzaksiyada security_metadata jadvaliga yangilanadi.
7. Watchdog kutubxonasi fayl tizimidagi hodisalarni qabul qiladi.
8. Har bir hodisa qayta tekshiriladi, etalon HMAC imzosi va asosiy jild mosligi tekshiriladi, so'ng xesh bilan solishtiriladi.
9. Yangi hodisa avvalgi HMAC bilan bog'lanib imzolanadi; imzolangan jurnal boshining tayanch imzo qiymati yangilanadi. Jurnal buzilgan bo'lsa yangi hodisa yozilmaydi.
10. JIDDIY/YUQORI hodisalar deduplikatsiyalangan grafik ogohlantirishni chaqiradi; foydalanuvchi nazorat jadvalidan etalon zaxira nusxasini tasdiq bilan tiklashi mumkin.
11. Fon kuzatuvi alohida jarayonda ishlaydi; xatolar worker.log fayliga yoziladi.

## Xavfsizlik qatlamlari
- SHA-256 fayl tarkibidagi o'zgarishni aniqlaydi.
- Etalon HMAC-SHA256 etalon yozuvlarining yaxlitligini tekshiradi.
- HMAC kaliti Windows DPAPI (joriy foydalanuvchi) orqali himoyalanadi.
- Etalon imzosi va etalon yozuvlari bitta SQLite tranzaksiyasida yangilanadi.
- Etalon imzosi fayl hajmi, o'zgartirilgan vaqt va kuzatiladigan asosiy jild manzilini ham qamrab oladi.
- grafik boshqaruv oynasi va fon jarayoni faqat imzolangan etalonning asosiy jildi bilan mos jildni kuzata oladi.
- Kuzatuv moduli hodisa manzilini asosiy jild ichida ekanini tekshiradi; faylning o'zi bilan birga barcha ota jildlarda ramziy havola yoki maxsus yo'naltirilgan manzil borligini ham tekshiradi. Bunday yo'lning mazmuni xeshlanmaydi. Xeshlashdan oldin va keyin tekshiruv takrorlanadi; bu poyga oynasini qisqartiradi, ammo foydalanuvchi darajasidagi Python yo'l API'lari bilan barcha ota jildlarni atomik fayl tutqichi zanjiri sifatida ochish kafolatlanmaydi.
- Ichki jild o'chirilishi yoki ko'chirilishida etalon yo'llari `resolve()` bilan ramziy havola bo'ylab yechilmaydi; taqqoslash normallashtirilgan mutlaq yo'llar bilan bajariladi.
- Ma'lumotlar bazasi qatlami etalon yozuvlarini ham asosiy jild ichiga cheklaydi; asosiy jilddan tashqaridagi yo'l, asosiy jildning o'zi yoki boshqa diskdagi yo'l qabul qilinmaydi.
- Windows jarayonlararo qulf chaqiruvi ctypes prototiplari bilan aniq tiplangan; kuzatuv modulining umumiy qayta urinish va xesh keshlari qulf bilan himoyalangan.
- Etalon imzosi tekshirilmasa, etalon o'qish va kuzatuv xavfsizlikni birinchi o'ringa qo'ygan holda bloklanadi.
- Yangi hodisalar oldingi HMAC qiymatiga bog'lanib, zanjir shaklida imzolanadi.
- Jurnal boshining HMAC tayanch imzosi qiymati metama'lumotlarda saqlanadi; jurnal oxiridan yozuvlarni o'chirish yoki tayanch imzo yo'qolishi tekshiruvni yiqitadi.
- Mavjud jurnal yaxlitligi tekshirilmasdan yangi hodisa qo'shilmaydi.
- Jadval faylidagi formula sifatida bajarilishi mumkin bo'lgan matn oldiga apostrof qo'yiladi.
- Windows kirish ruxsatlari (ACL) FIM saqlash jildi va ma'lumotlar bazasi fayliga qo'llanadi.

## Hodisa turlari
- CREATED — yangi fayl yaratildi.
- MODIFIED — fayl tarkibi o'zgardi.
- DELETED — fayl o'chirildi.
- MOVED — fayl nomi yoki joylashuvi o'zgardi; manba va manzil bitta hodisada bog'lanadi.
- ERROR — faylni o'qish yoki tekshirishda xatolik yuz berdi.
- SECURITY_ERROR — etalon HMAC buzilishi yoki ramziy havola yoki maxsus yo'naltirilgan manzil orqali xavfli yo'l aniqlanishi qayd etildi.
- RESTORED — foydalanuvchi tasdig'i bilan tekshirilgan etalon zaxira nusxasi faylga tiklandi.

## Ishonchlilik tamoyillari
- Fayllar xotiraga to'liq yuklanmaydi; SHA-256 bo'laklab hisoblanadi.
- Takroriy hodisalarni birlashtirish navbati ko'pi bilan 256 ta timer bilan cheklanadi; ortiqcha hodisalar yo'qolib qolmasligi uchun navbat pasaygach etalon bilan qayta solishtirish ishga tushadi.
- Fayl barqarorlashishini kutish 30 soniyagacha davom etadi; barqarorlashmasa chegaralangan kutish oralig'ini bosqichma-bosqich oshirish bilan uch martagacha qayta urinish amalga oshiriladi.
- Skanerlash vaqtida o'zgargan fayl qayta xeshlanadi; Grafik boshqaruv oynasi etalon yozish oldidan xesh va statni yana tekshiradi.
- Katalogga kirish huquqi ichki jildlar bo'yicha rekursiv tekshiriladi.
- Ruxsat bilan bog'liq xatolar va fon jarayoni xatolari qayd etiladi.
- Qisman tekshiruv etalonni almashtira olmaydi.
- Fayl o'chirilganda yoki ko'chirilganda eski etalon yozuvi saqlanadi.
- Dastur o'zgarishlarni aniqlaydi, ammo avtomatik bloklamaydi yoki tiklamaydi.

## Cheklovlar
- Eski versiyadagi hodisalar HMAC imzosiz bo'lishi mumkin; ular boshqaruv oynasida alohida belgilanadi.
- Jurnal boshining tayanch imzosi ma'lumotlar bazasi ichida saqlanadi. Ma'lumotlar bazasi va tayanch imzo metama'lumotlari birgalikda eski nusxaga qaytarilsa, masofaviy mustaqil tayanch imzo bo'lmagani uchun eski nusxaga qaytarish to'liq aniqlanishi kafolatlanmaydi.
- Windows vazifalar rejalashtirgichidagi vazifa foydalanuvchi tizimga kirganda fon jarayonini ishga tushiradi; fon jarayoni Windows xizmati emas.


### Nazorat jurnalining tashqi himoya fayliga kirish ruxsatlari
Nazorat jurnali uchun tashqi `.event.guard` fayli atomik almashtirishdan oldin vaqtinchalik faylga yoziladi va `fsync` qilinadi. Windows tizimida yakuniy himoya fayliga ham joriy foydalanuvchi va SYSTEM uchun cheklangan ACL qo'llanadi. Bu himoya faylini oddiy foydalanuvchi kontekstidan o'zgartirish xavfini kamaytiradi; administrator huquqiga ega hujumchi yoki Ma'lumotlar bazasi va himoya faylini birgalikda eski nusxaga qaytarish qilishga qarshi mustaqil tashqi checkpoint o'rnini bosmaydi.


### Kuzatuv hodisalarini deduplikatsiya qilish
Ishga tushishdagi qayta taqqoslash va Watchdog bir xil o'chirish/ko'chirish amalini qayta yuborsa, kuzatuv moduli normallashtirilgan manzil va hodisa tafsilotlari bo'yicha qisqa vaqt oynasida takroriy nazorat yozuvini bostiradi. Kesh hajmi chegaralangan; bu turli vaqtda sodir bo'lgan haqiqiy o'zgarishlarni doimiy ravishda yashirmaydi.

### Fon jarayonini boshlash va to'xtatishni muvofiqlashtirish
Fon jarayonini ishga tushiruvchi qism boshlash va to'xtatish buyruqlarini `worker.control.lock` fayli orqali jarayonlararo qulf bilan ketma-ket bajaradi. Windows'da `msvcrt` kutmasdan olinadigan qulf, boshqa platformalarda `flock` ishlatiladi. Bu STOP_FILE ni ishga tushirish jarayoni tasodifan o'chirib yuborishi mumkin bo'lgan poyga holatini bartaraf etadi; fon jarayonining Windows nomlangan jarayonlararo qulf himoyasi qo'shimcha qatlam sifatida saqlanadi.


### Ramziy havola va Windows maxsus yo'naltirilgan manzillarni filtrlash
Rekursiv skaner standart rejimda ramziy havola fayl/jildlarni, Windows `FILE_ATTRIBUTE_REPARSE_POINT` belgisiga ega obyektlarni va mavjud bo'lsa ulanish jildi aniqlash API'si orqali ulanish jildlarini kuzatuv daraxtidan chiqaradi. Bu tashqi jild daraxtiga kutilmagan o'tishni kamaytiradi. Xesh hisoblash moduli Windows'da faylning o'zini ochishdagi maxsus yo'naltirilgan manzil poyga holatini alohida Win32 fayl tutqichi bilan hali to'liq yopmaydi; shu sababli bu filtrlash to'liq tekshirish va foydalanish orasidagi vaqt oralig'i (TOCTOU) kafolati deb talqin qilinmasligi kerak.


### Ko'chirilgan fayl manzilini qayta tekshirish
Ko'chirish hodisasida yangi manzil fayli xeshlashdan oldin va keyin yana ramziy havola yoki maxsus yo'naltirilgan manzil bo'yicha tekshiriladi. Agar xeshlash oralig'ida oddiy fayl ramziy havola yoki ulanish jildi bilan almashtirilsa, xesh natijasi qabul qilinmaydi va SECURITY_ERROR qayd etiladi. Bu tekshiruv poyga oynasini qisqartiradi, ammo Windows ota jildlar fayl tutqichlari zanjirini atomik ochish kafolatini bermaydi.


## Ish yukini cheklash va Windows fayl tutqichi himoyasi
Kuzatuv hodisalari takroriy hodisalarni birlashtiruvchi taymerlardan so'ng 4 ishchi oqimdan iborat vazifalar hovuzi orqali xeshlanadi. Cheklovchi hisoblagich faol va navbatdagi xeshlash ishlarini 256 taga cheklaydi. Chegara oshganda hodisalar tashlab ketilishi mumkinligi nazorat jurnaliga yoziladi va navbat pasaygach etalon bilan to'liq qayta taqqoslash ishga tushadi. To'xtatish signali barqarorlashish kutishlarini uzadi, navbatdagi vazifalar bekor qilinadi.

Windows'da xesh dvigateli CreateFileW bilan FILE_FLAG_OPEN_REPARSE_POINT ishlatadi va ochilgan fayl tutqichidagi FileAttributeTagInfo atributini tekshiradi. Bu yakuniy fayldagi ramziy havola yoki maxsus yo'naltirilgan manzilni ko'rsatilgan manzilga o'tmasdan aniqlaydi. Yo'lning ota komponentlari ham xeshlashdan oldin/keyin tekshiriladi; fayl aynanligi fayl tutqichi va yo'l metama'lumotlari orqali solishtiriladi. Bu foydalanuvchi darajasidagi tekshiruvlar poyga oynasini kamaytiradi, lekin barcha ota jild fayl tutqichlarini atomik zanjir qilib ochishning to'liq kafolati emas.

Skaner ramziy havola/ulanish jildi bo'ylab yurishni ataylab qo'llab-quvvatlamaydi. follow_symlinks=True chaqiruvi aniq xato bilan rad etiladi, chunki kuzatiladigan asosiy jild tashqarisiga chiqish kuzatuv chegarasini buzishi mumkin.


## Saqlash va boshqaruv fayllarining himoyasi
SQLite ulanishi yaratilishidan avval DB fayli va ota jildlari maxsus yo'naltirilgan manzil bo'yicha tekshiriladi. Windows'da ma'lumotlar jildining ACL'i birinchi DB ochilishidan oldin joriy foydalanuvchi va SYSTEM bilan cheklanadi. Fon jarayonining raqam, to'xtatish belgisi, qayd va qulf fayllari manzillari ham maxsus yo'naltirilgan manzildan himoyalanadi. CSV jadval hisobotini saqlash to'liq yozilib `fsync` qilingandan keyingina atomik almashtiriladi; Windows vazifalar rejalashtirgichi chaqiruvlari vaqt chegarasi bilan cheklangan.


Tashqaridan kuzatiladigan asosiy jild ichiga ko'chirilgan jild uchun jildning ichki tuzilmasi xavfsiz tekshiriladi; xatolar bo'lsa to'liq tekshiruv muvaffaqiyatli deb belgilanmaydi. Topilgan fayllar etalon bilan solishtirish uchun kuzatuv navbatiga yuboriladi.


## Aqlli ogohlantirishlar

`core/alerts.py` hodisa turini mavjud xavf klassifikatori orqali baholaydi. Faqat JIDDIY va YUQORI darajadagi hodisalar grafik bildirishnomani keltirib chiqaradi; O'RTA va PAST hodisalar nazorat jurnalida saqlanadi. Takroriy bildirishnomalar hodisa turi, normallashtirilgan fayl yo'li va xesh raqamli belgisi bo'yicha 30 soniya davomida cheklanadi. Yangi xesh bilan qayd etilgan o'zgarish alohida signal bo'lib qoladi. Boshqaruv oynasidagi bildirishnoma boshqa oynalarni to'sib qo'ymaydi va 8 soniyadan keyin avtomatik yopiladi; hodisaning o'zi HMAC bilan himoyalangan nazorat jurnalida saqlanishda davom etadi.

## Zaxira va tiklash oqimi

`core/backups.py` fayllarni SHA-256 xeshi bo'yicha nomlangan zaxira nusxalari sifatida saqlaydi. Bir xil mazmunli fayllar bitta nusxadan foydalanadi. Zaxira nusxasi avval vaqtinchalik faylga yoziladi, `fsync`, xesh tekshiruvi va atomik nomini almashtirish orqali bajariladi; Windows'da zaxira jildlariga ACL qo'llanadi. Tiklash vaqtida xesh etalon yozuvidan olinadi (hodisaning vaqtinchalik oldingi xeshidan emas), zaxira nusxasi qayta xeshlanadi va faqat kuzatiladigan asosiy jild ichidagi manzilga atomik yoziladi. O'chirilgan ichki jild bo'lsa, zarur ota jildlar qayta yaratiladi va maxsus yo'naltirilgan manzil holati yana tekshiriladi. Har bir tiklash alohida RESTORED nazorat hodisasi bilan qayd etiladi.

Hozircha eski zaxira nusxalarini avtomatik o'chirish mexanizmi mavjud emas. Zaxira ombori mahalliy foydalanuvchi profili ichida joylashadi va alohida tashqi yoki tarmoqdan uzilgan nusxa o'rnini bosmaydi.
