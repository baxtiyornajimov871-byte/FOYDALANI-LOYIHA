# INTEGRIX arxitekturasi

## Ma'lumotlar oqimi
1. Foydalanuvçi kuzatiladigan jildni tanlaydi.
2. Skaner jild va uning içki jildlarini tekşiradi, xatolarni alohida yiğadi.
3. Birorta fayl yoki jild öqilmasa, çala natija etalon örniga yozilmaydi.
4. Xeş hisoblaş moduli faylni oçilgan fayl tutqiçi orqali 1 MiB bölaklarda SHA-256 qiladi; xeşlaşdan oldingi/keyingi fayl tutqiçi va yöl identifikatorlari teng bölmasa natija rad etiladi.
5. Etalon yozilişidan oldin har bir faylning mazmuni SHA-256 böyiça tekşirilib, SHA-256 böyiça nomlangan zaxira omboriga atomik saqlanadi. Zaxiralaş xatosi bölsa etalon tranzaksiyasi boşlanmaydi.
6. Töliq natija SQLite etalon jadvaliga yoziladi; yöl, xeş, hajm, özgartirilgan vaqt va asosiy jild ma'lumoti HMAC bilan imzolanadi. Imzo şu tranzaksiyada security_metadata jadvaliga yangilanadi.
7. Watchdog kutubxonasi fayl tizimidagi hodisalarni qabul qiladi.
8. Har bir hodisa qayta tekşiriladi, etalon HMAC imzosi va asosiy jild mosligi tekşiriladi, söng xeş bilan soliştiriladi.
9. Yangi hodisa avvalgi HMAC bilan boğlanib imzolanadi; imzolangan jurnal boşining tayanç imzo qiymati yangilanadi. Jurnal buzilgan bölsa yangi hodisa yozilmaydi.
10. JIDDIY/YUQORI hodisalar deduplikatsiyalangan grafik ogohlantirişni çaqiradi; foydalanuvçi nazorat jadvalidan etalon zaxira nusxasini tasdiq bilan tiklaşi mumkin.
11. Fon kuzatuvi alohida jarayonda işlaydi; xatolar worker.log fayliga yoziladi.

## Xavfsizlik qatlamlari
- SHA-256 fayl tarkibidagi özgarişni aniqlaydi.
- Etalon HMAC-SHA256 etalon yozuvlarining yaxlitligini tekşiradi.
- HMAC kaliti Windows DPAPI (joriy foydalanuvçi) orqali himoyalanadi.
- Etalon imzosi va etalon yozuvlari bitta SQLite tranzaksiyasida yangilanadi.
- Etalon imzosi fayl hajmi, özgartirilgan vaqt va kuzatiladigan asosiy jild manzilini ham qamrab oladi.
- grafik boşqaruv oynasi va fon jarayoni faqat imzolangan etalonning asosiy jildi bilan mos jildni kuzata oladi.
- Kuzatuv moduli hodisa manzilini asosiy jild içida ekanini tekşiradi; faylning özi bilan birga barça ota jildlarda ramziy havola yoki maxsus yönaltirilgan manzil borligini ham tekşiradi. Bunday yölning mazmuni xeşlanmaydi. Xeşlaşdan oldin va keyin tekşiruv takrorlanadi; bu poyga oynasini qisqartiradi, ammo foydalanuvçi darajasidagi Python yöl API'lari bilan barça ota jildlarni atomik fayl tutqiçi zanjiri sifatida oçiş kafolatlanmaydi.
- Içki jild öçirilişi yoki köçirilişida etalon yöllari `resolve()` bilan ramziy havola böylab yeçilmaydi; taqqoslaş normallaştirilgan mutlaq yöllar bilan bajariladi.
- Ma'lumotlar bazasi qatlami etalon yozuvlarini ham asosiy jild içiga çeklaydi; asosiy jilddan taşqaridagi yöl, asosiy jildning özi yoki boşqa diskdagi yöl qabul qilinmaydi.
- Windows jarayonlararo qulf çaqiruvi ctypes prototiplari bilan aniq tiplangan; kuzatuv modulining umumiy qayta uriniş va xeş keşlari qulf bilan himoyalangan.
- Etalon imzosi tekşirilmasa, etalon öqiş va kuzatuv xavfsizlikni birinçi öringa qöygan holda bloklanadi.
- Yangi hodisalar oldingi HMAC qiymatiga boğlanib, zanjir şaklida imzolanadi.
- Jurnal boşining HMAC tayanç imzosi qiymati metama'lumotlarda saqlanadi; jurnal oxiridan yozuvlarni öçiriş yoki tayanç imzo yöqolişi tekşiruvni yiqitadi.
- Mavjud jurnal yaxlitligi tekşirilmasdan yangi hodisa qöşilmaydi.
- Jadval faylidagi formula sifatida bajarilişi mumkin bölgan matn oldiga apostrof qöyiladi.
- Windows kiriş ruxsatlari (ACL) FIM saqlaş jildi va ma'lumotlar bazasi fayliga qöllanadi.

## Hodisa turlari
- CREATED — yangi fayl yaratildi.
- MODIFIED — fayl tarkibi özgardi.
- DELETED — fayl öçirildi.
- MOVED — fayl nomi yoki joylaşuvi özgardi; manba va manzil bitta hodisada boğlanadi.
- ERROR — faylni öqiş yoki tekşirişda xatolik yuz berdi.
- SECURITY_ERROR — etalon HMAC buzilişi yoki ramziy havola yoki maxsus yönaltirilgan manzil orqali xavfli yöl aniqlanişi qayd etildi.
- RESTORED — foydalanuvçi tasdiği bilan tekşirilgan etalon zaxira nusxasi faylga tiklandi.

## Işonçlilik tamoyillari
- Fayllar xotiraga töliq yuklanmaydi; SHA-256 bölaklab hisoblanadi.
- Takroriy hodisalarni birlaştiriş navbati köpi bilan 256 ta timer bilan çeklanadi; ortiqça hodisalar yöqolib qolmasligi uçun navbat pasaygaç etalon bilan qayta soliştiriş işga tuşadi.
- Fayl barqarorlaşişini kutiş 30 soniyagaça davom etadi; barqarorlaşmasa çegaralangan kutiş oraliğini bosqiçma-bosqiç oşiriş bilan uç martagaça qayta uriniş amalga oşiriladi.
- Skanerlaş vaqtida özgargan fayl qayta xeşlanadi; Grafik boşqaruv oynasi etalon yoziş oldidan xeş va statni yana tekşiradi.
- Katalogga kiriş huquqi içki jildlar böyiça rekursiv tekşiriladi.
- Ruxsat bilan boğliq xatolar va fon jarayoni xatolari qayd etiladi.
- Qisman tekşiruv etalonni almaştira olmaydi.
- Fayl öçirilganda yoki köçirilganda eski etalon yozuvi saqlanadi.
- Dastur özgarişlarni aniqlaydi, ammo avtomatik bloklamaydi yoki tiklamaydi.

## Çeklovlar
- Eski versiyadagi hodisalar HMAC imzosiz bölişi mumkin; ular boşqaruv oynasida alohida belgilanadi.
- Jurnal boşining tayanç imzosi ma'lumotlar bazasi içida saqlanadi. Ma'lumotlar bazasi va tayanç imzo metama'lumotlari birgalikda eski nusxaga qaytarilsa, masofaviy mustaqil tayanç imzo bölmagani uçun eski nusxaga qaytariş töliq aniqlanişi kafolatlanmaydi.
- Windows vazifalar rejalaştirgiçidagi vazifa foydalanuvçi tizimga kirganda fon jarayonini işga tuşiradi; fon jarayoni Windows xizmati emas.
- Grafik boshqaruv oynasi `Local\\FOYDALANISH_LOYIHA_FIM_GUI` nomli Windows mutex bilan bitta nusxaga cheklanadi. Ikkinchi GUI nusxasi ma'lumotlar bazasiga parallel yozish yoki tiklash vaqtida raqobat qilish o'rniga ogohlantirish bilan yopiladi. Fon workerining alohida mutex'i saqlanadi.
- Fon workerini ishga tushirish va to'liq zaxira tiklash bir xil jarayonlararo `worker.control.lock` qulfidan foydalanadi. Worker mutexni olmaguncha qulfni bo'shatmaydi; tiklash ham qulfni butun operatsiya davomida ushlab, worker holatini qayta tekshiradi. Bu tekshiruvdan keyingi worker-start poygasini yopadi.
- Fon workerining tartibli yakunida PID/stop fayllari tozalanib, Windows mutex `ReleaseMutex` va `CloseHandle` bilan aniq bo'shatiladi.
- Faylni o'zgartirgan tashqi jarayon oddiy Watchdog hodisasidan aniqlanmaydi. Ixtiyoriy `WindowsAuditProcessResolver` Security Event 4663 yozuvlarini `wevtutil` orqali o'qiydi va faqat yaqindagi aniq yo'l mosligi hamda yozish/o'chirish AccessMask'i topilganda PID va jarayon nomini qo'shadi. Audit File System siyosati va kuzatiladigan papka SACL'i administrator tomonidan sozlanmagan bo'lsa, natija `aniqlanmadi`; dastur siyosat yoki SACL'ni avtomatik o'zgartirmaydi.


### Nazorat jurnalining taşqi himoya fayliga kiriş ruxsatlari
Nazorat jurnali uçun taşqi `.event.guard` fayli atomik almaştirişdan oldin vaqtinçalik faylga yoziladi va `fsync` qilinadi. Windows tizimida yakuniy himoya fayliga ham joriy foydalanuvçi va SYSTEM uçun çeklangan ACL qöllanadi. Bu himoya faylini oddiy foydalanuvçi kontekstidan özgartiriş xavfini kamaytiradi; administrator huquqiga ega hujumçi yoki Ma'lumotlar bazasi va himoya faylini birgalikda eski nusxaga qaytariş qilişga qarşi mustaqil taşqi çeckpoint örnini bosmaydi.


### Kuzatuv hodisalarini deduplikatsiya qiliş
Işga tuşişdagi qayta taqqoslaş va Watchdog bir xil öçiriş/köçiriş amalini qayta yuborsa, kuzatuv moduli normallaştirilgan manzil va hodisa tafsilotlari böyiça qisqa vaqt oynasida takroriy nazorat yozuvini bostiradi. Keş hajmi çegaralangan; bu turli vaqtda sodir bölgan haqiqiy özgarişlarni doimiy ravişda yaşirmaydi.

### Fon jarayonini boşlaş va töxtatişni muvofiqlaştiriş
Fon jarayonini işga tuşiruvçi qism boşlaş va töxtatiş buyruqlarini `worker.control.lock` fayli orqali jarayonlararo qulf bilan ketma-ket bajaradi. Windows'da `msvcrt` kutmasdan olinadigan qulf, boşqa platformalarda `flock` işlatiladi. Bu STOP_FILE ni işga tuşiriş jarayoni tasodifan öçirib yuborişi mumkin bölgan poyga holatini bartaraf etadi; fon jarayonining Windows nomlangan jarayonlararo qulf himoyasi qöşimça qatlam sifatida saqlanadi.


### Ramziy havola va Windows maxsus yönaltirilgan manzillarni filtrlaş
Rekursiv skaner standart rejimda ramziy havola fayl/jildlarni, Windows `FILE_ATTRIBUTE_REPARSE_POINT` belgisiga ega obyektlarni va mavjud bölsa ulaniş jildi aniqlaş API'si orqali ulaniş jildlarini kuzatuv daraxtidan çiqaradi. Bu taşqi jild daraxtiga kutilmagan ötişni kamaytiradi. Xeş hisoblaş moduli Windows'da faylning özini oçişdagi maxsus yönaltirilgan manzil poyga holatini alohida Win32 fayl tutqiçi bilan hali töliq yopmaydi; şu sababli bu filtrlaş töliq tekşiriş va foydalaniş orasidagi vaqt oraliği (TOCTOU) kafolati deb talqin qilinmasligi kerak.


### Köçirilgan fayl manzilini qayta tekşiriş
Köçiriş hodisasida yangi manzil fayli xeşlaşdan oldin va keyin yana ramziy havola yoki maxsus yönaltirilgan manzil böyiça tekşiriladi. Agar xeşlaş oraliğida oddiy fayl ramziy havola yoki ulaniş jildi bilan almaştirilsa, xeş natijasi qabul qilinmaydi va SECURITY_ERROR qayd etiladi. Bu tekşiruv poyga oynasini qisqartiradi, ammo Windows ota jildlar fayl tutqiçlari zanjirini atomik oçiş kafolatini bermaydi.


## Iş yukini çeklaş va Windows fayl tutqiçi himoyasi
Kuzatuv hodisalari takroriy hodisalarni birlaştiruvçi taymerlardan söng 4 işçi oqimdan iborat vazifalar hovuzi orqali xeşlanadi. Çeklovçi hisoblagiç faol va navbatdagi xeşlaş işlarini 256 taga çeklaydi. Çegara oşganda hodisalar taşlab ketilişi mumkinligi nazorat jurnaliga yoziladi va navbat pasaygaç etalon bilan töliq qayta taqqoslaş işga tuşadi. Töxtatiş signali barqarorlaşiş kutişlarini uzadi, navbatdagi vazifalar bekor qilinadi.

Windows'da xeş dvigateli CreateFileW bilan FILE_FLAG_OPEN_REPARSE_POINT işlatadi va oçilgan fayl tutqiçidagi FileAttributeTagInfo atributini tekşiradi. Bu yakuniy fayldagi ramziy havola yoki maxsus yönaltirilgan manzilni körsatilgan manzilga ötmasdan aniqlaydi. Yölning ota komponentlari ham xeşlaşdan oldin/keyin tekşiriladi; fayl aynanligi fayl tutqiçi va yöl metama'lumotlari orqali soliştiriladi. Bu foydalanuvçi darajasidagi tekşiruvlar poyga oynasini kamaytiradi, lekin barça ota jild fayl tutqiçlarini atomik zanjir qilib oçişning töliq kafolati emas.

Skaner ramziy havola/ulaniş jildi böylab yurişni ataylab qöllab-quvvatlamaydi. follow_symlinks=True çaqiruvi aniq xato bilan rad etiladi, çunki kuzatiladigan asosiy jild taşqarisiga çiqiş kuzatuv çegarasini buzişi mumkin.


## Saqlaş va boşqaruv fayllarining himoyasi
SQLite ulanişi yaratilişidan avval DB fayli va ota jildlari maxsus yönaltirilgan manzil böyiça tekşiriladi. Windows'da ma'lumotlar jildining ACL'i birinçi DB oçilişidan oldin joriy foydalanuvçi va SYSTEM bilan çeklanadi. Fon jarayonining raqam, töxtatiş belgisi, qayd va qulf fayllari manzillari ham maxsus yönaltirilgan manzildan himoyalanadi. CSV jadval hisobotini saqlaş töliq yozilib `fsync` qilingandan keyingina atomik almaştiriladi; Windows vazifalar rejalaştirgiçi çaqiruvlari vaqt çegarasi bilan çeklangan.


Taşqaridan kuzatiladigan asosiy jild içiga köçirilgan jild uçun jildning içki tuzilmasi xavfsiz tekşiriladi; xatolar bölsa töliq tekşiruv muvaffaqiyatli deb belgilanmaydi. Topilgan fayllar etalon bilan soliştiriş uçun kuzatuv navbatiga yuboriladi.


## Aqlli ogohlantirişlar

`core/alerts.py` hodisa turini mavjud xavf klassifikatori orqali baholaydi. Faqat JIDDIY va YUQORI darajadagi hodisalar grafik bildirişnomani keltirib çiqaradi; ÖRTA va PAST hodisalar nazorat jurnalida saqlanadi. Takroriy bildirişnomalar hodisa turi, normallaştirilgan fayl yöli va xeş raqamli belgisi böyiça 30 soniya davomida çeklanadi. Yangi xeş bilan qayd etilgan özgariş alohida signal bölib qoladi. Boşqaruv oynasidagi bildirişnoma boşqa oynalarni tösib qöymaydi va 8 soniyadan keyin avtomatik yopiladi; hodisaning özi HMAC bilan himoyalangan nazorat jurnalida saqlanişda davom etadi.

## Zaxira va tiklaş oqimi

`core/backups.py` fayllarni SHA-256 xeşi böyiça nomlangan zaxira nusxalari sifatida saqlaydi. Bir xil mazmunli fayllar bitta nusxadan foydalanadi. Zaxira nusxasi avval vaqtinçalik faylga yoziladi, `fsync`, xeş tekşiruvi va atomik nomini almaştiriş orqali bajariladi; Windows'da zaxira jildlariga ACL qöllanadi. Tiklaş vaqtida xeş etalon yozuvidan olinadi (hodisaning vaqtinçalik oldingi xeşidan emas), zaxira nusxasi qayta xeşlanadi va faqat kuzatiladigan asosiy jild içidagi manzilga atomik yoziladi. Öçirilgan içki jild bölsa, zarur ota jildlar qayta yaratiladi va maxsus yönaltirilgan manzil holati yana tekşiriladi. Har bir tiklaş alohida RESTORED nazorat hodisasi bilan qayd etiladi.

Hozirça eski zaxira nusxalarini avtomatik öçiriş mexanizmi mavjud emas. Zaxira ombori mahalliy foydalanuvçi profili içida joylaşadi va alohida taşqi yoki tarmoqdan uzilgan nusxa örnini bosmaydi.


## Yangi nazorat va audit imkoniyatlari

- Ogohlantirişlar faqat JIDDIY va YUQORI xavfli hodisalar uçun körsatiladi. Bir xil hodisalar vaqt oraliği bilan çeklanadi, turli xeşga ega yangi özgarişlar esa alohida ogohlantiriladi. Ogohlantirişlar keşi qat'iy hajm bilan çegaralangan.
- Har bir kuzatuv hodisasiga uni qayd etgan Windows foydalanuvçisi, kompyuter nomi va jarayon raqami qöşiladi. Bu kuzatuvçi jarayonining kimligini bildiradi; faylni özgartirgan taşqi dastur yoki şaxsni bevosita isbotlamaydi.
- Etalon yaratiş, oyna kuzatuvini boşlaş/töxtatiş, fon kuzatuvi va avtomatik boşlaşni sozlaş amallari ham nazorat jurnaliga yoziladi.
- Nazorat jurnali işonçsiz bölsa, yangi kuzatuv boşlanmaydi. Faol kuzatuv paytida jurnal yaxlitligi buzilsa, kuzatuv töxtatiladi va grafik ogohlantiriş çiqariladi.
- Boşqaruv oynasi fon jarayonining nomlangan qulfini muntazam tekşiradi; fon jarayoni kutilmaganda yöqolsa, holat jurnalga yoziladi va foydalanuvçi ogohlantiriladi.
- Hodisalar ustidagi siçqonçaning öng tugmasi manzil va xeşni nusxalaş, tafsilotlarni oçiş va tiklaş buyruqlarini beradi. F1, F2, F5, F6, F7 hamda Ctrl kombinatsiyalari qöllanmada körsatilgan.

- Himoyalangan zaxira yaratiş SQLite onlayn nusxalaş usulidan foydalanadi; WAL içidagi tasdiqlangan tranzaksiyalar ham olinadi. V2 arxiv DB, DPAPI kaliti, event guard va HMAC imzoli istisno sozlamalarini saqlaydi; V1 eski arxivlari bilan o'qish mosligi saqlanadi. ZIP mazmuni AES-256-GCM bilan oqimli şifrlanadi. Kalit DPAPI bilan himoyalangan HMAC kalitidan HKDF-SHA256 orqali hosil qilinadi; DPAPI kalit bloki, salt, nonce va GCM tag arxiv sarlavhasida saqlanadi, sarlavhaning özi autentifikatsiya qilinadi. Ichki manifest HMAC bilan imzolanadi, har bir fayl SHA-256 bilan nazorat qilinadi. Eski shifrlanmagan ZIP-format arxivlar bilan öqiş mosligi saqlanadi.

- Zaxira arxivini tekshirishda avval AES-GCM autentifikatsiyasi tasdiqlanadi, so'ng vaqtinchalik himoyalangan jildda ZIP ochiladi. HMAC tavsifi, har bir fayl xeshi, jurnal himoya belgisi va SQLite nusxasi shu kalit bilan tekshiriladi. `--zaxirani-tekşir` buyruği joriy ma'lumotlar bazasi yoki uning kalit faylini ochmasdan ham ishlaydi; DPAPI sababli ayni Windows foydalanuvchisi talab qilinadi.

- To'liq tiklash GUI orqali bajariladi: arxiv kuzatuvni to'xtatishdan oldin tekshiriladi, mahalliy watcher to'xtatiladi, uning event/reconciliation workerlarining barchasi tugagani tasdiqlanadi, fon workeriga stop signali yuboriladi va 15 soniyalik kutish chegarasi qo'llanadi. Birorta worker yoki observer tugamasa, DB almashtirilmaydi. Joriy baza va jurnal ishonchli bo'lsa, `%LOCALAPPDATA%/FIM/recovery` ichida favqulodda AES-256-GCM arxiv yaratiladi. ZIP arxivida takroriy nomlar, xavfli yo'llar, ramziy havolalar, qo'llab-quvvatlanmaydigan siqish turi, 8 GiB dan ortiq ochiladigan tarkib va haddan tashqari siqish rad etiladi. Arxiv staging katalogiga ochiladi. AES-GCM ochishida autentifikatsiya `finalize()` bilan tasdiqlanmaguncha yakuniy ZIP nomi yaratilmaydi: ma'lumotlar ACL bilan cheklangan vaqtinchalik faylga yoziladi, so'ng mavjud fayl ustidan yozmaydigan hard-link amali bilan e'lon qilinadi. Noto'g'ri tag/kalit yoki ACL xatosida ochiq vaqtinchalik nusxa o'chiriladi. HKDF uchun kalit aynan 32 bayt, salt esa belgilangan uzunlikda bo'lishi shart. DB integrity/foreign-key tekshiruvlari, HMAC zanjiri va istisno siyosati tekshiriladi. WAL checkpointdan so'ng kalit, DB, path-bound event guard va HMAC imzoli exclusions sozlamasi ketma-ket atomik fayl almashtirish bilan o'rnatiladi; stale SQLite rollback journal mavjud bo'lsa almashtirish rad etiladi. Keyingi tekshiruv yoki almashtirish muvaffaqiyatsiz bo'lsa, oldingi fayllarning barchasini qaytarishga alohida-alohida urinish bajariladi; rollbackning bir qismi ham xato bersa, qolgan fayllarni qaytarish davom etadi va mavjud eski snapshotlar ACL bilan cheklangan doimiy `recovery/fim-rollback-failure-*` katalogiga ko'chirilib, `recovery.json` orqali tavsiflanadi; foydalanuvchiga qo'lda tiklash zarurligi bildiriladi. To'rt faylning almashtirilishi OS darajasida bitta tranzaksiya emas, shuning uchun rollback kafolati emas; Windows sinovlari bilan tasdiqlanishi shart.


## Istisnolar va tahdid alomatlarini aniqlash

- `core/exclusions.py` nisbiy yo'l naqshlarini tekshiradi. Mutlaq yo'l, disk harfi, `..` va 256 tadan ortiq qoida rad etiladi. Sozlamalar atomik almashtirish orqali foydalanuvchi profilidagi himoyalangan JSON faylga yoziladi va mavjud DPAPI/HMAC kaliti bilan imzolanadi; imzo mos kelmasa, monitoring fail-closed tartibida boshlanmaydi.
- Skaner, oyna kuzatuvi va mustaqil fon jarayoni bir xil istisno qoidalaridan foydalanadi. Etalon HMAC kontekstiga istisno qoidalarining aniq ro'yxati ham kiritiladi; siyosat o'zgarsa, eski etalon bilan kuzatuv boshlanmaydi va ishlayotgan worker nomuvofiqlikni sezganda to'xtaydi.
- `core/threat_detection.py` cheklangan xotirali vaqt oynasida fayl o'zgarishlari oqimini tahlil qiladi. 20 soniyada kamida 25 hodisa va 15 alohida manzil kuzatilsa, `RANSOMWARE_SUSPECTED` JIDDIY hodisasi yaratiladi. Takroriy signal 120 soniya bilan cheklanadi.
- Bu xulq-atvoriy alomat detektori bo'lib, zararli dastur tashxisi emas. U jarayonni to'xtatmaydi, fayllarni bloklamaydi va avtomatik karantinga olmaydi; ommaviy qonuniy fayl amallari noto'g'ri ogohlantirish berishi mumkin.

- Fayl tizimi kuzatuvchisi xabarni o'tkazib yuborgan bo'lishi mumkin bo'lgan holatlarni aniqlash uchun har 15 daqiqada etalon bilan to'liq solishtirish bajariladi. Boshlang'ich, davriy va navbat to'lib ketgandan keyingi solishtirishlar o'zaro qulflanadi; kuzatuv to'xtaganda davriy oqim ham bekor qilinadi.


### Windows NT device yo'llarini jarayon auditiga bog'lash
Security 4663 ObjectName ba'zi tizimlarda DOS drive harfi o'rniga NT device yo'li sifatida qaytadi. Resolver QueryDosDeviceW orqali mavjud drive harflari xaritasini oladi va uni 30 soniya keshlaydi; eng uzun device prefix tanlanib, faqat aniq normallashtirilgan yo'l mos kelganda jarayon bog'lanadi. Mos xarita bo'lmasa, jarayon taxmin qilinmaydi.

### Windows FIM ma'lumotlarining o'zini himoyalash
FIM ma'lumotlar katalogi va kalit fayllarida ACL merosi o'chiriladi; Everyone, Authenticated Users va BUILTIN Users guruhlarining grant ACE'lari olib tashlanadi. To'liq nazorat joriy foydalanuvchi va SYSTEM SID'lariga beriladi. HMAC kalit fayli va uning ota yo'llari symlink/junction/reparse-point bo'lsa, kalit o'qish yoki yaratish amali fail-closed rad etiladi. Bu oddiy foydalanuvchi huquqlari bilan ruxsatsiz o'zgartirishni kamaytiradi, lekin administrator hujumiga qarshi mutlaq kafolat bermaydi.


## Masofaviy himoyalangan audit uzatish
Ixtiyoriy remote audit forwarder mahalliy HMAC zanjiri tekshirilgan hodisalarni HTTPS collector'ga 100 tagacha bo'lgan kichik partiyalarda yuboradi. So'rov bearer token bilan autentifikatsiya qilinadi va JSON tanasi shu token asosida HMAC-SHA256 bilan imzolanadi. Redirect'lar taqiqlangan, TLS sertifikat tekshiruvi standart holatda yoqilgan va so'rov timeout bilan cheklangan. Server faqat qabul qilgan oxirgi event ID'ni accepted_through sifatida tasdiqlasa, lokal cursor atomik yoziladi; cursor mahalliy DPAPI/HMAC kaliti bilan imzolanadi va ACL bilan himoyalanadi. Tarmoq uzilishi mahalliy kuzatuvni to'xtatmaydi, partiya keyingi siklda qayta yuboriladi. Collector event ID diapazoni bo'yicha idempotent qabul qilish va token HMAC tekshiruvini amalga oshirishi shart. Dastur collector serverini o'zi joylashtirmaydi.


### HMAC kaliti katalogining ACL himoyasi
HMAC kaliti ma'lumotlar bazasi katalogidan alohida joyda sozlangan bo'lsa, uning ota katalogi ham kalit yaratilishidan oldin va Windows saqlash ACL'i tayyorlanayotganda alohida qattiqlashtiriladi. Bu faqat fayl ACL'iga tayanib qolmaslik va boshqa oddiy foydalanuvchi katalog orqali kalitni almashtirish xavfini kamaytirish uchun qo'shilgan. Remote audit cursor fayli ham DB katalogidagi himoyalangan fayllar ro'yxatiga kiritilgan.


### Masofaviy audit collector qabul qiluvchi xizmati
`fim_app.security.remote_audit_collector.RemoteAuditCollector` HTTPS sender partiyalarini Bearer token va request-body HMAC-SHA256 orqali tekshiradi. TLS server factory TLS 1.2 yoki undan yuqori versiyani talab qiladi. Collector event ID'larni device bo'yicha SQLite'da saqlaydi, `BEGIN IMMEDIATE` tranzaksiyasi va `synchronous=FULL` bilan yozadi, takroriy aynan bir xil batchni idempotent qabul qiladi, bir xil ID bilan boshqa mazmunni rad etadi va keyingi partiyalarni oldingi event HMAC zanjiriga bog'laydi. Birinchi qabul qilingan batch mavjud lokal tarixning boshlang'ich checkpointi hisoblanadi: collector senderning DPAPI/HMAC maxfiy kalitiga ega bo'lmagani uchun tarixning birinchi eventidan oldingi zanjirni mustaqil tekshira olmaydi. Birinchi checkpointdan keyingi zanjir uzluksizligi tekshiriladi.

Collector serveri sender dasturidan alohida jarayon va alohida HTTPS hostda ishga tushiriladi. TLS sertifikati, maxfiy token, tarmoq firewall'i, DB backup/retention va device identifikatorlarining noyobligi administrator zimmasida.


Windows ACL hardening PowerShell/.NET orqali bitta DACL yangilash operatsiyasida bajariladi: inheritance himoyalanadi va meros ACE'lari olib tashlanadi, mavjud explicit ACE'lar tozalanadi, so'ng faqat joriy foydalanuvchi hamda SYSTEM uchun Full Control qayta beriladi. Bu ikki bosqichli icacls o'zgarishidagi vaqtinchalik ruxsat oynasini yo'q qiladi. Bu oddiy boshqa foydalanuvchilarning oldindan qo'shilgan explicit ACE'lari saqlanib qolishining oldini oladi. Bu administrator yoki SYSTEM darajasidagi hujumchiga qarshi himoya emas.

Collector qabul qilgan yozuvlar alohida lokal 32-baytli integrity key bilan ikkinchi HMAC zanjiriga ulanadi. Kalit DB yonidagi .hmac.key faylida saqlanadi, ACL/chmod bilan himoyalanadi va har DB ulanishida o'zgarmagani tekshiriladi. Collector DB ichidagi event JSON, sender HMAC va collector HMAC bog'lanishi o'zgartirilsa, keyingi qabul/verify_integrity tekshiruvi fail-closed ishlaydi. Kalit yo'qolsa yoki o'zgarsa, eski jurnalni yangi kalit bilan avtomatik imzolashga urinilmaydi.

Collector HMAC zanjiri alohida imzolangan head checkpoint bilan yakunlanadi. Head event ID, sender HMAC va collector HMAC qiymatlarini tasdiqlaydi; event jadvalidan oxirgi yozuvlar o'chirilsa yoki head jadvali yo'qolsa, nomuvofiqlik aniqlanadi. Butun DB va head birgalikda eski, avvalgi to'g'ri snapshot bilan almashtirilishini faqat lokal DB/key juftligi aniqlay olmaydi; buning uchun alohida tashqi backup yoki mustaqil checkpoint saqlash kerak.

Remote audit device identity sidecar (DB yonidagi .remote-audit.device) zaxira arxiviga kiritilmaydi. Muvaffaqiyatli full restore cursor bilan birga ushbu sidecar'ni ham o'chiradi; keyingi uzatish yangi imzolangan UUID bilan alohida collector device sifatida boshlanadi. Restore rollback bo'lsa eski identity sidecar qayta tiklanadi.


## INTEGRIX watch-root health guard

Monitoring now runs a lightweight five-second root health check in addition to Watchdog and periodic reconciliation. If the selected root disappears, its path becomes a reparse-point route, or the OS-visible volume/file identity changes at the same path, INTEGRIX records a SECURITY_ERROR and stops the observer and worker lifecycle instead of silently following a replacement directory. The user must verify the mount/path and restart monitoring. This detects a missing/replaced path, not every possible storage-controller or volume identity change.


### Collector concurrency boundary
The HTTPS collector uses a bounded threaded server: at most 16 request workers are active at once, with a 32-connection accept backlog. Excess concurrent requests receive HTTP 503 instead of creating unbounded Python threads. Each accepted connection has a 10-second socket timeout and each request body is limited to 1 MiB. This is a basic resource bound, not a substitute for an upstream firewall, reverse proxy rate limits, or denial-of-service protection.

### Desktop UI burst handling
Watchdog event callbacks are coalesced on the Tk event loop: the audit table and metrics refresh once per 140 ms burst, while each retained event still passes through alert evaluation. Search redraws are debounced by 180 ms. Window close waits for active file jobs to drain before destroying Tk and cancels pending UI callbacks.
