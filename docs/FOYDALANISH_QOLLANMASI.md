# INTEGRIX — FOYDALANIŞ QÖLLANMASI

**Dastur:** INTEGRIX — Xavfsiz fayl yaxlitligi nazorati tizimi  
**Muhit:** Windows 11  
**Vazifasi:** tanlangan jildlardagi fayllar özgarişini aniqlaş, qayd etiş, ogohlantiriş va zarur bölsa işonçli nusxasini tiklaş.

---

## 1. Dastur nima qiladi?

INTEGRIX tanlangan jildni kuzatadi. Fayl yaratilsa, özgartirilsa, öçirilsa yoki boşqa joyga köçirilsa, dastur hodisani aniqlab, nazorat jurnaliga yozadi.

Dastur SHA-256 xeşini hisoblaydi. Xeş — fayl mazmunining raqamli izi. Fayl mazmuni özgarsa, xeş ham özgaradi. Dastur dastlabki işonçli holatni **etalon** sifatida saqlaydi va keyingi holatlarni şu etalon bilan soliştiradi.

INTEGRIX özgarişni aniqlaydi, lekin zararli dasturni avtomatik töxtatmaydi yoki fayl özgarişining oldini olmaydi. Tiklaş faqat avval zaxiralangan faylga va foydalanuvçi roziligidan keyin bajariladi.

## 2. Birinçi marta işga tuşiriş

### 2.1. Jildni tanlaş

1. Yuqoridagi **«Jildni tanlaş»** tugmasini bosing.
2. Kuzatmoqçi bölgan jildni belgilang.
3. Tanlangan jild manzili yöl maydonida körinişini tekşiring.

Şaxsiy hujjatlar yoki loyiha fayllari uçun alohida jild tanlaş tavsiya etiladi. Butun diskni emas, aynan kerakli jildni tanlang. Ramziy havola, ulaniş jildi yoki maxsus yönaltirilgan manzillar xavfsizlik sababli rad etilişi mumkin.

### 2.2. Etalon yaratiş

1. **«Etalon yaratiş»** tugmasini bosing.
2. Dastur jilddagi fayllarni tekşiradi va har birining SHA-256 xeşini hisoblaydi.
3. Fayl mazmuni tiklaş uçun zaxira omboriga saqlanadi.
4. Etalon ma'lumotlari himoyalangan bazaga yoziladi.

Jarayon muvaffaqiyatli tugagaç, **«Etalon fayllar»** körsatkiçi fayllar sonini bildiradi.

**Muhim:** etalon — dastur işonçli deb qabul qiladigan boşlanğiç holat. Jildda noma'lum yoki şubhali özgarişlar bölsa, yangi etalon yaratişga şoşilmang. Yangi etalon avvalgi holatni yangisi bilan almaştiradi.

Tekşiruv xato bilan tugasa, dastur çala natijani etalon sifatida qabul qilmaydi va avvalgi etalonni saqlab qoladi. Tekşiruv davomida fayllarni tahrirlamaslik tavsiya etiladi.

### 2.3. Kuzatuvni boşlaş

1. Etalon yaratilgaç, **«Kuzatuvni boşlaş»** tugmasini bosing.
2. Pastdagi holat satrida kuzatuv faol ekanini tekşiring.
3. Dastur tanlangan jilddagi özgarişlarni haqiqiy vaqtda kuzatadi. Bundan tashqari, Watchdog xabari ötkazib yuborilgan bölişi mumkin bölgan holatlarni anıqlaş uçun etalon bilan töliq soliştiriş har 15 daqiqada avtomatik takrorlanadi.

Bu tugma dastur oynasi oçiq turganida işlaydi. Oynani yopsangiz, şu oynaga boğlangan kuzatuv töxtaydi. Oyna yopilgandan keyin ham kuzatuv davom etişi kerak bölsa, fon kuzatuvidan foydalaning.

## 3. Boşqaruv oynasidagi körsatkiçlar

| Körsatkiç | Ma'nosi |
|---|---|
| Etalon fayllar | Etalon bazasida saqlangan fayllar soni |
| Jami hodisalar | Nazorat jurnalida qayd etilgan hodisalar soni |
| Baza yaxlitligi | Etalon ma'lumotlari imzo tekşiruvidan ötgan yoki ötmaganligi |
| Kuzatuv holati | Oyna içidagi kuzatuv faol yoki öçiqligi |

**Ishonchli** — etalonning HMAC imzosi va jildga bog‘lanishi tekshiruvdan o‘tgan.  
**Jild mos emas** — tanlangan manzil avvalgi etalon yaratilgan jilddan farq qiladi; monitoringni boshlashdan oldin to‘g‘ri jildni tanlang.  
**Etalon yo‘q** — hali kuzatuv jildi uchun etalon yaratilmagan.  
**XATO** — etalon yoki nazorat jurnalining yaxlitligi tasdiqlanmadi. Bunday holatda shubhali ma'lumotga tayanmang va sababini aniqlang.

### 3.1. Boshqaruv oynasining 9 bo‘limi

1. **Boshqaruv paneli** — umumiy himoya holati, etalon fayllari soni, hodisalar, monitoring holati va so‘nggi qaydlar.
2. **Real vaqt monitoringi** — jild tanlash, etalon yaratish, oyna ichidagi yoki alohida fon kuzatuvini boshlash/to‘xtatish.
3. **Fayllar va papkalar** — etalondagi fayllar manzili, hajmi va SHA-256 xeshini ko‘rish hamda manzil bo‘yicha izlash.
4. **Hodisalar jurnali** — so‘nggi 500 ta qaydni izlash, xavf darajasi bo‘yicha filtrlash, tafsilotlarni ko‘rish, tiklash va CSV eksport.
5. **Xavfsizlik markazi** — etalon HMAC imzosi va jurnal HMAC zanjirini tekshirish; zaxira va Windows ruxsatlari holatini tekshiruv bajarilgandagina ko‘rsatish.
6. **Zaxira nusxalari** — AES-256-GCM bilan shifrlangan himoyalangan arxiv yaratish, tekshirish, to‘liq tiklash va zaxira amallari tarixini ko‘rish.
7. **Hisobotlar** — hodisalar jurnalini va HMAC bilan tasdiqlangan etalon fayllari ro‘yxatini alohida CSV fayllarga eksport qilish.
8. **Sozlamalar** — imzolangan kuzatuv istisnolarini boshqarish va Windows tizimiga kirishda avtomatik ishga tushirishni yoqish/o‘chirish.
9. **Dastur haqida** — INTEGRIX versiyasi, vazifasi va asosiy himoya texnologiyalari.

Sahifa oynaga sig‘masa, o‘ng tomondagi aylantirish paneli yoki sichqoncha g‘ildiragidan foydalaning. Fayl va hodisa jadvallarida uzun manzil/xeshlarni ko‘rish uchun gorizontal aylantirish paneli mavjud. Dastur oxirgi ishonchli etalon jildini qayta ochilganda avtomatik eslab qoladi.

## 4. Tugmalar vazifasi

- **Istisnolar…** — keraksiz fayl va ichki jildlarni kuzatuvdan chiqarish qoidalarini boshqaradi.
- **Jildni tanlaş** — kuzatiladigan jildni belgilaydi.
- **Etalon yaratiş** — jildning joriy holatini etalon sifatida saqlaydi va tiklaş uçun fayl nusxalarini tayyorlaydi.
- **Kuzatuvni boşlaş** — tanlangan jildni dastur oynasi orqali kuzatadi.
- **Kuzatuvni töxtatiş** — faqat oyna içidagi kuzatuvni töxtatadi; alohida fon jarayoniga ta'sir qilmaydi.
- **Fon kuzatuvini boşlaş** — dastur oynasidan mustaqil işlaydigan alohida jarayonni işga tuşiradi.
- **Fon kuzatuvini töxtatiş** — alohida jarayonga xavfsiz töxtaş buyruğini yuboradi.
- **Windows bilan avtomatik boşlaş** — foydalanuvçi Windows tizimiga kirganida fon kuzatuvini boşlaydigan vazifa yaratadi.
- **Avtomatik boşlaşni öçiriş** — avval yaratilgan vazifani öçiradi. Bu amal işlab turgan fon jarayonini öz-özidan töxtatmaydi.
- **Fon qaydlarini oçiş** — fon jarayonining texnik qaydlar faylini körsatadi.
- **Jadval hisobotini saqlaş** — nazorat jurnalidagi hodisalarni elektron jadval fayliga çiqaradi.
- **Tanlangan faylni tiklaş** — mos hodisa tanlangan va barça xavfsizlik tekşiruvlari muvaffaqiyatli bölganda faylni zaxiradan tiklaydi.

Avtomatik boşlaş Windows xizmati emas. U foydalanuvçi tizimga kirganida işga tuşadigan rejalaştirilgan vazifadir.

## 5. Xavfsizlik hodisalari jadvali

Jadvalda hodisa raqami, sana va vaqt, hodisa turi, xavf darajasi, fayl manzili va yangi SHA-256 xeşi körsatiladi. Qator ustiga ikki marta bosilsa, oldingi va yangi xeş, jurnal yaxlitligi hamda qöşimça izoh oçiladi.

### Xavf darajalari

| Daraja | Ma'nosi | Tavsiya |
|---|---|---|
| JIDDIY | Etalon, ma'lumotlar bazasi, xavfsizlik kaliti yoki nazorat jurnali yaxlitligiga tahdid | Amalni davom ettirmang; sababini tekşiring |
| YUQORI | Fayl özgartirilgan, öçirilgan yoki joyi almaştirilgan | Hodisani oçib, özgarişni tekşiring |
| ÖRTA | Qayta uriniş yoki vaqtinçalik xatolik | Izohni köring va holatni kuzating |
| PAST | Yangi fayl yoki muvaffaqiyatli tiklaş kabi odatiy hodisa | Odatda qöşimça amal talab qilinmaydi |
| ANIQLANMAGAN | Hodisa turi uçun xavf bahosi belgilanmagan | Batafsil ma'lumotni tekşiring |

JIDDIY va YUQORI hodisalarda ekranga alohida ogohlantiriş çiqadi. Bir xil hodisa qayta takrorlansa, ortiqça bildirişnomalarni kamaytiriş uçun aynan bir xil ogohlantiriş qisqa vaqt içida çeklanadi. Hodisaning özi nazorat jurnaliga yozilişda davom etadi.

### Izlaş va filtr

- **Hodisani izlaş** maydoniga fayl nomi, manzil, hodisa turi yoki xeşning bir qismini kiriting.
- Xavf darajasi röyxatidan kerakli darajani tanlang.
- **Qayta yuklaş** jadvalni yangilaydi.
- **Esc** izlaş va xavf filtrini tozalaydi.

### Jadval hisobotini saqlaş

Hisobot CSV jadval fayli sifatida saqlanadi. Uni Microsoft Excel yoki boşqa elektron jadval dasturida oçiş mumkin. Hisobot ustunlari özbek tilida beriladi.

## 6. Faylni zaxira nusxasidan tiklaş

Tiklaş faylning joriy mazmunini etalon yaratilgan vaqtda saqlangan nusxa bilan almaştiradi. Tasdiqlaşdan oldin manzilni diqqat bilan tekşiring.

### Tiklaş şartlari

- Fayl etalon yaratilgan paytda zaxiraga olingan bölişi kerak.
- Tanlangan jild etalon yaratilgan jild bilan mos bölişi kerak.
- Nazorat jurnali yaxlitligi tasdiqlanişi kerak.
- Zaxira nusxasining SHA-256 xeşi tekşiruvdan ötişi kerak.
- Tiklaş manzili kuzatilayotgan jild içida bölişi kerak.

### Tiklaş tartibi

1. Nazorat jadvalidan özgartirilgan, öçirilgan yoki joyi almaştirilgan fayl hodisasini tanlang.
2. **«Tanlangan faylni tiklaş»** tugmasini bosing.
3. Tasdiqlaş oynasidagi fayl manzilini tekşiring.
4. Joriy mazmunni almaştirişga rozilik bersangiz, tasdiqlang.
5. Dastur zaxira nusxasini qayta tekşiradi va faylni atomik usulda tiklaydi.
6. Tiklaş alohida hodisa sifatida nazorat jurnaliga yoziladi.

Tiklaş faylning hozirgi mazmunini almaştiradi. Hozirgi mazmun ham kerak bölsa, avval uni boşqa joyga nusxalang. Dastur faqat kuzatilayotgan jild içiga tiklaydi.

### Zaxira nusxalari qayerda?

Zaxiralar Windows foydalanuvçi profilidagi **%LOCALAPPDATA%\FIM\\backups** jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozirça eski nusxalarni avtomatik tozalaş yöq; diskdagi böş joyni nazorat qiling. Uşbu ombor şu kompyuter va foydalanuvçi profilida joylaşadi, alohida disk yoki masofaviy zaxira örnini bosmaydi.

### Ma'lumotlar bazasining himoyalangan nusxasi

Boşqaruv oynasidagi **«Himoyalangan baza nusxasini saqlaş»** tugmasi yoki **Ctrl + Shift + B** orqali alohida `.fimbackup` arxivini yaratişingiz mumkin. Arxiv tarkibiga quyidagilar kiradi:

- SQLite ma'lumotlar bazasining izçil nusxasi;
- Windows DPAPI bilan himoyalangan HMAC kaliti;
- nazorat jurnalining alohida himoya belgisi;
- har bir fayl xeşi va HMAC imzosi bilan tasdiqlangan arxiv tavsifi.

Dastur arxivni saqlaşdan oldin etalon, nazorat jurnali, SQLite nusxasi, har bir fayl xeşi va arxiv imzosini tekşiradi. Yangi `.fimbackup` arxivining ZIP mazmuni AES-256-GCM bilan oqimli şifrlanadi; tasodifiy salt, nonce va autentifikatsiya belgisi ishlatiladi. AES kaliti DPAPI bilan himoyalangan HMAC kalitidan HKDF-SHA256 orqali hosil qilinadi. Arxivni kompyuterdan alohida, işonçli taşqi diskda saqlaş tavsiya etiladi. F9 tekşiruvi avval AES-GCM autentifikatsiyasini, keyin manifest HMAC imzosini, har bir fayl xeşini va SQLite yaxlitligini tekşiradi. Eski versiyadagi shifrlanmagan ZIP-format `.fimbackup` arxivlari moslik uçun öqiladi, lekin ular maxfiy emas. Arxivni ayni Windows foydalanuvçisi DPAPI orqali oça oladi.

Dastur oynasi açılamasa ham, arxivni PowerShell orqali tekşirish mumkin. Loyiha jildida quyidagi buyruqni bajaring:

```powershell
python .\run.py --zaxirani-tekşir "D:\Zaxiralar\FIM-backup.fimbackup"
```

Tekşiruv muvaffaqiyatli tugasa, buyruq 0 chiqiş kodini qaytaradi. Xato topilsa, 2 chiqiş kodi va sababini körsatadi. Bu buyruq joriy ma'lumotlar bazasini ochmaydi; arxivdagi DPAPI kalitidan foydalanadi.

**Muhim:** DPAPI kaliti aynan şu Windows foydalanuvçisiga boğlangan. Arxivni boşqa Windows foydalanuvçisida yoki boşqa kompyuterda oçiş kafolatlanmaydi. To'liq tiklash uchun boshqaruv oynasidagi **«Zaxiradan to'liq tiklash»** tugmasidan foydalaning. Yangi V2 zaxiralar ma'lumotlar bazasi, DPAPI kaliti, jurnal himoya belgisi va HMAC bilan imzolangan istisno sozlamalarini birga saqlaydi; eski V1 arxivlarida istisnolar baseline metama'lumotidan qayta tiklanadi. Dastur mahalliy kuzatuvni töxtatadi, fon workeriga töxtaş signalini yuboradi va 15 soniya içida worker yopilmasa tiklashni bekor qiladi. Arxivni tekşirgach, joriy baza va jurnal ishonchli bo'lsa, tiklashdan oldin AES-256-GCM bilan shifrlangan favqulodda arxivni `%LOCALAPPDATA%\\FIM\\recovery` ichiga saqlaydi. Joriy baza ishonchli bo'lmasa, tiklash xato bilan tugagan holat uchun vaqtinchalik rollback nusxalaridan foydalanadi. O'rnatishdan keyingi tekshiruv xato bersa, avvalgi fayllarni qaytarishga urinadi. Tiklash muvaffaqiyatli tugagach, kuzatuv avtomatik qayta yoqilmaydi. Yangi `.fimbackup` arxivlari AES-256-GCM bilan şifrlanadi; eski shifrlanmagan arxivlar faqat moslik uçun öqiladi.

## 7. Fon kuzatuvi va avtomatik boşlaş

Fon kuzatuvi dastur oynasi yopilgandan keyin ham işlaşda davom etişi mumkin.

1. Kerakli jildni tanlang.
2. Şu jild uçun etalon yarating.
3. **«Fon kuzatuvini boşlaş»** tugmasini bosing.
4. Muvaffaqiyatli işga tuşgani haqidagi xabarni tekşiring.
5. Dastur oynasini yopişingiz mumkin.

Fon kuzatuvini töxtatiş uçun dasturni qayta oçing va **«Fon kuzatuvini töxtatiş»** tugmasini bosing.

Avtomatik boşlaş vazifasi FIM oynasi administrator huquqi bilan işga tuşirilgan bölsa **HIGHEST**, oddiy huquqda bölsa **LIMITED** darajasida yaratiladi. Himoyalangan Windows jildlarini kuzatiş uçun administrator darajasi talab qilinishi mumkin.

**Eslatma:** grafik boshqaruv oynasining faqat bitta nusxasi ishga tushadi. Ikkinchi marta ochishga uringanda dastur mavjud oynani bildiradi va yangi nusxani ishga tushirmaydi. Fon workerining alohida jarayon bo'lib ishlashi bunga ta'sir qilmaydi.

Boşqaruv oynasining pastki qismida fon jarayonining holati muntazam tekşiriladi. Faol jarayon yaşil rangda va jarayon raqami bilan körsatiladi. Jarayon kutilmaganda töxtasa, dastur bu holatni nazorat jurnaliga yozadi va ogohlantiradi. Bu tekşiruv fon jarayonining soğligini kuzatadi, ammo zararli dastur uni töxtatişini mutlaq oldini olmaydi. Fon kuzatuvini boşlaş buyruğidan keyin 10 soniya içida faol holat tasdiqlanmasa, dastur işga tuşiriş muvaffaqiyatsiz bölişi mumkinligi haqida ogohlantiradi.

Windows bilan avtomatik boşlaş uçun jildni tanlang, etalon yaxlitligini tekşiring va **«Windows bilan avtomatik boşlaş»** tugmasini bosing. Bu vazifa foydalanuvçi Windows tizimiga kirganida işga tuşadi. Vazifani bekor qiliş uçun **«Avtomatik boşlaşni öçiriş»** tugmasidan foydalaning.

## 8. Tezkor tugmalar

| Tugma | Vazifasi |
|---|---|
| F1 | Foydalaniş qöllanmasini oçiş |
| F2 | Tanlangan jild uçun etalon yaratiş |
| F5 | Hodisalar jadvalini yangilaş |
| F6 | Oyna içidagi kuzatuvni boşlaş |
| Shift + F6 | Oyna içidagi kuzatuvni töxtatiş |
| F7 | Fon kuzatuvini boşlaş |
| Shift + F7 | Fon kuzatuvini töxtatiş |
| F8 | Etalon va nazorat jurnalining yaxlitligini tekşirish |
| F9 | Tanlangan himoyalangan zaxira arxivini tekşirish |
| F10 | Kuzatuv istisnolarini boshqarish oynasini ochish |
| Ctrl + F | Izlaş maydoniga ötiş |
| Ctrl + L | Izlaş maydoniga fokusni ötkaziş |
| Ctrl + A | Izlaş maydoni fokusda bölsa, barça matnni tanlaş |
| Ctrl + E | Jadval hisobotini saqlaş |
| Ctrl + R | Tanlangan hodisadagi faylni tiklaşni boşlaş |
| Ctrl + C | Hodisalar jadvali fokusda bölganda tanlangan fayl manzilidan nusxa oliş |
| Ctrl + Shift + C | Hodisalar jadvali fokusda bölganda SHA-256 xeşidan nusxa oliş |
| Ctrl + Shift + S | Tanlangan jild uçun yangi etalon yaratiş |
| Ctrl + Shift + B | Ma'lumotlar bazasi va DPAPI kalitining himoyalangan nusxasini saqlaş |
| Esc | Izlaş va xavf filtrini tozalaş |
| Qator ustiga ikki marta bosiş | Hodisa tafsilotlarini oçiş |
| Qator ustida siçqonçaning öng tugmasi | Manzil yoki xeş nusxalaş, tafsilotlarni oçiş yoki tiklaş amallarini körsatiş |

Boshqaruv oynasidagi **«Yaxlitlikni tekşirish»** tugmasi ham F8 bilan bir xil vazifani bajaradi. U etalon imzosini, nazorat jurnalining HMAC zanjirini va alohida himoya belgisini tekshiradi. F9 yoki **«Zaxira arxivini tekşirish»** tugmasi tashqi `.fimbackup` arxivining imzosi, xeshlari, DPAPI kaliti va içidagi ma'lumotlar bazasini tekshiradi. Bu amal arxivdan fayllarni tiklamaydi.

Yuqori öng burçakdagi doira içidagi **«?»** tugmasi ham qöllanmani oçadi.

## 9. Köp uçraydigan muammolar

### Jild topilmadi yoki kiriş xatosi yuz berdi

Jild mavjudligini, manzil töğriligini va foydalanuvçida kiriş ruxsati borligini tekşiring. Himoyalangan Windows jildi uçun administrator ruxsati kerak bölişi mumkin.

### Etalon yaratiş xato bilan tugadi

Xato xabarida körsatilgan fayl manzilini tekşiring. Fayl öqilmayotgan, band bölgan yoki tekşiruv vaqtida özgargan bölişi mumkin. Muammoni bartaraf etib, etalon yaratişni qayta bajaring. Çala natija avvalgi etalonni almaştirmaydi.

### Fon kuzatuvi işga tuşmayapti

Etalon mavjudligini, uning imzosi töğriligini va tanlangan jild etalon yaratilgan jild ekanini tekşiring. Boşqa fon jarayoni allaqaçon işlayotgan bölişi ham mumkin. Fon qaydlarini oçing.

### Faylni tiklab bölmayapti

Zaxira nusxasi mavjudligini tekşiring. Jildni töğri tanlang. Nazorat jurnali yaxlitligi tasdiqlanmasa, tiklaş xavfsizlik sababli bloklanadi.

### Jadvalda hodisa körinmayapti

Izlaş matnini öçiring, xavf darajasini **«Barça darajalar»**ga qaytaring va **«Qayta yuklaş»** tugmasini bosing.

### Jiddiy xavfsizlik ogohlantirişi çiqdi

Etalon yoki nazorat jurnali yaxlitligi buzilgan bölişi mumkin. Faylni tiklaşga yoki yangi etalon yaratişga şoşilmang. Ogohlantiriş tafsilotlari va fon qaydlarini saqlang, keyin sababini aniqlang.

## 10. Atamalar izohi

| Atama | Özbekça izoh |
|---|---|
| FIM | Fayl yaxlitligini nazorat qiliş |
| Etalon | Fayllarning işonçli boşlanğiç holati |
| Xeş | Fayl mazmunining raqamli izi |
| SHA-256 | Fayl xeşini hisoblaş usuli |
| HMAC-SHA256 | Maxfiy kalit bilan ma'lumot yaxlitligini tasdiqlaş usuli |
| DPAPI | Windows'da maxfiy kalitni foydalanuvçiga boğlab himoyalaş vositasi |
| Nazorat jurnali | Dastur aniqlagan hodisalar yozuvi |
| Zaxira nusxasi | Faylning avval saqlab qöyilgan mazmuni |
| Fon jarayoni | Dastur oynasidan mustaqil işlaydigan jarayon |
| CSV | Elektron jadval dasturlarida oçiladigan matnli jadval fayli |
| Administrator | Windows'da kengaytirilgan boşqaruv ruxsatiga ega foydalanuvçi |

## 11. Faylni o'zgartirgan jarayonni aniqlash

Jurnal doimo INTEGRIX kuzatuv jarayonining o'z PID raqami, Windows foydalanuvchisi va kompyuter nomini qayd etadi. Bu PID faylni o'zgartirgan tashqi dastur PID'i degani emas.

Windows'da qo'shimcha **Security Event 4663** auditini yoqsangiz, dastur aynan mos fayl yo'liga yozish yoki o'chirish huquqi bilan murojaat qilgan jarayon nomi va PID'ini hodisa tafsilotlariga qo'shishi mumkin. Bu imkoniyat ixtiyoriy: audit siyosati va kuzatiladigan jildning SACL auditi oldindan sozlangan bo'lishi kerak. Dastur Windows audit siyosati yoki ruxsatlarini o'zi o'zgartirmaydi.

**Windows auditini sozlash:**

1. Administrator huquqi bilan \`secpol.msc\` oynasini oching. Windows Home nashrida Local Security Policy mavjud bo'lmasligi mumkin; bunday holatda \`auditpol.exe\` orqali \`File System\` audit kategoriyasini yoqish talab qilinadi.
2. **Advanced Audit Policy Configuration → System Audit Policies → Object Access → Audit File System** bo'limida Success auditini yoqing. Zarur bo'lsa Failure auditini ham yoqing.
3. Kuzatiladigan papka ustida **Properties → Security → Advanced → Auditing → Add** bo'limiga o'ting.
4. Kerakli foydalanuvchi yoki guruhni tanlang; Success auditini va kerakli Write data, Append data, Delete ruxsatlarini belgilang. Qoida ichki fayl va papkalarga ham tatbiq etilishini tekshiring.
5. Sozlamalarni saqlang va INTEGRIX kuzatuvini qayta boshlang. Security jurnaliga 4663 hodisalari yozilayotganini tekshiring. Security jurnalini o'qish huquqi cheklangan bo'lsa, INTEGRIX'ni administrator sifatida ishga tushirish talab qilinishi mumkin.

**Chegaralar:** jarayon faqat Security jurnalida yaqinda yozilgan 4663 hodisasi topilsa, fayl yo'li aniq mos kelsa va AccessMask yozish/o'chirish huquqini ko'rsatsa qayd etiladi. Audit/SACL yoqilmagan, jurnalga kirish taqiqlangan, hodisa kechikkan yoki Windows boshqa yo'l ko'rinishini qaytargan bo'lsa, dastur «aniqlanmadi» deb yozadi. Bu usul barcha fayl amallarini kafolatli aniqlamaydi va jarayonni bloklamaydi.

## 12. Xavfsizlik böyiça muhim eslatmalar

1. Etalonni faqat jildning işonçli holatida yarating.
2. Noma'lum özgarişdan keyin darhol yangi etalon yaratmang — bu özgarişni yangi boşlanğiç holat sifatida qabul qilişi mumkin.
3. Tiklaşdan oldin joriy fayl mazmuni kerak emasligiga işonç hosil qiling yoki uni alohida nusxalang.
4. Dastur özgarişlarni aniqlaydi, ammo ularni avtomatik bloklamaydi.
5. Zaxiralar şu kompyuterda saqlanadi. Disk işdan çiqişi yoki foydalanuvçi profiliga zarar yetişi holatida alohida taşqi nusxa kerak böladi.
6. Mahalliy administrator yoki joriy foydalanuvçi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
7. Windows himoyalangan tizim jildlarini kuzatişda administrator ruxsati va alohida ehtiyotkorlik talab qilinadi.

---

**Yordam:** uşbu qöllanmani dastur içida yuqori öng burçakdagi **«?»** tugmasi yoki **F1** tugmasi orqali istalgan vaqtda oçişingiz mumkin.


## 13. Kuzatuv istisnolari

**F10** tugmasi yoki jild manzili yonidagi **«Istisnolar…»** tugmasi orqali kuzatuvdan chiqariladigan fayl va jildlarni belgilang. Har bir qoida alohida qatorda yoziladi.

| Qoida namunasi | Ma'nosi |
|---|---|
| `*.tmp` | Istalgan ichki jilddagi `.tmp` bilan tugaydigan fayllar |
| `~$*` | Vaqtinchalik Office hujjatlari |
| `Cache/` | Nomi Cache bo'lgan ichki jildlar va ularning ichidagilar |
| `build/**` | Asosiy jild ichidagi build jildi va uning tarkibi |
| `hisobotlar/qoralama.docx` | Faqat ko'rsatilgan nisbiy manzil |

`#` bilan boshlangan qatorlar sharh hisoblanadi. Mutlaq manzillar, disk harfi va `..` orqali kuzatuv jildidan tashqariga chiqish taqiqlanadi. Eng ko'pi bilan 256 ta qoida saqlanadi. Istisnolar fayli Windows DPAPI bilan himoyalangan HMAC kaliti orqali imzolanadi. Fayl qo'lda özgartirilsa yoki imzo mos kelmasa, dastur sozlamani işonçsiz deb hisoblaydi va yangi etalon yoki kuzatuvni boşlamaydi. Qoidalarni faqat dastur oynasidan saqlang.

**Muhim:** istisnolar etalon yaratish va skanerlashda ham qo'llanadi. Qoidalarni o'zgartirgandan keyin yangi etalon yaratish tavsiya etiladi. Oyna kuzatuvini qayta ishga tushiring; fon kuzatuvi esa eski qoidalar bilan ishlayotgan bo'lsa, uni to'xtatib qayta boshlang. Istisnoga kiritilgan fayllar nazorat qamroviga kirmaydi.

## 14. Tölov dasturi hujumi alomatlari

INTEGRIX qisqa vaqt ichida köp sonli turli fayllar özgartirilishi, öçirilishi yoki köçirilishini kuzatadi. Standart chegarada 20 soniya ichida kamida 25 ta hodisa va 15 ta alohida manzil kuzatilsa, **JIDDIY — tölov dasturi hujumi alomati** hodisasi yaratiladi. Bir xil ogohlantirish 120 soniya davomida qayta chiqarilmaydi.

Bu xususiyat xatti-harakat alomatini aniqlaydi, lekin zararli dastur ekanini isbotlamaydi. Katta hajmdagi oddiy nusxalash yoki dastur yangilanishi ham şunga öxşash ko'rinish berishi mumkin. Dastur fayllarni avtomatik bloklamaydi, jarayonni o'ldirmaydi va kompyuterni tarmoqdan uzmaydi.

Ogohlantirish chiqqanda:
1. Shubhali faoliyat davom etayotgan bo'lsa, kompyuterni tarmoqdan uzishni körib çiqing.
2. Fayllarni ommaviy o'chirmang va yangi etalon yaratmang.
3. Hodisa tafsilotlari, vaqt, fayl manzillari va fon qaydlarini saqlang.
4. Ishonchli zaxira mavjudligini boshqa qurilmada tekshiring.
5. Hodisa tasodifiy ommaviy amaliyot ekanini tasdiqlamaguncha tiklashni boshlamang.

Aniqlash chegaralari dastur kodidagi `RansomwareDetector` sozlamalarida belgilanadi. Bu mexanizm töliq antivirus yoki EDR o'rnini bosmaydi.


## Windows jarayonini aniqlash uchun audit sozlamasi

Jarayon nomi va PID faqat Windows Security jurnalidagi mos 4663 yozuvidan olinadi. Dastur faqat fayl mazmunini yozish, qo'shish, o'chirish yoki umumiy yozish huquqlarini hisobga oladi; faqat atribut yoki ACL o'zgarishi fayl mazmuni o'zgardi deb talqin qilinmaydi. Hodisa tafsilotida Windows audit yozuvi identifikatori ham saqlanadi. Dastur audit siyosati yoki SACL ruxsatlarini o'zi o'zgartirmaydi.

1. secpol.msc oynasida Advanced Audit Policy Configuration → System Audit Policies → Object Access → Audit File System bo'limiga o'ting.
2. Success auditini yoqing. Buni faqat administrator huquqi bilan bajaring.
3. Kuzatiladigan papka → Properties → Security → Advanced → Auditing bo'limida kerakli foydalanuvchi yoki guruh uchun yozish, qo'shish va o'chirish amallariga SACL qo'shing.
4. Security jurnalida 4663 hodisalari paydo bo'lishini Event Viewer orqali tekshiring.
5. Ilovani qayta ishga tushirib, kuzatiladigan papkada test faylini Notepad yoki boshqa dastur bilan o'zgartiring.
6. Hodisa tafsilotida jarayon nomi va PID chiqmasa, dastur taxminiy jarayon ko'rsatmaydi; audit siyosati, SACL va Security jurnalini o'qish huquqini tekshiring.

Auditni butun diskka yoqish jurnal hajmini keskin oshirishi mumkin. Faqat kerakli kuzatuv papkasiga SACL qo'llang. Windows Security 4663 har bir fayl amali uchun kafolatli yozuv bermaydi; bu imkoniyat qo'shimcha dalil, to'liq EDR himoyasi emas.


## Masofaviy himoyalangan audit jurnali (ixtiyoriy)
Masofaviy collector oldindan tayyorlangan HTTPS endpoint bo'lishi kerak. Windows'da INTEGRIX ishga tushadigan foydalanuvchi muhitiga quyidagi ikkita qiymatni kiriting:
- INTEGRIX_REMOTE_AUDIT_URL — collector'ning HTTPS POST endpoint manzili.
- INTEGRIX_REMOTE_AUDIT_TOKEN — kamida 32 belgili maxfiy token (collector bilan bir xil sir).

Ikkala qiymat mavjud bo'lsa, kuzatuv ishga tushganda fon uzatish oqimi yoqiladi. Har 15 soniyada 100 tadan ko'p bo'lmagan hodisa partiyasi yuboriladi. Collector JSON formatdagi fim.remote-audit.v1 hujjatini, Authorization: Bearer va X-FIM-Signature: sha256=... sarlavhalarini tekshirishi, Idempotency-Key bo'yicha takroriy partiyani qayta yozmasligi va muvaffaqiyatda {"accepted_through": oxirgi_hodisa_ID} javobini qaytarishi kerak. Javob ID mos kelmasa, mahalliy cursor oldinga siljimaydi. Cursor HMAC bilan imzolanadi; uni qo'lda o'zgartirish uzatishni bloklaydi. To'liq zaxirani tiklash cursorni xavfsizlik uchun qayta boshlaydi: avvalgi hodisalar yana yuborilishi mumkin, shu sababli collector event ID va Idempotency-Key bo'yicha takrorlarni qabul qilmasligi kerak. Endpoint faqat HTTPS bo'lishi kerak; HTTP manzillar qabul qilinmaydi.

Bu imkoniyat masofaviy collector xizmatini yaratmaydi. Tokenni kodga yozmang va uni boshqa shaxslarga bermang. Collector serverining zaxira nusxasi, kirish nazorati va saqlash muddati alohida sozlanadi. Tarmoq bo'lmasa, hodisalar mahalliy himoyalangan jurnalda qoladi va keyingi siklda qayta yuboriladi.


HMAC kaliti uchun maxsus katalog ishlatilsa, INTEGRIX Windows'da ushbu katalog ACL'ini ham joriy foydalanuvchi va SYSTEM bilan cheklaydi. ACL'ni o'rnatish uchun dastur ishga tushgan foydalanuvchida katalogga ruxsat bo'lishi kerak. Administrator huquqidagi hujumchiga qarshi mutlaq himoya deb qabul qilmang.


## Masofaviy audit collector serverini ishga tushirish
Loyihada sender bilan birga ixtiyoriy qabul qiluvchi modul ham mavjud: `fim_app.security.remote_audit_collector`. U HTTPS/TLS 1.2+ orqali JSON partiyalarni qabul qiladi, token va HMAC imzosini tekshiradi, event ID takrorlarini idempotent saqlaydi va keyingi partiyalar HMAC zanjirini davom ettirishini tekshiradi.

Collector serveri uchun alohida mashina yoki alohida xizmat muhitida quyidagi muhit o'zgaruvchilarini sozlang:
- `INTEGRIX_COLLECTOR_TOKEN` — senderdagi `FIM_REMOTE_AUDIT_TOKEN` bilan bir xil, kamida 32 bosma ASCII belgi.
- `INTEGRIX_COLLECTOR_CERT` — TLS sertifikat PEM fayli.
- `INTEGRIX_COLLECTOR_KEY` — TLS private key PEM fayli.
- `INTEGRIX_COLLECTOR_DB` — collector SQLite bazasi (ixtiyoriy; standart joy `~/.integrix-collector/remote-audit.sqlite3`).
- `INTEGRIX_COLLECTOR_BIND` — standart `127.0.0.1`; masofaviy ulanish uchun faqat himoyalangan private tarmoq interfeysiga bind qiling.
- `INTEGRIX_COLLECTOR_PORT` — standart `8765`.
- `INTEGRIX_COLLECTOR_PATH` — standart `/api/audit`.

Python muhitida `integrix-collector` entry point'i yoki `PYTHONPATH=src` bilan `python -m fim_app.security.remote_audit_collector` buyrug'i orqali ishga tushiriladi. Batafsil joylashtirish bosqichlari `docs/REMOTE_AUDIT_DEPLOYMENT.md` hujjatida. Senderdagi `FIM_REMOTE_AUDIT_URL` aynan `https://collector-host:8765/api/audit` ko'rinishida bo'lishi kerak. Sertifikat nomi hostga mos bo'lsin. Portni internetga ochmang; firewall, sertifikat yangilash, token rotatsiyasi, DB zaxirasi va retention siyosatini alohida boshqaring.

Collector birinchi qabul qilingan batchni mavjud tarixning checkpointi sifatida qabul qiladi. Shu sababli dastlabki ulanishda senderning oldingi hodisalari yuborilishi mumkin. Bitta device nomi bilan bir nechta kompyuterni yubormang: `device` hostname va lokal HMAC bilan imzolangan incarnation UUID'dan tuziladi; to'liq restore'dan keyin yangi UUID yaratiladi. Collector senderning lokal DPAPI kalitini bilmaydi; u transport HMAC va qabul qilinganidan keyingi event HMAC zanjirini tekshiradi.


Windows ACL o'rnatilganda INTEGRIX PowerShell/.NET yordamida DACL'ni bitta operatsiyada yangilaydi: meros va avvalgi explicit ruxsatlarni olib tashlaydi, faqat INTEGRIX foydalanuvchisi hamda SYSTEM'ga Full Control beradi. Shu sababli DB, kalit yoki collector bazasi uchun alohida katalog tanlang; umumiy hujjatlar katalogini collector DB joyi sifatida ishlatmang. Administrator huquqiga ega shaxs bu himoyani o'zgartirishi mumkin.

Collector SQLite bazasida qabul qilingan har bir yozuv alohida collector HMAC zanjiriga ham imzolanadi. Bu kalit sender tokenidan mustaqil, DB yonidagi remote-audit.sqlite3.hmac.key faylida saqlanadi. Ushbu faylni DB bilan birga zaxiralang. Kalit yo'qolsa yoki o'zgarsa, collector fail-closed to'xtaydi; kalitni qayta yaratib eski yozuvlarni jim davom ettirmang. Collector DB va kalitni bir xil himoyalangan dedicated katalogda saqlang.

Collector head checkpointi event jadvalidan oxirgi yozuvlar o'chirilishini aniqlaydi. Lekin hujumchi butun collector DB'ni va unga tegishli head'ni birgalikda eski haqiqiy nusxaga qaytarsa, lokal tekshiruv buni mustaqil aniqlay olmaydi. Shu sababli collector DB va .hmac.key faylini alohida, o'zgartirishdan himoyalangan backup joyiga muntazam nusxalang; backup retention va restore sinovini alohida tashkil qiling.

Remote audit device identity sidecar (DB yonidagi .remote-audit.device) zaxira arxiviga kiritilmaydi. Muvaffaqiyatli full restore cursor bilan birga ushbu sidecar'ni ham o'chiradi; keyingi uzatish yangi imzolangan UUID bilan alohida collector device sifatida boshlanadi. Restore rollback bo'lsa eski identity sidecar qayta tiklanadi.


## INTEGRIX nomi, saqlash va o'rnatish

Grafik dastur, Windows avtomatik ishga tushirish vazifasi va yangi Setup **INTEGRIX** nomidan foydalanadi. Eski ma'lumotlar bazasi yo'qolmasligi uchun ichki saqlash manzili hozircha `%LOCALAPPDATA%\\FIM` bo'lib qoladi. Uni qo'lda ko'chirmang: event-guard imzosi DB manziliga bog'langan.

INTEGRIX standart holatda joriy foydalanuvchi huquqida ishlaydi. O'z ma'lumotlar katalogi va kalitlari uchun himoyalangan ACL'larni avtomatik o'rnatadi. UAC'ni yashirincha chetlab o'tmaydi va o'ziga administrator huquqini bermaydi. Windows himoyalangan tizim kataloglariga kirish uchun administrator tasdig'i kerak bo'lishi mumkin; oddiy foydalanuvchi jildini tanlash orqali bunday ruxsat so'rovlarining oldini olish mumkin.

Masofaviy audit serverini sozlash uchun `docs/REMOTE_AUDIT_DEPLOYMENT.md` yo'riqnomasiga qarang. Windows EXE/Setup yig'ish bo'yicha `installer/README.md` mavjud.


### Asosiy jildning yo'qolishi
INTEGRIX tanlangan asosiy jild holatini har 5 soniyada tekshiradi. Jild o'chirilsa, ko'chirilsa yoki yo'li reparse-point bilan almashtirilsa, SECURITY_ERROR qayd etilib, kuzatuv xavfsizlik sababli to'xtaydi. Manzilni tekshirib, kerak bo'lsa qayta ulab, monitoringni qayta ishga tushiring. Bu barcha disk/volume nosozliklarini aniqlash kafolati emas.


Eski `FIM_REMOTE_AUDIT_*` va `FIM_REMOTE_COLLECTOR_*` environment nomlari mavjud o'rnatishlar bilan moslik uchun qabul qilinadi. Yangi sozlashlarda yuqoridagi `INTEGRIX_*` nomlaridan foydalaning.
