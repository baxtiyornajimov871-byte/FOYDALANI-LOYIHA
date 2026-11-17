# INTEGRIX — FOYDALANISH QO‘LLANMASI

**Dastur:** INTEGRIX — Xavfsiz fayl yaxlitligi nazorati tizimi  
**Muhit:** Windows 11  
**Vazifasi:** tanlangan jildlardagi fayllar o‘zgarishini aniqlash, qayd etish, ogohlantirish va zarur bo‘lsa ishonchli nusxasini tiklash.

---

## 1. Dastur nima qiladi?

INTEGRIX tanlangan jildni kuzatadi. Fayl yaratilsa, o‘zgartirilsa, o‘chirilsa yoki boshqa joyga ko‘chirilsa, dastur hodisani aniqlab, nazorat jurnaliga yozadi.

Dastur SHA-256 xeshini hisoblaydi. Xesh — fayl mazmunining raqamli izi. Fayl mazmuni o‘zgarsa, xesh ham o‘zgaradi. Dastur dastlabki ishonchli holatni **etalon** sifatida saqlaydi va keyingi holatlarni shu etalon bilan solishtiradi.

INTEGRIX o‘zgarishni aniqlaydi, lekin zararli dasturni avtomatik to‘xtatmaydi yoki fayl o‘zgarishining oldini olmaydi. Tiklash faqat avval zaxiralangan faylga va foydalanuvchi roziligidan keyin bajariladi.

## 2. Birinchi marta ishga tushirish

### 2.1. Jildni tanlash

1. Yuqoridagi **«Jildni tanlash»** tugmasini bosing.
2. Kuzatmoqchi bo‘lgan jildni belgilang.
3. Tanlangan jild manzili yo‘l maydonida ko‘rinishini tekshiring.

Shaxsiy hujjatlar yoki loyiha fayllari uchun alohida jild tanlash tavsiya etiladi. Butun diskni emas, aynan kerakli jildni tanlang. Ramziy havola, ulanish jildi yoki maxsus yo‘naltirilgan manzillar xavfsizlik sababli rad etilishi mumkin.

### 2.2. Etalon yaratish

1. **«Etalon yaratish»** tugmasini bosing.
2. Dastur jilddagi fayllarni tekshiradi va har birining SHA-256 xeshini hisoblaydi.
3. Fayl mazmuni tiklash uchun zaxira omboriga saqlanadi.
4. Etalon ma'lumotlari himoyalangan bazaga yoziladi.

Jarayon muvaffaqiyatli tugagach, **«Etalon fayllar»** ko‘rsatkichi fayllar sonini bildiradi.

**Muhim:** etalon — dastur ishonchli deb qabul qiladigan boshlang‘ich holat. Jildda noma'lum yoki shubhali o‘zgarishlar bo‘lsa, yangi etalon yaratishga shoshilmang. Yangi etalon avvalgi holatni yangisi bilan almashtiradi.

Tekshiruv xato bilan tugasa, dastur chala natijani etalon sifatida qabul qilmaydi va avvalgi etalonni saqlab qoladi. Tekshiruv davomida fayllarni tahrirlamaslik tavsiya etiladi.

### 2.3. Kuzatuvni boshlash

1. Etalon yaratilgach, **«Kuzatuvni boshlash»** tugmasini bosing.
2. Pastdagi holat satrida kuzatuv faol ekanini tekshiring.
3. Dastur tanlangan jilddagi o‘zgarishlarni haqiqiy vaqtda kuzatadi. Bundan tashqari, Watchdog xabari o‘tkazib yuborilgan bo‘lishi mumkin bo‘lgan holatlarni anıqlash uchun etalon bilan to‘liq solishtirish har 15 daqiqada avtomatik takrorlanadi.

Bu tugma dastur oynasi ochiq turganida ishlaydi. Oynani yopsangiz, shu oynaga bog‘langan kuzatuv to‘xtaydi. Oyna yopilgandan keyin ham kuzatuv davom etishi kerak bo‘lsa, fon kuzatuvidan foydalaning.

## 3. Boshqaruv oynasidagi ko‘rsatkichlar

| Ko‘rsatkich | Ma'nosi |
|---|---|
| Etalon fayllar | Etalon bazasida saqlangan fayllar soni |
| Jami hodisalar | Nazorat jurnalida qayd etilgan hodisalar soni |
| Baza yaxlitligi | Etalon ma'lumotlari imzo tekshiruvidan o‘tgan yoki o‘tmaganligi |
| Kuzatuv holati | Oyna ichidagi kuzatuv faol yoki o‘chiqligi |

**Ishonchli** — etalonning HMAC imzosi va jildga bog‘lanishi tekshiruvdan o‘tgan.  
**Jild mos emas** — tanlangan manzil avvalgi etalon yaratilgan jilddan farq qiladi; monitoringni boshlashdan oldin to‘g‘ri jildni tanlang.  
**Etalon yo‘q** — hali kuzatuv jildi uchun etalon yaratilmagan.  
**XATO** — etalon yoki nazorat jurnalining yaxlitligi tasdiqlanmadi. Bunday holatda shubhali ma'lumotga tayanmang va sababini aniqlang.

### 3.1. Boshqaruv oynasining 9 bo‘limi

1. **Boshqaruv paneli** — etalon va jurnal imzolari holati, fayllar soni, monitoring holati, so‘nggi 24 soatdagi yuqori xavfli hodisalar, so‘nggi qaydlar va yetti kunlik faollik grafigi.
2. **Real vaqt monitoringi** — jild tanlash, etalon yaratish, oyna ichidagi yoki alohida fon kuzatuvini boshlash/to‘xtatish.
3. **Fayllar va papkalar** — etalondagi fayllar manzili, hajmi va SHA-256 xeshini ko‘rish hamda manzil bo‘yicha izlash. Katta ro‘yxatlar 500 tadan sahifalarga bo‘lingan. Fayl ustida o‘ng tugmani bosib manzil yoki SHA-256 xeshini nusxalash mumkin. Faylni tanlab «Tanlangan faylni tekshirish» tugmasini bosing yoki qator ustiga ikki marta bosing: dastur joriy xeshni etalon bilan solishtiradi. Mos kelmasa, xavfsizlik hodisasi HMAC bilan himoyalangan jurnalga yoziladi.
4. **Hodisalar jurnali** — barcha qaydlarni 500 tadan sahifalab ko‘rish, tanlangan sahifada izlash, xavf darajasi bo‘yicha filtrlash, tafsilotlarni ochish, faylni tiklash va CSV eksport.
5. **Xavfsizlik markazi** — etalon va jurnal HMAC imzolarini tekshirish hamda tanlangan jilddagi barcha fayllarni etalon bilan to‘liq solishtirish. To‘liq solishtirishdan oldin mahalliy va fon kuzatuvini to‘xtating. Farqlar avtomatik yangi etalon bilan yopilmaydi, himoyalangan jurnalga yoziladi. Zaxira va Windows ruxsatlari holati faqat tegishli tekshiruv bajarilgandan keyin ko‘rsatiladi.
6. **Zaxira nusxalari** — AES-256-GCM bilan shifrlangan himoyalangan arxiv yaratish, tekshirish, to‘liq tiklash va zaxira amallari tarixini ko‘rish.
7. **Hisobotlar** — HMAC bilan tekshirilgan hodisalar jurnalini CSV, JSON, HTML va mustaqil PDF formatida, etalon fayllari ro‘yxatini esa CSV formatida eksport qilish. HTML hisobotda qidiruv, xavf darajasi va sana filtrlari bor.
8. **Sozlamalar** — imzolangan kuzatuv istisnolarini boshqarish, Windows tizimiga kirishda avtomatik ishga tushirishni yoqish/o‘chirish, Vazifalar rejalashtirgichidagi haqiqiy holatni ko‘rish, dastur va fon qaydlarini xavfsiz ochish hamda mahalliy ma’lumotlar jildiga kirish. Holat tekshiruvi ruxsat yoki tizim xatosi sababli bajarilmasa, dastur uni noto‘g‘ri ravishda «O‘chiq» deb ko‘rsatmaydi.
9. **Dastur haqida** — INTEGRIX versiyasi, vazifasi va asosiy himoya texnologiyalari; Windows build, OS/Python arxitekturasi, administrator holati hamda tanlangan jildning fayllarni o‘qish ruxsatlarini tekshirish.

Sahifa oynaga sig‘masa, o‘ng tomondagi aylantirish paneli yoki sichqoncha g‘ildiragidan foydalaning. Fayl va hodisa jadvallarida uzun manzil/xeshlarni ko‘rish uchun gorizontal aylantirish paneli mavjud. Dastur oxirgi ishonchli etalon jildini qayta ochilganda avtomatik eslab qoladi.

## 4. Tugmalar vazifasi

- **Istisnolar…** — keraksiz fayl va ichki jildlarni kuzatuvdan chiqarish qoidalarini boshqaradi.
- **Jildni tanlash** — kuzatiladigan jildni belgilaydi.
- **Etalon yaratish** — jildning joriy holatini etalon sifatida saqlaydi va tiklash uchun fayl nusxalarini tayyorlaydi.
- **Kuzatuvni boshlash** — tanlangan jildni dastur oynasi orqali kuzatadi.
- **Kuzatuvni to‘xtatish** — faqat oyna ichidagi kuzatuvni to‘xtatadi; alohida fon jarayoniga ta'sir qilmaydi.
- **Fon kuzatuvini boshlash** — dastur oynasidan mustaqil ishlaydigan alohida jarayonni ishga tushiradi.
- **Fon kuzatuvini to‘xtatish** — alohida jarayonga xavfsiz to‘xtash buyrug‘ini yuboradi.
- **Windows bilan avtomatik boshlash** — foydalanuvchi Windows tizimiga kirganida fon kuzatuvini boshlaydigan vazifa yaratadi.
- **Avtomatik boshlashni o‘chirish** — avval yaratilgan vazifani o‘chiradi. Bu amal ishlab turgan fon jarayonini o‘z-o‘zidan to‘xtatmaydi.
- **Fon qaydlarini ochish** — fon jarayonining texnik qaydlar faylini ko‘rsatadi.
- **Jadval hisobotini saqlash** — nazorat jurnalidagi hodisalarni elektron jadval fayliga chiqaradi.
- **Tanlangan faylni tiklash** — mos hodisa tanlangan va barcha xavfsizlik tekshiruvlari muvaffaqiyatli bo‘lganda faylni zaxiradan tiklaydi.

Avtomatik boshlash Windows xizmati emas. U foydalanuvchi tizimga kirganida ishga tushadigan rejalashtirilgan vazifadir.

## 5. Xavfsizlik hodisalari jadvali

Jadvalda hodisa raqami, sana va vaqt, hodisa turi, xavf darajasi, fayl manzili va yangi SHA-256 xeshi ko‘rsatiladi. Qator ustiga ikki marta bosilsa, oldingi va yangi xesh, jurnal yaxlitligi hamda qo‘shimcha izoh ochiladi.

### Xavf darajalari

| Daraja | Ma'nosi | Tavsiya |
|---|---|---|
| JIDDIY | Etalon, ma'lumotlar bazasi, xavfsizlik kaliti yoki nazorat jurnali yaxlitligiga tahdid | Amalni davom ettirmang; sababini tekshiring |
| YUQORI | Fayl o‘zgartirilgan, o‘chirilgan yoki joyi almashtirilgan | Hodisani ochib, o‘zgarishni tekshiring |
| O‘RTA | Qayta urinish yoki vaqtinchalik xatolik | Izohni ko‘ring va holatni kuzating |
| PAST | Yangi fayl yoki muvaffaqiyatli tiklash kabi odatiy hodisa | Odatda qo‘shimcha amal talab qilinmaydi |
| ANIQLANMAGAN | Hodisa turi uchun xavf bahosi belgilanmagan | Batafsil ma'lumotni tekshiring |

JIDDIY va YUQORI hodisalarda ekranga alohida ogohlantirish chiqadi. Bir xil hodisa qayta takrorlansa, ortiqcha bildirishnomalarni kamaytirish uchun aynan bir xil ogohlantirish qisqa vaqt ichida cheklanadi. Hodisaning o‘zi nazorat jurnaliga yozilishda davom etadi.

### Izlash va filtr

- **Hodisani izlash** maydoniga fayl nomi, manzil, hodisa turi yoki xeshning bir qismini kiriting.
- Xavf darajasi ro‘yxatidan kerakli darajani tanlang.
- **Qayta yuklash** jadvalni yangilaydi.
- **Esc** izlash va xavf filtrini tozalaydi.

### Jadval hisobotini saqlash

Hodisalar hisobotini CSV jadval fayli sifatida saqlash mumkin: uni Microsoft Excel yoki boshqa elektron jadval dasturida oching. JSON varianti mashina o‘qiydigan tuzilgan ma’lumot beradi va har bir hodisaning HMAC yaxlitligi eksportdan oldin tekshiriladi. Etalon fayllari ro‘yxati CSV formatida saqlanadi.

## 6. Faylni zaxira nusxasidan tiklash

Tiklash faylning joriy mazmunini etalon yaratilgan vaqtda saqlangan nusxa bilan almashtiradi. Tasdiqlashdan oldin manzilni diqqat bilan tekshiring.

### Tiklash shartlari

- Fayl etalon yaratilgan paytda zaxiraga olingan bo‘lishi kerak.
- Tanlangan jild etalon yaratilgan jild bilan mos bo‘lishi kerak.
- Nazorat jurnali yaxlitligi tasdiqlanishi kerak.
- Zaxira nusxasining SHA-256 xeshi tekshiruvdan o‘tishi kerak.
- Tiklash manzili kuzatilayotgan jild ichida bo‘lishi kerak.

### Tiklash tartibi

1. Nazorat jadvalidan o‘zgartirilgan, o‘chirilgan yoki joyi almashtirilgan fayl hodisasini tanlang.
2. **«Tanlangan faylni tiklash»** tugmasini bosing.
3. Tasdiqlash oynasidagi fayl manzilini tekshiring.
4. Joriy mazmunni almashtirishga rozilik bersangiz, tasdiqlang.
5. Dastur zaxira nusxasini qayta tekshiradi va faylni atomik usulda tiklaydi.
6. Tiklash alohida hodisa sifatida nazorat jurnaliga yoziladi.

Tiklash faylning hozirgi mazmunini almashtiradi. Hozirgi mazmun ham kerak bo‘lsa, avval uni boshqa joyga nusxalang. Dastur faqat kuzatilayotgan jild ichiga tiklaydi.

### Zaxira nusxalari qayerda?

Zaxiralar Windows foydalanuvchi profilidagi **%LOCALAPPDATA%\FIM\\backups** jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozircha eski nusxalarni avtomatik tozalash yo‘q; diskdagi bo‘sh joyni nazorat qiling. Ushbu ombor shu kompyuter va foydalanuvchi profilida joylashadi, alohida disk yoki masofaviy zaxira o‘rnini bosmaydi.

### Ma'lumotlar bazasining himoyalangan nusxasi

Boshqaruv oynasidagi **«Himoyalangan baza nusxasini saqlash»** tugmasi yoki **Ctrl + Shift + B** orqali alohida `.fimbackup` arxivini yaratishingiz mumkin. Arxiv tarkibiga quyidagilar kiradi:

- SQLite ma'lumotlar bazasining izchil nusxasi;
- Windows DPAPI bilan himoyalangan HMAC kaliti;
- nazorat jurnalining alohida himoya belgisi;
- har bir fayl xeshi va HMAC imzosi bilan tasdiqlangan arxiv tavsifi.

Dastur arxivni saqlashdan oldin etalon, nazorat jurnali, SQLite nusxasi, har bir fayl xeshi va arxiv imzosini tekshiradi. Yangi `.fimbackup` arxivining ZIP mazmuni AES-256-GCM bilan oqimli shifrlanadi; tasodifiy salt, nonce va autentifikatsiya belgisi ishlatiladi. AES kaliti DPAPI bilan himoyalangan HMAC kalitidan HKDF-SHA256 orqali hosil qilinadi. Arxivni kompyuterdan alohida, ishonchli tashqi diskda saqlash tavsiya etiladi. F9 tekshiruvi avval AES-GCM autentifikatsiyasini, keyin manifest HMAC imzosini, har bir fayl xeshini va SQLite yaxlitligini tekshiradi. Eski versiyadagi shifrlanmagan ZIP-format `.fimbackup` arxivlari moslik uchun o‘qiladi, lekin ular maxfiy emas. Arxivni ayni Windows foydalanuvchisi DPAPI orqali ocha oladi.

Dastur oynasi achılamasa ham, arxivni PowerShell orqali tekshirish mumkin. Loyiha jildida quyidagi buyruqni bajaring:

```powershell
python .\run.py --zaxirani-tekshir "D:\Zaxiralar\FIM-backup.fimbackup"
```

Tekshiruv muvaffaqiyatli tugasa, buyruq 0 chiqish kodini qaytaradi. Xato topilsa, 2 chiqish kodi va sababini ko‘rsatadi. Bu buyruq joriy ma'lumotlar bazasini ochmaydi; arxivdagi DPAPI kalitidan foydalanadi.

**Muhim:** DPAPI kaliti aynan shu Windows foydalanuvchisiga bog‘langan. Arxivni boshqa Windows foydalanuvchisida yoki boshqa kompyuterda ochish kafolatlanmaydi. To'liq tiklash uchun boshqaruv oynasidagi **«Zaxiradan to'liq tiklash»** tugmasidan foydalaning. Yangi V2 zaxiralar ma'lumotlar bazasi, DPAPI kaliti, jurnal himoya belgisi va HMAC bilan imzolangan istisno sozlamalarini birga saqlaydi; eski V1 arxivlarida istisnolar baseline metama'lumotidan qayta tiklanadi. Dastur mahalliy kuzatuvni to‘xtatadi, fon workeriga to‘xtash signalini yuboradi va 15 soniya ichida worker yopilmasa tiklashni bekor qiladi. Arxivni tekshirgach, joriy baza va jurnal ishonchli bo'lsa, tiklashdan oldin AES-256-GCM bilan shifrlangan favqulodda arxivni `%LOCALAPPDATA%\\FIM\\recovery` ichiga saqlaydi. Joriy baza ishonchli bo'lmasa, tiklash xato bilan tugagan holat uchun vaqtinchalik rollback nusxalaridan foydalanadi. O'rnatishdan keyingi tekshiruv xato bersa, avvalgi fayllarni qaytarishga urinadi. Tiklash muvaffaqiyatli tugagach, kuzatuv avtomatik qayta yoqilmaydi. Yangi `.fimbackup` arxivlari AES-256-GCM bilan shifrlanadi; eski shifrlanmagan arxivlar faqat moslik uchun o‘qiladi.

## 7. Fon kuzatuvi va avtomatik boshlash

Fon kuzatuvi dastur oynasi yopilgandan keyin ham ishlashda davom etishi mumkin.

1. Kerakli jildni tanlang.
2. Shu jild uchun etalon yarating.
3. **«Fon kuzatuvini boshlash»** tugmasini bosing.
4. Muvaffaqiyatli ishga tushgani haqidagi xabarni tekshiring.
5. Dastur oynasini yopishingiz mumkin.

Fon kuzatuvini to‘xtatish uchun dasturni qayta oching va **«Fon kuzatuvini to‘xtatish»** tugmasini bosing.

Avtomatik boshlash vazifasi FIM oynasi administrator huquqi bilan ishga tushirilgan bo‘lsa **HIGHEST**, oddiy huquqda bo‘lsa **LIMITED** darajasida yaratiladi. Himoyalangan Windows jildlarini kuzatish uchun administrator darajasi talab qilinishi mumkin.

**Eslatma:** grafik boshqaruv oynasining faqat bitta nusxasi ishga tushadi. Ikkinchi marta ochishga uringanda dastur mavjud oynani bildiradi va yangi nusxani ishga tushirmaydi. Fon workerining alohida jarayon bo'lib ishlashi bunga ta'sir qilmaydi.

Boshqaruv oynasining pastki qismida fon jarayonining holati muntazam tekshiriladi. Faol jarayon yashil rangda va jarayon raqami bilan ko‘rsatiladi. Jarayon kutilmaganda to‘xtasa, dastur bu holatni nazorat jurnaliga yozadi va ogohlantiradi. Bu tekshiruv fon jarayonining sog‘ligini kuzatadi, ammo zararli dastur uni to‘xtatishini mutlaq oldini olmaydi. Fon kuzatuvini boshlash buyrug‘idan keyin 10 soniya ichida faol holat tasdiqlanmasa, dastur ishga tushirish muvaffaqiyatsiz bo‘lishi mumkinligi haqida ogohlantiradi.

Windows bilan avtomatik boshlash uchun jildni tanlang, etalon yaxlitligini tekshiring va **«Windows bilan avtomatik boshlash»** tugmasini bosing. Bu vazifa foydalanuvchi Windows tizimiga kirganida ishga tushadi. Vazifani bekor qilish uchun **«Avtomatik boshlashni o‘chirish»** tugmasidan foydalaning.

## 8. Tezkor tugmalar

| Tugma | Vazifasi |
|---|---|
| F1 | Foydalanish qo‘llanmasini ochish |
| F2 | Tanlangan jild uchun etalon yaratish |
| F5 | Hodisalar jadvalini yangilash |
| F6 | Oyna ichidagi kuzatuvni boshlash |
| Shift + F6 | Oyna ichidagi kuzatuvni to‘xtatish |
| F7 | Fon kuzatuvini boshlash |
| Shift + F7 | Fon kuzatuvini to‘xtatish |
| F8 | Etalon va nazorat jurnalining yaxlitligini tekshirish |
| F9 | Tanlangan himoyalangan zaxira arxivini tekshirish |
| F10 | Kuzatuv istisnolarini boshqarish oynasini ochish |
| Ctrl + F | Izlash maydoniga o‘tish |
| Ctrl + L | Izlash maydoniga fokusni o‘tkazish |
| Ctrl + A | Izlash maydoni fokusda bo‘lsa, barcha matnni tanlash |
| Ctrl + E | Jadval hisobotini saqlash |
| Ctrl + R | Tanlangan hodisadagi faylni tiklashni boshlash |
| Ctrl + C | Hodisalar jadvali fokusda bo‘lganda tanlangan fayl manzilidan nusxa olish |
| Ctrl + Shift + C | Hodisalar jadvali fokusda bo‘lganda SHA-256 xeshidan nusxa olish |
| Ctrl + Shift + S | Tanlangan jild uchun yangi etalon yaratish |
| Ctrl + Shift + B | Ma'lumotlar bazasi va DPAPI kalitining himoyalangan nusxasini saqlash |
| Esc | Izlash va xavf filtrini tozalash |
| Qator ustiga ikki marta bosish | Hodisa tafsilotlarini ochish |
| Qator ustida sichqonchaning o‘ng tugmasi | Manzil yoki xesh nusxalash, tafsilotlarni ochish yoki tiklash amallarini ko‘rsatish |

Boshqaruv oynasidagi **«Yaxlitlikni tekshirish»** tugmasi ham F8 bilan bir xil vazifani bajaradi. U etalon imzosini, nazorat jurnalining HMAC zanjirini va alohida himoya belgisini tekshiradi. F9 yoki **«Zaxira arxivini tekshirish»** tugmasi tashqi `.fimbackup` arxivining imzosi, xeshlari, DPAPI kaliti va ichidagi ma'lumotlar bazasini tekshiradi. Bu amal arxivdan fayllarni tiklamaydi.

Yuqori o‘ng burchakdagi doira ichidagi **«?»** tugmasi ham qo‘llanmani ochadi.

## 9. Ko‘p uchraydigan muammolar

### Jild topilmadi yoki kirish xatosi yuz berdi

Jild mavjudligini, manzil to‘g‘riligini va foydalanuvchida kirish ruxsati borligini tekshiring. Himoyalangan Windows jildi uchun administrator ruxsati kerak bo‘lishi mumkin.

### Etalon yaratish xato bilan tugadi

Xato xabarida ko‘rsatilgan fayl manzilini tekshiring. Fayl o‘qilmayotgan, band bo‘lgan yoki tekshiruv vaqtida o‘zgargan bo‘lishi mumkin. Muammoni bartaraf etib, etalon yaratishni qayta bajaring. Chala natija avvalgi etalonni almashtirmaydi.

### Fon kuzatuvi ishga tushmayapti

Etalon mavjudligini, uning imzosi to‘g‘riligini va tanlangan jild etalon yaratilgan jild ekanini tekshiring. Boshqa fon jarayoni allaqachon ishlayotgan bo‘lishi ham mumkin. Fon qaydlarini oching.

### Faylni tiklab bo‘lmayapti

Zaxira nusxasi mavjudligini tekshiring. Jildni to‘g‘ri tanlang. Nazorat jurnali yaxlitligi tasdiqlanmasa, tiklash xavfsizlik sababli bloklanadi.

### Jadvalda hodisa ko‘rinmayapti

Izlash matnini o‘chiring, xavf darajasini **«Barcha darajalar»**ga qaytaring va **«Qayta yuklash»** tugmasini bosing.

### Jiddiy xavfsizlik ogohlantirishi chiqdi

Etalon yoki nazorat jurnali yaxlitligi buzilgan bo‘lishi mumkin. Faylni tiklashga yoki yangi etalon yaratishga shoshilmang. Ogohlantirish tafsilotlari va fon qaydlarini saqlang, keyin sababini aniqlang.

## 10. Atamalar izohi

| Atama | O‘zbekcha izoh |
|---|---|
| FIM | Fayl yaxlitligini nazorat qilish |
| Etalon | Fayllarning ishonchli boshlang‘ich holati |
| Xesh | Fayl mazmunining raqamli izi |
| SHA-256 | Fayl xeshini hisoblash usuli |
| HMAC-SHA256 | Maxfiy kalit bilan ma'lumot yaxlitligini tasdiqlash usuli |
| DPAPI | Windows'da maxfiy kalitni foydalanuvchiga bog‘lab himoyalash vositasi |
| Nazorat jurnali | Dastur aniqlagan hodisalar yozuvi |
| Zaxira nusxasi | Faylning avval saqlab qo‘yilgan mazmuni |
| Fon jarayoni | Dastur oynasidan mustaqil ishlaydigan jarayon |
| CSV | Elektron jadval dasturlarida ochiladigan matnli jadval fayli |
| Administrator | Windows'da kengaytirilgan boshqaruv ruxsatiga ega foydalanuvchi |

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

## 12. Xavfsizlik bo‘yicha muhim eslatmalar

1. Etalonni faqat jildning ishonchli holatida yarating.
2. Noma'lum o‘zgarishdan keyin darhol yangi etalon yaratmang — bu o‘zgarishni yangi boshlang‘ich holat sifatida qabul qilishi mumkin.
3. Tiklashdan oldin joriy fayl mazmuni kerak emasligiga ishonch hosil qiling yoki uni alohida nusxalang.
4. Dastur o‘zgarishlarni aniqlaydi, ammo ularni avtomatik bloklamaydi.
5. Zaxiralar shu kompyuterda saqlanadi. Disk ishdan chiqishi yoki foydalanuvchi profiliga zarar yetishi holatida alohida tashqi nusxa kerak bo‘ladi.
6. Mahalliy administrator yoki joriy foydalanuvchi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
7. Windows himoyalangan tizim jildlarini kuzatishda administrator ruxsati va alohida ehtiyotkorlik talab qilinadi.

---

**Yordam:** ushbu qo‘llanmani dastur ichida yuqori o‘ng burchakdagi **«?»** tugmasi yoki **F1** tugmasi orqali istalgan vaqtda ochishingiz mumkin.


## 13. Kuzatuv istisnolari

**F10** tugmasi yoki jild manzili yonidagi **«Istisnolar…»** tugmasi orqali kuzatuvdan chiqariladigan fayl va jildlarni belgilang. Har bir qoida alohida qatorda yoziladi.

| Qoida namunasi | Ma'nosi |
|---|---|
| `*.tmp` | Istalgan ichki jilddagi `.tmp` bilan tugaydigan fayllar |
| `~$*` | Vaqtinchalik Office hujjatlari |
| `Cache/` | Nomi Cache bo'lgan ichki jildlar va ularning ichidagilar |
| `build/**` | Asosiy jild ichidagi build jildi va uning tarkibi |
| `hisobotlar/qoralama.docx` | Faqat ko'rsatilgan nisbiy manzil |

`#` bilan boshlangan qatorlar sharh hisoblanadi. Mutlaq manzillar, disk harfi va `..` orqali kuzatuv jildidan tashqariga chiqish taqiqlanadi. Eng ko'pi bilan 256 ta qoida saqlanadi. Istisnolar fayli Windows DPAPI bilan himoyalangan HMAC kaliti orqali imzolanadi. Fayl qo'lda o‘zgartirilsa yoki imzo mos kelmasa, dastur sozlamani ishonchsiz deb hisoblaydi va yangi etalon yoki kuzatuvni boshlamaydi. Qoidalarni faqat dastur oynasidan saqlang.

**Muhim:** istisnolar etalon yaratish va skanerlashda ham qo'llanadi. Qoidalarni o'zgartirgandan keyin yangi etalon yaratish tavsiya etiladi. Oyna kuzatuvini qayta ishga tushiring; fon kuzatuvi esa eski qoidalar bilan ishlayotgan bo'lsa, uni to'xtatib qayta boshlang. Istisnoga kiritilgan fayllar nazorat qamroviga kirmaydi.

## 14. To‘lov dasturi hujumi alomatlari

INTEGRIX qisqa vaqt ichida ko‘p sonli turli fayllar o‘zgartirilishi, o‘chirilishi yoki ko‘chirilishini kuzatadi. Standart chegarada 20 soniya ichida kamida 25 ta hodisa va 15 ta alohida manzil kuzatilsa, **JIDDIY — to‘lov dasturi hujumi alomati** hodisasi yaratiladi. Bir xil ogohlantirish 120 soniya davomida qayta chiqarilmaydi.

Bu xususiyat xatti-harakat alomatini aniqlaydi, lekin zararli dastur ekanini isbotlamaydi. Katta hajmdagi oddiy nusxalash yoki dastur yangilanishi ham shunga o‘xshash ko'rinish berishi mumkin. Dastur fayllarni avtomatik bloklamaydi, jarayonni o'ldirmaydi va kompyuterni tarmoqdan uzmaydi.

Ogohlantirish chiqqanda:
1. Shubhali faoliyat davom etayotgan bo'lsa, kompyuterni tarmoqdan uzishni ko‘rib chiqing.
2. Fayllarni ommaviy o'chirmang va yangi etalon yaratmang.
3. Hodisa tafsilotlari, vaqt, fayl manzillari va fon qaydlarini saqlang.
4. Ishonchli zaxira mavjudligini boshqa qurilmada tekshiring.
5. Hodisa tasodifiy ommaviy amaliyot ekanini tasdiqlamaguncha tiklashni boshlamang.

Aniqlash chegaralari dastur kodidagi `RansomwareDetector` sozlamalarida belgilanadi. Bu mexanizm to‘liq antivirus yoki EDR o'rnini bosmaydi.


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


## Sozlamalar ekranidagi fon qaydlari

Sozlamalar bo‘limidagi **Fon kuzatuvi qaydlari** kartasi mustaqil fon jarayonining mahalliy log faylini ochadi. Fayl mavjud bo‘lmasa, dastur hozircha qayd yaratilmaganini bildiradi; internet yoki tashqi server talab qilinmaydi.


### Mahalliy ma’lumotlar joylashuvi

**Sozlamalar → Mahalliy ma’lumotlar joylashuvi** kartasida INTEGRIX ma’lumotlar bazasi va qaydlar saqlanadigan foydalanuvchi jildi ko‘rsatiladi. **Saqlash jildini ochish** tugmasi shu manzilni Windows Explorer’da ochadi. Jild ramziy havola yoki boshqa maxsus yo‘naltirish orqali almashtirilgan bo‘lsa, xavfsizlik sababli ochish rad etiladi. Ma’lumotlar bazasi, DPAPI kalitlari va himoyalangan jurnallarni qo‘lda ko‘chirmang yoki o‘chirmang.


### Dastur qaydlari

**Sozlamalar → Dastur qaydlari** tugmasi INTEGRIX ichki ish qaydlarini Windows muharririda ochadi. Fayl hali yaratilmagan bo‘lsa, dastur bu haqda xabar beradi. Qaydlar jildi yoki fayli ramziy havola orqali o‘zgartirilgan bo‘lsa, xavfsizlik sababli ochish rad etiladi.


## Windows 11 muhitini tekshirish

**Dastur haqida → Windows muhiti mosligi → Windows muhitini tekshirish** tugmasi Windows versiyasi/build raqami, tizim va Python arxitekturasi, Python versiyasi hamda administrator huquqini aniqlaydi. Tekshiruv tizim sozlamalarini o‘zgartirmaydi va huquqni oshirmaydi. Odatiy ishlash uchun administrator huquqi talab qilinmaydi.


### Mahalliy qayd fayllari xavfsizligi

Dastur va fon kuzatuvi qaydlarini ochishda faylning o‘zi oddiy fayl ekanligi, shuningdek ota jildlar ramziy havola yoki Windows maxsus yo‘naltirish nuqtasi emasligi tekshiriladi. Tekshiruvdan o‘tmagan manzil ochilmaydi. Avtomatik ishga tushirish holatini yangilashda parallel tekshiruv oqimlari takroran ishga tushirilmaydi.


### Tanlangan jild ruxsatlarini tekshirish

**Dastur haqida → Windows muhiti mosligi → Tanlangan jild ruxsatlarini tekshirish** tugmasi jild va uning ichki tarkibiga o‘qish/kirish imkoniyatini tekshiradi. Tekshiruv alohida fon oqimida bajariladi, shu sababli katta jildlarda ham dastur oynasi javob berishda davom etadi. Jild tanlovi tekshiruv vaqtida o‘zgarsa, eski natija yangi tanlovga qo‘llanmaydi. Dastur UAC yoki Windows ACL sozlamalarini o‘zgartirmaydi.


## 14. Windows muhitini va jild ruxsatlarini tekshirish

**Dastur haqida → Windows muhiti mosligi** bo‘limida Windows build raqami, kompyuter arxitekturasi, Python bitligi va administrator huquqi ko‘rsatiladi. **Tanlangan jild ruxsatlarini tekshirish** jildlar ro‘yxatini olish bilan cheklanmaydi: ichki kataloglarga kirish va oddiy fayllarni o‘qish uchun handle ochish imkoniyati ham tekshiriladi. Tekshiruv fon oqimida bajariladi.

Tekshiruv ruxsat yetishmasligini ko‘rsatsa:
- Windows ACL sozlamalarini qo‘lda o‘zgartirmang;
- INTEGRIX'ni administrator sifatida qayta ishga tushirishga shoshilmang;
- kerakli fayllarni o‘qish huquqi berilgan boshqa jildni tanlang yoki tizim administratoriga murojaat qiling.

Dastur Windows UAC va ACL himoyasini chetlab o‘tmaydi.
