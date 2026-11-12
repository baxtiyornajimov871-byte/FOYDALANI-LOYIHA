# FIM — FOYDALANISH QO'LLANMASI

**Dastur:** FIM — Fayl yaxlitligini nazorat qilish tizimi  
**Muhit:** Windows 11  
**Vazifasi:** tanlangan jildlardagi fayllar o'zgarishini aniqlash, qayd etish, ogohlantirish va zarur bo'lsa ishonchli nusxasini tiklash.

---

## 1. Dastur nima qiladi?

FIM tanlangan jildni kuzatadi. Fayl yaratilsa, o'zgartirilsa, o'chirilsa yoki boshqa joyga ko'chirilsa, dastur hodisani aniqlab, nazorat jurnaliga yozadi.

Dastur SHA-256 xeshini hisoblaydi. Xesh — fayl mazmunining raqamli izi. Fayl mazmuni o'zgarsa, xesh ham o'zgaradi. Dastur dastlabki ishonchli holatni **etalon** sifatida saqlaydi va keyingi holatlarni shu etalon bilan solishtiradi.

FIM o'zgarishni aniqlaydi, lekin zararli dasturni avtomatik to'xtatmaydi yoki fayl o'zgarishining oldini olmaydi. Tiklash faqat avval zaxiralangan faylga va foydalanuvchi roziligidan keyin bajariladi.

## 2. Birinchi marta ishga tushirish

### 2.1. Jildni tanlash

1. Yuqoridagi **«Jildni tanlash»** tugmasini bosing.
2. Kuzatmoqchi bo'lgan jildni belgilang.
3. Tanlangan jild manzili yo'l maydonida ko'rinishini tekshiring.

Shaxsiy hujjatlar yoki loyiha fayllari uchun alohida jild tanlash tavsiya etiladi. Butun diskni emas, aynan kerakli jildni tanlang. Ramziy havola, ulanish jildi yoki maxsus yo'naltirilgan manzillar xavfsizlik sababli rad etilishi mumkin.

### 2.2. Etalon yaratish

1. **«Etalon yaratish»** tugmasini bosing.
2. Dastur jilddagi fayllarni tekshiradi va har birining SHA-256 xeshini hisoblaydi.
3. Fayl mazmuni tiklash uchun zaxira omboriga saqlanadi.
4. Etalon ma'lumotlari himoyalangan bazaga yoziladi.

Jarayon muvaffaqiyatli tugagach, **«Etalon fayllar»** ko'rsatkichi fayllar sonini bildiradi.

**Muhim:** etalon — dastur ishonchli deb qabul qiladigan boshlang'ich holat. Jildda noma'lum yoki shubhali o'zgarishlar bo'lsa, yangi etalon yaratishga shoshilmang. Yangi etalon avvalgi holatni yangisi bilan almashtiradi.

Tekshiruv xato bilan tugasa, dastur chala natijani etalon sifatida qabul qilmaydi va avvalgi etalonni saqlab qoladi. Tekshiruv davomida fayllarni tahrirlamaslik tavsiya etiladi.

### 2.3. Kuzatuvni boshlash

1. Etalon yaratilgach, **«Kuzatuvni boshlash»** tugmasini bosing.
2. Pastdagi holat satrida kuzatuv faol ekanini tekshiring.
3. Dastur tanlangan jilddagi o'zgarishlarni haqiqiy vaqtda kuzatadi.

Bu tugma dastur oynasi ochiq turganida ishlaydi. Oynani yopsangiz, shu oynaga bog'langan kuzatuv to'xtaydi. Oyna yopilgandan keyin ham kuzatuv davom etishi kerak bo'lsa, fon kuzatuvidan foydalaning.

## 3. Boshqaruv oynasidagi ko'rsatkichlar

| Ko'rsatkich | Ma'nosi |
|---|---|
| Etalon fayllar | Etalon bazasida saqlangan fayllar soni |
| Jami hodisalar | Nazorat jurnalida qayd etilgan hodisalar soni |
| Baza yaxlitligi | Etalon ma'lumotlari imzo tekshiruvidan o'tgan yoki o'tmaganligi |
| Kuzatuv holati | Oyna ichidagi kuzatuv faol yoki o'chiqligi |

**Ishonchli** — etalon imzosi tekshiruvdan o'tgan.  
**XATO** — yaxlitlik tasdiqlanmadi. Bunday holatda shubhali ma'lumotga tayanmang va sababini aniqlang.

## 4. Tugmalar vazifasi

- **Jildni tanlash** — kuzatiladigan jildni belgilaydi.
- **Etalon yaratish** — jildning joriy holatini etalon sifatida saqlaydi va tiklash uchun fayl nusxalarini tayyorlaydi.
- **Kuzatuvni boshlash** — tanlangan jildni dastur oynasi orqali kuzatadi.
- **Kuzatuvni to'xtatish** — faqat oyna ichidagi kuzatuvni to'xtatadi; alohida fon jarayoniga ta'sir qilmaydi.
- **Fon kuzatuvini boshlash** — dastur oynasidan mustaqil ishlaydigan alohida jarayonni ishga tushiradi.
- **Fon kuzatuvini to'xtatish** — alohida jarayonga xavfsiz to'xtash buyrug'ini yuboradi.
- **Windows bilan avtomatik boshlash** — foydalanuvchi Windows tizimiga kirganida fon kuzatuvini boshlaydigan vazifa yaratadi.
- **Avtomatik boshlashni o'chirish** — avval yaratilgan vazifani o'chiradi. Bu amal ishlab turgan fon jarayonini o'z-o'zidan to'xtatmaydi.
- **Fon qaydlarini ochish** — fon jarayonining texnik qaydlar faylini ko'rsatadi.
- **Jadval hisobotini saqlash** — nazorat jurnalidagi hodisalarni elektron jadval fayliga chiqaradi.
- **Tanlangan faylni tiklash** — mos hodisa tanlangan va barcha xavfsizlik tekshiruvlari muvaffaqiyatli bo'lganda faylni zaxiradan tiklaydi.

Avtomatik boshlash Windows xizmati emas. U foydalanuvchi tizimga kirganida ishga tushadigan rejalashtirilgan vazifadir.

## 5. Xavfsizlik hodisalari jadvali

Jadvalda hodisa raqami, sana va vaqt, hodisa turi, xavf darajasi, fayl manzili va yangi SHA-256 xeshi ko'rsatiladi. Qator ustiga ikki marta bosilsa, oldingi va yangi xesh, jurnal yaxlitligi hamda qo'shimcha izoh ochiladi.

### Xavf darajalari

| Daraja | Ma'nosi | Tavsiya |
|---|---|---|
| JIDDIY | Etalon, ma'lumotlar bazasi, xavfsizlik kaliti yoki nazorat jurnali yaxlitligiga tahdid | Amalni davom ettirmang; sababini tekshiring |
| YUQORI | Fayl o'zgartirilgan, o'chirilgan yoki joyi almashtirilgan | Hodisani ochib, o'zgarishni tekshiring |
| O'RTA | Qayta urinish yoki vaqtinchalik xatolik | Izohni ko'ring va holatni kuzating |
| PAST | Yangi fayl yoki muvaffaqiyatli tiklash kabi odatiy hodisa | Odatda qo'shimcha amal talab qilinmaydi |
| ANIQLANMAGAN | Hodisa turi uchun xavf bahosi belgilanmagan | Batafsil ma'lumotni tekshiring |

JIDDIY va YUQORI hodisalarda ekranga alohida ogohlantirish chiqadi. Bir xil hodisa qayta takrorlansa, ortiqcha bildirishnomalarni kamaytirish uchun aynan bir xil ogohlantirish qisqa vaqt ichida cheklanadi. Hodisaning o'zi nazorat jurnaliga yozilishda davom etadi.

### Izlash va filtr

- **Hodisani izlash** maydoniga fayl nomi, manzil, hodisa turi yoki xeshning bir qismini kiriting.
- Xavf darajasi ro'yxatidan kerakli darajani tanlang.
- **Qayta yuklash** jadvalni yangilaydi.
- **Esc** izlash va xavf filtrini tozalaydi.

### Jadval hisobotini saqlash

Hisobot CSV jadval fayli sifatida saqlanadi. Uni Microsoft Excel yoki boshqa elektron jadval dasturida ochish mumkin. Hisobot ustunlari o'zbek tilida beriladi.

## 6. Faylni zaxira nusxasidan tiklash

Tiklash faylning joriy mazmunini etalon yaratilgan vaqtda saqlangan nusxa bilan almashtiradi. Tasdiqlashdan oldin manzilni diqqat bilan tekshiring.

### Tiklash shartlari

- Fayl etalon yaratilgan paytda zaxiraga olingan bo'lishi kerak.
- Tanlangan jild etalon yaratilgan jild bilan mos bo'lishi kerak.
- Nazorat jurnali yaxlitligi tasdiqlanishi kerak.
- Zaxira nusxasining SHA-256 xeshi tekshiruvdan o'tishi kerak.
- Tiklash manzili kuzatilayotgan jild ichida bo'lishi kerak.

### Tiklash tartibi

1. Nazorat jadvalidan o'zgartirilgan, o'chirilgan yoki joyi almashtirilgan fayl hodisasini tanlang.
2. **«Tanlangan faylni tiklash»** tugmasini bosing.
3. Tasdiqlash oynasidagi fayl manzilini tekshiring.
4. Joriy mazmunni almashtirishga rozilik bersangiz, tasdiqlang.
5. Dastur zaxira nusxasini qayta tekshiradi va faylni atomik usulda tiklaydi.
6. Tiklash alohida hodisa sifatida nazorat jurnaliga yoziladi.

Tiklash faylning hozirgi mazmunini almashtiradi. Hozirgi mazmun ham kerak bo'lsa, avval uni boshqa joyga nusxalang. Dastur faqat kuzatilayotgan jild ichiga tiklaydi.

### Zaxira nusxalari qayerda?

Zaxiralar Windows foydalanuvchi profilidagi **%LOCALAPPDATA%\\FIM\\backups** jildida saqlanadi. Bir xil mazmundagi fayllar bitta nusxadan foydalanadi. Hozircha eski nusxalarni avtomatik tozalash yo'q; diskdagi bo'sh joyni nazorat qiling. Ushbu ombor shu kompyuter va foydalanuvchi profilida joylashadi, alohida disk yoki masofaviy zaxira o'rnini bosmaydi.

## 7. Fon kuzatuvi va avtomatik boshlash

Fon kuzatuvi dastur oynasi yopilgandan keyin ham ishlashda davom etishi mumkin.

1. Kerakli jildni tanlang.
2. Shu jild uchun etalon yarating.
3. **«Fonda kuzatishni boshlash»** tugmasini bosing.
4. Muvaffaqiyatli ishga tushgani haqidagi xabarni tekshiring.
5. Dastur oynasini yopishingiz mumkin.

Fon kuzatuvini to'xtatish uchun dasturni qayta oching va **«Fon kuzatuvini to'xtatish»** tugmasini bosing.

Windows bilan avtomatik boshlash uchun jildni tanlang, etalon yaxlitligini tekshiring va **«Windows bilan avtomatik boshlash»** tugmasini bosing. Bu vazifa foydalanuvchi Windows tizimiga kirganida ishga tushadi. Vazifani bekor qilish uchun **«Avtomatik boshlashni o'chirish»** tugmasidan foydalaning.

## 8. Tezkor tugmalar

| Tugma | Vazifasi |
|---|---|
| F1 | Foydalanish qo'llanmasini ochish |
| F5 | Hodisalar jadvalini yangilash |
| Ctrl + F | Izlash maydoniga o'tish |
| Ctrl + E | Jadval hisobotini saqlash |
| Esc | Izlash va xavf filtrini tozalash |
| Qator ustiga ikki marta bosish | Hodisa tafsilotlarini ochish |

Yuqori o'ng burchakdagi doira ichidagi **«?»** tugmasi ham qo'llanmani ochadi.

## 9. Ko'p uchraydigan muammolar

### Jild topilmadi yoki kirish xatosi yuz berdi

Jild mavjudligini, manzil to'g'riligini va foydalanuvchida kirish ruxsati borligini tekshiring. Himoyalangan Windows jildi uchun administrator ruxsati kerak bo'lishi mumkin.

### Etalon yaratish xato bilan tugadi

Xato xabarida ko'rsatilgan fayl manzilini tekshiring. Fayl o'qilmayotgan, band bo'lgan yoki tekshiruv vaqtida o'zgargan bo'lishi mumkin. Muammoni bartaraf etib, etalon yaratishni qayta bajaring. Chala natija avvalgi etalonni almashtirmaydi.

### Fon kuzatuvi ishga tushmayapti

Etalon mavjudligini, uning imzosi to'g'riligini va tanlangan jild etalon yaratilgan jild ekanini tekshiring. Boshqa fon jarayoni allaqachon ishlayotgan bo'lishi ham mumkin. Fon qaydlarini oching.

### Faylni tiklab bo'lmayapti

Zaxira nusxasi mavjudligini tekshiring. Jildni to'g'ri tanlang. Nazorat jurnali yaxlitligi tasdiqlanmasa, tiklash xavfsizlik sababli bloklanadi.

### Jadvalda hodisa ko'rinmayapti

Izlash matnini o'chiring, xavf darajasini **«Barcha darajalar»**ga qaytaring va **«Qayta yuklash»** tugmasini bosing.

### Jiddiy xavfsizlik ogohlantirishi chiqdi

Etalon yoki nazorat jurnali yaxlitligi buzilgan bo'lishi mumkin. Faylni tiklashga yoki yangi etalon yaratishga shoshilmang. Ogohlantirish tafsilotlari va fon qaydlarini saqlang, keyin sababini aniqlang.

## 10. Atamalar izohi

| Atama | O'zbekcha izoh |
|---|---|
| FIM | Fayl yaxlitligini nazorat qilish |
| Etalon | Fayllarning ishonchli boshlang'ich holati |
| Xesh | Fayl mazmunining raqamli izi |
| SHA-256 | Fayl xeshini hisoblash usuli |
| HMAC-SHA256 | Maxfiy kalit bilan ma'lumot yaxlitligini tasdiqlash usuli |
| DPAPI | Windows'da maxfiy kalitni foydalanuvchiga bog'lab himoyalash vositasi |
| Nazorat jurnali | Dastur aniqlagan hodisalar yozuvi |
| Zaxira nusxasi | Faylning avval saqlab qo'yilgan mazmuni |
| Fon jarayoni | Dastur oynasidan mustaqil ishlaydigan jarayon |
| CSV | Elektron jadval dasturlarida ochiladigan matnli jadval fayli |
| Administrator | Windows'da kengaytirilgan boshqaruv ruxsatiga ega foydalanuvchi |

## 11. Xavfsizlik bo'yicha muhim eslatmalar

1. Etalonni faqat jildning ishonchli holatida yarating.
2. Noma'lum o'zgarishdan keyin darhol yangi etalon yaratmang — bu o'zgarishni yangi boshlang'ich holat sifatida qabul qilishi mumkin.
3. Tiklashdan oldin joriy fayl mazmuni kerak emasligiga ishonch hosil qiling yoki uni alohida nusxalang.
4. Dastur o'zgarishlarni aniqlaydi, ammo ularni avtomatik bloklamaydi.
5. Zaxiralar shu kompyuterda saqlanadi. Disk ishdan chiqishi yoki foydalanuvchi profiliga zarar yetishi holatida alohida tashqi nusxa kerak bo'ladi.
6. Mahalliy administrator yoki joriy foydalanuvchi huquqiga ega zararli dasturdan mutlaq himoya kafolatlanmaydi.
7. Windows himoyalangan tizim jildlarini kuzatishda administrator ruxsati va alohida ehtiyotkorlik talab qilinadi.

---

**Yordam:** ushbu qo'llanmani dastur ichida yuqori o'ng burchakdagi **«?»** tugmasi yoki **F1** tugmasi orqali istalgan vaqtda ochishingiz mumkin.
