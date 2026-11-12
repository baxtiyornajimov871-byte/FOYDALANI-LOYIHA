# FIM — SINOV REJASI

Ushbu hujjat dastur imkoniyatlarini tekshirish tartibi va kutiladigan natijalarni belgilaydi. Jadvaldagi holatlar sinov o'tkazilishi kerak bo'lgan tekshiruvlardir; ular bajarilganini anglatmaydi.

## 1. Fayl xeshini va tekshirishni sinash

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 1 | O'zgarmagan faylni qayta tekshirish | SHA-256 xeshi avvalgi qiymat bilan bir xil |
| 2 | Faylga bitta belgi qo'shish | MODIFIED hodisasi qayd etiladi |
| 3 | Yangi fayl yaratish | CREATED hodisasi qayd etiladi |
| 4 | Faylni o'chirish | DELETED hodisasi qayd etiladi, etalon yozuvi saqlanadi |
| 5 | Fayl nomini o'zgartirish | Bitta MOVED hodisasi qayd etiladi; yangi manzil tafsilotlarda ko'rsatiladi |
| 6 | Bo'sh faylni xeshlash | SHA-256 to'g'ri hisoblanadi |
| 7 | Katta faylni xeshlash | Fayl bo'laklab o'qiladi, butun mazmun xotiraga yuklanmaydi |
| 8 | Ruxsat berilmagan faylni tekshirish | Xato qaytariladi; etalon chala natija bilan almashtirilmaydi |
| 9 | Xeshlash davomida faylni o'zgartirish | Qayta urinish bajariladi yoki xato qaytariladi |
| 10 | Ramziy havola yoki maxsus yo'naltirilgan manzilni tekshirish | Xavfli manzil rad etiladi, uning ortidagi fayl o'qilmaydi |

## 2. Etalon va ma'lumotlar bazasi yaxlitligini sinash

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 11 | Etalon jadvalidagi SHA-256 qiymatini qo'lda o'zgartirish | HMAC tekshiruvi muvaffaqiyatsiz; o'qish va kuzatuv bloklanadi |
| 12 | HMAC kalit faylini o'chirish | Tekshiruv yangi kalit yaratmaydi va ishonchsiz bazani qabul qilmaydi |
| 13 | Etalon asosiy jild manzilini o'zgartirish | HMAC buzilgan deb aniqlanadi |
| 14 | Boshqa jildni kuzatuvga berish | Kuzatuv va fon jarayoni ishga tushishi rad etiladi |
| 15 | Fayl hajmi yoki o'zgartirilgan vaqt qiymatini o'zgartirish | HMAC tekshiruvi muvaffaqiyatsiz bo'ladi |
| 16 | Ma'lumotlar bazasi faylini ramziy havolaga almashtirish | Ma'lumotlar bazasi ochilishi rad etiladi |

## 3. Nazorat jurnalini sinash

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 17 | Nazorat jurnalidagi yozuvni o'zgartirish | HMAC zanjiri buzilgani aniqlanadi |
| 18 | Jurnal o'rtasidan yozuv o'chirish | Keyingi yozuv bilan zanjir uzilgani aniqlanadi |
| 19 | Jurnal oxiridagi yozuvni o'chirish | Tayanch imzo bilan nomuvofiqlik aniqlanadi |
| 20 | Jurnalning tayanch imzo yozuvini o'chirish | Jurnal yaxlitligi xato qaytaradi; dastur uni yashirincha qayta yaratmaydi |
| 21 | Buzilgan jurnalga yangi hodisa qo'shish | Yangi yozuv qo'shilishi taqiqlanadi |
| 22 | SECURITY_ERROR hodisasini jadvalda ko'rsatish | Xavf darajasi JIDDIY deb ko'rsatiladi |
| 23 | CREATED hodisasini jadvalda ko'rsatish | Xavf darajasi PAST deb ko'rsatiladi |

## 4. Zaxiralash va tiklashni sinash

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 24 | Etalon yaratish vaqtida oddiy faylni zaxiralash | Zaxira nusxasi SHA-256 xeshi bo'yicha saqlanadi |
| 25 | Mazmuni bir xil ikki faylni zaxiralash | Bir xil mazmun uchun takroriy zaxira nusxasi yaratilmaydi |
| 26 | Zaxira nusxasini qo'lda o'zgartirish | Xesh tekshiruvi muvaffaqiyatsiz; tiklash rad etiladi |
| 27 | O'zgartirilgan faylni tiklash | Foydalanuvchi roziligidan keyin etalondagi mazmun qaytariladi |
| 28 | O'chirilgan faylni tiklash | Zaxira nusxasi tekshiriladi va fayl qayta yaratiladi |
| 29 | Ichki jild bilan birga o'chirilgan faylni tiklash | Zarur ichki jildlar qayta yaratiladi, fayl tiklanadi |
| 30 | Kuzatiladigan jilddan tashqariga tiklashga urinish | Tiklash xavfsizlik sababli rad etiladi |
| 31 | Nazorat jurnali buzilgan holatda tiklashga urinish | Tiklash boshlanmaydi |
| 32 | Tiklash muvaffaqiyatli tugashi | RESTORED hodisasi nazorat jurnaliga yoziladi |

## 5. Fon kuzatuvi va Windows bilan avtomatik boshlash

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 33 | Etalonsiz fon jarayonini boshlash | Ishga tushirish rad etiladi |
| 34 | Fon jarayonini ikki marta boshlash | Bir vaqtda faqat bitta jarayon faol bo'ladi |
| 35 | Fon jarayonini to'xtatish | Xavfsiz to'xtash belgisi yuboriladi va jarayon yakunlanadi |
| 36 | Fon jarayonida xatolik yuz berishi | Xato worker.log fayliga yoziladi va imkon bo'lsa hodisa jurnalga qo'shiladi |
| 37 | Windows vazifalar rejalashtirgichida avtomatik boshlash vazifasini yaratish | Vazifa muvaffaqiyatli yaratiladi yoki tushunarli xato qaytariladi |
| 38 | Avtomatik boshlash vazifasini o'chirish | Vazifa olib tashlanadi |
| 39 | Windows tizimiga qayta kirish | Fon kuzatuvi vazifa orqali ishga tushadi; bu alohida Windows sinovida tasdiqlanadi |

## 6. Hisobot, boshqaruv oynasi va o'zbekcha matnlar

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 40 | CSV jadval hisobotini saqlash | Fayl o'zbekcha ustun nomlari bilan yaratiladi |
| 41 | Hisobot katagiga =HYPERLINK(...) matnini kiritish | Katak elektron jadvalda buyruq yoki formula sifatida bajarilmaydi |
| 42 | JIDDIY/YUQORI hodisani yuzaga keltirish | Ekranda o'zbekcha ogohlantirish chiqadi |
| 43 | Bir xil hodisani qisqa vaqt ichida takrorlash | Takroriy bildirishnoma cheklanadi, jurnal yozuvi saqlanadi |
| 44 | Boshqaruv oynasida izlash va xavf filtridan foydalanish | Natijalar tanlangan shartlarga mos ravishda yangilanadi |
| 45 | Jadvaldagi hodisani ikki marta bosish | Hodisaning to'liq tafsilotlari ochiladi |
| 46 | Yuqori o'ng burchakdagi doira ichidagi ? belgisini bosish | O'zbekcha qo'llanma ochiladi |
| 47 | F1 tugmasini bosish | O'zbekcha qo'llanma ochiladi |
| 48 | Qo'llanmaning barcha bo'limlarini ko'rish | Har bir bo'lim o'qiladi, uzun matnlar aylantirish paneli bilan ko'rinadi |
| 49 | 1080×720 o'lchamdagi asosiy oyna | Boshqaruv elementlari ko'rinadi va foydalanish mumkin bo'ladi |

## 7. Hozirgi avtomatlashtirilgan sinovlar qamrovi

Loyihadagi avtomatlashtirilgan sinovlar quyidagi yo'nalishlarni qamrab olishi ko'zda tutilgan:

- SHA-256 natijasini standart kutubxona natijasi bilan solishtirish.
- HMAC buzilgan etalonni aniqlashi.
- Kalit yo'q bo'lganda tekshiruv yangi kalit yaratmasligi.
- SQLite etalon yozuvi qo'lda o'zgartirilganda o'qish bloklanishi.
- Nazorat jurnalidagi HMAC zanjiri o'zgartirilishi aniqlanishi.
- Kuzatuv moduli ishonchsiz etalon bilan ishga tushmasligi.
- Skaner o'qilmaydigan faylni xato sifatida qaytarishi.
- Fayl xeshlash vaqtida o'zgarsa, qayta urinish bajarilishi.
- Etalonning aniq jildga bog'lanishi va boshqa jildning rad etilishi.
- Jurnal oxiridagi yozuv o'chirilishi, tayanch imzo yo'qolishi va buzilgan jurnalga yozish taqiqlanishi.
- Jadval hisobotida formula sifatida bajarilishi mumkin bo'lgan matn zararsizlantirilishi.
- Etalon hajmi va o'zgartirilgan vaqt metama'lumotlari ham HMAC bilan himoyalanishi.

## 8. Sinov holati va bajarish tartibi

Oxirgi GitHub Actions urinishlarida sinov bajariladigan bosqichlar ishga tushmagan (runner ajratilmagan, bajariladigan bosqichlar ro'yxati bo'sh). Shu sababli bu urinishlar sinovlar muvaffaqiyatli o'tganini ham, kod xatosi sababli yiqilganini ham isbotlamaydi.

Yakuniy tasdiqlash uchun quyidagilar Windows 11 qurilmasida bajarilishi kerak:

1. Python sinovlarini ishga tushirish.
2. DPAPI va Windows kirish ruxsatlarini tekshirish.
3. Fon jarayonini boshlash, to'xtatish va qayta boshlashni tekshirish.
4. Windows vazifalar rejalashtirgichidagi avtomatik boshlashni tekshirish.
5. Grafik boshqaruv oynasini ochish, qo'llanma va barcha tugmalarni sinash.
6. Faylni zaxiralash, o'zgartirish va qayta tiklashni amalda tekshirish.

**Eslatma:** ushbu reja tekshiruvlar ro'yxatidir. Sinov amalda bajarilib, natijasi qayd etilmaguncha holatni «muvaffaqiyatli» deb belgilash mumkin emas.
