# Sinov rejasi

| № | Sinov | Kutiladigan natija |
|---|---|---|
| 1 | O'zgarmagan faylni qayta tekshirish | Xesh bir xil |
| 2 | Faylga bitta belgi qo'shish | MODIFIED hodisasi |
| 3 | Yangi fayl yaratish | CREATED hodisasi |
| 4 | Faylni o'chirish | DELETED hodisasi, baseline yozuvi saqlanadi |
| 5 | Fayl nomini o'zgartirish | Bitta MOVED hodisasi; manzil hodisa tafsilotida ko'rsatiladi |
| 6 | Bo'sh faylni xeshlash | SHA-256 to'g'ri hisoblanadi |
| 7 | Katta faylni xeshlash | Bo'laklab o'qish ishlaydi |
| 8 | Ruxsat berilmagan fayl | Skan xato qaytaradi; baseline qisman almashtirilmaydi |
| 9 | Baseline jadvalidagi SHA-256 qiymatini qo'lda o'zgartirish | HMAC tekshiruvi muvaffaqiyatsiz; o'qish va monitoring bloklanadi |
| 10 | HMAC kalit faylini o'chirish | Tekshiruv yangi kalit yaratmaydi va ishonchsiz bazani qabul qilmaydi |
| 11 | Hodisa jurnalidagi yozuvni o'zgartirish | HMAC zanjiri buzilgan deb aniqlanadi |
| 12 | Hodisa jurnalining o'rtasidan yozuv o'chirish | Keyingi yozuv bilan zanjir uzilishi aniqlanadi |
| 13 | Fon worker'ini baseline'siz ishga tushirish | Worker ishga tushishi rad etiladi |
| 14 | Fon worker xatosi | Xato LOCALAPPDATA\\FIM\\worker.log fayliga yoziladi |
| 15 | Task Scheduler vazifasini yaratish/o'chirish | Vazifa schtasks orqali boshqariladi |
| 16 | Windows qayta kirishidan keyin avtomatik start | Task Scheduler orqali worker ishga tushishi alohida Windows sinovida tasdiqlanadi |
| 17 | Baseline root qiymatini o'zgartirish | HMAC buzilgan deb aniqlanadi |
| 18 | Boshqa katalogni monitoringga berish | Monitoring va worker ishga tushishi rad etiladi |
| 19 | Hodisalar jurnalining oxirgi yozuvini o'chirish | Head-anchor bilan truncation aniqlanadi |
| 20 | Jurnal anchor yozuvini o'chirish | Jurnal yaxlitligi xato qaytaradi; qayta initialize uni jim qayta yaratmaydi |
| 21 | Buzilgan jurnalga yangi hodisa qo'shish | Yangi yozuv qo'shilishi bloklanadi |
| 22 | Fayl xeshlash vaqtida o'zgartirish | Scanner qayta urinish qiladi yoki xatoni qaytaradi |
| 23 | CSV ichida =HYPERLINK(...) qiymati | Eksport qilingan katak formula sifatida bajarilmaydi |
| 24 | Baseline hajmi yoki mtime qiymatini o'zgartirish | HMAC tekshiruvi muvaffaqiyatsiz bo'ladi |
| 25 | SECURITY_ERROR hodisasini dashboard/CSV'da ko'rsatish | Xavf darajasi KRITIK deb chiqadi |
| 26 | CREATED hodisasini dashboard/CSV'da ko'rsatish | Xavf darajasi PAST deb chiqadi |
| 27 | Windows junction/reparse-point katalogini skanerlash | Standart rejimda tashqi katalog daraxtiga o'tilmaydi |

## Hozirgi avtomatlashtirilgan testlar
- SHA-256 standart kutubxona natijasi bilan solishtiriladi.
- HMAC buzilgan baseline'ni aniqlaydi.
- Kalit yo'q bo'lganda verify yangi kalit yaratmasligi tekshiriladi.
- SQLite baseline yozuvi qo'lda o'zgartirilganda o'qish bloklanishi tekshiriladi.
- Hodisa HMAC zanjiridagi o'zgartirish aniqlanishi tekshiriladi.
- Monitor ishonchsiz baseline bilan ishga tushmasligi tekshiriladi.
- Skaner o'qilmaydigan faylni xato sifatida qaytarishi tekshiriladi.
- Fayl xeshlash vaqtida o'zgarsa scanner qayta urinish qilishi tekshiriladi.
- Baseline root katalog bilan bog'lanishi va boshqa katalog rad etilishi tekshiriladi.
- Jurnal tail-truncation, anchor yo'qolishi va buzilgan jurnalga append bloklanishi tekshiriladi.
- CSV formula injection neytrallanishi tekshiriladi.
- Baseline hajmi va mtime metama'lumotlari ham HMAC bilan himoyalanishi tekshiriladi.

## Muhim
GitHub Actions workflow'lari mavjud, lekin oxirgi urinishlarda runner ajratilmagan (runner_id=0, steps=[]). Demak, bu urinishlar testlarning o'tganini ham, kod sababli yiqilganini ham isbotlamaydi. GitHub Actions runner/billing sozlamasini tekshirish va testlarni Windows 11 qurilmasida mahalliy bajarish kerak. Windows 11 qurilmasida DPAPI, ACL, Task Scheduler, worker restart va GUI smoke-testlari qo'lda bajarilishi kerak.

- Hodisa xavf darajasi klassifikatori KRITIK/YUQORI/O'RTA/PAST va noma'lum tur uchun tekshiriladi.
- Symlink/junction/reparse-point obyektlari standart skanerlashda tashlab ketilishi tekshiriladi.

- Symlink orqali ota katalog tashqariga yo'naltirilsa monitoring fayl mazmunini xeshlamasligi tekshiriladi.
- Xeshlash davomida oddiy fayl symlink bilan almashtirilsa, post-hash tekshiruvi natijani rad etishi tekshiriladi.
- Monitoring navbati 256 hodisa bilan cheklanishi va overflow'dan so'ng qayta solishtirish boshlanishi tekshiriladi.

- Ko'chirish hodisasida manzil fayli xeshlash davomida symlink/reparse point bilan almashtirilsa, MOVED yozilmasligi va SECURITY_ERROR qayd etilishi tekshiriladi.
