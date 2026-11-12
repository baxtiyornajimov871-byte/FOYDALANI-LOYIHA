# FIM arxitekturasi

## Ma'lumotlar oqimi
1. Foydalanuvchi kuzatiladigan katalogni tanlaydi.
2. Scanner katalogni rekursiv ko'rib chiqadi va xatolarni alohida yig'adi.
3. Birorta fayl yoki katalog o'qilmasa, qisman natija baseline o'rniga yozilmaydi.
4. Hash engine har bir fayl uchun SHA-256 hisoblaydi.
5. To'liq natija SQLite baseline jadvaliga yoziladi; HMAC imzosi shu tranzaksiyada security_metadata jadvaliga yangilanadi.
6. Watchdog fayl tizimidagi hodisalarni qabul qiladi.
7. Har bir hodisa qayta tekshiriladi, baseline HMAC yana tekshiriladi va xesh bilan solishtiriladi.
8. Yangi hodisa HMAC zanjiri bilan imzolanadi va dashboardda ko'rsatiladi.
9. Fon worker mustaqil jarayonda ishlaydi; xatolar worker.log fayliga yoziladi.

## Xavfsizlik qatlamlari
- SHA-256 fayl tarkibidagi o'zgarishni aniqlaydi.
- Baseline HMAC-SHA256 etalon yozuvlarining yaxlitligini tekshiradi.
- HMAC kaliti Windows DPAPI (joriy foydalanuvchi) orqali himoyalanadi.
- Baseline imzosi va baseline yozuvlari bitta SQLite tranzaksiyasida yangilanadi.
- Baseline imzosi tekshirilmasa, baseline o'qish va monitoring fail-closed tartibda bloklanadi.
- Yangi hodisalar oldingi HMAC qiymatiga bog'lanib, zanjir shaklida imzolanadi.
- Windows ACL FIM saqlash katalogi va DB fayliga qo'llanadi.

## Hodisa turlari
- CREATED — yangi fayl yaratildi.
- MODIFIED — fayl tarkibi o'zgardi.
- DELETED — fayl o'chirildi.
- MOVED — fayl nomi yoki joylashuvi o'zgardi; manba va manzil bitta hodisada bog'lanadi.
- ERROR — faylni o'qish yoki tekshirishda xatolik yuz berdi.
- SECURITY_ERROR — baseline HMAC buzilgani sabab monitoring to'xtatildi.

## Ishonchlilik tamoyillari
- Fayllar xotiraga to'liq yuklanmaydi; SHA-256 bo'laklab hisoblanadi.
- Fayl barqarorlashishini kutish 30 soniyagacha davom etadi.
- Ruxsat xatolari va fon worker xatolari qayd etiladi.
- Qisman skan baseline'ni almashtira olmaydi.
- Fayl o'chirilganda yoki ko'chirilganda eski baseline yozuvi saqlanadi.
- Dastur o'zgarishlarni aniqlaydi, ammo avtomatik bloklamaydi yoki tiklamaydi.

## Cheklovlar
- Eski versiyadagi hodisalar HMAC imzosiz bo'lishi mumkin; ular dashboardda alohida belgilanadi.
- HMAC zanjiri ichki o'zgartirishlarni aniqlaydi, ammo tashqi mustaqil anchor bo'lmasa, jurnalning oxirgi qismini butunlay olib tashlash yoki eski DB nusxasiga qaytarishni to'liq aniqlay olmaydi.
- Task Scheduler vazifasi foydalanuvchi tizimga kirganda worker'ni ishga tushiradi; worker Windows service emas.
