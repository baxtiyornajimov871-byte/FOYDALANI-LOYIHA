# FIM arxitekturasi

## Ma'lumotlar oqimi
1. Foydalanuvchi kuzatiladigan katalogni tanlaydi.
2. Scanner katalogdagi fayllarni topadi.
3. Hash engine har bir fayl uchun SHA-256 hisoblaydi.
4. Natijalar SQLite baseline jadvaliga yoziladi.
5. Watchdog fayl tizimidagi hodisalarni qabul qiladi.
6. Hodisa qayta tekshiriladi va baseline bilan solishtiriladi.
7. O‘zgarishlar hodisalar jurnaliga yoziladi va dashboardda ko‘rsatiladi.

## Hodisa turlari
- CREATED — yangi fayl yaratildi.
- MODIFIED — fayl tarkibi o‘zgardi.
- DELETED — fayl o‘chirildi.
- MOVED — fayl nomi yoki joylashuvi o‘zgardi.
- ERROR — faylni o‘qish yoki tekshirishda xatolik yuz berdi.

## Ishonchlilik tamoyillari
- Fayllar xotiraga to‘liq yuklanmaydi; SHA-256 bo‘laklab hisoblanadi.
- Watchdog hodisasidan keyin fayl yozilishi tugaganini hisobga olib qayta tekshiriladi.
- Ruxsat xatolari jurnalga yoziladi.
- Baseline yaxlitligini himoyalash alohida xavfsizlik talabi.
- Dastur o‘zgarishlarni aniqlaydi, ammo avtomatik bloklamaydi.
