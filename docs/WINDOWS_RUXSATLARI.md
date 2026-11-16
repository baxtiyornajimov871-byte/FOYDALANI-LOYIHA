# Windows ruxsatlari va avtomatik sozlash

INTEGRIX odatiy holatda joriy Windows foydalanuvchisi huquqida ishlaydi. Dastur ishga tushishi uchun har safar administrator tasdig‘ini talab qilmaydi.

## Avtomatik bajariladigan ishlar

- Ma’lumotlar bazasi, DPAPI kaliti, audit jurnali va istisnolar fayli foydalanuvchi profilidagi INTEGRIX ma’lumotlar katalogida saqlanadi.
- Windows’da ushbu katalog va mavjud himoyalangan fayllar uchun ACL cheklovlari dastur tomonidan sozlanadi.
- Foydalanuvchi o‘qiy oladigan oddiy jildlarni kuzatish uchun administrator huquqi so‘ralmaydi.
- Fon kuzatuvini Windows tizimga kirganda boshlash vazifasi joriy foydalanuvchi nomidan, odatiy holatda `LIMITED` darajasida yaratiladi.

## Windows himoyasi saqlanadigan chegaralar

INTEGRIX UAC’ni chetlab o‘tmaydi, o‘ziga yashirincha administrator huquqi bermaydi va boshqa foydalanuvchining ACL ruxsatlarini o‘zgartirmaydi. Windows himoyalagan tizim jildlari yoki boshqa foydalanuvchiga tegishli ma’lumotlarga kirish taqiqlangan bo‘lsa, dastur bu cheklovni aylanib o‘tmaydi.

Kuzatiladigan jild ichidagi fayl yoki quyi jildlardan birini tekshirish imkonsiz bo‘lsa, to‘liq etalon yaratish xavfsizlik sababli rad etiladi. Bu qisman o‘qilgan ma’lumotni to‘liq etalon sifatida saqlab qo‘yishning oldini oladi.

## Avtomatik ishga tushirish

Avtomatik boshlash vazifasi kuzatiladigan jild, etalon, istisnolar va audit jurnali yaxlitligi tekshirilgandan keyin yoqiladi. Dastur hali kuzatiladigan jild tanlanmagan yoki ishonchli etalon yaratilmagan paytda fon kuzatuvini o‘zboshimchalik bilan yoqmaydi.

## Sinov chegarasi

Avtomatlashtirilgan sinovlar ruxsat tekshiruvining asosiy shartlarini qamrab oladi. Haqiqiy Windows ACL, DPAPI, Task Scheduler va o‘rnatgich xatti-harakati yakuniy Windows 10/11 qurilmasida alohida tekshirilishi shart.
