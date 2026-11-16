# INTEGRIX — W/W va Windows dizaynini sinxronlash

## Yagona dizayn manbasi

`static/ui_contract.json` Windows ilovasi va W/W brauzer ko‘rinishi foydalanadigan umumiy dizayn shartnomasidir.

Windows ilovasi ushbu faylni ishga tushishda o‘qiydi. W/W sahifasi esa ayni JSON faylni Flask orqali oladi va brauzerda shu qiymatlarni ko‘rsatadi. Windows EXE yig‘ilganda fayl `INTEGRIX.spec` orqali o‘rnatma ichiga qo‘shiladi.

## Hozir umumiy boshqariladigan qismlar

- Asosiy ranglar va mavzu.
- Oyna boshlang‘ich/minimal/maksimal o‘lchamlari.
- Yon menyu kengligi.
- Menyu guruhlari, nomlari va belgilar.
- To‘qqizta asosiy ekranning sarlavhalari.
- Yordam va istisnolar kabi qo‘shimcha oynalarning o‘lcham ma’lumotlari.

Shu qiymatlar JSON faylida o‘zgartirilsa, keyingi Windows ishga tushishida va W/W saytining keyingi joylashtirilishida ikkala ko‘rinish ham bir xil qiymatlarni oladi.

## Hali umumiy komponentga aylantirilmagan qismlar

Tkinter ichidagi har bir karta, jadval, tugma, grafik, modal oyna, ichki joylashuv va interaktiv amal hozircha `src/fim_app/ui/app.py` ichida alohida chiziladi. W/W ularning ayrimlarini brauzer uchun tavsifiy ko‘rinishda tasvirlaydi. Shuning uchun W/W hozircha ishga tushgan Windows oynasining 1:1 nusxasi emas va Windows’dagi har qanday ichki vidjet o‘zgarishini avtomatik ko‘chirmaydi.

To‘liq 1:1 ko‘rinish uchun keyingi arxitektura bosqichi — barcha ekran komponentlarini yagona HTML/CSS/JavaScript interfeysiga ko‘chirish va shu interfeysni Windows ilovasida WebView orqali ishlatish. Bu alohida, katta migratsiya; uni bajarilmagan holda tayyor deb ko‘rsatmaslik kerak.

## O‘zgartirish tartibi

1. Umumiy rang, menyu, sarlavha yoki o‘lchamni `static/ui_contract.json` ichida o‘zgartiring.
2. Windows ilovasini qayta yig‘ing; o‘rnatilgan EXE yangi shartnomani o‘z ichida olib yuradi.
3. GitHub branch’ga yuborilgan o‘zgarishlardan so‘ng Vercel W/W sahifasini qayta joylashtiradi.
4. W/W va Windows ilovasini tekshirib, natijani tasdiqlang.

W/W sahifasi ataylab Supabase agent holatini so‘rab turmaydi. U dizayn shartnomasini ko‘rsatadi; kompyuterdagi haqiqiy fayl/hodisa ma’lumotlarini internetga uzatmaydi.
