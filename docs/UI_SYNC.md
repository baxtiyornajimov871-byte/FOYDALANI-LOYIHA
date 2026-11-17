# INTEGRIX — Windows va W/W umumiy interfeys shartnomasi

## Yagona dizayn manbasi

`static/ui_contract.json` — Windows ilovasi va W/W brauzer ko‘rinishining umumiy interfeys shartnomasi. Har ikkala ko‘rinish ham shu fayldan asosiy dizayn va ekran tarkibini oladi.

## Hozir umumiy manbadan olinadigan qismlar

- Ranglar va dizayn mavzusi.
- Asosiy oyna o‘lchamlari va yon panel kengligi.
- Menyu guruhlari, nomlari va belgilar.
- To‘qqizta ekran nomi, sarlavhasi va izohi.
- Ekranlardagi panellar nomi va tavsifi.
- Ko‘rsatkichlar, tezkor amallar va tugma yozuvlari.
- Jadval ustunlari, xavfsizlik holati satrlari va sahifalash tavsifi.
- Yordam va istisnolar kabi qo‘shimcha oynalarning o‘lcham ma’lumotlari.
- Birinchi ishga tushirishdagi uch qadamli yo‘riqnoma: jild tanlash → etalon yaratish → monitoringni boshlash.

Windows ilovasidagi page() va panel() yordamchilari sarlavha, izoh va panel ma’lumotlarini shartnomadan oladi. Ko‘rinadigan asosiy amal nomlari, ko‘rsatkichlar, jadval ustunlari ham shartnomaga bog‘langan. W/W esa barcha to‘qqiz ekranni shu ma’lumotlardan dinamik chizadi.

## Muhim farq: dizayn va ishga tushgan ilova

W/W — Windows dasturining brauzerda ko‘rsatiladigan dizayn ko‘rinishi. U Windows jarayonining jonli ekran tasviri emas va mahalliy ma’lumotlar bazasiga ulanmaydi. W/W ichidagi namoyish tugmalari bosilganda ularning namuna ekanini bildiruvchi xabar chiqadi; ular haqiqiy fayl amallarini bajarmaydi. Brauzer ko‘rinishida fayl tizimi, mahalliy baza yoki Windows jarayoniga ruxsat berilmaydi.

Windows ilovasining haqiqiy ish amallari Tkinter’da, W/W esa HTML/CSS’da bajariladi. Shu sababli umumiy tarkib va matnlar bir xil bo‘lsa-da, shrift rasterizatsiyasi, vidjetlarning aniq piksel o‘lchamlari, oynalar va interaktiv holatlar hozircha mutlaq 1:1 emas. Pikselma-piksel bir xil ko‘rinish uchun Tkinter ekranlarini umumiy HTML komponentlariga ko‘chirib, Windows’da ham aynan shu HTML interfeysini WebView orqali ishlatish kerak. Bu alohida migratsiya bo‘lib, hozir bajarildi deb hisoblanmaydi.

## O‘zgartirish tartibi

1. Rang, sarlavha, panel, amal yoki jadval ustunini `static/ui_contract.json` ichida tahrirlang.
2. Windows ilovasini qayta yig‘ing; `INTEGRIX.spec` shartnoma faylini EXE ichiga qo‘shadi.
3. GitHub branch yangilangach, Vercel W/W sahifasini qayta joylashtiradi.
4. Windows EXE va W/W’ni alohida tekshirib, natijani tasdiqlang.

W/W sahifasi Supabase agent so‘rovlarini bajarmaydi va kompyuterdagi haqiqiy fayl/hodisa ma’lumotlarini internetga uzatmaydi.


## Hisobotlar va klaviatura navigatsiyasi

Hisobotlar ekranida CSV, JSON, HTML va mustaqil PDF eksport tugmalari mavjud. PDF ReportLab yordamida ilovaning o‘zida yaratiladi; HTML hisobot esa brauzerda qidiruv, xavf darajasi va sana filtrlari hamda chop etish orqali PDF saqlash imkonini beradi. Windows ilovasida `Ctrl+1` dan `Ctrl+9` gacha mos ravishda to‘qqizta asosiy ekranga o‘tadi; matn kiritish maydonlarida bu yorliqlar ishlamaydi.
