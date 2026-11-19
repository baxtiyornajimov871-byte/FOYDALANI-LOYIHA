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


## Windows oynasining moslashuvchan joylashuvi

Windows ilovasida asosiy dizayn o‘lchamlari static/ui_contract.json dan olinadi. Kichik ekranlarda quyidagi moslashuvlar qo‘llanadi:

- Yon menyu kengligi asosiy oyna kengligiga qarab qisqaradi; menyu ichida alohida aylantirish paneli va sichqoncha g‘ildiragi ishlaydi.
- Sozlamalar sahifasida alohida kengaytirilgan himoya bo‘limi mavjud: SHA-256, HMAC-SHA256, AES-256-GCM, Windows DPAPI va etalon-jild bog‘lanishi holatlari ko‘rsatiladi.
- Boshqaruv panelidagi beshta ko‘rsatkich, tezkor amallar, himoya kartalari va so‘nggi ma’lumotlar oynaning mavjud kengligiga qarab qayta joylashadi.
- Monitoring, xavfsizlik, zaxira, hisobot, fayl va hodisalar amallari tor joyda bir yoki ikki ustunga o‘tadi; sahifalash tugmalari alohida qatorga tushadi.
- Uzun sarlavha, izoh, xavfsizlik xabari va holat matnlari o‘z konteyneri kengligiga mos ravishda satrlarga bo‘linadi.
- Yordam va istisnolar oynalari mavjud ekran chegarasiga mos o‘lchamda ochiladi.
- Asosiy panel, yon menyu, matn, chegara va maydon ranglari umumiy shartnoma tokenlariga bog‘langan; brauzer CSS palitrasi ham shu ranglar bilan uyg‘unlashtirilgan.
- HTML maketdagi piksel o‘lchamlari Tkinter shriftining punkt o‘lchamiga moslashtirildi: sahifa sarlavhasi, panel sarlavhasi, logotip va ko‘rsatkichlar alohida ierarxiyada sozlandi.
- Panel sarlavhalaridagi ortiqcha chiziqlar olib tashlandi; ichki chetlar va panellar orasidagi masofa HTML maketga yaqinlashtirildi.
- Asosiy panellar, boshqaruv ko‘rsatkichlari va modul kartalari Tkinter Canvas orqali yumaloq burchaklar bilan chiziladi; yon menyu aylantirish paneli faqat mazmun ekranga sig‘maganda ko‘rinadi.
- HTML maketidagi qo‘ng‘iroq belgisi o‘rniga bosiladigan, klaviatura orqali ham boshqariladigan vektor bildirishnoma belgisi qo‘llanadi; u hodisalar jurnalini ochadi.
- HTML ranglar to‘plamidagi `#51D6E8` moviy-yashil urg‘u rangi umumiy shartnomaga kiritildi va boshqaruv panelida ishlatildi.
- Asosiy panellar, ko‘rsatkich kartalari, himoya kartalari, yon menyudagi holat kartasi va boshqaruv banneri Canvas orqali yumaloq burchakli sirt bilan chiziladi.

Bu moslashuvlar Tkinter oynasining foydalanish qulayligini oshiradi, ammo HTML/CSS va Tkinter vidjetlarining chizilish farqini yo‘qotmaydi. Yakuniy vizual tasdiq uchun Windows ilovasini mahalliy yig‘ib, HTML maket bilan bir xil ekran o‘lchamida yonma-yon solishtirish shart.


## 13 ta ko‘rinishning 9 asosiy sahifaga joylashuvi

DOCX dagi ko‘rinishlar alohida navigatsiya tugmalari sifatida ko‘paytirilmaydi; ular HTML maketdagi 9 asosiy bo‘lim ichida tegishli ish holatlari sifatida jamlanadi:

1. Boshqaruv paneli — umumiy holat va tezkor amallar.
2. Monitoring holati va tafsilotlari — Monitoring sahifasidagi kuzatuv holati.
3. Haqiqiy vaqtdagi monitoring — Monitoring sahifasidagi faol kuzatuv boshqaruvi.
4. Jild va fayl tanlash — Monitoring sahifasidagi manba tanlash amallari.
5. Fayllar ro‘yxati — Fayllar sahifasi.
6. Hodisalar jurnali — Hodisalar sahifasi.
7. Hodisalar jadvalining boshqa holati — shu sahifadagi qidiruv, xavf filtri va sahifalash.
8. Xavfsizlik markazi — Xavfsizlik sahifasi.
9. Zaxira nusxalari — Zaxira sahifasi.
10. Hisobotlar — Hisobotlar sahifasi.
11. Sozlamalar — Sozlamalar sahifasining asosiy boshqaruvlari.
12. Kengaytirilgan sozlamalar — Sozlamalar sahifasidagi kengaytirilgan himoya paneli.
13. Dastur haqida — Dastur haqida sahifasi.
