# INTEGRIX — SINOV REJASI

Uşbu hujjat dastur imkoniyatlarini tekşiriş tartibi va kutiladigan natijalarni belgilaydi. Jadvaldagi holatlar sinov ötkazilişi kerak bölgan tekşiruvlardir; ular bajarilganini anglatmaydi.

## 1. Fayl xeşini va tekşirişni sinaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 1 | Özgarmagan faylni qayta tekşiriş | SHA-256 xeşi avvalgi qiymat bilan bir xil |
| 2 | Faylga bitta belgi qöşiş | MODIFIED hodisasi qayd etiladi |
| 3 | Yangi fayl yaratiş | CREATED hodisasi qayd etiladi |
| 4 | Faylni öçiriş | DELETED hodisasi qayd etiladi, etalon yozuvi saqlanadi |
| 5 | Fayl nomini özgartiriş | Bitta MOVED hodisasi qayd etiladi; yangi manzil tafsilotlarda körsatiladi |
| 6 | Böş faylni xeşlaş | SHA-256 töğri hisoblanadi |
| 7 | Katta faylni xeşlaş | Fayl bölaklab öqiladi, butun mazmun xotiraga yuklanmaydi |
| 8 | Ruxsat berilmagan faylni tekşiriş | Xato qaytariladi; etalon çala natija bilan almaştirilmaydi |
| 9 | Xeşlaş davomida faylni özgartiriş | Qayta uriniş bajariladi yoki xato qaytariladi |
| 10 | Ramziy havola yoki maxsus yönaltirilgan manzilni tekşiriş | Xavfli manzil rad etiladi, uning ortidagi fayl öqilmaydi |

## 2. Etalon va ma'lumotlar bazasi yaxlitligini sinaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 11 | Etalon jadvalidagi SHA-256 qiymatini qölda özgartiriş | HMAC tekşiruvi muvaffaqiyatsiz; öqiş va kuzatuv bloklanadi |
| 12 | HMAC kalit faylini öçiriş | Tekşiruv yangi kalit yaratmaydi va işonçsiz bazani qabul qilmaydi |
| 13 | Etalon asosiy jild manzilini özgartiriş | HMAC buzilgan deb aniqlanadi |
| 14 | Boşqa jildni kuzatuvga beriş | Kuzatuv va fon jarayoni işga tuşişi rad etiladi |
| 15 | Fayl hajmi yoki özgartirilgan vaqt qiymatini özgartiriş | HMAC tekşiruvi muvaffaqiyatsiz böladi |
| 16 | Ma'lumotlar bazasi faylini ramziy havolaga almaştiriş | Ma'lumotlar bazasi oçilişi rad etiladi |

## 3. Nazorat jurnalini sinaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 17 | Nazorat jurnalidagi yozuvni özgartiriş | HMAC zanjiri buzilgani aniqlanadi |
| 18 | Jurnal örtasidan yozuv öçiriş | Keyingi yozuv bilan zanjir uzilgani aniqlanadi |
| 19 | Jurnal oxiridagi yozuvni öçiriş | Tayanç imzo bilan nomuvofiqlik aniqlanadi |
| 20 | Jurnalning tayanç imzo yozuvini öçiriş | Jurnal yaxlitligi xato qaytaradi; dastur uni yaşirinça qayta yaratmaydi |
| 21 | Buzilgan jurnalga yangi hodisa qöşiş | Yangi yozuv qöşilişi taqiqlanadi |
| 22 | SECURITY_ERROR hodisasini jadvalda körsatiş | Xavf darajasi JIDDIY deb körsatiladi |
| 23 | CREATED hodisasini jadvalda körsatiş | Xavf darajasi PAST deb körsatiladi |

## 4. Zaxiralaş va tiklaşni sinaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 24 | Etalon yaratiş vaqtida oddiy faylni zaxiralaş | Zaxira nusxasi SHA-256 xeşi böyiça saqlanadi |
| 25 | Mazmuni bir xil ikki faylni zaxiralaş | Bir xil mazmun uçun takroriy zaxira nusxasi yaratilmaydi |
| 26 | Zaxira nusxasini qölda özgartiriş | Xeş tekşiruvi muvaffaqiyatsiz; tiklaş rad etiladi |
| 27 | Özgartirilgan faylni tiklaş | Foydalanuvçi roziligidan keyin etalondagi mazmun qaytariladi |
| 28 | Öçirilgan faylni tiklaş | Zaxira nusxasi tekşiriladi va fayl qayta yaratiladi |
| 29 | Içki jild bilan birga öçirilgan faylni tiklaş | Zarur içki jildlar qayta yaratiladi, fayl tiklanadi |
| 30 | Kuzatiladigan jilddan taşqariga tiklaşga uriniş | Tiklaş xavfsizlik sababli rad etiladi |
| 31 | Nazorat jurnali buzilgan holatda tiklaşga uriniş | Tiklaş boşlanmaydi |
| 32 | Tiklaş muvaffaqiyatli tugaşi | RESTORED hodisasi nazorat jurnaliga yoziladi |

## 5. Fon kuzatuvi va Windows bilan avtomatik boşlaş

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 33 | Etalonsiz fon jarayonini boşlaş | Işga tuşiriş rad etiladi |
| 34 | Fon jarayonini ikki marta boşlaş | Bir vaqtda faqat bitta jarayon faol böladi |
| 35 | Fon jarayonini töxtatiş | Xavfsiz töxtaş belgisi yuboriladi va jarayon yakunlanadi |
| 36 | Fon jarayonida xatolik yuz berişi | Xato worker.log fayliga yoziladi va imkon bölsa hodisa jurnalga qöşiladi |
| 37 | Windows vazifalar rejalaştirgiçida avtomatik boşlaş vazifasini yaratiş | Vazifa muvaffaqiyatli yaratiladi yoki tuşunarli xato qaytariladi |
| 38 | Avtomatik boşlaş vazifasini öçiriş | Vazifa olib taşlanadi |
| 39 | Windows tizimiga qayta kiriş | Fon kuzatuvi vazifa orqali işga tuşadi; bu alohida Windows sinovida tasdiqlanadi |

## 6. Hisobot, boşqaruv oynasi va özbekça matnlar

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 40 | CSV jadval hisobotini saqlaş | Fayl özbekça ustun nomlari bilan yaratiladi |
| 41 | Hisobot katagiga =HYPERLINK(...) matnini kiritiş | Katak elektron jadvalda buyruq yoki formula sifatida bajarilmaydi |
| 42 | JIDDIY/YUQORI hodisani yuzaga keltiriş | Ekranda özbekça ogohlantiriş çiqadi |
| 43 | Bir xil hodisani qisqa vaqt içida takrorlaş | Takroriy bildirişnoma çeklanadi, jurnal yozuvi saqlanadi |
| 44 | Boşqaruv oynasida izlaş va xavf filtridan foydalaniş | Natijalar tanlangan şartlarga mos ravişda yangilanadi |
| 45 | Jadvaldagi hodisani ikki marta bosiş | Hodisaning töliq tafsilotlari oçiladi |
| 46 | Yuqori öng burçakdagi doira içidagi ? belgisini bosiş | Özbekça qöllanma oçiladi |
| 47 | F1 tugmasini bosiş | Özbekça qöllanma oçiladi |
| 48 | Qöllanmaning barça bölimlarini köriş | Har bir bölim öqiladi, uzun matnlar aylantiriş paneli bilan körinadi |
| 49 | 1080×720 ölçamdagi asosiy oyna | Boşqaruv elementlari körinadi va foydalaniş mumkin böladi |
| 50 | Ctrl + Shift + B orqali himoyalangan zaxira yaratiş | Arxiv AES-256-GCM bilan shifrlangan; ichida ma'lumotlar bazasi, DPAPI kaliti, jurnal himoya belgisi, HMAC imzoli istisno sozlamalari va tavsif mavjud |
| 51 | Zaxira arxividagi fayl baytlarini özgartiriş | Arxiv xeşi yoki tavsif imzosi tekşiruvdan ötmaydi; notöğri arxiv qabul qilinmaydi |
| 52 | Arxivni boşqa Windows foydalanuvçisida oçiş | DPAPI kaliti oçilmaydi; boşqa foydalanuvçida tiklaş kafolatlanmaydi |
| 53 | F2 bilan mavjud etalonni yangilaş | Avvalgi etalon almaştirilişidan oldin foydalanuvçidan rozilik söraladi |
| 54 | Ctrl + R, Ctrl + C, Ctrl + Shift + C va siçqonçaning öng tugmasi | Tanlangan faylni tiklaş, manzil/xeş nusxalaş va tafsilotlarni oçiş işlaydi |
| 55 | Ctrl + Shift + S va Ctrl + Shift + B | Etalon yaratiş va himoyalangan zaxira oynalari oçiladi |
| 56 | Fon yoki oyna kuzatuvini majburan töxtatiş | Boşqaruv oynasi nosozlikni aniqlaydi, jurnalga yozadi va ogohlantiradi |
| 57 | F8 yoki «Yaxlitlikni tekşirish» tugmasini bosiş | Etalon HMAC imzosi va nazorat jurnalining HMAC zanjiri bitta tekşiruv amali bilan tasdiqlanadi |
| 58 | F9 orqali .fimbackup arxivini tekşirish | AES-GCM autentifikatsiyasi, arxiv imzosi, har bir fayl xeshi, DPAPI kaliti va SQLite ma'lumotlar bazasi tekşiriladi; özgartirilgan arxiv rad etiladi |
| 59 | Joriy kalit fayli yöqolgan holatda `python run.py --zaxirani-tekşir` buyruğini bajarish | Arxivdagi DPAPI kaliti ayni Windows foydalanuvchisida tekşiruvni bajaradi; joriy baza kaliti talab qilinmaydi |
| 60 | Fon kuzatuvini boşlaş va 10 soniya davomida jarayon qulfini tekşiriş | Fon jarayoni ishga tuşmasa, boşqaruv oynasi nosozlikni aniqlaydi, jurnalga yozadi va ogohlantiradi |
| 61 | Istisno qoidalariga mutlaq yo'l, disk harfi, `..` va 257-qoidani kiritish | Xavfli yoki me'yordan ortiq qoidalar rad etiladi |
| 62 | `*.tmp`, `Cache/` va `build/**` istisnolarini skanerda tekshirish | Mos fayl va ichki jildlar etalon natijasiga kiritilmaydi |
| 63 | Oyna va fon kuzatuvida istisno qilingan faylni o'zgartirish | Istisno qilingan yo'l bo'yicha hodisa yozilmaydi |
| 64 | 20 soniya ichida 25 hodisa va 15 turli manzil hosil qilish | JIDDIY `RANSOMWARE_SUSPECTED` hodisasi va ogohlantirish yaratiladi |
| 65 | Hodisalar soni yoki turli manzillar chegarasiga yetmaslik | To'lov dasturi alomati noto'g'ri yaratilmaydi |
| 66 | Tahdid detektoriga ketma-ket ko'p hodisa yuborish | Xotira 4096 namunadan oshmaydi va takroriy ogohlantirish 120 soniya bilan cheklanadi |
| 67 | Istisnolar faylini buzish yoki noto'g'ri JSON yozish | Yangi etalon va kuzatuv xavfsiz boshlanmaydi; foydalanuvchi sozlamani tuzatishi mumkin |
| 68 | F10 tugmasini bosish | Kuzatuv istisnolarini boshqarish oynasi ochiladi |
| 69 | Istisnolar naqshida mutlaq yoki `..` orqali root tashqarisiga chiqishga urinish | Xavfli yo'l rad etiladi; amaldagi istisno siyosati o'zgarmaydi |
| 70 | Istisnolar sozlamasini to'g'ri HMAC bilan saqlash | Sozlama qayta yuklanganda aynan saqlangan qoidalar tiklanadi |
| 71 | Etalonni `Cache/` istisnosi bilan yaratib, kuzatuvni bo'sh istisnolar bilan boshlash | Kuzatuv mos kelmaslik sababli rad etiladi |
| 72 | Ishlayotgan worker paytida etalonning imzolangan istisnolar ro'yxatini yangilash | Eski worker keyingi tekshiruvda to'xtaydi va JIDDIY xavfsizlik hodisasi yozadi |
| 73 | Fon kuzatuvi faol paytda yangi etalon yaratishga urinish | GUI etalon yangilashni xavfsiz ravishda bloklaydi |
| 74 | Istisnolar yangilanishini CSV hisobotiga chiqarish | EXCLUSIONS_UPDATED hodisasi o'zbekcha nom bilan, PAST darajasida ko'rsatiladi |
| 75 | Istisnolar JSON faylidagi naqshni qo'lda o'zgartirish | HMAC mos kelmagani uchun sozlama ishonchsiz deb rad etiladi va kuzatuv boshlanmaydi |
| 76 | Davriy solishtirish vaqtida kuzatuvni to'xtatish | Davriy oqim bekor qilinadi va yangi solishtirish boshlanmaydi |
| 77 | Boshlang'ich, davriy va navbat tiklash solishtirishlarini bir vaqtda chaqirish | Bir vaqtda faqat bitta to'liq solishtirish bajariladi |
| 78 | Istisnolar JSON faylidagi qoida matnini qo'lda o'zgartirish | HMAC imzosi mos kelmaydi va sozlama rad etiladi |
| 79 | Istisno manzili kuzatuv jildi ichidan tashqariga ko'chirilishi | Tashqariga ko'chirish hodisasi yo'qolmaydi; kuzatuv ichiga kirgan istisno bo'lmagan fayl CREATED sifatida qayd etiladi |
| 80 | RANSOMWARE_SUSPECTED hodisasini CSV hisobotiga chiqarish | Hodisa turi o'zbekcha, xavf darajasi JIDDIY sifatida eksport qilinadi |
| 81 | To'liq zaxirani tiklash | Baza, DPAPI kaliti, jurnal himoya fayli va istisno sozlamalari bitta amaliyotda qaytariladi; HMAC tekshiruvlari o'tadi |
| 82 | Zaxira arxivining DB baytlarini o'zgartirish | Manifest SHA-256 tekshiruvi tiklashdan oldin arxivni rad etadi; joriy baza o'zgarmaydi |
| 83 | Tiklashdan keyingi tekshiruvni majburan xatoga uchratish | To'rtta himoyalangan faylning avvalgi holati rollback orqali qaytariladi |
| 84 | Fon workeri faol paytda to'liq tiklashni boshlash | GUI workerga to'xtash signalini beradi; 15 soniyada to'xtamasa tiklash boshlanmaydi |
| 85 | Yangi `.fimbackup` arxivining sarlavhasini tekshirish | Arxiv FIMENC1 identifikatori bilan boshlanadi va ZIP mazmuni AES-256-GCM bilan shifrlangan bo'ladi |
| 86 | AES-GCM autentifikatsiya belgisini o'zgartirish | Arxiv shifrdan ochilmaydi; tiklash boshlanmaydi va joriy baza o'zgarmaydi |
| 87 | Eski shifrlanmagan ZIP-format `.fimbackup` arxivini tekshirish | Avvalgi versiyalar bilan moslik saqlanadi; eski arxiv shifrlangan deb ko'rsatilmaydi |
| 88 | Joriy baza va jurnal ishonchli holatda to'liq tiklashni boshlash | Tiklashdan oldin AES-256-GCM bilan shifrlangan favqulodda nusxa `%LOCALAPPDATA%\\FIM\\recovery` ichida saqlanadi |
| 89 | Windows Security 4663 hodisasida mos fayl yo'li va yozish AccessMask'i mavjud | Jarayon nomi, PID, vaqt va audit manbasi hodisa tafsilotlariga qo'shiladi |
| 90 | 4663 hodisasida faqat o'qish AccessMask'i mavjud | Jarayon faylni o'zgartirgan deb noto'g'ri ko'rsatilmaydi |
| 91 | Audit File System yoki papka SACL'i sozlanmagan | Jarayon "aniqlanmadi" deb qayd etiladi; PID taxmin qilinmaydi |
| 92 | 4663 hodisasi yo'li mos emas yoki 5 soniyadan eski | Boshqa jarayon fayl hodisasiga bog'lanmaydi |
| 93 | Windows logon vazifasini yaratish | `schtasks.exe` haqiqiy bajariladigan fayli, `run.py` to'g'ri manzili va `--fon-kuzatuvi` CLI kaliti ishlatiladi |
| 94 | Fon worker PID holatini Windows API bilan tekshirish | Faol jarayon WAIT_TIMEOUT, tugagan jarayon WAIT_OBJECT_0 bilan ajratiladi; Access Denied va noma'lum API xatolari xavfsiz tomonga og'ib faol deb olinadi |
| 95 | Ikkinchi GUI nusxasini ishga tushirish | Windows named mutex ikkinchi oynani rad etadi; birinchi oyna ishlashda davom etadi |
| 96 | Avtomatik fon vazifasini admin va oddiy foydalanuvchi nomidan yaratish | Administrator sifatida ishga tushirilganda HIGHEST, aks holda LIMITED run level tanlanadi |

## 7. Hozirgi avtomatlaştirilgan sinovlar qamrovi

Loyihadagi avtomatlaştirilgan sinovlar quyidagi yönalişlarni qamrab olişi közda tutilgan:

- SHA-256 natijasini standart kutubxona natijasi bilan soliştiriş.
- HMAC buzilgan etalonni aniqlaşi.
- Kalit yöq bölganda tekşiruv yangi kalit yaratmasligi.
- SQLite etalon yozuvi qölda özgartirilganda öqiş bloklanişi.
- Nazorat jurnalidagi HMAC zanjiri özgartirilişi aniqlanişi.
- Kuzatuv moduli işonçsiz etalon bilan işga tuşmasligi.
- Skaner öqilmaydigan faylni xato sifatida qaytarişi.
- Fayl xeşlaş vaqtida özgarsa, qayta uriniş bajarilişi.
- Etalonning aniq jildga boğlanişi va boşqa jildning rad etilişi.
- Jurnal oxiridagi yozuv öçirilişi, tayanç imzo yöqolişi va buzilgan jurnalga yoziş taqiqlanişi.
- Jadval hisobotida formula sifatida bajarilişi mumkin bölgan matn zararsizlantirilişi.
- Etalon hajmi va özgartirilgan vaqt metama'lumotlari ham HMAC bilan himoyalanişi.

## 8. Sinov holati va bajariş tartibi

Oxirgi GitHub Actions urinişlarida sinov bajariladigan bosqiçlar işga tuşmagan (sinov muhiti ajratilmagan, bajariladigan bosqiçlar röyxati böş). Şu sababli bu urinişlar sinovlar muvaffaqiyatli ötganini ham, kod xatosi sababli yiqilganini ham isbotlamaydi.

Yakuniy tasdiqlaş uçun quyidagilar Windows 11 qurilmasida bajarilişi kerak:

1. Python sinovlarini işga tuşiriş.
2. DPAPI va Windows kiriş ruxsatlarini tekşiriş.
3. Fon jarayonini boşlaş, töxtatiş va qayta boşlaşni tekşiriş.
4. Windows vazifalar rejalaştirgiçidagi avtomatik boşlaşni tekşiriş.
5. Grafik boşqaruv oynasini oçiş, qöllanma va barça tugmalarni sinaş.
6. Faylni zaxiralaş, özgartiriş va qayta tiklaşni amalda tekşiriş.

Windows 11 qurilmasida, zaxirani yaratgan **o'sha Windows foydalanuvçi profili** ostida PowerShell'da:

```powershell
python -m pip install -r requirements.txt
$env:PYTHONPATH = "src"
python -m pytest -q tests/test_backup_crypto.py
python -m pytest -q tests/test_secure_backup_restore.py
python -m pytest -q
```

DPAPI bilan tiklash testi boshqa Windows akkauntida yoki boshqa kompyuterda ayni kalit ochilishini kafolatlamaydi. Sinov uchun alohida vaqtinchalik ma'lumotlar katalogidan foydalaning; haqiqiy FIM bazasini tajriba sinovida almashtirmang.

**Eslatma:** uşbu reja tekşiruvlar röyxatidir. Sinov amalda bajarilib, natijasi qayd etilmagunça holatni «muvaffaqiyatli» deb belgilaş mumkin emas.


| 97 | Fon worker mutexi faol, ammo PID fayli eskirgan yoki noto'g'ri | Mutex faol bo'lsa, fon workeri faol deb olinadi; tiklashga ruxsat berilmaydi |
| 98 | To'liq tiklashdan oldin watcher, reconciliation va event workerlarini to'xtatish | Birortasi ham belgilangan muddatda tugamasa, tiklash bekor qilinadi va faol DB yozuvlari ustidan almashtirish bajarilmaydi |
| 99 | Fon workerini ishga tushirish va to'liq tiklashni bir vaqtda boshlash | Jarayonlararo qulf amallarni ketma-ket bajaradi; tiklash faol worker borligini ko'rsa rad etadi |
| 100 | Fon workerini tartibli to'xtatish | PID/stop fayllari tozalanadi va Windows named mutex aniq bo'shatiladi |
| 101 | Eski V1 arxividan to'liq tiklash | Arxivda alohida exclusions fayli bo'lmasa, baseline HMAC metama'lumotidan mos siyosat qayta yaratiladi |
| 102 | Zaxira tiklangandan so'ng GUI istisno siyosati | Oyna eski keshni ishlatmaydi; tiklangan HMAC imzoli istisnolar qayta yuklanadi |


| 103 | Zaxira ZIP ichida takroriy nom, yo'l traversal yoki ramziy havola yaratish | Arxiv tekshiruvdan o'tmaydi; tashqi manzilga yozish yoki havolani tiklashga ruxsat berilmaydi |
| 104 | ZIP-bomba yoki 8 GiB dan katta jami ochiladigan tarkib | Siqish nisbati va umumiy ochiladigan hajm chegarasi sabab arxiv rad etiladi |
| 105 | Kalit, DB, jurnal guardi yoki istisno faylini o'rnatish bosqichlaridan istalganini majburan xatoga uchratish | Har bir bosqichda DB, kalit, jurnal guardi va istisno sozlamalarining oldingi holati qaytariladi |
| 106 | Rollback fayllaridan birini qaytarishni ham xatoga uchratish | Qolgan fayllarni qaytarish davom ettiriladi; rollback to'liq bo'lmagani foydalanuvchiga aniq ko'rsatiladi |
| 107 | Eski SQLite rollback journal fayli qolgan holatda tiklash | Tiklash xavfsizlik uchun rad etiladi; eski journal yangi bazaga qayta qo'llanmaydi |
| 108 | ZIP ichida bitta yoki bir nechta Windows `\\` ajratgichidan foydalanish (UNC, drive va ichki yo'l) | Windows yo'l ajratgichlari qabul qilinmaydi; ZIP a'zolari faqat xavfsiz POSIX nisbiy yo'llardan iborat bo'ladi |
| 109 | Tiklash o'rnatishida xato va rollbackning o'zida yana xato yuz berishi | Qolgan rollback qadamlari davom etadi; barcha mavjud eski himoyalangan fayl snapshotlari ACL bilan doimiy recovery jildida va recovery.json tavsifi bilan saqlanadi |
| 110 | AES-GCM sarlavhasidagi salt, nonce yoki DPAPI kalit blokini o'zgartirish | Autentifikatsiya yoki DPAPI tekshiruvi rad etadi; yakuniy ochiq ZIP fayli paydo bo'lmaydi |
| 111 | AES-GCM noto'g'ri kalit bilan ochishga urinish | Autentifikatsiya muvaffaqiyatsiz; vaqtinchalik ochiq ma'lumot o'chiriladi |
| 112 | AES-GCM ochish jarayonini autentifikatsiya yakunlanishidan oldin to'xtatish | Yakuniy ZIP nomi e'lon qilinmaydi; faqat ACL bilan cheklangan vaqtinchalik fayl qolishi mumkin |
| 113 | Ochilgan ZIP uchun mavjud fayl nomini ko'rsatish | Mavjud fayl ustidan yozilmaydi; FileExistsError qaytariladi |
| 114 | AES-256 kalit uzunligi yoki salt uzunligi noto'g'ri bo'lishi | HKDF kalit hosil qilishdan oldin noto'g'ri parametrni rad etadi |
| 115 | Shifrlash manbasi va natija bir xil fayl bo'lishi | Shifrlash rad etiladi; manba baytlari o'zgarmaydi |

| 116 | Rollback uchun saqlanadigan eski fayl nusxasini diskka yozish | Nusxa fsync bilan diskka chiqariladi; tiklash vaqtinchalik nusxadan amalga oshadi |
| 117 | Rollback muvaffaqiyatsiz bo'lganda saqlangan eski nusxa | Har bir nusxaning SHA-256 xeshi va hajmi recovery.json ichida yoziladi; nusxa yetishmasa recovery to'liq deb ko'rsatilmaydi |
| 118 | AES-256-GCM arxiv sarlavhasi kesilgan, tag qisqartirilgan yoki DPAPI blok hajmi me'yordan katta | Arxiv rad etiladi; yakuniy ochiq ZIP fayli yoki vaqtinchalik ochiq qoldiq qolmaydi |
| 119 | HKDF orqali AES kalit hosil qilish | Natija aynan 32 bayt bo'ladi; noto'g'ri asosiy kalit yoki salt rad etiladi |

| 120 | Security 4663 faqat FILE_WRITE_DATA, FILE_APPEND_DATA, DELETE yoki umumiy yozish ruxsatini bildirishi | Jarayon yozuvi faqat mazmunni o'zgartirish/o'chirishga mos access mask bo'lsa bog'lanadi; faqat atribut yoki ACL o'zgarishi yozish deb ko'rsatilmaydi |
| 121 | Security jurnalida boshqa fayl yo'liga oid 4663 hodisasi mavjud | Jarayon boshqa yo'lga bog'lanmaydi; yo'l to'liq mos kelishi shart |
| 122 | Security jurnalini o'qish ruxsati yo'q yoki wevtutil xato qaytaradi | Jarayon aniqlanmadi deb qoladi; xato tafsiloti qayd etiladi va taxminiy PID ko'rsatilmaydi |
| 123 | Jarayon auditining vaqt oralig'i va so'rov timeout qiymatini haddan tashqari katta berish | Vaqt oralig'i 30 soniya, timeout 10 soniya bilan cheklanadi |

| 124 | AES-GCM ochilgan faylni yakuniy manzilga qo'ygandan keyin ACL qo'llashni xatoga uchratish | Yakuniy fayl o'chiriladi; vaqtinchalik ochiq ZIP va DPAPI yon fayli qolmaydi |
| 125 | Ochish uchun ajratilgan DPAPI yon fayli nomi oldindan mavjud bo'lishi | Ochish to'xtaydi; avvaldan mavjud foydalanuvchi fayli o'chirilmaydi yoki almashtirilmaydi |
| 126 | 4663 hodisasida faqat FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES yoki ACL huquqlari bo'lishi | Jarayon fayl mazmunini yozgan deb ko'rsatilmaydi |
| 127 | Windows yo'li harf registri farqli bo'lishi | NTFS yo'l taqqoslashida harf registri normallashtiriladi, boshqa yo'l bilan aralashtirilmaydi |
| 128 | Audit so'rovi vaqt oralig'i yoki timeout qiymati haddan tashqari katta bo'lishi | So'rov 30 soniya va 10 soniya yuqori chegaralari bilan cheklanadi |

| 133 | HMAC kalit faylini symlink yoki reparse-pointga almashtirish | Kalit o'qilmaydi; tekshiruv fail-closed to'xtaydi |
| 134 | HMAC kalit ota katalogini symlink yoki junctionga almashtirish | Kalit yaratish rad etiladi; boshqa katalogga fayl yozilmaydi |
| 135 | Windows ACL'da Everyone, Authenticated Users va BUILTIN Users grant ACE'lari mavjud bo'lishi | ACL yangilanishida ushbu keng guruhlarning grant ACE'lari olib tashlanadi; joriy foydalanuvchi va SYSTEM qoladi |
| 136 | Security 4663 ObjectName NT device manzili ko'rinishida kelishi | QueryDosDeviceW orqali drive harfi aniqlanadi; aniq yo'l mosligi saqlanadi |

| 137 | QueryDosDeviceW API mavjud bo'lmasligi yoki drive xaritasi olinmasligi | Monitor xatoga uchramaydi; NT yo'l moslashtirilmaydi va jarayon noto'g'ri bog'lanmaydi |
| 138 | SQLite yon fayllari (-wal, -shm yoki -journal) symlink/junctionga almashtirilishi | SQLite ulanishidan oldin himoyalangan yo'l rad etiladi; tashqi faylga murojaat qilinmaydi |
| 139 | HMAC kalit, exclusions, event guard yoki eski baseline signature fayli reparse-point bo'lishi | Saqlashga ulanish fail-closed to'xtaydi; maxsus yo'naltirilgan manzilga yozilmaydi |
| 140 | Windows PowerShell/.NET DACL yangilashida xato yuz berishi | Ma'lumotlar bazasi ulanishi xavfsiz tomonga og'ib to'xtaydi; eski keng ACL bilan ish davom ettirilmaydi |

| 141 | Fon worker boshqaruv qulf fayli worker.control.lock yaratilishi yoki ochilishi | Windows'da fayl ACL'i darhol qattiqlashtiriladi; boshqa oddiy foydalanuvchi grantlari olib tashlanadi |
| 142 | Tizim ishga tushgandan keyingi dastlabki 30 soniyada NT device path mapping so'rovi | Bo'sh xarita keshlanib qolmaydi; drive xaritasi birinchi so'rovdayoq olinadi |

| 143 | Standart exclusions.json manzili yoki foydalanuvchi bergan exclusions yo'li symlink/junction bo'lishi | Yo'l resolve bilan yashirilmaydi; SQLite ulanishidan oldin reparse-point sifatida rad etiladi |

| 144 | Remote audit endpoint uchun HTTP URL berish | Konfiguratsiya rad etiladi; faqat HTTPS qabul qilinadi |
| 145 | Remote audit tokeni 32 belgidan qisqa yoki URL/token juftligidan biri yo'q | Forwarder ishga tushmaydi; mahalliy monitoring davom etadi va ERROR qayd etiladi |
| 146 | Collector to'g'ri batch HMAC va Bearer tokenni olishi | JSON tanasi token asosidagi HMAC-SHA256 bilan tekshiriladi; idempotency diapazoni yuboriladi |
| 147 | Collector noto'g'ri accepted_through ID qaytarishi | Cursor o'zgarmaydi; keyingi urinishda ayni partiya qayta yuboriladi |
| 148 | Remote audit cursor fayli qo'lda o'zgartirilishi | HMAC tekshiruvi rad etadi; cursor avtomatik qayta yaratilmaydi |
| 149 | Collector vaqtincha ishlamasligi yoki timeout | Mahalliy monitoring davom etadi; hodisalar o'chirilmaydi va keyingi siklda qayta yuboriladi |
| 150 | Yangi ichki katalog ichida allaqachon mavjud fayllar bilan yaratilishi | DIRECTORY_CREATED yoziladi va ichki fayllar alohida CREATED tekshiruv navbatiga qo'shiladi |
| 151 | Yangi katalog ichida istisno qilingan yo'l yoki symlink/reparse-point bo'lishi | Istisnolar kuzatuvdan chiqariladi; link ortidagi mazmun o'qilmaydi |
| 152 | Overflow recovery boshqa reconciliation lock band paytida boshlanishi | Recovery ishni o'tkazib yubormaydi; qulf bo'shashguncha kutib qayta urinadi |
| 153 | Custom HMAC key boshqa katalogda saqlanishi | Kalit katalogi ham foydalanuvchi va SYSTEM ACL bilan cheklanadi |

| 154 | To'liq zaxira tiklangandan keyin eski remote cursor joriy event zanjiriga mos kelmasligi | Restore cursorni o'chiradi; keyingi uzatish qayta boshlanadi va collector takroriy event ID'larni idempotent qabul qiladi |
| 155 | Remote cursor ID'si bazadagi mavjud event ID'dan oldinga o'tib ketishi | Cursor imzosi to'g'ri bo'lsa ham joriy event zanjiri bilan solishtiriladi va mos kelmasa uzatish fail-closed to'xtaydi |
| 156 | O'zgarmagan remote audit jurnali 15 soniyalik pollingda tekshirilishi | Event head/cursor mosligi kichik so'rov bilan tekshiriladi; to'liq HMAC zanjiri faqat yangi partiya uzatishdan oldin qayta tekshiriladi |

| 157 | HMAC kaliti ma'lumotlar bazasidan alohida katalogda saqlanishi | Kalit katalogi yaratiladi va Windows'da ACL DB katalogidan alohida qattiqlashtiriladi |
| 158 | Remote audit cursor faylini symlink yoki junction bilan almashtirish | SQLite ulanishidan oldin cursor manzili fail-closed rad etiladi |
| 159 | 4663 ObjectName NT device path bo'lishi va QueryDosDeviceW xaritasi bo'sh qaytishi | Jarayon noto'g'ri bog'lanmaydi; yo'l asl holida qoladi |
| 160 | Windows Security 4663 faqat metadata/ACL huquqlarini qaytarishi | FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES, WRITE_DAC va WRITE_OWNER kontent yozuvi sifatida talqin qilinmaydi |
| 161 | Yangi katalog yaratilishi takroriy Watchdog xabari bilan kelishi | DIRECTORY_CREATED hodisasi qisqa deduplikatsiya oynasida bir marta qayd etiladi |

| 162 | Yangi katalogni skanerlashda ayrim fayllarga ruxsat xatosi chiqishi | O'qish mumkin bo'lgan fayllar baribir navbatga qo'shiladi; DIRECTORY_CREATED va ERROR alohida qayd etiladi |
| 163 | Remote collector 2xx bo'lmagan HTTP status qaytarishi | Javob tasdiq sifatida qabul qilinmaydi; remote cursor siljimaydi |
| 164 | Remote collector accepted_through qiymatini boolean yoki satr ko'rinishida qaytarishi | Faqat JSON integer qabul qilinadi; noto'g'ri tasdiq rad etiladi |
| 165 | Remote cursor JSON ichiga noma'lum maydon qo'shilishi | Kutilgan imzolangan sxema bilan mos kelmagani uchun cursor rad etiladi |

| 166 | Collector noto'g'ri Bearer token yoki request HMAC olishi | 401 javob; hech qanday event saqlanmaydi |
| 167 | Collector bir xil event ID bilan o'zgartirilgan payload olishi | Konflikt rad etiladi; avvalgi yozuv o'zgarmaydi |
| 168 | Collector keyingi batchda oldingi event HMAC bilan mos kelmaydigan zanjir olishi | Batch rad etiladi; qisman yozuv bo'lmaydi |
| 169 | Collector aynan bir xil batchni qayta olishi | Idempotent tasdiq qaytariladi; eventlar soni oshmaydi |
| 170 | Collector TLS serveri 1.2 dan past protokol bilan ishga tushirilishi | Server TLS minimumini 1.2 qilib o'rnatadi |
| 171 | Collector HTTP endpoint noto'g'ri path yoki Content-Type olishi | 404 yoki 415; body saqlanmaydi |
| 172 | Collector DB yozuvi vaqtida SQLite xatosi yuz berishi | 503 javob; sender cursorini oldinga surmaydi |
| 173 | Monitoringda tashqi katalog kuzatiladigan root ichiga qisman xatolar bilan ko'chirilishi | O'qiladigan fayllar navbatga tushadi; DIRECTORY_MOVED va ERROR yoziladi |
| 174 | MOVED hodisasida Windows 4663 jarayon attribution yo'li | Resolver manba emas, yangi destination path bo'yicha qidiradi |
| 175 | ACL himoyasida avvaldan qo'shilgan begona explicit principal mavjud bo'lishi | bitta PowerShell DACL yangilashida barcha eski ACE'lar olib tashlanib, faqat joriy foydalanuvchi va SYSTEM qayta beriladi |
| 176 | Remote cursor fayli 16 KiB dan katta yoki ACL o'rnatish muvaffaqiyatsiz | Cursor rad etiladi yoki nashr qilingan fayl o'chiriladi |

| 177 | Windows himoyalangan faylida oldindan begona explicit ACE bo'lishi | PowerShell/.NET DACL yangilashidan keyin faqat foydalanuvchi/SYSTEM huquqlari qolishi tekshiriladi |
| 178 | Windows collector DB katalogida meros yoki eski explicit ACE bo'lishi | Collector katalogi va DB fayli least-privilege ACL bilan qayta himoyalanadi |

| 179 | Collector SQLite ichidagi event JSON qo'lda o'zgartirilishi | Collector-side HMAC zanjiri verify_integrity orqali buzilishni aniqlaydi |
| 180 | Collector integrity key ish paytida almashtirilishi yoki o'chirilishi | Har DB ulanishida key fayli tekshiriladi; collector fail-closed to'xtaydi |
| 181 | Collector integrity key yo'qolib, eski eventlar mavjud bo'lishi | Eski jurnal yangi kalit bilan avtomatik qayta imzolanmaydi; xavfsiz migratsiya talab qilinadi |

| 182 | Collector event jadvalidan oxirgi yozuvlar o'chirilishi | Alohida imzolangan head checkpoint bilan mismatch aniqlanadi |
| 183 | Collector event jadvali butunlay bo'shatilishi, head qolishi | verify_integrity missing event rows sababli fail-closed bo'ladi |
| 184 | Collector DB va head birgalikda oldingi haqiqiy snapshotga qaytarilishi | Lokal HMAC tekshiruvi buni aniqlay olmasligi hujjatlashtiriladi; tashqi backup/checkpoint zarur |

Remote audit device identity sidecar (DB yonidagi .remote-audit.device) zaxira arxiviga kiritilmaydi. Muvaffaqiyatli full restore cursor bilan birga ushbu sidecar'ni ham o'chiradi; keyingi uzatish yangi imzolangan UUID bilan alohida collector device sifatida boshlanadi. Restore rollback bo'lsa eski identity sidecar qayta tiklanadi.

| 185 | Full restore'dan keyin eski remote device UUID qolib ketishi | Device identity sidecar va cursor o'chiriladi; yangi UUID bilan collector'da yangi device stream boshlanadi |
| 186 | Restore install bosqichida xato yuz berishi | Eski remote device identity va cursor rollback snapshotidan qaytariladi |

| 187 | Kuzatilayotgan root katalog ko'chirilishi yoki yo'qolishi | 5 soniyalik root health guard SECURITY_ERROR yozadi va monitorni xavfsiz to'xtatadi |
| 188 | Root manzil symlink/junction/reparse route bilan almashtirilishi | Monitoring yangi yo'naltirilgan manzilni kuzatmaydi; fail-closed stop va ogohlantirish |
| 189 | Remote sender batch hajmi 1 MiB dan oshishi | Batch avtomatik kichraytiriladi; bitta hodisa ham sig'masa tafsilotlar kesilmaydi va aniq xato qayd etiladi |
| 190 | Collector startup vaqtida oldingi jurnal/head yaxlitligi buzilgan bo'lishi | HTTPS listener ochilishidan oldin verify_integrity fail-closed to'xtaydi |
| 191 | INTEGRIX yangi nomli Windows logon task yaratilishi | Yangi task muvaffaqiyatli bo'lmaguncha eski FIM task o'chirilmaydi |
| 192 | Windows release build testlari xato qaytarishi | Build skripti EXE/Setup paketlashni to'xtatadi |
| 193 | Per-user installer ishga tushirilishi | UAC/admin talab qilmaydi; foydalanuvchi ma'lumotlari uninstall vaqtida saqlanadi |
| 194 | Yuqori DPI Windows ekranida INTEGRIX oynasi ochilishi | DPI awareness root Tk oynasi yaratilishidan oldin o'rnatiladi |

| 195 | Collector'ga bir vaqtda 16 dan ortiq TLS so'rov kelishi | Faol workerlar 16 bilan cheklanadi; ortiqcha ulanishlar 503 oladi va thread cheksiz ko'paymaydi |
| 196 | 100 ta fayl hodisasi qisqa vaqt ichida UI'ga kelishi | Jadval va metrikalar bir marta yangilanadi; har bir navbatdagi hodisa alert baholashdan o'tadi |
| 197 | Audit qidiruv maydoniga tez yozish | Qidiruv jadvali 180 ms debounce bilan faqat oxirgi matn bo'yicha yangilanadi |
| 198 | Foydalanuvchi faol monitor hodisalari yakunlanmasdan oynani yopishi | UI workerlar tugashini kutadi, keyin timer callback'larni bekor qilib xavfsiz yopiladi |
| 199 | Windows release build'ida PyInstaller bundle | INTEGRIX.ico EXE ichidagi assets/INTEGRIX.ico manziliga kiritiladi |
| 200 | Mahalliy Windows release workflow | PowerShell build skripti to'liq testlar muvaffaqiyatli o'tgandan keyingina x64 INTEGRIX.exe va Inno Setup Setup.exe yaratadi |

| 201 | Kuzatilayotgan root boshqa katalog bilan aynan shu yo'lga almashtirilishi | st_dev/st_ino mavjud bo'lsa root identity o'zgarishi SECURITY_ERROR va fail-closed stop bilan aniqlanadi |

| 202 | Collector DB katalogi ichida begona fayl bo'lishi | ACL/mode o'zgartirilishidan oldin collector fail-closed rad etadi; umumiy katalog ruxsatlari buzilmaydi |
| 203 | Collector TLS private key fayli ruxsatlari keng yoki symlink bo'lishi | Private key Windows ACL/POSIX 0600 bilan cheklanadi; reparse/symlink rad etiladi |

## 14. To‘liq fayl solishtiruvi va ommaviy jurnal yozuvi

| № | Sinov holati | Kutiladigan natija |
|---|---|---|
| 204 | Barcha fayllar etalon bilan bir xil bo‘lgan jildni to‘liq tekshirish | Farq topilmaydi; FULL_SCAN_COMPLETED hodisasi past xavf bilan HMAC jurnaliga yoziladi; etalon o‘zgarmaydi |
| 205 | Etalondagi fayl mazmunini o‘zgartirib to‘liq tekshirish | FILE_INTEGRITY_MISMATCH hodisasi yuqori xavf bilan yoziladi; eski va yangi SHA-256 qiymatlari saqlanadi |
| 206 | Etalondagi faylni o‘chirish va to‘liq tekshirish | DELETED hodisasi yuqori xavf bilan yoziladi; etalon yozuvi avtomatik o‘chirilmaydi |
| 207 | Etalonda bo‘lmagan fayl yaratib to‘liq tekshirish | CREATED hodisasi yoziladi; etalon avtomatik kengaytirilmaydi |
| 208 | Skanerlash paytida o‘qish xatosi yuz berishi | Qisman natija asosida hodisalar yozilmaydi; tekshiruv to‘liq emas deb ko‘rsatiladi |
| 209 | To‘liq tekshiruv paytida kuzatuv root katalogi almashtirilishi | Root identity tekshiruvi natijani bekor qiladi; noto‘g‘ri katalog etalon bilan solishtirilmaydi |
| 210 | Mahalliy yoki fon monitoringi faol paytda to‘liq tekshiruvni boshlash | Takroriy hodisalar oldini olish uchun tekshiruv boshlanmaydi |
| 211 | Bir tranzaksiyada ko‘p hodisani HMAC bilan yozish | Barcha hodisalar bitta SQLite tranzaksiyasida yoziladi; yakuniy anchor yangilanadi va zanjir tekshiruvdan o‘tadi |
| 212 | Ommaviy yozuvdan oldin mavjud jurnalni buzish | add_events yozishni rad etadi; mavjud jurnalga yangi qator qo‘shilmaydi |
| 213 | Fayllar ro‘yxatida 501 yoki undan ko‘p yozuv bo‘lishi | Jadval 500 tadan sahifalanadi; oldingi/keyingi tugmalari to‘g‘ri holatga o‘tadi |
| 214 | Foydalanuvchi bitta faylni alohida tekshirishi | SHA-256 fon oqimida hisoblanadi; farq aniqlansa alohida yuqori xavfli hodisa jurnalga yoziladi |
| 215 | To‘liq skan tugagach, jurnalga yozishdan oldin etalon o‘zgartirilishi | Ommaviy audit tranzaksiyasi kutilgan HMAC imzosi mos kelmagani uchun rad etiladi; noto‘g‘ri farqlar jurnalga yozilmaydi |
| 216 | Audit jurnaliga yozish vaqtida disk yoki SQLite xatosi yuz berishi | Hodisa yo‘qolib ketgani yashirilmaydi; kuzatuv darhol to‘xtaydi, interfeysda kritik JOURNAL_WRITE_ERROR ogohlantirishi ko‘rsatiladi |
| 217 | Parolsiz ommaviy web preview holatni qaytarishi | Fayl nomlari, to‘liq manzillar, xeshlar, host va agent identifikatori API javobida bo‘lmaydi |
| 218 | Agent report noto‘g‘ri yoki to‘g‘ri Bearer token bilan yuborilishi | Token yo‘q/noto‘g‘ri bo‘lsa 401; to‘g‘ri token bilan hisobot qabul qilinadi; token sozlanmagan bo‘lsa 503 |
| 219 | Windows avtomatik boshlash vazifasi mavjud, yo‘q yoki tekshiruv xatosi holatlari | Sozlamalarda haqiqiy Yoqilgan/O‘chiq/Holat aniqlanmadi ko‘rsatiladi; eski vazifa alohida taniladi |

