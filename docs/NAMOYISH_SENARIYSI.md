# INTEGRIX — 7–10 daqiqalik namoyish ssenariysi

Ushbu ssenariy universitet topshirig‘ini ko‘rsatish uchun. Uni oldindan tayyorlangan test jildida bajaring; shaxsiy yoki tizim fayllarini o‘zgartirmang.

## 1. Kirish — 1 daqiqa

INTEGRIX Windows kompyuteridagi tanlangan jildlar yaxlitligini kuzatadi. Dastur faylni SHA-256 bilan xeshlaydi, etalon holatini saqlaydi va keyingi o‘zgarishlarni qayd etadi. U antivirus emas va zararli jarayonni o‘zi bloklamaydi.

## 2. Boshqaruv oynasi — 1 daqiqa

1. INTEGRIX'ni oddiy foydalanuvchi sifatida oching.
2. Dashboard va to‘qqizta bo‘limni ko‘rsating.
3. Dastur haqida bo‘limida Windows muhiti diagnostikasini oching.
4. Tanlangan jild ruxsatlari diagnostikasini ko‘rsating.

## 3. Etalon va kuzatuv — 2 daqiqa

1. Oldindan yaratilgan `INTEGRIX-DEMO` jildini tanlang.
2. Etalon yaratish amalini bajaring.
3. Kuzatuvni yoqing.
4. `demo.txt` faylini yarating va ichiga `Birinchi holat` deb yozing.
5. Faylga yangi satr qo‘shing.
6. Hodisalar bo‘limida yaratilish/o‘zgarish hodisalarini ko‘rsating.

## 4. Xavfsizlik va yaxlitlik — 2 daqiqa

1. Xavfsizlik markazida HMAC va jurnal himoyasi holatini tushuntiring.
2. Zaxira bo‘limida shifrlangan zaxira imkoniyatini ko‘rsating.
3. Faqat test nusxasida zaxira yaxlitligini tekshiring.
4. Restore amalini faqat test jildidagi nusxada bajaring.

## 5. Hisobot — 1 daqiqa

1. Hisobot bo‘limida davr va hodisalar sonini ko‘rsating.
2. CSV/JSON/HTML/PDF eksport imkoniyatlarini tushuntiring.
3. Chiqarilgan fayl ichida test ma'lumotlari borligini tekshiring.

## 6. Yakun — 1 daqiqa

Quyidagi texnologiyalar vazifasini qisqacha tushuntiring:

- SHA-256 — fayl mazmuni o‘zgarganini aniqlash.
- HMAC — etalon va jurnal ma'lumotlarining soxtalashtirilishini aniqlash.
- DPAPI/ACL — mahalliy kalit va fayllarga kirishni himoyalash.
- AES-256-GCM — zaxira arxivini shifrlash va yaxlitligini tekshirish.
- Watchdog va qayta solishtirish — fayl tizimi o‘zgarishlarini kuzatish.

## Namoyishdan oldingi tayyorgarlik

- [ ] INTEGRIX test kompyuterida ochilib-yopilishini tekshiring.
- [ ] Faqat test jildi va test fayllaridan foydalaning.
- [ ] Etalon va zaxira nusxasini oldindan yarating.
- [ ] Internet uzilgan holatda asosiy mahalliy funksiyalar ishlashini tekshiring.
- [ ] Namoyish davomida real himoyalangan Windows fayllarini o‘zgartirmang.
- [ ] Faqat amalda ko‘rsatib tekshirilgan funksiyalarni ishlaydi deb ta'riflang.
