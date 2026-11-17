# INTEGRIX — taqdimot slaydlari rejasi

Ushbu reja 8–10 slaydli universitet taqdimoti uchun. Har slaydda qisqa matn, bitta asosiy tasvir yoki sxema va og‘zaki izoh bo‘lsin.

## 1-slayd. Loyiha nomi
**INTEGRIX — Windows fayl yaxlitligi va tahdidlar monitoringi**
- Muallif: BAXTIYOR NAJIMOV
- Yo‘nalish: Axborot xavfsizligi
- Mavzu: Muhim fayllardagi o‘zgarishlarni kriptografik xeshlar yordamida aniqlash

## 2-slayd. Muammo va dolzarblik
- Muhim fayllar ruxsatsiz o‘zgartirilishi yoki o‘chirilishi mumkin.
- Oddiy ko‘zdan kechirish bunday o‘zgarishlarni doim ham ko‘rsatmaydi.
- Fayl yaxlitligini avtomatik tekshirish va hodisalarni qayd etish zarur.

## 3-slayd. Maqsad va vazifalar
- Tanlangan jild uchun ishonchli etalon yaratish.
- SHA-256 orqali fayl mazmunini solishtirish.
- O‘zgarishlarni real vaqtda kuzatish.
- Etalon va jurnalni HMAC bilan himoyalash.
- Shifrlangan zaxira va tiklashni ta'minlash.

## 4-slayd. Dastur arxitekturasi
Sxema: Foydalanuvchi interfeysi → Kuzatuv moduli → SHA-256 tekshiruvi → HMAC himoyalangan ma'lumotlar bazasi → Hodisalar va hisobotlar.

Alohida bloklarda Windows DPAPI/ACL va AES-256-GCM zaxira modullarini ko‘rsating.

## 5-slayd. Kriptografik himoya
- SHA-256 — fayl xeshi.
- HMAC-SHA256 — etalon va jurnal yaxlitligi.
- DPAPI — maxfiy kalitni Windows foydalanuvchisiga bog‘lash.
- AES-256-GCM — zaxira nusxasini autentifikatsiyalangan shifrlash.

## 6-slayd. Foydalanuvchi interfeysi
Dashboard, monitoring, fayllar, hodisalar, xavfsizlik markazi, zaxira, hisobotlar, sozlamalar va dastur haqida bo‘limlaridan haqiqiy skrinshotlar joylashtiring.

## 7-slayd. Sinov ssenariysi va natijalar
Faqat bajarilgan sinovlar natijasini ko‘rsating:
- Etalon yaratish.
- Fayl yaratish/o‘zgartirish/o‘chirish.
- HMAC/jurnal yaxlitligi.
- Zaxira va tiklash.
- Windows 11 mosligi.

Bajarilmagan sinovlar uchun “rejalashtirilgan” deb yozing.

## 8-slayd. Cheklovlar va xavfsizlik chegaralari
- INTEGRIX antivirus yoki EDR emas.
- Faylni avtomatik bloklamaydi.
- Administrator darajasidagi hujumchiga qarshi mutlaq himoya da'vo qilinmaydi.
- Jarayon PID'i faqat mos Windows 4663 audit yozuvi bo‘lsa aniqlanadi.

## 9-slayd. Xulosa va kelgusi rivojlanish
- Fayl yaxlitligini nazorat qilishning amaliy yechimi.
- Mahalliy/offline ishlash.
- Kelgusida code-signing, tashqi checkpoint va kengaytirilgan audit imkoniyatlari.

## 10-slayd. Savollar
“E'tiboringiz uchun rahmat. Savollaringiz bo‘lsa, javob berishga tayyorman.”

## Slayd tayyorlash qoidalari
- Haqiqiy dastur skrinshotlaridan foydalaning; maketni ishlayotgan dastur deb ko‘rsatmang.
- Har bir texnik da'voni kod yoki sinov natijasi bilan asoslang.
- Test hisobotida “Bajarilmadi” bo‘lgan funksiyani slaydda “muvaffaqiyatli sinovdan o‘tdi” demang.
- Maxfiy token, HMAC kalit, shaxsiy fayl yo‘llari yoki haqiqiy foydalanuvchi ma'lumotlarini ko‘rsatmang.
