# INTEGRIX — himoya uchun savol-javoblar

## 1. INTEGRIX qanday muammoni hal qiladi?

INTEGRIX tanlangan kataloglardagi fayllar yaxlitligini nazorat qiladi. Fayl yaratilishi, o‘zgarishi, o‘chirilishi yoki ko‘chirilishini qayd etib, kutilmagan o‘zgarishlarni foydalanuvchiga ko‘rsatadi.

## 2. Nima uchun SHA-256 tanlangan?

SHA-256 fayl mazmunidan 256 bitli xesh hosil qiladi. Fayl mazmuni o‘zgarsa, xesh qiymati ham o‘zgaradi. Algoritm faylning o‘zini shifrlamaydi; u yaxlitlikni solishtirish uchun ishlatiladi.

## 3. SHA-256ning o‘zi etalonni himoyalaydimi?

Yo‘q. Etalon va hodisa jurnali HMAC bilan qo‘shimcha himoyalanadi. Maxfiy HMAC kaliti DPAPI orqali joriy Windows foydalanuvchisiga bog‘lanadi. Shu bilan birga, lokal tizimdagi barcha rollback holatlarini mustaqil server yoki off-host checkpoint'siz mutlaq aniqlash mumkin deb da'vo qilinmaydi.

## 4. Watchdog nima vazifa bajaradi?

Watchdog fayl tizimidagi hodisalar haqida tezkor xabar beradi. Hodisalar oqimi uzilib qolishi yoki juda ko‘p xabar kelishi mumkinligi sababli davriy to‘liq solishtirish ham qo‘llanadi.

## 5. AES-256-GCM nima uchun kerak?

Zaxira arxivining maxfiyligi va yaxlitligini ta'minlash uchun. GCM autentifikatsiyalangan shifrlash rejimi bo‘lib, noto‘g‘ri kalit yoki o‘zgartirilgan ma'lumot tekshiruvdan o‘tmasligi kerak.

## 6. DPAPI va ACL farqi nimada?

DPAPI maxfiy ma'lumotni Windows foydalanuvchi/mashina himoya mexanizmi bilan bog‘laydi. ACL esa fayl yoki katalogga qaysi foydalanuvchi va tizim komponenti kira olishini belgilaydi.

## 7. Dastur administrator huquqini talab qiladimi?

Odatiy ishlashda yo‘q. Dastur standart foydalanuvchi huquqida ishlashga mo‘ljallangan. Jildni o‘qish huquqi yetarli bo‘lmasa, aniq xabar beradi; UAC yoki ACL qoidalarini chetlab o‘tmaydi.

## 8. INTEGRIX zararli dasturni to‘xtatadimi?

Yo‘q. Bu antivirus yoki EDR emas. U fayl yaxlitligini nazorat qiladi, o‘zgarishlarni qayd etadi va foydalanuvchiga tekshirish uchun dalil beradi.

## 9. Jarayon nomi yoki PID qanday aniqlanadi?

Mos Windows Security 4663 audit hodisasi va tegishli SACL sozlamalari mavjud bo‘lsa. Bunday dalil bo‘lmasa, dastur jarayonni taxmin qilib ko‘rsatmasligi kerak.

## 10. Internet bo‘lmasa dastur ishlaydimi?

Asosiy monitoring, xeshlash, mahalliy jurnal va zaxira funksiyalari lokal ishlashga mo‘ljallangan. Masofaviy audit yig‘uvchisi asosiy ilovaning ishlashi uchun majburiy emas.

## 11. Nega release manifest kerak?

EXE va Setup fayllarining nomi, hajmi va SHA-256 qiymatini qayd etadi. Keyinchalik fayl o‘zgartirilgan yoki buzilganini tekshirish mumkin. Manifest code-signing sertifikati o‘rnini bosmaydi.

## 12. Qanday qilib dastur topshirishga tayyor deb hisoblanadi?

To‘liq testlar, Windows 11 x64 build, Setup o‘rnatish/o‘chirish, checksum, DPI, ACL, DPAPI, zaxira/tiklash va funksional sinovlar real bajarilib, hisobotda qayd etilgandan keyin.
