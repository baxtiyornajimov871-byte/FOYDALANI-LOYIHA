# INTEGRIX — GitHub texnik namunalar kutubxonasi

> Holat: dastlabki saralash, 2026-11-16  
> Maqsad: INTEGRIX'ning offline Windows FIM arxitekturasini buzmasdan, ochiq manbalardagi foydali algoritm va dizaynlarni o'rganish.  
> Muhim: ushbu hujjat tadqiqot katalogi. Bu loyihalarning kodi INTEGRIX'ga ko'chirilgani yoki sinovdan o'tkazilgani degani emas.

## Ishlash qoidalari

1. Asosiy ishlab chiqish `feature/advanced-threat-detection` branchida davom etadi.
2. Ushbu katalog alohida `research/github-reference-library` branchida saqlanadi. Asosiy branchga avtomatik merge qilinmaydi.
3. Avval kodni o'qiymiz, keyin xavfsizlik va litsenziyani tekshiramiz, undan keyingina mos modulni mustaqil qayta yozamiz yoki qonuniy shartlar bilan ko'chiramiz.
4. INTEGRIX foydalanuvchi kompyuterida offline ishlashda davom etadi. Server, Elastic, Wazuh manager, Docker, bulut yoki internet majburiy bog'liqlik bo'lmaydi.
5. Har bir ko'chirilgan kod uchun manba, aniq fayl, commit/ref, litsenziya va mualliflik bildirishnomasi qayd qilinadi.
6. Litsenziyasi ko'rsatilmagan repodan kod ko'chirilmaydi. GPL kodni esa INTEGRIX litsenziyasi bilan mosligi huquqiy jihatdan baholanmaguncha ko'chirmaymiz.

## Dastlabki saralangan loyihalar

| Ustuvorlik | Repository | Til / litsenziya | INTEGRIX uchun qiymati | Qaror |
|---|---|---|---|---|
| A1 | [ossec/ossec-hids](https://github.com/ossec/ossec-hids) | C / GPL-2.0 | FIM arxitekturasi, real-time navbat, checksumni kechiktirib hisoblash, xato o'qilgan faylni qayta urinish, queue overflow tiklanishi, Windows monitoring tajribasi | Eng muhim texnik etalon. Kodni ko'chirmasdan o'rganish; GPL-2.0 sababli to'g'ridan-to'g'ri import yo'q |
| A2 | [iomoath/file_watchtower](https://github.com/iomoath/file_watchtower) | Python / GPL-2.0 | Watch-list, fayl qo'shilishi/o'chirilishi/nomi o'zgarishi, filtrlash, jurnal va xabar yuborish oqimi; `watchtower_core.py`, `db.py`, `logger.py` | Python arxitekturasini o'rganish; eskiroq loyiha va GPL-2.0 sababli kodni ko'chirmaslik |
| A3 | [visionxstack/FileGuard-FIM](https://github.com/visionxstack/FileGuard-FIM) | Python / MIT | Watchdog event handler, Create/Modify/Delete/Move hodisalari, cooldown va log oqimi | MIT shartlari va kod sifati tekshirilgach, kichik mustaqil naqshlarni moslashtirish mumkin; email credential konfiguratsiyasini INTEGRIX'ga olib kirmaslik |
| B1 | [Achiefs/fim](https://github.com/Achiefs/fim) | Rust / GPL-3.0 | Kengroq host-based FIM, platformaga ajratilgan konfiguratsiya, audit integratsiyasi, CI va tizim testlari | Arxitektura va test matritsasini o'rganish; Rust/Linux yo'nalishi va GPL-3.0 sababli kod import qilinmaydi |
| B2 | [hiro001-eth/SIEM-Integrated-File-Integrity-Monitor-FIM-](https://github.com/hiro001-eth/SIEM-Integrated-File-Integrity-Monitor-FIM-) | Python / MIT | Real-time FIM, SIEM hodisa modeli, xatti-harakat/ransomware signalini ajratish, TUI | Hodisa sxemasi va aniqlash g'oyalarini o'rganish; Elasticsearch/SIEM majburiy bog'liqligini olmaslik |
| C1 | [sarvesh-dotcom/wazah-file-integrity-monitoring](https://github.com/sarvesh-dotcom/wazah-file-integrity-monitoring) | konfiguratsiya/lab / litsenziya aniqlashtiriladi | Windows agentda real-time katalog kuzatuvi va alertni tekshirish bo'yicha laboratoriya | Faqat konfiguratsiya va demo ssenariysi uchun; mustaqil offline dastur arxitekturasi emas |
| C2 | [S1LV3R-C4P/File-Integrity-Checker-Tool](https://github.com/S1LV3R-C4P/File-Integrity-Checker-Tool) | Python / litsenziya yo'q | Xeshlar bilan boshlang'ich integrity check va takroriy ogohlantirish g'oyasi | O'quv namunasi; litsenziya aniqlanmaguncha kod ko'chirilmaydi |
| C3 | [GeigerJR/File-Integrity-Checker](https://github.com/GeigerJR/File-Integrity-Checker) | Python / litsenziya yo'q | Log fayllar yaxlitligini tekshirishga oid kichik namuna | Faqat konseptual o'rganish; kod ko'chirilmaydi |
| C4 | [Pritam-Rakshit/Logcollector-Plus-FIM-LPF-](https://github.com/Pritam-Rakshit/Logcollector-Plus-FIM-LPF-) | Python / GPL-3.0 | Markaziy log yig'ish va FIM tushunchalari | Serverga bog'liq yondashuv; INTEGRIX uchun faqat arxitektura g'oyasi |

## OSSEC'dan o'rganish kerak bo'lgan aniq masalalar

Repo: [ossec/ossec-hids](https://github.com/ossec/ossec-hids)  
Litsenziya: GPL-2.0. Oxirgi tekshirilgan repo holati: 2026-11-13 yangilangan.

Muhim manba fayllari:
- [src/syscheckd/syscheck.h](https://github.com/ossec/ossec-hids/blob/main/src/syscheckd/syscheck.h) — real-time navbat va checksumni qisqa kechikishdan keyin hisoblash g'oyasi.
- [src/syscheckd/run_check.c](https://github.com/ossec/ossec-hids/blob/main/src/syscheckd/run_check.c) — fayl yo'qolishi bilan vaqtinchalik o'qish/metadata xatosini farqlash. Ruxsat xatosini fayl o'zgargan deb noto'g'ri belgilamaslik.
- [src/syscheckd/create_db.c](https://github.com/ossec/ossec-hids/blob/main/src/syscheckd/create_db.c) — kuzatiladigan fayllar bazasini yaratish oqimi.
- [CHANGELOG.md](https://github.com/ossec/ossec-hids/blob/main/CHANGELOG.md) — queue overflow, yo'qolgan watch descriptor va real-time qayta skanerlashga oid yangi xavfsizlik tuzatishlari.

INTEGRIX'ga moslashtirib o'rganiladigan g'oyalar:
1. Bir fayl tez-tez yozilayotganda har bir eventda xesh hisoblamasdan, qisqa debounce oynasidan keyin yakuniy holatni tekshirish.
2. `ACCESS DENIED`, `EMFILE`, vaqtinchalik lock yoki fayl hali yozilayotgan holatlarni “fayl buzildi/o'zgardi” deb talqin qilmaslik.
3. Watcher queue overflow bo'lsa, hodisalar yo'qolganini jurnalga yozish va ishonchli to'liq qayta skanerlashni boshlash.
4. O'chirilgan kataloglar bilan bog'liq eski watch yozuvlarini tozalash.
5. Windows va boshqa platformalar uchun event backendni alohida abstraksiya qilish.

Bu g'oyalar hozircha tadqiqot vazifalari; INTEGRIX kodiga hali qo'shilmagan.

## File Watchtower'dan o'rganish

Repo: [iomoath/file_watchtower](https://github.com/iomoath/file_watchtower)  
Litsenziya: GPL-2.0; asosiy til Python; oxirgi push 2024-04-20.

Ko'rib chiqishga arziydigan fayllar:
- [watchtower_core.py](https://github.com/iomoath/file_watchtower/blob/master/watchtower_core.py)
- [db.py](https://github.com/iomoath/file_watchtower/blob/master/db.py)
- [functions.py](https://github.com/iomoath/file_watchtower/blob/master/functions.py)
- [logger.py](https://github.com/iomoath/file_watchtower/blob/master/logger.py)
- [notifier.py](https://github.com/iomoath/file_watchtower/blob/master/notifier.py)

Kuchli tomonlari: watch-list formatlari, include-subdirectories va exclude filtrlari, fayl yaratish/o'chirish/rename/change hodisalari, alohida logger va notifier.
Cheklovlari: cron orqali davriy skanerlashga tayanadi, email oqimi bor, Windows uchun to'liq desktop agent emas, HMAC/DPAPI himoyasi INTEGRIX darajasida emas.

## FileGuard-FIM'dan o'rganish

Repo: [visionxstack/FileGuard-FIM](https://github.com/visionxstack/FileGuard-FIM)  
Litsenziya: MIT; Python; README'da `watchdog` va `plyer` ko'rsatilgan.

Ko'rib chiqiladigan fayl:
- [fileguard_fim.py](https://github.com/visionxstack/FileGuard-FIM/blob/main/fileguard_fim.py)

Foydali: real-time eventlar, desktop alert va cooldown tushunchalari.
Xavf/cheklov: konfiguratsiyada email paroli saqlash misoli bor; bunday maxfiy ma'lumot saqlash usuli INTEGRIX'ga ko'chirilmaydi. Loyiha kichik; mustaqil HMAC-protected baseline yoki xavfsiz restore tizimi o'rnini bosa olmaydi.

## INTEGRIX modullari bilan moslik xaritasi

| INTEGRIX qismi | O'rganiladigan manba | O'rganish / moslashtirish maqsadi | Hozirgi qaror |
|---|---|---|---|
| `monitor.py` va watcher lifecycle | OSSEC, FileGuard-FIM, File Watchtower | debounce, eventlarni birlashtirish, overflowdan tiklanish, stale watch cleanup | Avval OSSEC oqimini chuqur o'rganish |
| `scanner.py` / `hash_engine.py` | OSSEC `run_check.c`, kichik Python FIM'lar | xesh oldidan fayl holatini tekshirish, xatoni o'zgarishdan farqlash, katta fayllar | Mavjud SHA-256 dizaynini saqlab, regression test bilan yaxshilash |
| Baseline va event yaxlitligi | OSSEC arxitekturasi + INTEGRIX'ning mavjud HMAC modeli | event zanjiri, yo'qolgan hodisani aniqlash, ishonchli qayta tiklash | INTEGRIX HMAC mexanizmi asosiy manba bo'lib qoladi |
| Hodisalar jurnali / bildirishnoma | File Watchtower, FileGuard-FIM | event tasnifi, cooldown, foydalanuvchiga tushunarli xabar | Faqat UX g'oyalarini moslashtirish |
| Zaxira va tiklash | Keyingi izlanish: SQLite backup, authenticated encryption, atomic replace | mavjud AES-GCM + DPAPI + rollbackni mustaqil audit qilish | Boshqa loyihadan kod ko'chirmaslik; mavjud mexanizmni tekshirish |
| Windows ruxsatlari va ishga tushish | OSSEC Windows agent, Windows API hujjatlari | user-mode monitoring, xizmat/Task Scheduler, ACL xatolarini to'g'ri ko'rsatish | UAC/ACL cheklovlarini chetlab o'tmaslik |
| UI / hisobot / testlar | Achiefs/fim, FileGuard-FIM | test matritsasi, konfiguratsiya UX, event ko'rinishi | UI kodini ko'chirmaslik; INTEGRIX dizayn tizimini saqlash |

## Keyingi tadqiqot navbati

1. OSSEC `syscheckd` real-time event pipeline va Windows backendini chuqur o'qish.
2. OSSEC queue overflow va qayta skanerlash testlarini ajratib o'rganish.
3. File Watchtower `watchtower_core.py` va `db.py` ni o'qib, INTEGRIX bilan farqlarini yozish.
4. FileGuard-FIM event handlerini tahlil qilish; MIT litsenziyasi va kod sifati bo'yicha qaror chiqarish.
5. Wazuh hujjatlari va Windows agent konfiguratsiyasidan faqat foydali offline monitoring ssenariylarini olish.
6. SQLite/backup/restore va Windows DPAPI/ACL bo'yicha alohida ishonchli manbalar to'plash.
7. Har bir tavsiyani INTEGRIX'dagi mavjud modul bilan solishtirib, takroriy yoki xavfli kodni qo'shmaslik.

## Litsenziya va xavfsizlik eslatmasi

- MIT: litsenziya matni va mualliflik bildirishnomalarini saqlash sharti bilan qayta foydalanish odatda mumkin; aniq fayl va shartlar baribir tekshiriladi.
- GPL-2.0 / GPL-3.0: kodni birlashtirish tarqatiladigan hosila ishning litsenziyasiga ta'sir qilishi mumkin. INTEGRIX uchun litsenziya mosligi aniqlanmaguncha kod ko'chirilmaydi.
- Litsenziyasiz repo: GitHub'da ochiq ko'rinishi kodni qayta ishlatishga avtomatik ruxsat bermaydi.
- Har bir tanlangan commit/ref keyinroq qayta tekshiriladi; default branch o'zgarishi mumkin.

---
*Bu katalog dastlabki to'plam. Keyingi izlanishlar natijasida yangi manbalar, aniq fayl yo'llari, texnik tahlil va moslashtirish qarorlari bilan kengaytiriladi.*
