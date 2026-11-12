# INTEGRIX — masofaviy audit collector'ni joylashtirish

Bu hujjat 5-banddagi qabul qiluvchi serverni ishga tushirish va INTEGRIX desktop agentiga ulashni tushuntiradi. Collector desktop dasturidan alohida server yoki xizmat sifatida ishlaydi.

## 1. Collector serverni tayyorlash

Serverga 64-bit Python 3.13 va loyiha paketini o'rnating:

```powershell
python -m pip install .
```

Tokenni xavfsiz tasodifiy yarating; uni Git repozitoriyga, skriptga yoki buyruq tarixiga yozmang:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Bir xil token collector va agentda maxfiy environment variable sifatida sozlanadi. TLS sertifikat va private key fayllarini serverdagi xizmat hisobidan boshqa foydalanuvchilar o'qiy olmaydigan ACL bilan saqlang. Collector TLS private key faylini ham ishga tushishda Windows ACL yoki POSIX 0600 bilan avtomatik cheklaydi; sertifikat va kalit symlink/reparse-point bo'lsa qabul qilmaydi. Collector DB uchun alohida, faqat shu collector fayllari joylashadigan katalog tanlang: INTEGRIX bu katalogni Windows'da joriy xizmat foydalanuvchisi/SYSTEM bilan cheklaydi, POSIX'da 0700 qiladi. Katalogda begona fayl bo'lsa, ruxsatlarni o'zgartirishdan oldin fail-closed rad etadi; root yoki mount root ishlatmang.

## 2. Collector muhit o'zgaruvchilari

PowerShell'da vaqtinchalik sinov uchun:

```powershell
$env:INTEGRIX_COLLECTOR_TOKEN = "<generated-secret>"
$env:INTEGRIX_COLLECTOR_CERT = "C:\\certs\\collector-fullchain.pem"
$env:INTEGRIX_COLLECTOR_KEY = "C:\\certs\\collector-private-key.pem"
$env:INTEGRIX_COLLECTOR_DB = "D:\\INTEGRIX-data\\remote-audit.sqlite3"
$env:INTEGRIX_COLLECTOR_BIND = "127.0.0.1"
$env:INTEGRIX_COLLECTOR_PORT = "8765"
$env:INTEGRIX_COLLECTOR_PATH = "/api/audit"
integrix-collector
```

Agar paketni o'rnatmasdan repo ichidan ishga tushirsangiz:

```powershell
$env:PYTHONPATH = "src"
python -m fim_app.security.remote_audit_collector
```

Standart bind faqat `127.0.0.1`; bu collector'ni internetga ochmaydi. Tashqi agentlardan ulanish kerak bo'lsa, uni faqat ishonchli tarmoq interfeysiga bind qiling (`INTEGRIX_COLLECTOR_BIND=0.0.0.0` faqat firewall orqali kirish manzillarini cheklaganingizdan keyin). Ishlab chiqarish muhitida reverse proxy yoki service manager, TLS sertifikat yangilanishi, firewall, monitoring va off-host backup sozlang. Collector autentifikatsiya, TLS va audit HMAC'ini bajaradi; faol request workerlar 16 ta, navbat 32 ta va har ulanish timeout bilan cheklangan. Bu to'liq rate limiter yoki DDoS himoyasi emas. Xizmat manager, reverse-proxy rate limit va avtomatik backup/retention alohida sozlanadi.

Collector ishga tushishdan oldin avvalgi audit zanjiri va imzolangan head checkpointni tekshiradi. Mavjud tarix buzilgan yoki integrity key yo'qolgan bo'lsa, xizmat fail-closed ishga tushmaydi.

## 3. Desktop agentni ulash

INTEGRIX ishlaydigan Windows foydalanuvchisi muhitida:

```powershell
$env:INTEGRIX_REMOTE_AUDIT_URL = "https://audit.example.com/api/audit"
$env:INTEGRIX_REMOTE_AUDIT_TOKEN = "<same-generated-secret>"
```

Shundan keyin INTEGRIX kuzatuvini qayta ishga tushiring. Agent har 15 soniyada lokal HMAC jurnali tekshirilgan hodisalarni yuboradi. Collector tasdiqlagan oxirgi event ID lokal imzolangan cursor'ga yoziladi. Tarmoq uzilsa, mahalliy kuzatuv to'xtamaydi va cursor tasdiqlanmagan hodisalarni o'tkazib yubormaydi.

Legacy `FIM_REMOTE_AUDIT_*` va `FIM_REMOTE_COLLECTOR_*` nomlari orqaga moslik uchun qabul qilinadi; yangi o'rnatishlarda `INTEGRIX_*` nomlaridan foydalaning.

## 4. Muhim ishonch chegaralari

- Collector bearer token va butun HTTP body HMAC imzosini tekshiradi. TLS sertifikat tekshiruvi agentda yoqilgan; redirect'lar rad etiladi.
- Collector birinchi qabul qilgan batch'ni shu device uchun boshlang'ich checkpoint deb oladi. Senderning DPAPI bilan himoyalangan lokal HMAC kaliti collector'ga berilmaydi, shuning uchun collector agentning birinchi qabul qilingan hodisasidan oldingi tarixni mustaqil tasdiqlay olmaydi.
- Keyingi batchlar sender HMAC zanjirini davom ettirishi shart. Collector o'zining alohida 32-baytli integrity key'i bilan qabul qilingan eventlarni ikkinchi HMAC zanjiriga bog'laydi va imzolangan head checkpoint saqlaydi.
- Device identity to'liq restore'dan keyin yangi UUID bilan boshlanadi. Collector eski device tarixini o'chirmaydi; yangi stream alohida device sifatida ko'rinadi.
- Collector DB va `.hmac.key` faylini birga, shifrlangan off-host backup'ga oling. Ikkalasini birga eski snapshot'ga qaytarish lokal HMAC bilan aniqlanmaydi; mustaqil tashqi checkpoint yoki WORM backup kerak.
- Audit yozuvlarida fayl yo'llari, foydalanuvchi/kompyuter nomi va mavjud bo'lsa jarayon metama'lumotlari bo'lishi mumkin. Ularni maxfiy operatsion ma'lumot sifatida himoyalang.
- Tokenni yo'qotish yoki almashtirish agent va collector'da muvofiqlashtirilgan rotatsiyani talab qiladi. Eski tarixni yangi kalit bilan avtomatik qayta imzolash yo'q.

## 5. Ishga tushirishni tekshirish

Collector serveri ishga tushgach, agentdan bir nechta sinov hodisasini yuboring. So'ng server tomonida `RemoteAuditCollector.verify_integrity()` orqali yaxlitlikni tekshiring. Tarmoq, TLS, disk to'lishi va xizmat qayta ishga tushish holatlarini sinang. Collector serverning tashqi hostingi, DNS, sertifikat va firewall sozlamalari ushbu repozitoriydan tashqarida bajariladi.
