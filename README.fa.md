<p align="center">
  <img src="icons/128.png" width="84" alt="Peek logo">
</p>

<h1 align="center">Peek</h1>

<p align="center">
  یه نگاه سریع امنیتی به صفحه‌ای که بازه.<br>
  هدرها، کوکی‌ها، سایت‌های بیرونی و یه دیکودر آفلاین، توی یه پنجرهٔ کوچیک.
</p>

<p align="center">
  <img alt="Manifest V3" src="https://img.shields.io/badge/manifest-v3-0a0a0a?style=flat-square&labelColor=0a0a0a&color=ededed">
  <img alt="Chrome and Firefox" src="https://img.shields.io/badge/Chrome%20%7C%20Firefox-0a0a0a?style=flat-square&labelColor=0a0a0a&color=ededed">
  <img alt="No network requests" src="https://img.shields.io/badge/network%20requests-none-0a0a0a?style=flat-square&labelColor=0a0a0a&color=ededed">
  <img alt="MIT license" src="https://img.shields.io/badge/license-MIT-0a0a0a?style=flat-square&labelColor=0a0a0a&color=ededed">
</p>

<p align="center"><a href="README.md">English</a></p>

<table align="center">
  <tr>
    <td><img src="docs/page.png" width="380" alt="تب Page"></td>
    <td><img src="docs/decode.png" width="380" alt="تب Decode"></td>
  </tr>
  <tr>
    <td align="center"><sub>تب Page</sub></td>
    <td align="center"><sub>تب Decode</sub></td>
  </tr>
</table>
<p align="center"><sub>عکس‌ها با داده‌های نمونه گرفته شدن، نه از یه سایت واقعی.</sub></p>

<div dir="rtl">

## چیکار می‌کنه؟

### تب Page
- **نمرهٔ هدرها (A تا F)** برای CSP، HSTS، `nosniff`، محافظت در برابر clickjacking، Referrer-Policy و Permissions-Policy، با یه جمله دلیل برای هر کدوم.
- **کوکی‌ها** با پرچم‌هاشون (`Secure`، `HttpOnly`، `SameSite`) و هشدار برای کوکی‌های شبیه session که جاوااسکریپت می‌تونه بخونه.
- **دکمهٔ Explain روی هر کوکی:** احتمالاً برای چیه (آنالیتیکس، تبلیغ، session، CSRF، رضایت‌نامه و ...)، چقدر عمر می‌کنه، دامنه و مسیرش، بررسی پیشوندهای `__Host-` و `__Secure-`، و *شکل* مقدارش (JWT، UUID، hex و ...) بدون اینکه خود مقدار نشون داده بشه.
- **سایت‌های بیرونی** که صفحه باهاشون حرف می‌زنه، و درخواست‌های HTTP ناامن روی صفحهٔ HTTPS.
- **Copy report** یه خلاصهٔ متنی می‌ده، و **Copy AI prompt** یه خلاصهٔ پاک‌سازی‌شده که می‌تونی توی هر چت هوش مصنوعی پیست کنی تا توضیح عمیق‌تری بگیری. مقدار کوکی‌ها هیچ‌وقت توش نیست.

### تب Decode (آفلاین)
یه چیزی توش پیست کن، یا بذار Peek از صفحه برات برداره:

- **Grab selection:** متنی که توی صفحه انتخاب کردی رو برمی‌داره.
- **Scan page for tokens:** توی کوکی‌ها، `localStorage` و `sessionStorage` صفحه دنبال رشته‌های شبیه JWT می‌گرده. روی هر کدوم بزنی، رمزگشایی می‌شه.

| ورودی | نتیجه |
|---|---|
| JWT | هدر و پیلود، `exp`/`iat`/`nbf` به‌صورت تاریخ، منقضی شده یا هنوز معتبره، هشدار برای `alg: none` و توکن بدون `exp` |
| URL | scheme، host، path، پارامترهای رمزگشایی‌شده، و پارامترهای شبیه ریدایرکت (`next`، `redirect_uri`، ...) علامت می‌خورن |
| `192.168.10.77/27` | netmask، آدرس شبکه، broadcast، محدودهٔ قابل‌استفاده و تعداد هاست |
| آدرس IPv4 | خصوصی، عمومی، loopback، link-local یا CGNAT |
| base64، base64url، hex، کدگذاری `%`، HTML entities و `\uXXXX` | متن رمزگشایی‌شده، تا سه لایه پشت‌سرهم (مثلاً base64 ← URL decode) |
| هش | حدسی دربارهٔ نوعش (MD5/NTLM، SHA-1، SHA-256، bcrypt و ...) |
| timestamp یونیکس | تاریخ UTC و اینکه چقدر پیش بوده |

می‌تونه به base64، URL و hex هم کدگذاری کنه و SHA-256 و SHA-1 حساب کنه.

## نصب (برای توسعه)

**Chrome / Edge / Brave:** برو `chrome://extensions`، *Developer mode* رو روشن کن، *Load unpacked* رو بزن و همین پوشه رو انتخاب کن.

**Firefox:** برو `about:debugging#/runtime/this-firefox`، *Load Temporary Add-on* رو بزن و `manifest.json` رو انتخاب کن. افزونه‌های موقت با بسته شدن Firefox پاک می‌شن؛ نصب دائمی نیاز داره افزونه توی addons.mozilla.org امضا بشه.

صفحه‌هایی که قبل از نصب Peek باز بودن، یه بار باید رفرش بشن تا هدرها نشون داده بشه.

## حریم خصوصی

Peek **هیچ درخواست شبکه‌ای نمی‌فرسته** و هیچ کد از راه دوری لود نمی‌کنه. پاسخ‌ها و کوکی‌ها رو فقط برای تبی که بازش می‌کنی می‌خونه، توی session storage مرورگر نگه می‌داره و با بسته شدن تب پاک می‌کنه. «Grab selection»، «Scan page» و «Explain» فقط وقتی اجرا می‌شن که خودت روشون بزنی. توضیح‌دهندهٔ کوکی‌ها یه فهرست داخلی از اسم کوکی‌های معروفه، نه هوش مصنوعی. «Copy AI prompt» فقط یه متن روی کلیپ‌بوردت می‌ذاره؛ اینکه کجا پیستش کنی با خودته.

مجوزها و دلیلشون:

| مجوز | کاربرد |
|---|---|
| `webRequest` و `<all_urls>` | دیدن هدرهای پاسخ صفحهٔ اصلی و اینکه صفحه با چه هاست‌هایی حرف می‌زنه (فقط مشاهده، نه تغییر و نه بلاک) |
| `cookies` | خواندن پرچم، عمر و دامنهٔ کوکی‌های سایت فعلی |
| `storage` | نگه داشتن داده‌های هر تب وقتی پردازش پس‌زمینه خوابه |
| `activeTab` و `scripting` | خواندن متن انتخاب‌شده و storage صفحه، وقتی دکمه‌های Decode رو می‌زنی |

## محدودیت‌ها

- یه نگاه سریعه، نه ممیزی کامل. نمرهٔ خوب یعنی سایت امن نیست یا هست، فقط یعنی همین هدرها خوبن.
- توضیح‌دهندهٔ کوکی فقط اسم‌های رایج رو می‌شناسه و برای بقیه صادقانه می‌گه نمی‌دونه.
- «third-party» از روی دو بخش آخر اسم هاست حدس زده می‌شه. برای دامنه‌هایی مثل `co.uk` ممکنه اشتباه باشه.
- روی Chrome نمی‌تونه گواهی یا IP سرور رو ببینه.
- صفحه‌های داخلی مرورگر و بعضی استورها اجازهٔ خوندن به افزونه‌ها نمی‌دن.

## وضعیت

نسخهٔ ۰٫۳٫۰. به‌صورت دستی روی Firefox تست شده. منطق popup با یه API شبیه‌سازی‌شده و منطق پس‌زمینه با تست واحد هم بررسی شده. تست روی Chrome هنوز مونده، پس ممکنه یه جاهایی ناصاف باشه. Issue و Pull Request خوش‌آمده.

## سازندگان

طراحی و ساخته‌شده توسط [invincible](https://github.com/YASIN0ASADI) و Claude، دستیار هوش مصنوعی ساختهٔ Anthropic.

## مجوز

MIT

</div>
