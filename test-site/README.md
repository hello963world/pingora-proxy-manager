# ppm-test-site — سایت تست نمایشی PPM

یک برنامهٔ تک‌فایل Go (فقط stdlib، بدون هیچ وب‌سرور داخلی مثل nginx) که خودش روی پورت `8080` گوش می‌دهد. هدف: اثبات مسیر کامل «دامنه → Pingora Proxy Manager → آپ‌استریم بدون وب‌سرور» روی سرور تست AWS.

| مسیر | پاسخ |
|---|---|
| `GET /` | صفحهٔ نمایشی HTML (embed شده در باینری) |
| `GET /echo` | JSON هدرهای دریافتی — برای راستی‌آزمایی `X-Forwarded-For/Proto/Host` که PPM پاس می‌کند؛ هدرهای `Authorization`/`Cookie` و مشابه آن‌ها redact می‌شوند |
| `GET /health` | `{"status":"ok"}` |

همهٔ پاسخ‌ها هدر `X-Test-Site: ppm-demo` دارند و هر درخواست روی stdout لاگ می‌شود.

## بیلد ایمیج (محلی، بدون دیمون داکر)

```bash
cd test-site
./build-image.sh --check   # فقط اعتبارسنجی پیش‌نیازها
./build-image.sh           # بیلد استاتیک Go + اسمبل crane روی scratch
# خروجی: ppm-test-site.tar + sha256 — ایمیج ppm-test-site:0.1.0
```

## اجرا روی سرور تست (13.62.45.102)

قانون سرور: هرگز بیلد روی سرور؛ فقط انتقال tarball و `docker load`. هیچ تغییری بیرون داکر.

```bash
scp -i ~/.ssh/se-aws-test.pem ppm-test-site.tar ubuntu@13.62.45.102:/home/ubuntu/
ssh -i ~/.ssh/se-aws-test.pem ubuntu@13.62.45.102
docker load -i ppm-test-site.tar
docker run -d --name ppm-test-site --restart unless-stopped \
  --memory=128m --cpus=0.5 \
  --log-opt max-size=10m --log-opt max-file=3 \
  -p 18090:8080 ppm-test-site:0.1.0
curl -s http://127.0.0.1:18090/health
rm ppm-test-site.tar   # حذف tarball بعد از load
```

کانتینر روی هاست پورت `18090` را به `8080` داخلی وصل می‌کند و هیچ وب‌سروری در زنجیره نیست.

## ثبت در پنل PPM به‌عنوان Proxy Host

1. پنل PPM → Proxy Hosts → ساخت تازه
2. Domain Names: دامنهٔ تست (مثلاً زیردامنهٔ sslip.io سرور تست)
3. Forward Scheme: `http`
4. Forward Host: آی‌پی سرور تست
5. Forward Port: `18090`
6. WebSocket Support: خاموش؛ Block Exploits: دلخواه
7. ذخیره → باز کردن دامنه در مرورگر باید همین صفحه را نشان دهد؛ `/echo` روی همان دامنه باید `x_forwarded_proto: https` و هاست درست را برگرداند.
