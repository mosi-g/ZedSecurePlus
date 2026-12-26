# آموزش ساخت بخش سرور رخش (exit) — چهارمسیره

گوشی نقش **entry** و سرور خارج نقش **exit** را دارد. این آموزش یک چیدمان چهارمسیره‌ی آزموده‌شده است: wss و quicv2 روی پورت 2083 (وقتی 443 دست
پنل دیگری مثل سور است)، kcp روی 7001 و tcp روی 8443.

| مسیر | carrier | پورت |
|---|---|---|
| ۱ | `wss` | 2083/tcp |
| ۲ | `quicv2` | 2083/udp |
| ۳ | `kcp` | 7001/udp |
| ۴ | `tcp` | 8443/tcp |

## پیش‌نیاز

- سرور لینوکسی خارج از ایران (Ubuntu 22.04/24.04 یا Debian) با IPv4 عمومی و دسترسی sudo.
- هر چهار پورت بالا هم در فایروال خود سرور و هم در فایروال/Security Group پنل ارائه‌دهنده باز باشند.

## نصب سریع با اسکریپت

اگر سرور اوبونتو/دبیان است و هر چهار پورت در فایروال پنل ارائه‌دهنده بازند، اسکریپت
[`rakhsh-server-install.sh`](rakhsh-server-install.sh) همه‌ی قدم‌های زیر را یکجا انجام
می‌دهد (آی‌پی عمومی را خودش پیدا می‌کند و کانفیگ موجود را بازنویسی نمی‌کند):

```bash
curl -fsSL -o rakhsh-server-install.sh \
  https://raw.githubusercontent.com/mosi-g/ZedSecurePlus/main/docs/rakhsh-server-install.sh
bash rakhsh-server-install.sh
```

در پایان، محتوای کانفیگ گوشی (`/root/entry.toml`) را چاپ می‌کند تا در اپ وارد کنی.
اگر خواستی قدم‌به‌قدم پیش بروی یا چیزی را تغییر بدهی، ادامه‌ی همین آموزش را بخوان.

## ۱) نصب باینری Rakhsh

```bash
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)  ASSET=rakhsh-x86_64-unknown-linux-musl ;;
  aarch64|arm64) ASSET=rakhsh-aarch64-unknown-linux-musl ;;
  *) echo "معماری $ARCH؛ باینری مناسب را از Releases بگیر"; exit 1 ;;
esac
sudo curl -fsSL -o /usr/local/bin/rakhsh \
  "https://github.com/CluvexStudio/rakhsh/releases/latest/download/$ASSET"
sudo chmod 755 /usr/local/bin/rakhsh
rakhsh --version
```

## ۲) ساخت جفت کانفیگ سرور و گوشی

`<SERVER_IP>` را با آی‌پی عمومی سرور عوض کن:

```bash
sudo mkdir -p /etc/rakhsh
sudo rakhsh init \
  --tunnel-addr <SERVER_IP>:2083 \
  --carrier wss \
  --link quicv2 \
  --link kcp:7001 \
  --link tcp:8443 \
  --sni www.cloudflare.com \
  --direct \
  --proxy 127.0.0.1:1080 \
  --lanes 4 \
  --resume \
  | sudo tee /tmp/rakhsh-init.txt >/dev/null
sudo chmod 600 /tmp/rakhsh-init.txt
```

نکته‌ها:

- `--direct` حتماً لازم است تا گوشی به سرور وصل شود (`dial = "entry"`).
- `--proxy 127.0.0.1:1080` بخش inbound موردنیاز اپ را می‌سازد؛ حذفش نکن.
- `--split-iran` را اضافه نکن؛ روی گوشی کار نمی‌کند.
- هر `--link` یک مسیر اضافه است و ترتیبشان ترتیب ترجیح است. quicv2 بدون پورت یعنی همان
  پورت مسیر اصلی (2083) ولی UDP.
- اگر پنل سور نداری و 443 آزاد است، می‌توانی به‌جای 2083 همان 443 بگذاری.

## ۳) جدا کردن کانفیگ سرور (exit) و گوشی (entry)

```bash
sudo awk '/^########## exit/{s=1;next} s' /tmp/rakhsh-init.txt \
  | sudo tee /etc/rakhsh/exit.toml >/dev/null
sudo awk '/^########## entry/{s=1;next} /^########## exit/{s=0} s' \
  /tmp/rakhsh-init.txt | sudo tee /root/entry.toml >/dev/null
sudo chmod 600 /etc/rakhsh/exit.toml /root/entry.toml
sudo rakhsh check -c /etc/rakhsh/exit.toml
sudo rakhsh check -c /root/entry.toml
```

هر دو باید `config OK` بدهند و هر چهار مسیر فهرست شوند. دو فایل یک جفت‌اند: توکن و کلیدهایشان
هماهنگ است، دستی تغییرشان نده و با جفت دیگری قاطی نکن.

## ۴) باز کردن پورت‌ها

```bash
sudo ufw allow 2083/tcp
sudo ufw allow 2083/udp
sudo ufw allow 7001/udp
sudo ufw allow 8443/tcp
```

همین چهار تا را در Security Group (مثلاً AWS EC2) یا فایروال پنل ارائه‌دهنده هم باز کن؛
فقط ufw کافی نیست.

## ۵) نصب به‌عنوان سرویس

```bash
sudo rakhsh install -c /etc/rakhsh/exit.toml --name rakhsh
systemctl status rakhsh --no-pager
sudo ss -lntup | grep -E ':2083|:7001|:8443'
```

باید هر چهار مسیر در حالت گوش‌دادن دیده شوند. لاگ:

```bash
journalctl -u rakhsh -n 50 --no-pager
```

## ۶) وارد کردن کانفیگ در اپ

محتوای `/root/entry.toml` را در اپ وارد کن (import فایل یا چسباندن متن). هر چهار مسیر با
اسم واقعی‌شان دیده می‌شوند و جدا قابل تست و انتخاب‌اند؛ روی «خودکار» هم تونل خودش بین
مسیرها جابه‌جا می‌شود.

بعد از انتقال، نسخه‌های موقت روی سرور را پاک کن:

```bash
sudo shred -u /root/entry.toml /tmp/rakhsh-init.txt
```

هر دو کانفیگ توکن و کلید دارند؛ جایی منتشرشان نکن. اگر لو رفتند، با `rakhsh init` یک جفت
تازه بساز و هر دو طرف را عوض کن.

## عیب‌یابی سریع

- وصل نمی‌شود: پورت‌ها در Security Group باز نیستند، یا سرویس بالا نیست
  (`systemctl status rakhsh`). باز بودن TCP را از بیرون با `nc -vz <SERVER_IP> 2083` تست کن.
- خطای نقش/کلید در `rakhsh check`: فایل‌های entry و exit از یک اجرای `rakhsh init` نیستند.
- تغییر پورت: در `exit.toml` مقدار `tunnel_listen` و پورت `[[link]]`ها و در کانفیگ گوشی
  `tunnel_connect` و آدرس مسیرها را هماهنگ عوض کن، بعد `sudo systemctl restart rakhsh`.
