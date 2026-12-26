#!/usr/bin/env bash
# نصب Rakhsh با ۴ مسیر: wss:2083/tcp ، quicv2:2083/udp ، kcp:7001/udp ، tcp:8443/tcp
# روی خود سرور (اوبونتو/دبیان) با sudo اجرا شود. کانفیگ موجود را بازنویسی نمی‌کند.
# راهنمای کامل: docs/rakhsh-server.md در ریپوی ZedSecurePlus
set -euo pipefail

if [ -e /etc/rakhsh/exit.toml ]; then
  echo "کانفیگ قبلی هست (/etc/rakhsh/exit.toml)؛ برای جلوگیری از خراب شدن اتصال فعلی متوقف شدم."
  exit 1
fi

# آی‌پی عمومی از IMDSv2، وگرنه از سرویس بیرونی
TOKEN=$(curl -fsS -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)
IP=$(curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4 || curl -fsS https://checkip.amazonaws.com)
echo "Public IP: $IP"

ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)  ASSET=rakhsh-x86_64-unknown-linux-musl ;;
  aarch64|arm64) ASSET=rakhsh-aarch64-unknown-linux-musl ;;
  *) echo "معماری $ARCH پشتیبانی خودکار ندارد؛ از Releases باینری مناسب را بگیر."; exit 1 ;;
esac

sudo curl -fsSL -o /usr/local/bin/rakhsh \
  "https://github.com/CluvexStudio/rakhsh/releases/latest/download/$ASSET"
sudo chmod 755 /usr/local/bin/rakhsh
rakhsh --version

sudo mkdir -p /etc/rakhsh
sudo rakhsh init \
  --tunnel-addr "$IP:2083" \
  --carrier wss \
  --link quicv2 \
  --link kcp:7001 \
  --link tcp:8443 \
  --sni www.cloudflare.com \
  --direct \
  --proxy 127.0.0.1:1080 \
  --lanes 4 \
  --resume \
  > /tmp/rakhsh-init.txt
sudo chmod 600 /tmp/rakhsh-init.txt

sudo awk '/^########## exit/{s=1;next} s' /tmp/rakhsh-init.txt | sudo tee /etc/rakhsh/exit.toml >/dev/null
sudo awk '/^########## entry/{s=1;next} /^########## exit/{s=0} s' /tmp/rakhsh-init.txt | sudo tee /root/entry.toml >/dev/null
sudo chmod 600 /etc/rakhsh/exit.toml /root/entry.toml

sudo rakhsh check -c /etc/rakhsh/exit.toml
sudo rakhsh check -c /root/entry.toml

# فایروال خود سرور (در فایروال/Security Group پنل ارائه‌دهنده هم همین پورت‌ها باید باز شوند)
if command -v ufw >/dev/null; then
  sudo ufw allow 2083/tcp; sudo ufw allow 2083/udp
  sudo ufw allow 7001/udp; sudo ufw allow 8443/tcp
fi

sudo rakhsh install -c /etc/rakhsh/exit.toml --name rakhsh
sudo systemctl status rakhsh --no-pager || true

echo
echo "تمام شد ✅ کانفیگ گوشی: /root/entry.toml"
echo "یادت نره در فایروال/Security Group پنل ارائه‌دهنده این‌ها را باز کنی: 2083/tcp ، 2083/udp ، 7001/udp ، 8443/tcp"
echo "محتوای کانفیگ گوشی (حساس است، جایی منتشر نکن):"
sudo cat /root/entry.toml
