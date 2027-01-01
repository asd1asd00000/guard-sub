#!/usr/bin/env bash
set -e

REPO_URL="https://github.com/asd1asd00000/guard-sub.git"
INSTALL_DIR="/root/guard-sub"
SERVICE_NAME="guard-sub"
APP_PORT="8090"

echo "=================================================="
echo "🛡️  Guard-Sub Installer / Updater"
echo "=================================================="

# اجبار apt به IPv4 برای جلوگیری از کندی و ارور 404 مخازن IPv6
echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99force-ipv4

apt-get update -y
apt-get install -y git curl nginx certbot python3-certbot-nginx

# نصب Go در صورت نبود یا نسخه قدیمی
NEED_GO=0
if ! command -v go >/dev/null 2>&1; then
    NEED_GO=1
else
    GO_MINOR=$(go version | awk '{print $3}' | sed 's/go//' | cut -d. -f2)
    if [ "${GO_MINOR:-0}" -lt 22 ]; then
        NEED_GO=1
    fi
fi

if [ "$NEED_GO" -eq 1 ]; then
    echo "📦 Installing Go 1.22.8..."
    curl -4 -fsSL https://go.dev/dl/go1.22.8.linux-amd64.tar.gz -o /tmp/go.tar.gz
    rm -rf /usr/local/go
    tar -C /usr/local -xzf /tmp/go.tar.gz
    rm -f /tmp/go.tar.gz
    export PATH="/usr/local/go/bin:$PATH"
    grep -q '/usr/local/go/bin' /etc/profile || echo 'export PATH="/usr/local/go/bin:$PATH"' >> /etc/profile
fi
export PATH="/usr/local/go/bin:$PATH"

# دریافت یا آپدیت کد از گیت‌هاب (بدون دست زدن به config.json و data/)
if [ -d "$INSTALL_DIR/.git" ]; then
    echo "🔄 Updating repository..."
    cd "$INSTALL_DIR"
    git fetch --all
    git reset --hard origin/main
else
    echo "📥 Cloning repository..."
    git clone "$REPO_URL" "$INSTALL_DIR"
    cd "$INSTALL_DIR"
fi

echo "🔨 Building guard-sub..."
CGO_ENABLED=0 go build -o "$INSTALL_DIR/guard-sub-app" .

mkdir -p "$INSTALL_DIR/data"

# تنظیم اولیه فقط اگر config.json وجود ندارد
if [ ! -f "$INSTALL_DIR/config.json" ]; then
    read -rp "🌐 دامنه ساب اختصاصی (مثال: sub2.example.com): " SUB_DOMAIN
    read -rp "🛡️ آدرس پنل گارد (مثال: https://dash.example.com): " GUARD_URL
    read -rp "🔑 Guard X-API-Key: " GUARD_KEY
    read -rp "🏷️ نام برند [Oklavpn]: " BRAND_NAME
    BRAND_NAME=${BRAND_NAME:-Oklavpn}
    read -rp "👤 نام کاربری ادمین [admin]: " ADMIN_USER
    ADMIN_USER=${ADMIN_USER:-admin}
    read -rp "🔒 رمز عبور ادمین (خالی = تولید خودکار): " ADMIN_PASS
    if [ -z "$ADMIN_PASS" ]; then
        ADMIN_PASS=$(openssl rand -hex 8)
    fi
    API_KEY=$(openssl rand -hex 24)

    GUARD_URL="${GUARD_URL%/}"
    cat > "$INSTALL_DIR/config.json" <<EOF
{
  "port": "$APP_PORT",
  "domain": "https://$SUB_DOMAIN",
  "brand_name": "$BRAND_NAME",
  "support_url": "",
  "update_interval": 12,
  "guard_url": "$GUARD_URL",
  "guard_api_key": "$GUARD_KEY",
  "admin_user": "$ADMIN_USER",
  "admin_pass": "$ADMIN_PASS",
  "api_key": "$API_KEY"
}
EOF
    chmod 600 "$INSTALL_DIR/config.json"

    # تنظیم Nginx
    cat > "/etc/nginx/sites-available/$SERVICE_NAME" <<EOF
server {
    listen 80;
    server_name $SUB_DOMAIN;

    location / {
        proxy_pass http://127.0.0.1:$APP_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_read_timeout 30s;
    }
}
EOF
    ln -sf "/etc/nginx/sites-available/$SERVICE_NAME" "/etc/nginx/sites-enabled/$SERVICE_NAME"
    nginx -t && systemctl reload nginx

    echo "🔒 Issuing SSL certificate via Certbot..."
    certbot --nginx -d "$SUB_DOMAIN" --non-interactive --agree-tos --register-unsafely-without-email --redirect || \
        echo "⚠️ صدور SSL ناموفق بود؛ بعد از ست شدن DNS دستور زیر را بزنید: certbot --nginx -d $SUB_DOMAIN"

    echo ""
    echo "=================================================="
    echo "✅ نصب با موفقیت انجام شد!"
    echo "🌐 پنل مدیریت: https://$SUB_DOMAIN/admin"
    echo "👤 یوزرنیم: $ADMIN_USER"
    echo "🔒 پسورد:   $ADMIN_PASS"
    echo "🔌 کلید API (برای اتصال بعدی به VPNShop): $API_KEY"
    echo "=================================================="
fi

# ساخت و فعال‌سازی سرویس systemd
cat > "/etc/systemd/system/$SERVICE_NAME.service" <<EOF
[Unit]
Description=Guard Dedicated Subscription Service
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/guard-sub-app
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl restart "$SERVICE_NAME"
systemctl status "$SERVICE_NAME" --no-pager -l
