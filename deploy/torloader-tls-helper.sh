#!/usr/bin/env bash
# TorLoader Privileged TLS Helper (installed to /usr/local/sbin/torloader-tls-helper, root:root 0755)
# Strictly scoped subcommands for custom certificate installation & Let's Encrypt (Certbot) management.
set -euo pipefail

SSL_DIR="/etc/ssl/torloader"
TARGET_CRT="${SSL_DIR}/torloader.crt"
TARGET_KEY="${SSL_DIR}/torloader.key"
NGINX_SITE="/etc/nginx/sites-available/torloader-tls"
NGINX_LINK="/etc/nginx/sites-enabled/torloader-tls"
WEBROOT="/var/www/html"

is_valid_domain() {
  [[ "$1" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]]
}

is_valid_email() {
  [[ "$1" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]]
}

is_allowed_cert_path() {
  local p="$1"
  [[ "$p" =~ ^/home/[^/]+/torloader/instance/ssl/staging/[a-zA-Z0-9._-]+$ ]] || \
  [[ "$p" =~ ^/opt/torloader/instance/ssl/staging/[a-zA-Z0-9._-]+$ ]] || \
  [[ "$p" =~ ^/etc/letsencrypt/live/[a-zA-Z0-9.-]+/(fullchain|privkey)\.pem$ ]]
}

install_pair() {
  local src_crt="$1"
  local src_key="$2"
  local bak_crt=""
  local bak_key=""

  if ! is_allowed_cert_path "$src_crt" || ! is_allowed_cert_path "$src_key"; then
    echo "ERROR: Certificate/key path is outside allowed staging directories." >&2
    exit 2
  fi
  if [ ! -f "$src_crt" ] || [ ! -f "$src_key" ]; then
    echo "ERROR: Source certificate or key file does not exist." >&2
    exit 2
  fi

  openssl x509 -in "$src_crt" -noout >/dev/null 2>&1 || { echo "ERROR: Invalid X.509 certificate PEM." >&2; exit 3; }
  openssl pkey -in "$src_key" -noout >/dev/null 2>&1 || { echo "ERROR: Invalid private key PEM." >&2; exit 3; }

  local c_pub k_pub
  c_pub="$(openssl x509 -in "$src_crt" -pubkey -noout | openssl sha256)"
  k_pub="$(openssl pkey -in "$src_key" -pubout | openssl sha256)"
  if [ "$c_pub" != "$k_pub" ]; then
    echo "ERROR: Certificate public key does not match private key." >&2
    exit 3
  fi

  mkdir -p "$SSL_DIR"
  if [ -f "$TARGET_CRT" ]; then
    bak_crt="$(mktemp /tmp/tl_crt_bak.XXXXXX)"
    cp "$TARGET_CRT" "$bak_crt"
  fi
  if [ -f "$TARGET_KEY" ]; then
    bak_key="$(mktemp /tmp/tl_key_bak.XXXXXX)"
    cp "$TARGET_KEY" "$bak_key"
  fi

  cp "$src_crt" "$TARGET_CRT"
  cp "$src_key" "$TARGET_KEY"
  chmod 644 "$TARGET_CRT"
  chmod 600 "$TARGET_KEY"
  chown root:root "$TARGET_CRT" "$TARGET_KEY"

  if command -v nginx >/dev/null 2>&1; then
    if nginx -t; then
      systemctl reload-or-restart nginx
    else
      echo "ERROR: nginx -t failed — rolling back previous certificate!" >&2
      [ -n "$bak_crt" ] && cp "$bak_crt" "$TARGET_CRT"
      [ -n "$bak_key" ] && cp "$bak_key" "$TARGET_KEY"
      chmod 644 "$TARGET_CRT" 2>/dev/null || true
      chmod 600 "$TARGET_KEY" 2>/dev/null || true
      rm -f "${bak_crt:-}" "${bak_key:-}"
      exit 4
    fi
  fi

  rm -f "${bak_crt:-}" "${bak_key:-}"
  echo "OK: Installed certificate to ${TARGET_CRT} and reloaded Nginx."
}

sync_latest_letsencrypt_cert() {
  local domain="$1"
  local le_crt="/etc/letsencrypt/live/${domain}/fullchain.pem"
  local le_key="/etc/letsencrypt/live/${domain}/privkey.pem"
  if [ -f "$le_crt" ] && [ -f "$le_key" ]; then
    install_pair "$le_crt" "$le_key"
  fi
}

cmd="${1:-}"
case "$cmd" in
  install-cert)
    if [ "$#" -ne 3 ]; then
      echo "Usage: $0 install-cert <cert_path> <key_path>" >&2
      exit 1
    fi
    install_pair "$2" "$3"
    ;;

  issue-letsencrypt)
    if [ "$#" -ne 6 ]; then
      echo "Usage: $0 issue-letsencrypt <domain> <email> <staging:0|1> <method:webroot|standalone> <tls_port>" >&2
      exit 1
    fi
    domain="$2"
    email="$3"
    staging="$4"
    method="$5"
    tls_port="$6"

    is_valid_domain "$domain" || { echo "ERROR: Invalid domain name." >&2; exit 2; }
    is_valid_email "$email" || { echo "ERROR: Invalid email address." >&2; exit 2; }
    [[ "$staging" == "0" || "$staging" == "1" ]] || { echo "ERROR: staging must be 0 or 1." >&2; exit 2; }
    [[ "$method" == "webroot" || "$method" == "standalone" ]] || { echo "ERROR: method must be webroot or standalone." >&2; exit 2; }
    [[ "$tls_port" =~ ^[0-9]+$ ]] && [ "$tls_port" -ge 1 ] && [ "$tls_port" -le 65535 ] || { echo "ERROR: Invalid TLS port." >&2; exit 2; }

    command -v certbot >/dev/null 2>&1 || { echo "ERROR: certbot is not installed. Run: sudo apt-get install -y certbot" >&2; exit 5; }

    cb_args=(certonly --non-interactive --agree-tos -m "$email" -d "$domain" --keep-until-expiring)
    if [ "$staging" = "1" ]; then
      cb_args+=(--staging)
    fi
    if [ "$method" = "webroot" ]; then
      mkdir -p "$WEBROOT"
      cb_args+=(--webroot -w "$WEBROOT")
    else
      cb_args+=(--standalone)
    fi

    certbot "${cb_args[@]}"
    sync_latest_letsencrypt_cert "$domain"

    # Install renewal deploy hook so automatic certbot.timer renewals update /etc/ssl/torloader/ & reload Nginx
    hook_dir="/etc/letsencrypt/renewal-hooks/deploy"
    mkdir -p "$hook_dir"
    cat > "${hook_dir}/torloader-sync.sh" << HOOK
#!/usr/bin/env bash
set -euo pipefail
if [ -f "/etc/letsencrypt/live/${domain}/fullchain.pem" ] && [ -f "/etc/letsencrypt/live/${domain}/privkey.pem" ]; then
  /usr/local/sbin/torloader-tls-helper install-cert "/etc/letsencrypt/live/${domain}/fullchain.pem" "/etc/letsencrypt/live/${domain}/privkey.pem"
fi
HOOK
    chmod 755 "${hook_dir}/torloader-sync.sh"
    systemctl enable --now certbot.timer >/dev/null 2>&1 || true
    echo "OK: Let's Encrypt certificate issued and auto-renewal hook enabled for ${domain}."
    ;;

  renew-letsencrypt)
    command -v certbot >/dev/null 2>&1 || { echo "ERROR: certbot is not installed." >&2; exit 5; }
    certbot renew --non-interactive
    if [ -d /etc/letsencrypt/live ]; then
      latest_crt="$(find /etc/letsencrypt/live -maxdepth 2 -name fullchain.pem 2>/dev/null | head -n 1 || true)"
      if [ -n "$latest_crt" ]; then
        dname="$(basename "$(dirname "$latest_crt")")"
        sync_latest_letsencrypt_cert "$dname"
      fi
    fi
    echo "OK: Renewal check completed."
    ;;

  status)
    echo "certbot=$(command -v certbot || echo missing)"
    echo "nginx=$(command -v nginx || echo missing)"
    echo "cert_exists=$([ -f "$TARGET_CRT" ] && echo yes || echo no)"
    ;;

  *)
    echo "ERROR: Unknown subcommand. Allowed: install-cert | issue-letsencrypt | renew-letsencrypt | status" >&2
    exit 1
    ;;
esac
