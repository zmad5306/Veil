#!/usr/bin/env bash
set -euo pipefail

# Runs once after Nextcloud finishes headless installation inside Docker.
# Provisions a dedicated non-admin `veil_dev` account and `/Veil` folder so
# WebDAV and sync-folder tests work out of the box without touching the admin user.

DEV_USER="${NEXTCLOUD_DEV_USER:-veil_dev}"
DEV_PASS="${NEXTCLOUD_DEV_PASSWORD:-veil_dev_user_pass}"

if ! php /var/www/html/occ user:info "$DEV_USER" >/dev/null 2>&1; then
  OC_PASS="$DEV_PASS" php /var/www/html/occ user:add \
    --password-from-env \
    --display-name="Veil Dev User" \
    "$DEV_USER"
fi

VEIL_DIR="/var/www/html/data/${DEV_USER}/files/Veil"
mkdir -p "$VEIL_DIR"
chown -R www-data:www-data "/var/www/html/data/${DEV_USER}/files"
php /var/www/html/occ files:scan --path="/${DEV_USER}/files/Veil" >/dev/null 2>&1 || true

echo "Provisioned Nextcloud dev user '${DEV_USER}' with WebDAV folder /Veil"
