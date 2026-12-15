#!/usr/bin/env bash
# setup.sh — Bootstrap the self-contained lab for the health-check disable-plugin-hash finding.
# Run from this directory, AFTER `docker compose up -d`.
#
# What it builds:
#   * WordPress core (admin/admin)
#   * health-check 1.7.1          (the subject of the finding)
#   * two-factor 0.17.0           (an EXAMPLE security plugin, present so there is a
#                                  security plugin for the gate to disable)
#   * the health-check MU (must-use) plugin deployed, and the loopback hash generated
#     exactly as the plugin does: md5( rand() )
set -euo pipefail

CLI="docker compose exec -T wpcli"
WP="$CLI wp"

HC_VERSION="1.7.1"
TF_VERSION="0.17.0"

echo "[*] Waiting for WordPress files to be ready..."
until $CLI test -f /var/www/html/wp-includes/version.php 2>/dev/null; do
  sleep 2
done

echo "[*] Installing WordPress core..."
$WP core install \
  --url="http://localhost:8080" \
  --title="Health-Check PoC Lab" \
  --admin_user=admin \
  --admin_password=admin \
  --admin_email=admin@lab.local \
  --skip-email

echo "[*] Installing & activating health-check ${HC_VERSION} (from wordpress.org)..."
$WP plugin install health-check --version="${HC_VERSION}" --activate --force

echo "[*] Installing & activating two-factor ${TF_VERSION} (example security plugin, from wordpress.org)..."
$WP plugin install two-factor --version="${TF_VERSION}" --activate --force

# --- Deploy the health-check MU plugin (this is what health-check installs when a
#     loopback / troubleshooting test starts; it loads before every other plugin). ---
echo "[*] Deploying the health-check MU plugin into mu-plugins/..."
$CLI mkdir -p /var/www/html/wp-content/mu-plugins
$CLI cp \
  /var/www/html/wp-content/plugins/health-check/mu-plugin/health-check-troubleshooting-mode.php \
  /var/www/html/wp-content/mu-plugins/health-check-troubleshooting-mode.php

# --- Generate the loopback hash the SAME way the plugin does: md5( rand() ).
#     Using WP-CLI eval so the value genuinely comes from PHP's rand(). ---
echo "[*] Generating the loopback hash (md5(rand())) exactly as the plugin does..."
$WP eval '
  $hash = md5( rand() );
  update_option( "health-check-disable-plugin-hash", $hash );
  echo "HASH=$hash\n";
'
HASH=$($WP option get health-check-disable-plugin-hash)

echo ""
echo "============================================"
echo "  Lab ready"
echo "============================================"
echo "  WordPress:          http://localhost:8080"
echo "  Admin:              admin / admin"
echo ""
echo "  health-check-disable-plugin-hash = $HASH"
echo "  (also stored in wp_options)"
echo ""
echo "  Next:"
echo "    python3 throughput_probe.py 5 20                 # no-rate-limit evidence"
echo "    python3 poc_online_bruteforce.py --host localhost:8080 --threads 32"
echo "============================================"
