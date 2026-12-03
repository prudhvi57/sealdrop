#!/bin/sh
# Daily SealDrop backup for the Docker setup (docs/INSTALL_GUIDE.md, section F).
# Stops the app for a few seconds so the database is copied in a clean state,
# writes backups/sealdrop-YYYY-MM-DD.tgz next to this script and keeps the last 14.
# Copy the backups folder off the server too (object storage, another machine).
set -eu
cd "$(dirname "$0")"
mkdir -p backups
VOLUME="$(docker volume ls -q | grep -E '(^|_)sealdrop-data$' | head -n 1)"
if [ -z "$VOLUME" ]; then echo "SealDrop data volume not found" >&2; exit 1; fi
docker compose stop sealdrop >/dev/null
trap 'docker compose start sealdrop >/dev/null' EXIT
docker run --rm -v "$VOLUME":/data:ro -v "$PWD/backups":/backup alpine \
  tar czf "/backup/sealdrop-$(date +%F).tgz" -C /data .
ls -1t backups/sealdrop-*.tgz | tail -n +15 | xargs -r rm -f
echo "Backup written: backups/sealdrop-$(date +%F).tgz"
