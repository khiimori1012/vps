#!/bin/sh
set -eu
case "${RENEWED_LINEAGE:-}" in
    /etc/letsencrypt/live/drop.example.com) nginx -t && systemctl reload nginx ;;
esac
