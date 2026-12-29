#!/bin/sh
# OpenList Proxy - PHP launcher (Linux/macOS)
set -e

: "${ADDRESS:?ADDRESS is required}"
: "${TOKEN:?TOKEN is required}"

exec php openlist-proxy.php -address "$ADDRESS" -token "$TOKEN" "$@"
