# OpenList Proxy - PHP 移植版 Docker 镜像
FROM php:8.2-cli

COPY openlist-proxy.php /app/openlist-proxy.php
WORKDIR /app

ENV PHP_CLI_SERVER_WORKERS=4

EXPOSE 5243

# 通过环境变量注入 ADDRESS / TOKEN / DISABLE_SIGN
CMD ["php", "openlist-proxy.php"]
