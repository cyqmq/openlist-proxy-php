# OpenList Proxy — PHP 移植版

将 [OpenList-Proxy](https://github.com/OpenListTeam/OpenList-Proxy)（官方 Go 二进制 / Cloudflare Worker）移植到 PHP 的实现。
用于代理 OpenList 的下载流量，把下载流量与主服务器流量隔离，降低主服务器流量消耗或加速下载。

## 特性

- **签名算法与官方完全一致**：HMAC-SHA256 + URL-safe Base64（含 `=` 填充），与 OpenList `pkg/sign` 及官方文档公式一致。
- **支持 `DISABLE_SIGN`**：可关闭签名验证（谨慎使用）。
- **CORS / OPTIONS 预检**：与 Cloudflare Worker 版行为一致。
- **流式转发**：文件内容流式回传，支持断点续传（`Range` 头透传）。
- **多 worker 并发**：使用 PHP 内置服务器的 `PHP_CLI_SERVER_WORKERS`。
- **零依赖**：仅需 PHP 7.4+，无需 Composer、无需扩展（`openssl` 非必需，用于 `hash_hmac` 由 PHP 核心提供）。

## 工作原理

```
客户端 ──> PHP Proxy ──(POST /api/fs/link + Authorization: TOKEN)──> OpenList
              │                                                       │
              │◄────────── 返回真实下载地址 (data.url + data.header) ──┘
              │
              └──(GET 真实下载地址 + data.header)──> 文件存储服务
                        ◄────────── 文件内容流式转发 ──────────
```

Proxy 先校验签名与过期时间，再向 OpenList 请求文件真实地址，最后请求存储服务并转发内容给客户端。

## 快速开始

### 直接运行（自动启动内置服务器，推荐）

```bash
php openlist-proxy.php -address https://your-openlist.com -token YOUR_TOKEN
# 默认监听 0.0.0.0:5243，可用 -port / -bind 修改
```

### 通过 PHP 内置服务器运行

```bash
ADDRESS=https://your-openlist.com TOKEN=YOUR_TOKEN \
php -S 0.0.0.0:5243 openlist-proxy.php
```

Windows (cmd)：

```bat
set ADDRESS=https://your-openlist.com
set TOKEN=YOUR_TOKEN
php -S 0.0.0.0:5243 openlist-proxy.php
```

> 建议设置 `PHP_CLI_SERVER_WORKERS` 以支持并发下载，脚本默认在直接运行模式下自动设置为 4，可通过 `-workers` 调整。
>
> ⚠️ **注意**：PHP 内置服务器在 **Windows 上不支持多 worker**（`forking is not supported on this platform`，单线程处理请求）。
> 生产环境或有高并发需求时，请使用 **nginx / Apache + php-fpm** 将本文件作为前端控制器运行，或在 Linux/macOS 上运行以获得多 worker。
> PHP 内置服务器本身是开发用途，不建议直接暴露到公网。

### 部署到 Apache / nginx (php-fpm)

将该文件作为所有请求的入口（前端控制器 / `location / { try_files ... }` 或 `RewriteRule . openlist-proxy.php`），
并通过环境变量（或 `setenv` / `fastcgi_param`）注入 `ADDRESS`、`TOKEN`、`DISABLE_SIGN`。

## 参数

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `-address` | `ADDRESS` | （必填） | OpenList 地址，末尾不要带 `/` |
| `-token` | `TOKEN` | （必填） | OpenList 的 API 令牌（管理界面「设置→其他」处，长期有效） |
| `-port` | `PORT` | `5243` | 代理监听端口 |
| `-bind` | `BIND` | `0.0.0.0` | 绑定地址 |
| `-disable-sign` | `DISABLE_SIGN` | `false` | 关闭签名验证（会绕过 OpenList 自身的签名，慎用） |
| `-https` | `HTTPS` | `false` | 使用 HTTPS（需前置反向代理终止 TLS） |
| `-cert` | `CERT` | `server.crt` | 证书文件（保留以兼容 Go 版参数） |
| `-key` | `KEY` | `server.key` | 私钥文件（保留以兼容 Go 版参数） |
| `-workers` | `PHP_CLI_SERVER_WORKERS` | `4` | 内置服务器并发 worker 数 |
| `-timeout` | `TIMEOUT` | `86400` | 套接字超时（秒） |
| `-help` | — | — | 显示帮助 |
| `-version` | — | — | 显示版本 |

### 在 OpenList 中配置

1. 获取管理员令牌：OpenList 管理界面 → 「设置 → 其他」最下方（长期有效，具有全部权限）。
2. 在「设置 → 其他」的 **下载代理 URL** 中填入 `http://你的代理地址`（末尾不带 `/`），
   并启用 Web 代理 / Webdav 策略的「使用代理 URL」。
3. 代理会在下载时收到 `PROXY_URL/path?sign=...` 请求，校验通过后完成转发。

### 签名计算（官方公式，已完整实现）

```js
const to_sign = `${path}:${expireTimeStamp}`
const _sign   = safeBase64(hmac_sha256(to_sign, TOKEN))   // URL-safe base64，含 "=" 填充
const sign    = `${_sign}:${expireTimeStamp}`
```

`expire` 为 Unix 时间戳（秒），`0` 表示永不过期。校验时若 `expire < now && expire != 0` 视为过期。

## HTTPS 说明

PHP 内置服务器不支持 TLS。需要 HTTPS 时，请在前置的 nginx / caddy 上终止 TLS，再反向代理到本服务（与官方「反向代理」建议一致）。
`-https` / `-cert` / `-key` 参数保留以兼容 Go 版命令行，但仅作为提示，实际 TLS 由反向代理处理。

## Docker

```bash
docker build -t openlist-proxy-php .
docker run -d --name openlist-proxy-php -p 5243:5243 \
  -e ADDRESS=https://your-openlist.com -e TOKEN=YOUR_TOKEN \
  openlist-proxy-php
```

## 许可证

GPL-3.0，与上游 [OpenList-Proxy](https://github.com/OpenListTeam/OpenList-Proxy) 一致。
