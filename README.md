# OpenList Proxy — PHP 移植版

将 [OpenList-Proxy](https://github.com/OpenListTeam/OpenList-Proxy)（官方 Go 二进制 / Cloudflare Worker）移植到 PHP 的实现。
用于代理 OpenList 的下载流量，把下载流量与主服务器流量隔离，降低主服务器流量消耗或加速下载。

## 特性

- **签名算法与官方完全一致**：HMAC-SHA256 + URL-safe Base64（含 `=` 填充），与 OpenList `pkg/sign` 及官方文档公式一致。
- **纯 PHP 独立并发服务器**（默认）：非阻塞 `stream_select` 事件循环，**单进程内并发处理多连接**（Windows/Linux 均生效），行为等价 Go 二进制。
- **原生 HTTPS/TLS**：`-https -cert server.crt -key server.key` 即可提供 TLS（需 PHP openssl 扩展）。
- **支持 `DISABLE_SIGN`**：可关闭签名验证（谨慎使用）。
- **CORS / OPTIONS 预检、断点续传（`Range`→`206` 透传）、`data.header` 转发、重定向跟随**。
- **流式转发**：文件内容流式回传，支持大文件（已验证 5MB 逐字节一致）。
- **零 Composer 依赖**：仅需 PHP 7.4+（TLS 需 `openssl` 扩展）。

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

### 独立服务器（推荐，等价 Go 二进制）

```bash
php openlist-proxy.php -address https://your-openlist.com -token YOUR_TOKEN
# 默认监听 0.0.0.0:5243，可 -port / -bind 修改；单进程内并发，无需 php -S
```

### 启用 HTTPS/TLS（原生）

```bash
php openlist-proxy.php -address https://your-openlist.com -token YOUR_TOKEN \
     -https -cert server.crt -key server.key
# 需 PHP openssl 扩展；生成自签名证书可参考下文
```

### PHP 内置服务器路由模式（可选）

```bash
ADDRESS=https://your-openlist.com TOKEN=YOUR_TOKEN \
php -S 0.0.0.0:5243 openlist-proxy.php
```

> 内置服务器为开发用途、单线程（Windows 不支持多 worker）。生产或高并发请优先使用上面的**独立服务器**，
> 或将本文件作为 **nginx/Apache + php-fpm** 的前端控制器。

### 部署到 Apache / nginx (php-fpm)

将该文件作为所有请求的入口（前端控制器），并通过环境变量（或 `setenv` / `fastcgi_param`）注入 `ADDRESS`、`TOKEN`、`DISABLE_SIGN`。

## 参数

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `-address` | `ADDRESS` | （必填） | OpenList 地址，末尾不要带 `/` |
| `-token` | `TOKEN` | （必填） | OpenList 的 API 令牌（管理界面「设置→其他」处，长期有效） |
| `-port` | `PORT` | `5243` | 监听端口 |
| `-bind` | `BIND` | `0.0.0.0` | 绑定地址 |
| `-https` | `HTTPS` | `false` | 启用原生 HTTPS/TLS（需 openssl） |
| `-cert` | `CERT` | `server.crt` | TLS 证书文件 |
| `-key` | `KEY` | `server.key` | TLS 私钥文件 |
| `-disable-sign` | `DISABLE_SIGN` | `false` | 关闭签名验证（会绕过 OpenList 自身的签名，慎用） |
| `-timeout` | `TIMEOUT` | `30` | `/api/fs/link` 请求超时（秒） |
| `-help` | — | — | 显示帮助 |
| `-version` | — | — | 显示版本 |

> `PHP_CLI_SERVER_WORKERS` 仅在使用 `php -S` 路由模式时生效；独立服务器本身单进程并发，无需该设置。

### 在 OpenList 中配置

1. 获取管理员令牌：OpenList 管理界面 → 「设置 → 其他」最下方（长期有效，具有全部权限）。
2. 在「设置 → 其他」的 **下载代理 URL** 中填入 `http(s)://你的代理地址`（末尾不带 `/`），
   并启用 Web 代理 / Webdav 策略的「使用代理 URL」。
3. 代理会在下载时收到 `PROXY_URL/path?sign=...` 请求，校验通过后完成转发。

### 签名计算（官方公式，已完整实现）

```js
const to_sign = `${path}:${expireTimeStamp}`
const _sign   = safeBase64(hmac_sha256(to_sign, TOKEN))   // URL-safe base64，含 "=" 填充
const sign    = `${_sign}:${expireTimeStamp}`
```

`expire` 为 Unix 时间戳（秒），`0` 表示永不过期。校验时若 `expire < now && expire != 0` 视为过期。

## 生成自签名证书（测试用）

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout server.key -out server.crt -days 365 -subj "/CN=localhost"
# 或使用 PHP openssl 扩展生成的证书
```

## Docker

```bash
docker build -t openlist-proxy-php .
docker run -d --name openlist-proxy-php -p 5243:5243 \
  -e ADDRESS=https://your-openlist.com -e TOKEN=YOUR_TOKEN \
  openlist-proxy-php
```

## 与原版的差异

- ✅ 核心代理逻辑、签名算法、CORS、Range、头转发、重定向、并发、TLS 均与 Go 原版等价。
- 错误文案：PHP 版采用 Worker JS 的 `sign mismatch`（Go 为 `sign invalid`）；均为提示信息，不影响功能。
- 交付形态：Go 产出跨平台静态二进制；PHP 需要 PHP 运行时（含 openssl）或 Docker 镜像。

## 许可证

GPL-3.0，与上游 [OpenList-Proxy](https://github.com/OpenListTeam/OpenList-Proxy) 一致。
