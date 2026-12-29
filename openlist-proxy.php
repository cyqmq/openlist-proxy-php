<?php
/**
 * OpenList Proxy — PHP 移植版
 *
 * 用于代理 OpenList 的下载流量，将下载流量与主服务器流量隔离。
 * 本文件是官方 OpenList-Proxy (Go) 与 Cloudflare Worker (JS) 的等价移植，
 * 签名算法（HMAC-SHA256 + URL-safe base64）与 OpenList 的 sign 包完全一致。
 *
 * 运行方式：
 *   1) 纯 PHP 独立并发服务器（默认，推荐，等价 Go 二进制）：
 *        php openlist-proxy.php -address https://your-openlist.com -token YOUR_TOKEN
 *      支持多连接并发（非阻塞 stream_select，Windows/Linux 均生效）；
 *      加 -https -cert server.crt -key server.key 可原生提供 HTTPS/TLS。
 *
 *   2) PHP 内置服务器路由模式：
 *        set ADDRESS=https://your-openlist.com
 *        set TOKEN=YOUR_TOKEN
 *        php -S 0.0.0.0:5243 openlist-proxy.php
 *
 *   3) 部署在 Apache / nginx (php-fpm) 时，将该文件作为所有请求的入口（前端控制器）。
 *
 * 许可证：GPL-3.0（与上游 OpenList-Proxy 一致）。
 */

declare(strict_types=1);

// ============================================================
//  常量与版本
// ============================================================
const PROXY_VERSION = '1.1.0';
const DEFAULT_TIMEOUT = 86400;     // 路由器（php -S）流式下载无超时
const LINK_TIMEOUT = 30;           // /api/fs/link 请求超时（秒）
const LINK_BACKPRESSURE = 262144;  // 客户端写缓冲背压阈值（256 KiB）
const MAX_REDIRECTS = 10;
const MAX_HEADER_BYTES = 131072;   // 上游响应头上限

// 转发到上游时跳过的逐跳头
const SKIP_FORWARD_HEADERS = ['host', 'connection', 'content-length', 'transfer-encoding', 'keep-alive', 'proxy-connection', 'upgrade', 'accept-encoding'];

// ============================================================
//  配置
// ============================================================

function env_bool(string $val, bool $default = false): bool
{
    if ($val === '') {
        return $default;
    }
    $v = strtolower(trim($val));
    return in_array($v, ['1', 'true', 'yes', 'on'], true);
}

function config_from_env(): array
{
    return [
        'address'      => (string) getenv('ADDRESS'),
        'token'        => (string) getenv('TOKEN'),
        'disable_sign' => env_bool((string) getenv('DISABLE_SIGN'), false),
        'port'         => (int) (getenv('PORT') ?: 5243),
        'bind'         => (string) (getenv('BIND') ?: '0.0.0.0'),
        'https'        => env_bool((string) getenv('HTTPS'), false),
        'cert'         => (string) (getenv('CERT') ?: 'server.crt'),
        'key'          => (string) (getenv('KEY') ?: 'server.key'),
        'workers'      => (int) (getenv('PHP_CLI_SERVER_WORKERS') ?: 4),
        'timeout'      => (int) (getenv('TIMEOUT') ?: DEFAULT_TIMEOUT),
        'help'         => false,
        'version'      => false,
    ];
}

function parse_cli_args(array $argv): array
{
    $cfg = config_from_env();
    $n   = count($argv);

    for ($i = 1; $i < $n; $i++) {
        $arg = (string) $argv[$i];

        if ($arg === '-help' || $arg === '--help' || $arg === '-h') {
            $cfg['help'] = true;
            continue;
        }
        if ($arg === '-version' || $arg === '--version') {
            $cfg['version'] = true;
            continue;
        }
        if (strpos($arg, '-') !== 0) {
            continue;
        }

        $name  = ltrim($arg, '-');
        $value = true;
        if ($i + 1 < $n && strpos((string) $argv[$i + 1], '-') !== 0) {
            $value = (string) $argv[++$i];
        }

        switch ($name) {
            case 'address':
                $cfg['address'] = $value;
                break;
            case 'token':
                $cfg['token'] = $value;
                break;
            case 'port':
                $cfg['port'] = (int) $value;
                break;
            case 'bind':
                $cfg['bind'] = $value;
                break;
            case 'https':
                $cfg['https'] = $value === true || env_bool((string) $value);
                break;
            case 'disable-sign':
                $cfg['disable_sign'] = $value === true || env_bool((string) $value);
                break;
            case 'cert':
                $cfg['cert'] = $value;
                break;
            case 'key':
                $cfg['key'] = $value;
                break;
            case 'workers':
                $cfg['workers'] = (int) $value;
                break;
            case 'timeout':
                $cfg['timeout'] = (int) $value;
                break;
        }
    }

    return $cfg;
}

function print_help(): void
{
    $lines = [
        'OpenList-Proxy (PHP) - proxy OpenList download traffic',
        '',
        'Usage: php openlist-proxy.php [options]',
        '  or:  php -S 0.0.0.0:5243 openlist-proxy.php',
        '',
        'Options:',
        '  -address string     openlist address (env ADDRESS)',
        '  -token string       openlist token (env TOKEN)',
        '  -port int           proxy port, default 5243 (env PORT)',
        '  -bind string        bind address, default 0.0.0.0 (env BIND)',
        '  -https              serve https (TLS) using cert/key',
        '  -cert string        cert file (default "server.crt")',
        '  -key string         key file (default "server.key")',
        '  -disable-sign       disable signature verification',
        '  -timeout int        link request timeout in seconds, default 30',
        '  -help               show help',
        '  -version            show version and exit',
        '',
        'Standalone server is concurrent (non-blocking event loop) and supports TLS natively.',
        'Environment variables: ADDRESS, TOKEN, DISABLE_SIGN, PORT, BIND, HTTPS, CERT, KEY, TIMEOUT',
    ];
    echo implode(PHP_EOL, $lines), PHP_EOL;
}

// ============================================================
//  签名验证（HMAC-SHA256 + URL-safe base64）
// ============================================================

function hmac_sign(string $data, int $expire, string $token): string
{
    $digest = hash_hmac('sha256', $data . ':' . $expire, $token, true);
    $b64    = base64_encode($digest);
    $safe   = strtr($b64, '+/', '-_'); // URL-safe 字母表，保留 "=" 填充
    return $safe . ':' . $expire;
}

function verify_sign(string $data, string $sign, string $token, bool $disabled): ?string
{
    if ($disabled) {
        return null;
    }
    if ($sign === '') {
        return 'sign missing';
    }

    $pos = strrpos($sign, ':');
    if ($pos === false) {
        return 'expire missing';
    }

    $expireStr = substr($sign, $pos + 1);
    if ($expireStr === '') {
        return 'expire missing';
    }
    if (!ctype_digit($expireStr)) {
        return 'expire invalid';
    }

    $expire = (int) $expireStr;
    // expire == 0 表示永不过期；expire < now 且非 0 表示已过期
    if ($expire < time() && $expire !== 0) {
        return 'sign expired';
    }

    $right = hmac_sign($data, $expire, $token);
    if (!hash_equals($right, $sign)) {
        return 'sign mismatch';
    }

    return null;
}

// ============================================================
//  响应辅助（路由模式）
// ============================================================

function send_error(int $code, string $message): void
{
    if (!headers_sent()) {
        http_response_code(200);
        header('Content-Type: application/json;charset=UTF-8');
        header('Access-Control-Allow-Origin: *');
    }
    echo json_encode(['code' => $code, 'msg' => $message], JSON_UNESCAPED_UNICODE);
}

function parse_status_line(string $line): int
{
    if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
        return (int) $m[1];
    }
    return 200;
}

function status_text(int $code): string
{
    static $map = [
        100 => 'Continue', 101 => 'Switching Protocols',
        200 => 'OK', 201 => 'Created', 204 => 'No Content', 206 => 'Partial Content',
        301 => 'Moved Permanently', 302 => 'Found', 303 => 'See Other', 307 => 'Temporary Redirect', 308 => 'Permanent Redirect',
        400 => 'Bad Request', 401 => 'Unauthorized', 403 => 'Forbidden', 404 => 'Not Found', 405 => 'Method Not Allowed',
        408 => 'Request Timeout', 413 => 'Payload Too Large', 414 => 'URI Too Long',
        429 => 'Too Many Requests',
        500 => 'Internal Server Error', 502 => 'Bad Gateway', 503 => 'Service Unavailable', 504 => 'Gateway Timeout',
    ];
    return $map[$code] ?? 'Status';
}

// ============================================================
//  OpenList 交互（阻塞，用于 /api/fs/link 小请求）
// ============================================================

/**
 * 向 OpenList 请求文件真实下载地址（POST /api/fs/link）。
 * @return array|null [code, message, url, header]
 */
function request_link(array $cfg, string $path): ?array
{
    $body = json_encode(['path' => $path], JSON_UNESCAPED_UNICODE);
    $url  = rtrim($cfg['address'], '/') . '/api/fs/link';

    $headerLines = [
        'Content-Type: application/json;charset=UTF-8',
        'Authorization: ' . $cfg['token'],
        'Content-Length: ' . strlen($body),
    ];

    $ctx = stream_context_create([
        'http' => [
            'method'        => 'POST',
            'header'        => implode("\r\n", $headerLines),
            'content'       => $body,
            'ignore_errors' => true,
            'follow_location' => 1,
            'timeout'       => LINK_TIMEOUT,
        ],
    ]);

    $fp = @fopen($url, 'r', false, $ctx);
    if ($fp === false) {
        return null;
    }
    $respBody = stream_get_contents($fp);
    fclose($fp);

    $data = json_decode((string) $respBody, true);
    if (!is_array($data)) {
        return null;
    }

    $code    = isset($data['code']) ? (int) $data['code'] : 500;
    $message = isset($data['message']) ? (string) $data['message'] : (isset($data['msg']) ? (string) $data['msg'] : '');
    $fileUrl = isset($data['data']['url']) ? (string) $data['data']['url'] : '';
    $header  = isset($data['data']['header']) && is_array($data['data']['header']) ? $data['data']['header'] : [];

    return [$code, $message, $fileUrl, $header];
}

// ============================================================
//  共享核心：解析下载（验签 + 取链接 + 合并头）
// ============================================================

/**
 * 合并客户端头与 OpenList 返回的 data.header（后者优先），并过滤逐跳头。
 */
function build_upstream_headers(array $clientHeaders, array $fileHeader): array
{
    $merged = [];
    foreach ($clientHeaders as $k => $v) {
        if (in_array(strtolower((string) $k), SKIP_FORWARD_HEADERS, true)) {
            continue;
        }
        if ($v === null || $v === '') {
            continue;
        }
        $merged[(string) $k] = is_array($v) ? implode(', ', $v) : (string) $v;
    }
    foreach ($fileHeader as $k => $v) {
        $merged[(string) $k] = is_array($v) ? implode(', ', $v) : (string) $v;
    }
    return $merged;
}

/**
 * 解析下载：校验签名、请求链接、返回上游地址与合并后的请求头。
 * @return array{ok:bool, code?:int, msg?:string, method?:string, url?:string, headers?:array}
 */
function resolve_download(array $cfg, string $method, string $path, array $clientHeaders, string $sign): array
{
    if (!$cfg['disable_sign']) {
        $err = verify_sign($path, $sign, $cfg['token'], false);
        if ($err !== null) {
            return ['ok' => false, 'code' => 401, 'msg' => $err];
        }
    }
    if ($cfg['address'] === '' || $cfg['token'] === '') {
        return ['ok' => false, 'code' => 500, 'msg' => 'address or token is not configured'];
    }

    $link = request_link($cfg, $path);
    if ($link === null) {
        return ['ok' => false, 'code' => 500, 'msg' => 'failed to request link from openlist'];
    }
    [$code, $message, $fileUrl, $fileHeader] = $link;
    if ((int) $code !== 200) {
        return ['ok' => false, 'code' => (int) $code, 'msg' => $message];
    }
    if ($fileUrl === '') {
        return ['ok' => false, 'code' => 500, 'msg' => 'empty file url'];
    }
    if (strpos($fileUrl, 'http') !== 0) {
        $fileUrl = 'http:' . $fileUrl;
    }

    return [
        'ok'      => true,
        'method'  => $method,
        'url'     => $fileUrl,
        'headers' => build_upstream_headers($clientHeaders, $fileHeader),
    ];
}

// ============================================================
//  路由模式（php -S / php-fpm 前端控制器）
// ============================================================

/**
 * 阻塞式流式转发（供路由模式使用）。
 */
function proxy_download(array $cfg, string $method, string $url, array $mergedHeaders): void
{
    $headerLines = [];
    foreach ($mergedHeaders as $k => $v) {
        $headerLines[] = (string) $k . ': ' . (string) $v;
    }

    $ctx = stream_context_create([
        'http' => [
            'method'          => $method,
            'header'          => implode("\r\n", $headerLines),
            'ignore_errors'   => true,
            'follow_location' => 1,
        ],
    ]);

    $fp = @fopen($url, 'r', false, $ctx);
    if ($fp === false) {
        send_error(500, 'failed to open upstream url');
        return;
    }

    $status      = 200;
    $respHeaders = [];
    if (isset($http_response_header) && is_array($http_response_header)) {
        $status = parse_status_line((string) ($http_response_header[0] ?? ''));
        foreach (array_slice($http_response_header, 1) as $line) {
            $idx = strpos((string) $line, ':');
            if ($idx === false) {
                continue;
            }
            $name  = trim(substr((string) $line, 0, $idx));
            $value = trim(substr((string) $line, $idx + 1));
            if ($name !== '') {
                $respHeaders[$name] = $value;
            }
        }
    }

    $skipResp = ['access-control-allow-origin', 'set-cookie', 'alt-svc', 'transfer-encoding', 'connection'];
    foreach ($respHeaders as $name => $value) {
        if (in_array(strtolower((string) $name), $skipResp, true)) {
            continue;
        }
        header((string) $name . ': ' . (string) $value, true);
    }

    header('Access-Control-Allow-Origin: *', true);
    header('Access-Control-Allow-Methods: GET, OPTIONS', true);
    header('Access-Control-Allow-Headers: range', true);

    http_response_code($status);

    if ($method === 'HEAD') {
        fclose($fp);
        return;
    }

    @fpassthru($fp);
    fclose($fp);
}

function handle_request(array $cfg): void
{
    $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));

    // CORS 预检请求
    if ($method === 'OPTIONS') {
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Allow-Methods: GET, HEAD, OPTIONS');
        header('Access-Control-Max-Age: 86400');
        $reqHeaders = (string) ($_SERVER['HTTP_ACCESS_CONTROL_REQUEST_HEADERS'] ?? '');
        if ($reqHeaders !== '') {
            header('Access-Control-Allow-Headers: ' . $reqHeaders);
        }
        http_response_code(204);
        return;
    }

    if ($cfg['address'] === '' || $cfg['token'] === '') {
        send_error(500, 'address or token is not configured');
        return;
    }

    $uri  = (string) ($_SERVER['REQUEST_URI'] ?? '/');
    $path = parse_url($uri, PHP_URL_PATH);
    $path = $path === null ? '/' : rawurldecode($path);

    $sign          = isset($_GET['sign']) ? (string) $_GET['sign'] : '';
    $clientHeaders = function_exists('getallheaders') ? (array) getallheaders() : [];

    $res = resolve_download($cfg, $method, $path, $clientHeaders, $sign);
    if (!$res['ok']) {
        send_error($res['code'], $res['msg']);
        return;
    }

    proxy_download($cfg, $res['method'], $res['url'], $res['headers']);
}

// ============================================================
//  纯 PHP 独立并发服务器（非阻塞 stream_select 事件循环）
// ============================================================

class ProxyClient
{
    /** @var resource */
    public $sock;
    /** @var array */
    public $cfg;
    /** @var int */
    public $id;

    // --- 客户端请求 ---
    public $phase = 'read';   // read | upstream | done
    public $rbuf = '';
    public $method = 'GET';
    public $path = '/';
    public $reqHeaders = [];
    public $reqBody = '';
    public $reqContentLength = 0;

    // --- 响应写缓冲 ---
    public $wbuf = '';
    public $respStarted = false;
    public $closeAfterFlush = false;
    public $deadline;

    // --- 上游 ---
    public $uSock = null;
    public $uUrl = '';
    public $uMethod = 'GET';
    public $uMergedHeaders = [];
    public $uReq = '';
    public $uSent = 0;
    public $uPhase = 'idle';   // connect | tls | send | headers | body
    public $uTls = false;
    public $uBuf = '';
    public $uStatus = 0;
    public $uHeaders = [];
    public $uBodyLen = -1;
    public $uChunked = false;
    public $uChunkRemain = -2; // -2 = 需要读 chunk size 行, -1 = 读数据, >=0 = 剩余数据字节
    public $uChunkBuf = '';
    public $uRedirects = 0;

    /** 服务器是否 TLS（需要为接受的连接做握手） */
    public $serverTls = false;
    /** 客户端握手是否未完成 */
    public $handshake = false;

    public function __construct($sock, array $cfg, bool $serverTls = false)
    {
        $this->sock     = $sock;
        $this->cfg      = $cfg;
        $this->id       = (int) $sock;
        $this->deadline = time() + 30;
        $this->serverTls = $serverTls;
        $this->handshake = $serverTls;
    }

    // ---------- 主循环回调 ----------

    public function onClientReadable(): void
    {
        if ($this->handshake) {
            $this->clientHandshakeStep();
            return;
        }
        if ($this->phase !== 'read') {
            @fread($this->sock, 65536);
            return;
        }
        $data = @fread($this->sock, 65536);
        if ($data === false) {
            $this->phase = 'done';
            return;
        }
        if ($data === '') {
            if (feof($this->sock)) {
                $this->phase = 'done';
            }
            return;
        }
        $this->rbuf .= $data;
        $this->deadline = time() + 30;
        $this->tryParseRequest();
    }

    public function onClientWritable(): void
    {
        if ($this->handshake) {
            $this->clientHandshakeStep();
            return;
        }
        $this->flushClient();
        if ($this->closeAfterFlush && $this->wbuf === '') {
            $this->phase = 'done';
        }
    }

    private function clientHandshakeStep(): void
    {
        $r = @stream_socket_enable_crypto($this->sock, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
        if ($r === true) {
            $this->handshake = false;
            return;
        }
        if ($r === false) {
            $this->phase = 'done';
        }
        // $r === 0：需要更多数据/可写，继续等待
    }

    public function onUpstreamReadable(): void
    {
        if ($this->uPhase === 'tls') {
            $this->tlsStep();
            return;
        }
        if ($this->uPhase !== 'headers' && $this->uPhase !== 'body') {
            return;
        }
        $data = @fread($this->uSock, 65536);
        if ($data === false) {
            $this->failUpstream('upstream read error');
            return;
        }
        if ($data === '') {
            if (feof($this->uSock)) {
                if ($this->uPhase === 'headers') {
                    $this->failUpstream('upstream closed before response headers');
                } else {
                    $this->upstreamEof();
                }
            }
            return;
        }
        $this->deadline = time() + 30;
        if ($this->uPhase === 'headers') {
            $this->uBuf .= $data;
            $this->tryParseUpstreamHeaders();
        } else {
            $this->handleBody($data);
        }
    }

    public function onUpstreamWritable(): void
    {
        if ($this->uPhase === 'connect') {
            $this->uPhase = $this->uTls ? 'tls' : 'send';
            return;
        }
        if ($this->uPhase === 'tls') {
            $this->tlsStep();
            return;
        }
        if ($this->uPhase === 'send') {
            $n = @fwrite($this->uSock, substr($this->uReq, $this->uSent));
            if ($n === false) {
                $this->failUpstream('upstream write error');
                return;
            }
            if ($n === 0) {
                if (feof($this->uSock)) {
                    $this->failUpstream('upstream closed');
                }
                return;
            }
            $this->uSent += $n;
            if ($this->uSent >= strlen($this->uReq)) {
                $this->uPhase = 'headers';
                $this->uBuf   = '';
            }
        }
    }

    // ---------- 请求解析 ----------

    private function tryParseRequest(): void
    {
        if ($this->phase !== 'read') {
            return;
        }
        $hdrEnd = strpos($this->rbuf, "\r\n\r\n");
        if ($hdrEnd === false) {
            if (strlen($this->rbuf) > 65536) {
                $this->sendSimple(400, '{"code":400,"msg":"request headers too large"}');
            }
            return;
        }

        $head  = substr($this->rbuf, 0, $hdrEnd);
        $rest  = substr($this->rbuf, $hdrEnd + 4);
        $lines = explode("\r\n", $head);
        $reqLine = (string) array_shift($lines);
        $parts   = explode(' ', $reqLine);
        if (count($parts) < 2) {
            $this->sendSimple(400, '{"code":400,"msg":"bad request line"}');
            return;
        }

        $this->method = strtoupper($parts[0]);
        $this->path   = $parts[1];

        $headers = [];
        foreach ($lines as $line) {
            $i = strpos($line, ':');
            if ($i === false) {
                continue;
            }
            $headers[trim(substr($line, 0, $i))] = trim(substr($line, $i + 1));
        }
        $this->reqHeaders = $headers;

        $cl = isset($headers['Content-Length']) ? (int) $headers['Content-Length'] : 0;
        if ($cl < 0) {
            $cl = 0;
        }
        $this->reqContentLength = $cl;

        if (strlen($rest) < $cl) {
            return; // 等待完整 body
        }
        $this->reqBody = substr($rest, 0, $cl);
        $this->rbuf    = '';

        $this->phase = 'upstream';
        $this->resolveAndStart();
    }

    // ---------- 解析与上游启动 ----------

    private function resolveAndStart(): void
    {
        // OPTIONS 预检
        if ($this->method === 'OPTIONS') {
            $this->sendOptions();
            return;
        }

        // 解析路径与签名
        $qPos = strpos($this->path, '?');
        $rawPath = $qPos === false ? $this->path : substr($this->path, 0, $qPos);
        $query   = $qPos === false ? '' : substr($this->path, $qPos + 1);
        $path    = rawurldecode($rawPath);

        $qs = [];
        parse_str($query, $qs);
        $sign = isset($qs['sign']) ? (string) $qs['sign'] : '';

        $res = resolve_download($this->cfg, $this->method, $path, $this->reqHeaders, $sign);
        if (!$res['ok']) {
            $this->sendSimple(200, json_encode(['code' => $res['code'], 'msg' => $res['msg']], JSON_UNESCAPED_UNICODE));
            return;
        }

        $this->uMethod       = $res['method'];
        $this->uMergedHeaders = $res['headers'];
        $this->startUpstream($res['url']);
    }

    private function startUpstream(string $url): void
    {
        $this->uUrl  = $url;
        $parts       = parse_url($url);
        if (!isset($parts['host']) || $parts['host'] === '') {
            $this->sendSimple(200, '{"code":500,"msg":"invalid upstream url"}');
            return;
        }
        $scheme = isset($parts['scheme']) ? strtolower($parts['scheme']) : 'http';
        $host   = $parts['host'];
        $port   = isset($parts['port']) ? (int) $parts['port'] : ($scheme === 'https' ? 443 : 80);
        $tls    = $scheme === 'https';
        $reqPath = (isset($parts['path']) ? $parts['path'] : '/')
                 . (isset($parts['query']) ? '?' . $parts['query'] : '');

        $this->uTls = $tls;

        // 组装请求
        $req  = $this->uMethod . ' ' . $reqPath . " HTTP/1.1\r\n";
        $hostHeader = $host . (($port !== 80 && $port !== 443) ? ':' . $port : '');
        $req .= 'Host: ' . $hostHeader . "\r\n";
        foreach ($this->uMergedHeaders as $k => $v) {
            $req .= $k . ': ' . $v . "\r\n";
        }
        $req .= "Connection: close\r\n\r\n";
        $this->uReq  = $req;
        $this->uSent = 0;

        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client("tcp://$host:$port", $errno, $errstr, 0, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
        if ($sock === false) {
            $this->sendSimple(200, json_encode(['code' => 502, 'msg' => 'upstream connect failed: ' . $errstr], JSON_UNESCAPED_UNICODE));
            return;
        }
        stream_set_blocking($sock, false);
        $this->uSock  = $sock;
        $this->uPhase = 'connect';
    }

    private function tlsStep(): void
    {
        $r = @stream_socket_enable_crypto($this->uSock, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        if ($r === true) {
            $this->uPhase = 'send';
            return;
        }
        if ($r === 0) {
            return; // 需要更多数据/可写，继续等待
        }
        $this->failUpstream('tls handshake failed');
    }

    // ---------- 上游响应解析 ----------

    private function tryParseUpstreamHeaders(): void
    {
        $hdrEnd = strpos($this->uBuf, "\r\n\r\n");
        if ($hdrEnd === false) {
            if (strlen($this->uBuf) > MAX_HEADER_BYTES) {
                $this->failUpstream('upstream response headers too large');
            }
            return;
        }

        $head  = substr($this->uBuf, 0, $hdrEnd);
        $rest  = substr($this->uBuf, $hdrEnd + 4);
        $lines = explode("\r\n", $head);
        $statusLine = (string) array_shift($lines);
        preg_match('#^HTTP/\S+\s+(\d{3})#', $statusLine, $m);
        $this->uStatus = isset($m[1]) ? (int) $m[1] : 200;

        $headers = [];
        foreach ($lines as $line) {
            $i = strpos($line, ':');
            if ($i === false) {
                continue;
            }
            $headers[trim(substr($line, 0, $i))] = trim(substr($line, $i + 1));
        }
        $this->uHeaders = $headers;

        // 重定向
        if ($this->uStatus >= 300 && $this->uStatus < 400 && isset($headers['Location'])) {
            if ($this->uRedirects >= MAX_REDIRECTS) {
                $this->failUpstream('too many redirects');
                return;
            }
            $this->uRedirects++;
            $newUrl = $this->resolveRedirectUrl($this->uUrl, $headers['Location']);
            @fclose($this->uSock);
            $this->uSock = null;
            $this->uBuf  = '';
            $this->uPhase = 'idle';
            $this->startUpstream($newUrl);
            return;
        }

        // body 分帧
        $te = strtolower((string) ($headers['Transfer-Encoding'] ?? ''));
        $this->uChunked = strpos($te, 'chunked') !== false;
        $this->uBodyLen = isset($headers['Content-Length']) ? (int) $headers['Content-Length'] : -1;

        // 组装客户端响应头
        $this->buildClientResponse();

        if ($this->uMethod === 'HEAD') {
            $this->uPhase = 'body';
            $this->finishBody();
            return;
        }

        $this->uPhase = 'body';
        if ($this->uChunked) {
            $this->uChunkRemain = -2;
        } elseif ($this->uBodyLen === 0) {
            $this->finishBody();
            return;
        }
        if ($rest !== '') {
            $this->handleBody($rest);
        }
    }

    private function buildClientResponse(): void
    {
        $skipResp = ['access-control-allow-origin', 'set-cookie', 'alt-svc', 'transfer-encoding', 'connection'];
        $out  = 'HTTP/1.1 ' . $this->uStatus . ' ' . status_text($this->uStatus) . "\r\n";
        foreach ($this->uHeaders as $k => $v) {
            if (in_array(strtolower((string) $k), $skipResp, true)) {
                continue;
            }
            $out .= $k . ': ' . $v . "\r\n";
        }
        $out .= "Access-Control-Allow-Origin: *\r\n";
        $out .= "Access-Control-Allow-Methods: GET, OPTIONS\r\n";
        $out .= "Access-Control-Allow-Headers: range\r\n";
        $out .= "Connection: close\r\n\r\n";

        $this->wbuf .= $out;
        $this->respStarted = true;
        $this->flushClient();
    }

    // ---------- body 处理 ----------

    private function handleBody(string $data): void
    {
        if ($this->uChunked) {
            $this->processChunked($data);
            return;
        }
        if ($this->uBodyLen >= 0) {
            $this->uBodyLen -= strlen($data);
            $this->wbuf .= $data;
            $this->flushClient();
            if ($this->uBodyLen <= 0) {
                $this->finishBody();
            }
            return;
        }
        // 未知长度：读到连接关闭
        $this->wbuf .= $data;
        $this->flushClient();
    }

    private function processChunked(string $data): void
    {
        $this->uChunkBuf .= $data;
        while (true) {
            if ($this->uChunkRemain === -2) {
                $crlf = strpos($this->uChunkBuf, "\r\n");
                if ($crlf === false) {
                    return; // 等待完整 size 行
                }
                $sizeHex = substr($this->uChunkBuf, 0, $crlf);
                $this->uChunkBuf = substr($this->uChunkBuf, $crlf + 2);
                $size = (int) hexdec(trim($sizeHex));
                if ($size === 0) {
                    // 0-chunk：读尾部 trailer 直到空行
                    $this->uChunkRemain = -3; // 尾随数据
                    if (strpos($this->uChunkBuf, "\r\n") !== false) {
                        $this->finishBody();
                    }
                    return;
                }
                $this->uChunkRemain = $size;
            }
            if ($this->uChunkRemain === -3) {
                // 等待 trailer 结束（"\r\n\r\n" 或 "\r\n"）
                if (strpos($this->uChunkBuf, "\r\n") !== false) {
                    $this->finishBody();
                }
                return;
            }
            if ($this->uChunkRemain >= 0) {
                $need = $this->uChunkRemain + 2; // 数据 + CRLF
                if (strlen($this->uChunkBuf) < $need) {
                    return;
                }
                $chunk = substr($this->uChunkBuf, 0, $this->uChunkRemain);
                $this->uChunkBuf = substr($this->uChunkBuf, $need);
                $this->uChunkRemain = -2;
                $this->wbuf .= $chunk;
                $this->flushClient();
            }
        }
    }

    private function upstreamEof(): void
    {
        // 未知长度（close-delimited）或 chunked 被截断
        if (!$this->uChunked && $this->uBodyLen < 0) {
            $this->finishBody();
        } else {
            $this->finishBody();
        }
    }

    private function finishBody(): void
    {
        @fclose($this->uSock);
        $this->uSock = null;
        $this->closeAfterFlush = true;
        if ($this->wbuf === '') {
            $this->phase = 'done';
        }
    }

    // ---------- 输出 ----------

    private function flushClient(): void
    {
        if ($this->wbuf === '') {
            return;
        }
        $n = @fwrite($this->sock, $this->wbuf);
        if ($n === false) {
            $this->phase = 'done';
            return;
        }
        if ($n > 0) {
            $this->wbuf = substr($this->wbuf, $n);
        }
    }

    private function sendSimple(int $status, string $body): void
    {
        $out  = 'HTTP/1.1 ' . $status . ' ' . status_text($status) . "\r\n";
        $out .= "Content-Type: application/json;charset=UTF-8\r\n";
        $out .= "Access-Control-Allow-Origin: *\r\n";
        $out .= "Content-Length: " . strlen($body) . "\r\n";
        $out .= "Connection: close\r\n\r\n";
        $out .= $body;
        $this->respStarted = true;
        $this->wbuf .= $out;
        $this->closeAfterFlush = true;
        $this->flushClient();
        if ($this->wbuf === '') {
            $this->phase = 'done';
        }
    }

    private function sendOptions(): void
    {
        $reqHdr = '';
        foreach ($this->reqHeaders as $k => $v) {
            if (strcasecmp($k, 'Access-Control-Request-Headers') === 0) {
                $reqHdr = $v;
                break;
            }
        }
        $out  = "HTTP/1.1 204 No Content\r\n";
        $out .= "Access-Control-Allow-Origin: *\r\n";
        $out .= "Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n";
        $out .= "Access-Control-Max-Age: 86400\r\n";
        if ($reqHdr !== '') {
            $out .= "Access-Control-Allow-Headers: " . $reqHdr . "\r\n";
        }
        $out .= "Content-Length: 0\r\n";
        $out .= "Connection: close\r\n\r\n";
        $this->respStarted = true;
        $this->wbuf .= $out;
        $this->closeAfterFlush = true;
        $this->flushClient();
        if ($this->wbuf === '') {
            $this->phase = 'done';
        }
    }

    private function failUpstream(string $msg): void
    {
        @fclose($this->uSock);
        $this->uSock = null;
        if (!$this->respStarted) {
            $this->sendSimple(200, json_encode(['code' => 502, 'msg' => $msg], JSON_UNESCAPED_UNICODE));
        } else {
            $this->closeAfterFlush = true;
            if ($this->wbuf === '') {
                $this->phase = 'done';
            }
        }
    }

    // ---------- 辅助 ----------

    private function resolveRedirectUrl(string $base, string $loc): string
    {
        $loc = trim($loc);
        if (strpos($loc, 'http://') === 0 || strpos($loc, 'https://') === 0) {
            return $loc;
        }
        $p = parse_url($base);
        $scheme = isset($p['scheme']) ? $p['scheme'] : 'http';
        $host   = isset($p['host']) ? $p['host'] : '';
        $port   = isset($p['port']) ? ':' . $p['port'] : '';
        $basePath = isset($p['path']) ? dirname($p['path']) : '/';
        if (strpos($loc, '/') === 0) {
            return $scheme . '://' . $host . $port . $loc;
        }
        $baseDir = $basePath === '/' ? '/' : rtrim($basePath, '/') . '/';
        return $scheme . '://' . $host . $port . $baseDir . $loc;
    }

    // 供主循环查询
    public function clientWantsWrite(): bool
    {
        return $this->handshake || $this->wbuf !== '' || ($this->closeAfterFlush && $this->wbuf === '');
    }

    public function upstreamInReadSet(): bool
    {
        if ($this->uSock === null) {
            return false;
        }
        if ($this->uPhase === 'tls') {
            return true;
        }
        if ($this->uPhase === 'headers' || $this->uPhase === 'body') {
            // 背压：客户端写缓冲过大时暂停读取上游
            return strlen($this->wbuf) < LINK_BACKPRESSURE;
        }
        return false;
    }

    public function upstreamInWriteSet(): bool
    {
        if ($this->uSock === null) {
            return false;
        }
        return $this->uPhase === 'connect' || $this->uPhase === 'tls' || $this->uPhase === 'send';
    }
}

function run_standalone_server(array $cfg): int
{
    $host = $cfg['bind'];
    $port = $cfg['port'];
    $tls  = $cfg['https'];
    $errno = 0;
    $errstr = '';
    $flags = STREAM_SERVER_BIND | STREAM_SERVER_LISTEN;

    if ($tls) {
        if (!in_array('ssl', stream_get_transports(), true)) {
            fwrite(STDERR, "HTTPS requested but the 'ssl' transport is unavailable. Enable the PHP openssl extension (extension=openssl).\n");
            return 1;
        }
        if (!is_file($cfg['cert']) || !is_file($cfg['key'])) {
            fwrite(STDERR, "cert/key not found: {$cfg['cert']} / {$cfg['key']}\n");
            return 1;
        }
        $ctx = stream_context_create([
            'ssl' => [
                'local_cert'        => $cfg['cert'],
                'local_pk'          => $cfg['key'],
                'verify_peer'       => false,
                'allow_self_signed' => true,
            ],
        ]);
        $server = @stream_socket_server("ssl://$host:$port", $errno, $errstr, $flags, $ctx);
    } else {
        $server = @stream_socket_server("tcp://$host:$port", $errno, $errstr, $flags);
    }

    if ($server === false) {
        fwrite(STDERR, "Failed to bind $host:$port: $errstr ($errno)\n");
        return 1;
    }
    stream_set_blocking($server, false);

    $clients = [];
    $bySock  = [];
    $scheme  = $tls ? 'https' : 'http';
    fwrite(STDOUT, sprintf("OpenList-Proxy (PHP) v%s - standalone server listening on %s://%s:%d\n",
        PROXY_VERSION, $scheme, $host, $port));

    while (true) {
        $read   = [$server];
        $write  = [];
        $except = [];

        foreach ($clients as $c) {
            $read[] = $c->sock;
            if ($c->clientWantsWrite()) {
                $write[] = $c->sock;
            }
            if ($c->upstreamInReadSet()) {
                $read[] = $c->uSock;
            }
            if ($c->upstreamInWriteSet()) {
                $write[] = $c->uSock;
            }
            // 重建 socket -> client 映射（覆盖客户端与上游两种 socket）
            $bySock[(int) $c->sock] = $c;
            if ($c->uSock !== null) {
                $bySock[(int) $c->uSock] = $c;
            }
        }

        $n = @stream_select($read, $write, $except, 1);

        // 超时/中断：检查空闲连接
        if ($n === 0 || $n === false) {
            $now = time();
            foreach ($clients as $c) {
                if ($now > $c->deadline) {
                    $c->phase = 'done';
                }
            }
        }

        // 接受新连接
        if ($n !== false && in_array($server, $read, true)) {
            while (($conn = @stream_socket_accept($server, 0, $peer)) !== false) {
                stream_set_blocking($conn, false);
                $c             = new ProxyClient($conn, $cfg, $tls);
                $clients[$c->id] = $c;
                $bySock[(int) $conn] = $c;
            }
        }

        // 可读事件（通过 socket 映射分发，兼容客户端/上游两种 socket）
        if ($n !== false) {
            foreach ($read as $sock) {
                if ($sock === $server) {
                    continue;
                }
                $c = isset($bySock[(int) $sock]) ? $bySock[(int) $sock] : null;
                if ($c === null) {
                    continue;
                }
                if ($sock === $c->sock) {
                    $c->onClientReadable();
                } elseif ($sock === $c->uSock) {
                    $c->onUpstreamReadable();
                }
            }

            // 可写事件
            foreach ($write as $sock) {
                $c = isset($bySock[(int) $sock]) ? $bySock[(int) $sock] : null;
                if ($c === null) {
                    continue;
                }
                if ($sock === $c->sock) {
                    $c->onClientWritable();
                } elseif ($sock === $c->uSock) {
                    $c->onUpstreamWritable();
                }
            }
        }

        // 清理
        foreach ($clients as $id => $c) {
            if ($c->phase === 'done') {
                unset($bySock[(int) $c->sock]);
                if ($c->uSock !== null) {
                    unset($bySock[(int) $c->uSock]);
                }
                @fclose($c->sock);
                if ($c->uSock !== null) {
                    @fclose($c->uSock);
                }
                unset($clients[$id]);
            }
        }
    }
}

// ============================================================
//  入口
// ============================================================

// cli-server（php -S 路由）模式下仅从环境变量读取配置
$cfg = (PHP_SAPI === 'cli-server') ? config_from_env() : parse_cli_args($argv ?? []);

if (!empty($cfg['help'])) {
    print_help();
    exit(0);
}
if (!empty($cfg['version'])) {
    echo 'OpenList-Proxy (PHP) - version ' . PROXY_VERSION, PHP_EOL;
    exit(0);
}

$sapi = PHP_SAPI;

if ($sapi === 'cli-server') {
    // 由 "php -S" 启动，作为路由脚本处理请求（阻塞流式）
    @ini_set('default_socket_timeout', (string) max(1, $cfg['timeout']));
    handle_request($cfg);
} elseif ($sapi === 'cli') {
    // 直接命令行运行：纯 PHP 独立并发服务器（等价 Go 二进制）
    if ($cfg['address'] === '' || $cfg['token'] === '') {
        fwrite(STDERR, "Missing required -address or -token.\nRun with -help for usage.\n");
        exit(1);
    }
    exit(run_standalone_server($cfg));
} else {
    // Apache / nginx(php-fpm) 等：作为前端控制器处理请求
    handle_request($cfg);
}
