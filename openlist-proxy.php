<?php
/**
 * OpenList Proxy — PHP 移植版
 *
 * 用于代理 OpenList 的下载流量，将下载流量与主服务器流量隔离。
 * 本文件是官方 OpenList-Proxy (Go) 与 Cloudflare Worker (JS) 的等价移植，
 * 签名算法（HMAC-SHA256 + URL-safe base64）与 OpenList 的 sign 包完全一致。
 *
 * 运行方式：
 *   直接运行（自动启动 PHP 内置服务器，支持多 worker）：
 *     php openlist-proxy.php -address https://your-openlist.com -token YOUR_TOKEN
 *
 *   通过 PHP 内置服务器运行：
 *     set ADDRESS=https://your-openlist.com
 *     set TOKEN=YOUR_TOKEN
 *     php -S 0.0.0.0:5243 openlist-proxy.php
 *
 *   部署在 Apache / nginx (php-fpm) 时，将该文件作为所有请求的入口（前端控制器），
 *   配置同样通过环境变量传入。
 *
 * 注意：PHP 内置服务器不支持 HTTPS。需要 HTTPS 时，请在前置 nginx/caddy 上终止 TLS，
 * 再将请求代理到本服务（与官方文档的“反向代理”建议一致）。
 *
 * 许可证：GPL-3.0（与上游 OpenList-Proxy 一致）。
 */

declare(strict_types=1);

// ============================================================
//  常量与版本
// ============================================================
const PROXY_VERSION = '1.0.0';
const DEFAULT_TIMEOUT = 86400; // 下载无超时（与 Go http.Client{} 默认一致）

// ============================================================
//  配置
// ============================================================

/**
 * 将字符串解析为布尔值。
 */
function env_bool(string $val, bool $default = false): bool
{
    if ($val === '') {
        return $default;
    }
    $v = strtolower(trim($val));
    return in_array($v, ['1', 'true', 'yes', 'on'], true);
}

/**
 * 从环境变量读取配置（与 Worker JS 的 env 保持一致）。
 */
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

/**
 * 解析命令行参数（兼容 Go 版的 -flag 风格）。
 */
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

/**
 * 打印帮助信息。
 */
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
        '  -https              use https protocol (requires reverse proxy; built-in server is http only)',
        '  -cert string        cert file (default "server.crt")',
        '  -key string         key file (default "server.key")',
        '  -disable-sign       disable signature verification',
        '  -workers int        concurrent built-in server workers, default 4',
        '  -timeout int        socket timeout in seconds, default 86400',
        '  -help               show help',
        '  -version            show version and exit',
        '',
        'Environment variables: ADDRESS, TOKEN, DISABLE_SIGN, PORT, BIND, HTTPS, CERT, KEY, TIMEOUT',
    ];
    echo implode(PHP_EOL, $lines), PHP_EOL;
}

// ============================================================
//  签名验证（HMAC-SHA256 + URL-safe base64）
// ============================================================

/**
 * 计算签名：base64url(hmac_sha256("data:expire", token)) . ":" . expire
 * 与 OpenList sign 包（base64.URLEncoding）完全一致，含 "=" 填充。
 */
function hmac_sign(string $data, int $expire, string $token): string
{
    $digest = hash_hmac('sha256', $data . ':' . $expire, $token, true);
    $b64    = base64_encode($digest);
    $safe   = strtr($b64, '+/', '-_'); // URL-safe 字母表，保留 "=" 填充
    return $safe . ':' . $expire;
}

/**
 * 校验签名。成功返回 null，失败返回错误信息字符串。
 */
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
//  响应辅助
// ============================================================

/**
 * 输出 JSON 错误（与 Go 版 errorResponse 一致：HTTP 200 + {code, msg}）。
 */
function send_error(int $code, string $message): void
{
    if (!headers_sent()) {
        http_response_code(200);
        header('Content-Type: application/json;charset=UTF-8');
        header('Access-Control-Allow-Origin: *');
    }
    echo json_encode(['code' => $code, 'msg' => $message], JSON_UNESCAPED_UNICODE);
}

/**
 * 从状态行解析 HTTP 状态码。
 */
function parse_status_line(string $line): int
{
    if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $m)) {
        return (int) $m[1];
    }
    return 200;
}

// ============================================================
//  OpenList 交互
// ============================================================

/**
 * 向 OpenList 请求文件真实下载地址（POST /api/fs/link）。
 *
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
//  代理下载
// ============================================================

/**
 * 组装并转发到上游文件存储，将响应流式回传给客户端。
 */
function proxy_download(array $cfg, string $method, string $url, array $extraHeaders): void
{
    // 1. 收集客户端请求头，并与 OpenList 返回的 data.header 合并（后者优先）
    $merged = function_exists('getallheaders') ? (array) getallheaders() : [];
    foreach ($extraHeaders as $k => $v) {
        $merged[(string) $k] = is_array($v) ? implode(', ', $v) : (string) $v;
    }

    // 过滤不应转发的逐跳头
    $skip = ['host', 'connection', 'content-length', 'transfer-encoding', 'keep-alive', 'proxy-connection', 'upgrade', 'accept-encoding'];
    $headerLines = [];
    foreach ($merged as $k => $v) {
        if (in_array(strtolower((string) $k), $skip, true)) {
            continue;
        }
        $headerLines[] = (string) $k . ': ' . (string) $v;
    }

    // 2. 请求上游（自动跟随重定向，与 Go 默认 http.Client 行为一致）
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

    // 3. 解析响应状态与头（$http_response_header 由 http 包装器填充）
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

    // 4. 转发响应头（过滤掉 CORS / 不安全头）
    $skipResp = ['access-control-allow-origin', 'set-cookie', 'alt-svc', 'transfer-encoding', 'connection'];
    foreach ($respHeaders as $name => $value) {
        if (in_array(strtolower((string) $name), $skipResp, true)) {
            continue;
        }
        header((string) $name . ': ' . (string) $value, true);
    }

    // 5. 附加 CORS 头（与 Go 版一致）
    header('Access-Control-Allow-Origin: *', true);
    header('Access-Control-Allow-Methods: GET, OPTIONS', true);
    header('Access-Control-Allow-Headers: range', true);

    http_response_code($status);

    // 6. 流式转发文件内容（HEAD 请求不输出 body）
    if ($method === 'HEAD') {
        fclose($fp);
        return;
    }

    @fpassthru($fp);
    fclose($fp);
}

// ============================================================
//  主请求处理
// ============================================================

/**
 * 处理单个 HTTP 请求（可用于 cli-server 路由、php-fpm 前端控制器）。
 */
function handle_request(array $cfg): void
{
    $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));

    // CORS 预检请求（与 Worker JS 的 handleOptions 一致）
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

    // 请求路径（percent 解码后的路径，等价于 Go 的 r.URL.Path）
    $uri  = (string) ($_SERVER['REQUEST_URI'] ?? '/');
    $path = parse_url($uri, PHP_URL_PATH);
    $path = $path === null ? '/' : rawurldecode($path);

    // 签名校验
    if (!$cfg['disable_sign']) {
        $sign = isset($_GET['sign']) ? (string) $_GET['sign'] : '';
        $err  = verify_sign($path, $sign, $cfg['token'], false);
        if ($err !== null) {
            send_error(401, $err);
            return;
        }
    }

    // 向 OpenList 请求真实下载地址
    $link = request_link($cfg, $path);
    if ($link === null) {
        send_error(500, 'failed to request link from openlist');
        return;
    }
    [$code, $message, $fileUrl, $fileHeader] = $link;
    if ((int) $code !== 200) {
        send_error((int) $code, $message);
        return;
    }
    if ($fileUrl === '') {
        send_error(500, 'empty file url');
        return;
    }

    // 与 Go 版一致：无协议前缀时补 "http:"
    if (strpos($fileUrl, 'http') !== 0) {
        $fileUrl = 'http:' . $fileUrl;
    }

    proxy_download($cfg, $method, $fileUrl, $fileHeader);
}

// ============================================================
//  独立启动（CLI）
// ============================================================

/**
 * 通过 PHP 内置服务器启动独立服务（支持多 worker 并发）。
 */
function run_server(array $cfg): int
{
    if ($cfg['https']) {
        fwrite(STDERR, "Warning: PHP built-in server does not support TLS. " .
            "Use a reverse proxy (nginx/caddy) to terminate HTTPS in front of this service.\n");
    }

    $cmd = [
        PHP_BINARY,
        '-S',
        $cfg['bind'] . ':' . $cfg['port'],
        '-t',
        __DIR__,
        __FILE__,
    ];

    // 继承当前环境，并注入配置，供 cli-server 子进程读取
    $env = getenv();
    if (!is_array($env)) {
        $env = [];
    }
    $env['PHP_CLI_SERVER_WORKERS'] = (string) max(1, $cfg['workers']);
    $env['ADDRESS']                = $cfg['address'];
    $env['TOKEN']                  = $cfg['token'];
    $env['DISABLE_SIGN']           = $cfg['disable_sign'] ? 'true' : 'false';
    $env['PORT']                   = (string) $cfg['port'];
    $env['BIND']                   = $cfg['bind'];
    $env['CERT']                   = $cfg['cert'];
    $env['KEY']                    = $cfg['key'];
    $env['TIMEOUT']                = (string) $cfg['timeout'];

    $desc = [0 => STDIN, 1 => STDOUT, 2 => STDERR];
    $proc = @proc_open($cmd, $desc, $pipes, null, $env);
    if (!is_resource($proc)) {
        fwrite(STDERR, "Failed to start built-in server.\n");
        return 1;
    }

    return (int) proc_close($proc);
}

// ============================================================
//  入口
// ============================================================

// cli-server（php -S 路由）模式下仅从环境变量读取配置，避免解析到服务器自身参数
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

if ($sapi === 'cli-server' || $sapi === 'cli') {
    // 内置服务器运行期间使用较长的套接字超时（大文件下载）
    @ini_set('default_socket_timeout', (string) max(1, $cfg['timeout']));
}

if ($sapi === 'cli-server') {
    // 由 "php -S" 启动，作为路由脚本处理请求
    handle_request($cfg);
} elseif ($sapi === 'cli') {
    // 直接命令行运行：校验配置并启动内置服务器
    if ($cfg['address'] === '' || $cfg['token'] === '') {
        fwrite(STDERR, "Missing required -address or -token.\nRun with -help for usage.\n");
        exit(1);
    }
    echo sprintf("OpenList-Proxy (PHP) v%s - listening on http://%s:%d\n",
        PROXY_VERSION, $cfg['bind'], $cfg['port']);
    exit(run_server($cfg));
} else {
    // Apache / nginx(php-fpm) 等：作为前端控制器处理请求
    handle_request($cfg);
}
