@echo off
rem OpenList Proxy - PHP launcher (Windows)
setlocal

set ADDRESS=%ADDRESS%
set TOKEN=%TOKEN%

php openlist-proxy.php -address "%ADDRESS%" -token "%TOKEN%" %*
