#!/bin/sh
# Container wrapper for `@axe-core/cli` (`axe`).
#
# When `nzw` invokes `NZW_AXE_BIN <url> --stdout`, this wrapper delegates to
# `/usr/bin/axe` with `--chrome-path` and `--chromedriver-path` pointing at the
# system Chromium binaries and adds headless Chromium flags (`no-sandbox` when
# `NZW_ALLOW_UNSAFE_BROWSER_SANDBOX=1`).

set -eu

if [ "${1:-}" = "--version" ] || [ "${1:-}" = "-v" ] || [ "${1:-}" = "-V" ]; then
	exec /usr/bin/axe "$@"
fi

chrome_opts="headless=new,disable-gpu,disable-dev-shm-usage"
if [ "${NZW_ALLOW_UNSAFE_BROWSER_SANDBOX:-0}" = "1" ]; then
	chrome_opts="${chrome_opts},no-sandbox"
fi

if [ -x /usr/bin/chromedriver ]; then
	exec /usr/bin/axe \
		--chrome-path "${NZW_CHROMIUM_BIN:-/usr/bin/chromium}" \
		--chromedriver-path /usr/bin/chromedriver \
		--chrome-options="${chrome_opts}" \
		"$@"
fi

exec /usr/bin/axe \
	--chrome-path "${NZW_CHROMIUM_BIN:-/usr/bin/chromium}" \
	--chrome-options="${chrome_opts}" \
	"$@"
