#!/bin/sh
# Docker entrypoint for NetzZwergenWacht (`nzw`).
#
# Supports three invocation patterns:
# 1. Explicit `nzw` binary prefix (`docker run ... nzw check https://example.org`).
# 2. Direct subcommand (`docker run ... check https://example.org` or `docker run ... doctor`).
# 3. Target-taking subcommands without a URL (`docker run -e NZW_TARGET_URL=... check`),
#    which automatically append `${NZW_TARGET_URL:-$NZW_DEFAULT_URL}` when no URL argument
#    is supplied on the command line.

set -eu

if [ "$#" -eq 0 ]; then
	set -- doctor
fi

if [ "$1" = "nzw" ]; then
	shift
fi

subcmd="$1"
case "$subcmd" in
check | scan | investigate | patrol | validate)
	# Check whether a positional target URL was already passed (any non-flag argument
	# after the subcommand that is not a flag's value).
	has_positional=0
	skip_next=0
	first=1
	for arg in "$@"; do
		if [ "$first" -eq 1 ]; then
			first=0
			continue
		fi
		if [ "$skip_next" -eq 1 ]; then
			skip_next=0
			continue
		fi
		case "$arg" in
		--config | --profile | -f | --format | -o | --output | --timeout-secs | --audit-timeout-secs | --max-redirects | --fail-on | --history | --level | --max-pages | --max-depth | --strategy | --ignore-file | --include | --exclude | --baseline | --audience | --max-steps | --targets | --store-dir)
			skip_next=1
			;;
		-h | --help | -V | --version)
			has_positional=1
			;;
		-*) ;;
		*)
			has_positional=1
			;;
		esac
	done

	target_url="${NZW_TARGET_URL:-${NZW_DEFAULT_URL:-}}"
	if [ "$has_positional" -eq 0 ] && [ -n "$target_url" ]; then
		set -- "$@" "$target_url"
	fi
	;;
esac

exec /usr/local/bin/nzw "$@"
