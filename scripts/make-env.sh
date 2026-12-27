#!/bin/sh
# Sourced by Makefile recipes to load selected keys from .env without executing it.
# Only simple KEY=VALUE lines are parsed; matching single or double quotes are
# removed, and an inline comment after an unquoted value is dropped. A value
# already present in the environment always wins.

artex_dotenv_file="${ARTEX_ENV_FILE:-.env}"

artex_dotenv_value() {
	key="$1"
	[ -f "$artex_dotenv_file" ] || return 0
	awk -v key="$key" '
		BEGIN { found = 0 }
		/^[[:space:]]*($|#)/ { next }
		{
			line = $0
			sub(/^[[:space:]]*export[[:space:]]+/, "", line)
			idx = index(line, "=")
			if (idx == 0) next
			k = substr(line, 1, idx - 1)
			gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
			if (k != key) next
			v = substr(line, idx + 1)
			sub(/\r$/, "", v)
			sub(/^[[:space:]]+/, "", v)
			first = substr(v, 1, 1)
			last = substr(v, length(v), 1)
			if ((first == "\047" && last == "\047") || (first == "\"" && last == "\"")) {
				v = substr(v, 2, length(v) - 2)
			} else {
				sub(/[[:space:]]+#.*$/, "", v)
				sub(/[[:space:]]+$/, "", v)
			}
			val = v
			found = 1
		}
		END { if (found) print val }
	' "$artex_dotenv_file" | tail -n 1
}

# artex_load_dotenv_key KEY loads KEY from the dotenv file only when the
# environment does not already hold a non-empty value, and exports it.
artex_load_dotenv_key() {
	key="$1"
	eval "current=\${$key-}"
	[ -n "$current" ] && return 0
	value="$(artex_dotenv_value "$key")"
	if [ -n "$value" ]; then
		export "$key=$value"
	fi
}

artex_load_dotenv_keys() {
	for key in "$@"; do
		artex_load_dotenv_key "$key"
	done
}
