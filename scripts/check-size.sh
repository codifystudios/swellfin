#!/usr/bin/env bash
# Enforces the size limits of docs/style-guide.md. Existing violations are
# listed in scripts/size-baseline.txt and may only shrink.
#
#   scripts/check-size.sh            check
#   scripts/check-size.sh --update   rewrite the baseline
set -euo pipefail
export LC_ALL=C

readonly max_lines=500
readonly max_files=8
readonly baseline=scripts/size-baseline.txt

cd "$(dirname "$0")/.."

# Handwritten sources, tracked or new. Generated files are exempt.
sources() {
	git ls-files -co --exclude-standard -- '*.go' '*.ts' '*.tsx' '*.svelte' |
		while IFS= read -r file; do
			[[ -f $file ]] || continue
			head -n 5 "$file" | grep -q 'Code generated .* DO NOT EDIT' && continue
			printf '%s\n' "$file"
		done
}

violations() {
	local files
	files=$(sources)

	while IFS= read -r file; do
		lines=$(wc -l <"$file")
		((lines > max_lines)) && printf 'lines %d %s\n' "$lines" "$file"
	done <<<"$files"

	grep '\.go$' <<<"$files" | grep -v '_test\.go$' | xargs -n1 dirname | sort | uniq -c |
		awk -v max="$max_files" '$1 > max { printf "files %d %s\n", $1, $2 }'
}

current=$(violations | sort -k3)

if [[ ${1:-} == --update ]]; then
	printf '%s\n' "$current" >"$baseline"
	exit 0
fi

awk -v max_lines="$max_lines" -v max_files="$max_files" '
	NF != 3 { next }
	NR == FNR { allowed[$1 " " $3] = $2; next }
	{
		key = $1 " " $3
		limit = $1 == "lines" ? max_lines " lines" : max_files " files"
		if (!(key in allowed)) {
			printf "%s has %d %s, the limit is %s\n", $3, $2, $1, limit
			failed = 1
		} else if ($2 > allowed[key]) {
			printf "%s grew from %d to %d %s, the limit is %s\n", $3, allowed[key], $2, $1, limit
			failed = 1
		} else if ($2 < allowed[key]) {
			printf "%s shrank to %d %s, run scripts/check-size.sh --update\n", $3, $2, $1
			failed = 1
		}
		delete allowed[key]
	}
	END {
		for (key in allowed) {
			split(key, part, " ")
			printf "%s is within the limit, run scripts/check-size.sh --update\n", part[2]
			failed = 1
		}
		exit failed
	}
' "$baseline" <(printf '%s\n' "$current")
