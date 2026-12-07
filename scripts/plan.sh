#!/usr/bin/env bash
# Prints the fetch matrix as "matrix=<json>" for $GITHUB_OUTPUT: one entry per
# target of targets.txt (or of $TARGETS, space separated, when set), with
# fedora-api split into one entry per Bodhi release as vuls-data-db does.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -n "${TARGETS:-}" ]]; then
	read -ra targets <<<"${TARGETS}"
else
	mapfile -t targets < <(grep -v -E '^[[:space:]]*(#|$)' targets.txt)
fi

releases() {
	local pages
	pages=$(curl -fsS --retry 10 "https://bodhi.fedoraproject.org/releases/?page=1&rows_per_page=10" | jq .pages)
	for p in $(seq 1 "${pages}"); do
		curl -fsS --retry 10 "https://bodhi.fedoraproject.org/releases/?page=${p}&rows_per_page=10" | jq -r '.releases[].name'
	done | sort -u
}

{
	for t in "${targets[@]}"; do
		case "${t}" in
		fedora-api)
			releases | jq -R -c '{name: ("fedora-api " + .), target: "fedora-api", arg: .}'
			;;
		fedora-api:*)
			jq -n -c --arg r "${t#fedora-api:}" '{name: ("fedora-api " + $r), target: "fedora-api", arg: $r}'
			;;
		*)
			jq -n -c --arg t "${t}" '{name: $t, target: $t, arg: ""}'
			;;
		esac
	done
} | jq -s -c '.' >"${RUNNER_TEMP:-/tmp}/matrix.json"

n=$(jq length "${RUNNER_TEMP:-/tmp}/matrix.json")
if ((n == 0 || n > 256)); then
	echo "::error::the matrix has ${n} entries; a job matrix takes 1 to 256" >&2
	exit 1
fi
echo "planned ${n} fetch jobs" >&2
echo "matrix=$(cat "${RUNNER_TEMP:-/tmp}/matrix.json")"
