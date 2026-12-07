#!/usr/bin/env bash
# Runs one fetch the way vuls-data-db does, into a directory nobody keeps.
# The instrumented binary appends its audit lines to $AUDIT_OUT.
#
# env: VDU (the instrumented vuls-data-update), TARGET, ARG (fedora-api's
# release), WORK (scratch directory), AUDIT_OUT.
set -euo pipefail

dir="${WORK}/raw"
mkdir -p "${dir}"

case "${TARGET}" in
fedora-api)
	# One release a job, as vuls-data-db runs it, with its --allow-empty: a
	# release with no updates yet writes nothing.
	"${VDU}" fetch fedora-api --dir "${dir}" --allow-empty --retry 10 "${ARG}"
	;;
fortinet-csaf)
	# The advisories the RSS feed names, as vuls-data-db's regular run takes
	# them. Titles are optional for the fetch.
	curl -fsS --retry 5 https://filestore.fortinet.com/fortiguard/rss/ir.xml -o "${WORK}/ir.xml"
	mapfile -t ids < <(grep -o 'FG-IR-[0-9]*-[0-9]*' "${WORK}/ir.xml" | sort -u)
	if ((${#ids[@]} == 0)); then
		echo "::error::the RSS feed named no advisories" >&2
		exit 1
	fi
	"${VDU}" fetch fortinet-csaf --dir "${dir}" --concurrency 1 --wait 1s "${ids[@]}"
	;;
fortinet-cvrf)
	# As fortinet-csaf, with the wait vuls-data-db's fetch-fortinet-cvrf uses.
	curl -fsS --retry 5 https://filestore.fortinet.com/fortiguard/rss/ir.xml -o "${WORK}/ir.xml"
	mapfile -t ids < <(grep -o 'FG-IR-[0-9]*-[0-9]*' "${WORK}/ir.xml" | sort -u)
	if ((${#ids[@]} == 0)); then
		echo "::error::the RSS feed named no advisories" >&2
		exit 1
	fi
	"${VDU}" fetch fortinet-cvrf --dir "${dir}" --concurrency 1 --wait 3s "${ids[@]}"
	;;
microsoft-wsusscn2)
	# The fetch unpacks wsusscn2.cab with cabextract, which vuls-data-db's
	# fetch workflow installs for this target.
	sudo apt-get update -qq && sudo apt-get install -y -qq cabextract
	"${VDU}" fetch microsoft-wsusscn2 --dir "${dir}"
	;;
paloalto-json | paloalto-csaf)
	# The advisory IDs come from paloalto-list, fetched here without auditing:
	# its own job audits it.
	AUDIT_OUT="" "${VDU}" fetch paloalto-list --dir "${WORK}/paloalto-list"
	mapfile -t ids < <(find "${WORK}/paloalto-list" -name '*.json' -exec basename {} .json \; | sort)
	if ((${#ids[@]} == 0)); then
		echo "::error::paloalto-list gave no advisory" >&2
		exit 1
	fi
	"${VDU}" fetch "${TARGET}" --dir "${dir}" "${ids[@]}"
	;;
*)
	"${VDU}" fetch "${TARGET}" --dir "${dir}"
	;;
esac
