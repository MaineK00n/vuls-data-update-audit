# vuls-data-update-audit

Finds the JSON members that the fetch types of
[vuls-data-update](https://github.com/MaineK00n/vuls-data-update) drop
(MaineK00n/vuls-data-update#625).

The `Audit` workflow builds vuls-data-update with every json/v2 `Unmarshal`,
`UnmarshalRead` and `UnmarshalDecode` call under `pkg/fetch` routed through
[`auditjson`](auditjson/auditjson.go), then fetches each target the way
[vuls-data-db](https://github.com/vulsio/vuls-data-db) does. After each decode,
`auditjson` encodes the Go value back and compares it with the input; a member
that did not survive the round trip is a member the type drops. Unlike
`json.RejectUnknownMembers`, this lists every such member in one run instead of
stopping at the first.

Only paths and counts are recorded. The fetched data is thrown away.

## Run

Actions → Audit → Run workflow, or:

```sh
gh workflow run audit.yml -R MaineK00n/vuls-data-update-audit -f ref=main
gh workflow run audit.yml -R MaineK00n/vuls-data-update-audit -f targets="alpine-osv fedora-api:F43"
```

The report is the run's summary page and the `report` artifact
(`report.md`, `report.tsv`).

## Report

- **dropped**: a member with a value that the round trip lost.
- **zeroish**: a lost member whose value was empty, `false`, `0` or `null`,
  which `omitempty`/`omitzero` may drop on purpose.
- **ignored**: lines from decodes that read part of a document on purpose
  (an envelope, a list page, a peek), listed in [`ignore.tsv`](ignore.tsv).
- Map keys that are data (IDs, versions, package names) are folded to `{key}`.

## Scope

- [`targets.txt`](targets.txt): the fetch-all targets of vuls-data-db whose
  fetchers decode JSON, without those that need secrets (Cisco, nuclei API,
  NVD API, VARIoT, VulnCheck).
- XML, YAML and HTML decodes are not covered.

## Files

| path | what |
|---|---|
| `auditjson/` | the decode wrapper, installed as `pkg/fetch/util/auditjson` |
| `instrument/` | rewrites a vuls-data-update checkout to use it |
| `report/` | summarizes each job and merges the run into one report |
| `scripts/plan.sh` | builds the job matrix (one job per Fedora release for fedora-api) |
| `scripts/fetch.sh` | runs one fetch, with the arguments vuls-data-db uses |
