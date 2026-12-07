# vuls-data-update-audit

Finds the data that the fetch types of
[vuls-data-update](https://github.com/MaineK00n/vuls-data-update) drop
(MaineK00n/vuls-data-update#625): JSON members, XML elements, attributes and
text, and YAML keys that no field takes.

The `Audit` workflow builds vuls-data-update with the decode calls under
`pkg/fetch` routed through three audit packages, then fetches each target the
way [vuls-data-db](https://github.com/vulsio/vuls-data-db) does. Each package
lets the decode run as before and then checks what it kept:

- [`auditjson`](auditjson/auditjson.go) (json/v2 `Unmarshal`, `UnmarshalRead`,
  `UnmarshalDecode`) encodes the Go value back and compares it with the input;
  a member that did not survive the round trip is a member the type drops.
  Unlike `json.RejectUnknownMembers`, this lists every such member in one run
  instead of stopping at the first.
- [`auditxml`](auditxml/auditxml.go) (`xml.Unmarshal`, `Decoder.Decode`,
  `Decoder.DecodeElement`) walks the bytes the decoder read against the xml
  tags of the type, by encoding/xml's rules, since encoding/xml has no strict
  mode and its round trip is too noisy to compare. It also reports an element
  that repeats into a field holding one value, where the last one wins.
- [`audityaml`](audityaml/audityaml.go) (yaml.v3 `Unmarshal`, `Decoder.Decode`,
  `Node.Decode`) decodes each document once more with `KnownFields(true)`,
  which lists every key no field takes, and maps those keys back to paths.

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

- **dropped**: a member, element, attribute, text or key with a value that
  the type has no place for. `(repeated into one value)` marks an XML element
  that repeats into a field holding one value.
- **zeroish**: a lost member or element whose value was empty, `false`, `0` or
  `null`, which `omitempty`/`omitzero` may drop on purpose.
- **ignored**: lines from decodes that read part of a document on purpose
  (an envelope, a list page, a peek), listed in [`ignore.tsv`](ignore.tsv).
- Map keys that are data (IDs, versions, package names) are folded to `{key}`.

## Scope

- [`targets.txt`](targets.txt): the targets of vuls-data-db whose fetchers
  decode JSON, XML or YAML, without those that need secrets (Cisco, nuclei
  API, NVD API, VARIoT, VulnCheck).
- XML names are matched by their local part; namespaces are not compared.
- What a custom `UnmarshalXML`/`UnmarshalYAML` decodes is not checked.
- CSV, HTML and line-based parsers are not covered.

## Files

| path | what |
|---|---|
| `auditjson/`, `auditxml/`, `audityaml/` | the decode wrappers, installed under `pkg/fetch/util/` |
| `instrument/` | rewrites a vuls-data-update checkout to use them |
| `report/` | summarizes each job and merges the run into one report |
| `scripts/plan.sh` | builds the job matrix (one job per Fedora release for fedora-api) |
| `scripts/fetch.sh` | runs one fetch, with the arguments vuls-data-db uses |
