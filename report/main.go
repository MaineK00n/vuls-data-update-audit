// report turns the lines auditjson writes into a summary per fetch job, and
// the summaries of a run into one report.
//
//	report summarize -name <job> -target <target> -outcome <outcome> <audit.jsonl>  > summary.json
//	report merge -ignore ignore.tsv -ref <ref> -commit <sha> -md report.md -tsv report.tsv <summary dir>
package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type record struct {
	Caller string `json:"caller"`
	Type   string `json:"type"`
	Kind   string `json:"kind"`
	Path   string `json:"path,omitempty"`
	Count  int    `json:"count"`
}

type summary struct {
	Name    string   `json:"name"`
	Target  string   `json:"target"`
	Outcome string   `json:"outcome"`
	Records []record `json:"records"`
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: report summarize|merge ...")
	}
	var err error
	switch os.Args[1] {
	case "summarize":
		err = summarize(os.Args[2:])
	case "merge":
		err = merge(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

// summarize folds one job's audit lines: "seen" keeps the highest count a
// call site reached, every other kind adds up.
func summarize(args []string) error {
	fset := flag.NewFlagSet("summarize", flag.ExitOnError)
	name := fset.String("name", "", "matrix job name")
	target := fset.String("target", "", "fetch target")
	outcome := fset.String("outcome", "", "outcome of the fetch step")
	if err := fset.Parse(args); err != nil {
		return err
	}

	agg := make(map[record]int)
	f, err := os.Open(fset.Arg(0))
	switch {
	case err == nil:
		defer f.Close()
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 0, 1<<20), 16<<20)
		for s.Scan() {
			var r record
			if err := json.Unmarshal(s.Bytes(), &r); err != nil {
				return fmt.Errorf("decode %q: %w", s.Text(), err)
			}
			n := r.Count
			r.Count = 0
			if r.Kind == "seen" {
				agg[r] = max(agg[r], n)
			} else {
				agg[r] += n
			}
		}
		if err := s.Err(); err != nil {
			return fmt.Errorf("read %s: %w", fset.Arg(0), err)
		}
	case errors.Is(err, fs.ErrNotExist):
		// The fetch decoded nothing, or failed before it did.
	default:
		return err
	}

	sm := summary{Name: *name, Target: *target, Outcome: *outcome}
	for r, n := range agg {
		r.Count = n
		sm.Records = append(sm.Records, r)
	}
	slices.SortFunc(sm.Records, func(a, b record) int {
		return cmp.Or(cmp.Compare(a.Caller, b.Caller), cmp.Compare(a.Type, b.Type), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Path, b.Path))
	})
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "\t")
	return enc.Encode(sm)
}

// rule marks lines that come from a decode which reads only part of a
// document on purpose (an envelope, a list page, a peek).
type rule struct {
	caller, typ, path, reason string
}

func match(pattern, s string) bool {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(s, p)
	}
	return pattern == s
}

func (r rule) matches(l row) bool {
	return strings.HasPrefix(l.caller, r.caller) && match(r.typ, l.typ) && match(r.path, l.path)
}

func readRules(path string) ([]rule, error) {
	if path == "" {
		return nil, nil
	}
	bs, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rs []rule
	for l := range strings.SplitSeq(string(bs), "\n") {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 4 {
			return nil, fmt.Errorf("%s: want 4 tab separated fields: %q", path, l)
		}
		rs = append(rs, rule{caller: f[0], typ: f[1], path: f[2], reason: f[3]})
	}
	return rs, nil
}

type row struct {
	target, caller, typ, kind, path string
	count                           int
	examples                        []string
	ignored                         string
}

type job struct {
	name, target, outcome string
	docs                  int
}

func merge(args []string) error {
	fset := flag.NewFlagSet("merge", flag.ExitOnError)
	ignore := fset.String("ignore", "", "TSV of intentional partial decodes")
	ref := fset.String("ref", "", "vuls-data-update ref")
	commit := fset.String("commit", "", "vuls-data-update commit")
	md := fset.String("md", "report.md", "Markdown output")
	tsv := fset.String("tsv", "report.tsv", "TSV output")
	if err := fset.Parse(args); err != nil {
		return err
	}
	rules, err := readRules(*ignore)
	if err != nil {
		return err
	}

	var jobs []job
	rows := make(map[string][]row) // by target
	err = filepath.WalkDir(fset.Arg(0), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		bs, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var s summary
		if err := json.Unmarshal(bs, &s); err != nil {
			return fmt.Errorf("decode %s: %w", p, err)
		}
		j := job{name: s.Name, target: s.Target, outcome: s.Outcome}
		for _, r := range s.Records {
			if r.Kind == "seen" {
				j.docs += r.Count
				continue
			}
			rows[s.Target] = append(rows[s.Target], row{target: s.Target, caller: r.Caller, typ: r.Type, kind: r.Kind, path: r.Path, count: r.Count})
		}
		jobs = append(jobs, j)
		return nil
	})
	if err != nil {
		return err
	}

	var all []row
	for _, t := range slices.Sorted(maps.Keys(rows)) {
		for _, r := range fold(rows[t]) {
			for _, rl := range rules {
				if rl.matches(r) {
					r.ignored = rl.reason
					break
				}
			}
			all = append(all, r)
		}
	}
	slices.SortStableFunc(all, func(a, b row) int {
		return cmp.Or(cmp.Compare(a.target, b.target), cmp.Compare(b.count, a.count), cmp.Compare(a.path, b.path))
	})

	if err := writeTSV(*tsv, all); err != nil {
		return err
	}
	return writeMarkdown(*md, *ref, *commit, jobs, all)
}

// stripLine drops the line number from a caller (file.go:123), so that the
// rows of one file and type gather.
func stripLine(caller string) string {
	if i := strings.LastIndex(caller, ":"); i >= 0 {
		return caller[:i]
	}
	return caller
}

// fold replaces a path segment with {key} where one position holds more
// distinct names than a type would declare: the members of a map keyed by
// data (package names, say) rather than fields of a struct.
func fold(rows []row) []row {
	const limit = 50

	type group struct{ caller, typ, kind string }
	var out []row
	byGroup := make(map[group][]row)
	for _, r := range rows {
		r.caller = stripLine(r.caller)
		if r.kind == "error" {
			// The path of an error line is its message.
			out = append(out, r)
			continue
		}
		g := group{r.caller, r.typ, r.kind}
		byGroup[g] = append(byGroup[g], r)
	}

	for _, g := range slices.SortedFunc(maps.Keys(byGroup), func(a, b group) int {
		return cmp.Or(cmp.Compare(a.caller, b.caller), cmp.Compare(a.typ, b.typ), cmp.Compare(a.kind, b.kind))
	}) {
		rs := byGroup[g]
		segs := make([][]string, len(rs))
		suffix := make([]string, len(rs)) // " (array length changed)" and the like
		for i, r := range rs {
			p, s, _ := strings.Cut(r.path, " ")
			if s != "" {
				suffix[i] = " " + s
			}
			segs[i] = strings.Split(strings.TrimPrefix(p, "/"), "/")
		}
		examples := make([][]string, len(rs))
		for depth := 0; ; depth++ {
			names := make(map[string]map[string]bool) // parent → names at depth
			deeper := false
			for _, s := range segs {
				if len(s) <= depth {
					continue
				}
				deeper = true
				parent := strings.Join(s[:depth], "/")
				if names[parent] == nil {
					names[parent] = make(map[string]bool)
				}
				names[parent][s[depth]] = true
			}
			if !deeper {
				break
			}
			for i, s := range segs {
				if len(s) <= depth {
					continue
				}
				if ns := names[strings.Join(s[:depth], "/")]; len(ns) > limit && s[depth] != "{key}" {
					if len(examples[i]) < 3 {
						examples[i] = append(examples[i], s[depth])
					}
					s[depth] = "{key}"
				}
			}
		}

		merged := make(map[string]*row)
		var order []string
		for i, r := range rs {
			p := "/" + strings.Join(segs[i], "/") + suffix[i]
			m, ok := merged[p]
			if !ok {
				m = &row{target: r.target, caller: r.caller, typ: r.typ, kind: r.kind, path: p}
				merged[p] = m
				order = append(order, p)
			}
			m.count += r.count
			for _, e := range examples[i] {
				if len(m.examples) < 3 && !slices.Contains(m.examples, e) {
					m.examples = append(m.examples, e)
				}
			}
		}
		for _, p := range order {
			out = append(out, *merged[p])
		}
	}
	return out
}

func writeTSV(path string, rows []row) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	fmt.Fprintln(w, "target\tcaller\ttype\tkind\tpath\tcount\tfolded_examples\tignored")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n", r.target, r.caller, r.typ, r.kind, r.path, r.count, strings.Join(r.examples, ","), r.ignored)
	}
	return w.Flush()
}

func cell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s)
}

func writeMarkdown(path, ref, commit string, jobs []job, rows []row) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)

	fmt.Fprintf(w, "# Data the fetch types drop\n\n")
	fmt.Fprintf(w, "vuls-data-update `%s` (%s). Each fetch decoded upstream data as usual. ", ref, commit)
	fmt.Fprintf(w, "A JSON document was then encoded back from the Go value and compared with the input; an XML document was walked against the type's xml tags, as encoding/xml reads them; a YAML document was decoded again with unknown keys refused. ")
	fmt.Fprintf(w, "HTML, CSV and other formats are not covered, and only paths and counts are recorded.\n\n")

	type tstat struct {
		jobs, failed, docs               int
		definite, zeroish, errs, ignored int
	}
	stats := make(map[string]*tstat)
	get := func(t string) *tstat {
		if stats[t] == nil {
			stats[t] = &tstat{}
		}
		return stats[t]
	}
	var failed []string
	for _, j := range jobs {
		s := get(j.target)
		s.jobs++
		s.docs += j.docs
		if j.outcome != "success" {
			s.failed++
			failed = append(failed, fmt.Sprintf("%s (%s)", j.name, j.outcome))
		}
	}
	for _, r := range rows {
		s := get(r.target)
		switch {
		case r.ignored != "":
			s.ignored++
		case r.kind == "definite":
			s.definite++
		case r.kind == "zeroish":
			s.zeroish++
		case r.kind == "inside":
			// What a dropped value held: listed in report.tsv only.
		default:
			s.errs++
		}
	}

	var withLoss []string
	for _, t := range slices.Sorted(maps.Keys(stats)) {
		if stats[t].definite > 0 {
			withLoss = append(withLoss, t)
		}
	}
	fmt.Fprintf(w, "%d targets in %d jobs. **Targets that drop data (%d)**: %s\n\n", len(stats), len(jobs), len(withLoss), strings.Join(withLoss, ", "))
	if len(failed) > 0 {
		slices.Sort(failed)
		fmt.Fprintf(w, "Fetches that did not finish (their results cover what they decoded before stopping): %s\n\n", strings.Join(failed, ", "))
	}

	fmt.Fprintf(w, "## Dropped data\n\n")
	for _, t := range withLoss {
		fmt.Fprintf(w, "### %s\n\n| path | count | type | caller |\n|---|---:|---|---|\n", t)
		for _, r := range rows {
			if r.target != t || r.kind != "definite" || r.ignored != "" {
				continue
			}
			p := r.path
			if len(r.examples) > 0 {
				p += " (e.g. " + strings.Join(r.examples, ", ") + ")"
			}
			fmt.Fprintf(w, "| `%s` | %d | `%s` | %s |\n", cell(p), r.count, cell(r.typ), cell(r.caller))
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "## Errors\n\n")
	n := 0
	for _, r := range rows {
		if r.kind != "error" || r.ignored != "" {
			continue
		}
		if n == 0 {
			fmt.Fprintf(w, "| target | message | count | type | caller |\n|---|---|---:|---|---|\n")
		}
		n++
		fmt.Fprintf(w, "| %s | %s | %d | `%s` | %s |\n", r.target, cell(r.path), r.count, cell(r.typ), cell(r.caller))
	}
	if n == 0 {
		fmt.Fprintf(w, "None.\n")
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "## All targets\n\n| target | jobs | not finished | documents decoded (at least) | dropped paths | zeroish paths | errors | ignored paths |\n|---|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, t := range slices.Sorted(maps.Keys(stats)) {
		s := stats[t]
		fmt.Fprintf(w, "| %s | %d | %d | %d | %d | %d | %d | %d |\n", t, s.jobs, s.failed, s.docs, s.definite, s.zeroish, s.errs, s.ignored)
	}
	fmt.Fprintf(w, "\nZeroish paths held an empty, false, 0 or null value, which omitempty or omitzero may drop on purpose; ignored paths come from decodes that read part of a document on purpose (see ignore.tsv). Both are listed in report.tsv, and so are the \"inside\" paths: the members, elements, attributes and text a dropped value held, named without their values.\n")

	return w.Flush()
}
