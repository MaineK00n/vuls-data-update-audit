// Package audityaml finds, in an audit run, the keys of YAML documents that
// the Go types they are decoded into have no field for.
//
// gopkg.in/yaml.v3 can tell already: a Decoder with KnownFields(true)
// collects every key that no field takes ("line L: field F not found in type
// T") and still decodes the rest. So each document is decoded as before, then
// once more, strictly, into a fresh value of the same type, and the keys
// reported are mapped back to their paths in the document.
//
// The audit is active only when AUDIT_OUT names a file. It appends the JSON
// lines of auditjson: kind "seen" (documents decoded per call site, to two
// significant digits), "definite" (a dropped key), "zeroish" (a dropped key
// whose value was empty) and "error". Only paths and counts are written,
// never values.
//
// What a custom UnmarshalYAML decodes is not checked: it decodes through a
// yaml.Node, and a Node's Decode has no KnownFields.
package audityaml

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Unmarshal is yaml.Unmarshal, audited.
func Unmarshal(in []byte, out any) error {
	if err := yaml.Unmarshal(in, out); err != nil {
		return err
	}
	if os.Getenv("AUDIT_OUT") != "" {
		caller := callerOf(2)
		var n yaml.Node
		if err := yaml.Unmarshal(in, &n); err != nil {
			record(caller, fmt.Sprintf("%T", out), map[string]int{"error\taudit: read as a node: " + clean(err.Error()): 1})
			return nil
		}
		audit(caller, &n, out)
	}
	return nil
}

// DecodeReader is yaml.NewDecoder(r).Decode(v), audited.
func DecodeReader(r io.Reader, v any) error {
	return decode(callerOf(2), yaml.NewDecoder(r), v)
}

// Decode is dec.Decode(v), audited. A Decoder whose KnownFields was turned on
// decodes leniently here: no fetcher turns it on.
func Decode(dec *yaml.Decoder, v any) error {
	return decode(callerOf(2), dec, v)
}

// NodeDecode is n.Decode(v), audited.
func NodeDecode(n *yaml.Node, v any) error {
	if err := n.Decode(v); err != nil {
		return err
	}
	if os.Getenv("AUDIT_OUT") != "" {
		audit(callerOf(2), n, v)
	}
	return nil
}

// decode reads the next document as a node and decodes the node, which is
// what dec.Decode(v) does in one go, so that the node is left to audit.
func decode(caller string, dec *yaml.Decoder, v any) error {
	if os.Getenv("AUDIT_OUT") == "" {
		return dec.Decode(v)
	}
	var n yaml.Node
	if err := dec.Decode(&n); err != nil {
		return err
	}
	if err := n.Decode(v); err != nil {
		return err
	}
	audit(caller, &n, v)
	return nil
}

func callerOf(skip int) string {
	_, f, line, _ := runtime.Caller(skip)
	if i := strings.Index(f, "/pkg/fetch/"); i >= 0 {
		f = f[i+len("/pkg/fetch/"):]
	}
	return fmt.Sprintf("%s:%d", f, line)
}

var (
	notFound = regexp.MustCompile(`^line (\d+): field (.*?) not found in type .+$`)
	lineNo   = regexp.MustCompile(`line \d+`)
)

func clean(msg string) string {
	msg = lineNo.ReplaceAllString(msg, "line N")
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// audit decodes n once more, strictly, and records the keys no field took.
func audit(caller string, n *yaml.Node, v any) {
	lost := make(map[string]int)
	defer func() {
		if r := recover(); r != nil {
			lost = map[string]int{fmt.Sprintf("error\taudit: panic: %v", r): 1}
		}
		record(caller, fmt.Sprintf("%T", v), lost)
	}()
	t := reflect.TypeOf(v)
	if t == nil || t.Kind() != reflect.Pointer || n.Kind == 0 {
		return
	}

	// Write the node out so that a Decoder, which has KnownFields, reads
	// it; the lines of its errors are lines of this text.
	bs, err := yaml.Marshal(n)
	if err != nil {
		lost["error\taudit: write the node out: "+clean(err.Error())]++
		return
	}
	dec := yaml.NewDecoder(bytes.NewReader(bs))
	dec.KnownFields(true)
	err = dec.Decode(reflect.New(t.Elem()).Interface())
	if err == nil {
		return
	}
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		lost["error\taudit: "+clean(err.Error())]++
		return
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(bs, &doc); err != nil {
		lost["error\taudit: read the node back: "+clean(err.Error())]++
		return
	}
	keys := make(map[string]key)
	index(&doc, "", keys)
	for _, e := range te.Errors {
		m := notFound.FindStringSubmatch(e)
		if m == nil {
			lost["error\t"+clean(e)]++
			continue
		}
		k, ok := keys[m[1]+"\t"+m[2]]
		if !ok {
			lost["error\taudit: no key "+keyLabel(m[2])+" on the line reported"]++
			continue
		}
		if k.empty {
			lost["zeroish\t"+k.path]++
		} else {
			lost["definite\t"+k.path]++
		}
	}
}

type key struct {
	path  string
	empty bool
}

// index maps "line\tkey" of each mapping key to its path, sequences
// written "*". An alias is indexed where its anchor is.
func index(n *yaml.Node, path string, keys map[string]key) {
	switch n.Kind {
	case yaml.DocumentNode:
		for _, c := range n.Content {
			index(c, path, keys)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			index(c, path+"/*", keys)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, val := n.Content[i], n.Content[i+1]
			p := path + "/" + keyLabel(k.Value)
			if k.ShortTag() == "!!merge" {
				p = path // the merged keys belong to this mapping
			} else if lk := strconv.Itoa(k.Line) + "\t" + k.Value; !has(keys, lk) {
				keys[lk] = key{path: p, empty: empty(val)}
			}
			index(val, p, keys)
		}
	}
}

func has(keys map[string]key, k string) bool {
	_, ok := keys[k]
	return ok
}

// empty reports whether a value is null, empty, false or zero.
func empty(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.MappingNode, yaml.SequenceNode:
		return len(n.Content) == 0
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!null":
			return true
		case "!!str", "!!binary":
			return n.Value == ""
		case "!!bool":
			return n.Value == "false" || n.Value == "False" || n.Value == "FALSE"
		case "!!int", "!!float":
			f, err := strconv.ParseFloat(strings.ReplaceAll(n.Value, "_", ""), 64)
			return err == nil && f == 0 && !math.Signbit(f)
		}
	}
	return false
}

// keyLabel keeps a schema's key names and folds the ones that look like data
// (identifiers, versions, URLs) into "{key}", as auditjson does.
func keyLabel(k string) string {
	if k == "" || len(k) > 40 || strings.ContainsAny(k, ":/ ") {
		return "{key}"
	}
	if k[0] >= '0' && k[0] <= '9' {
		return "{key}"
	}
	digits := 0
	for _, r := range k {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	if digits >= 4 || digits >= 2 && strings.ContainsAny(k, "-.") {
		return "{key}"
	}
	return k
}

var (
	mu       sync.Mutex
	file     *os.File
	fileName string
	seen     = make(map[string]int)
)

type line struct {
	Caller string `json:"caller"`
	Type   string `json:"type"`
	Kind   string `json:"kind"`
	Path   string `json:"path,omitempty"`
	Count  int    `json:"count"`
}

// checkpoint reports whether the n-th document of a call site is counted
// out loud, keeping two significant digits.
func checkpoint(n int) bool {
	step := 1
	for m := n; m >= 100; m /= 10 {
		step *= 10
	}
	return n%step == 0
}

func record(caller, typ string, lost map[string]int) {
	dst := os.Getenv("AUDIT_OUT")
	if dst == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	if file == nil || fileName != dst {
		if file != nil {
			_ = file.Close()
		}
		f, err := os.OpenFile(dst, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			file = nil
			return
		}
		file, fileName = f, dst
		clear(seen)
	}

	var ls []line
	k := caller + "\t" + typ
	seen[k]++
	if n := seen[k]; checkpoint(n) {
		ls = append(ls, line{Caller: caller, Type: typ, Kind: "seen", Count: n})
	}
	for _, k := range slices.Sorted(maps.Keys(lost)) {
		kind, p, _ := strings.Cut(k, "\t")
		ls = append(ls, line{Caller: caller, Type: typ, Kind: kind, Path: p, Count: lost[k]})
	}

	var buf bytes.Buffer
	for _, l := range ls {
		bs, err := json.Marshal(l)
		if err != nil {
			continue
		}
		buf.Write(bs)
		buf.WriteByte('\n')
	}
	_, _ = file.Write(buf.Bytes())
}
