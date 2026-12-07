// Package auditjson wraps json/v2 decoding for an audit run. After decoding
// as the fetcher would, it encodes the value back and records every member of
// the input that did not survive the round trip.
//
// The audit is active only when AUDIT_OUT names a file; each decode then
// appends JSON lines to it:
//
//   - kind "seen" counts the documents a call site decoded (written with two
//     significant digits: at 1 to 99, then every 10th to 999, every 100th to
//     9999 and so on, so the last count is a lower bound within 10%),
//   - kind "definite" names a path whose value the round trip lost,
//   - kind "zeroish" names a lost path whose value was empty, false, 0 or
//     null, which omitempty or omitzero may drop on purpose,
//   - kind "inside" names a member or element under a definite one, with the
//     kind of its value (object, array, string, number, boolean or null), so
//     that what a lost value held is known without the value,
//   - kind "error" reports a document the audit could not compare.
//
// Only paths and counts are written, never the values.
package auditjson

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// chunkSize bounds the values compared as trees. A larger value, such as a
// whole feed of several hundred megabytes, is compared member by member or
// element by element, so that neither side is ever held whole as a tree.
var chunkSize = 64 << 20

// options are the decoder options both sides are read with.
var options = []jsontext.Options{jsontext.AllowInvalidUTF8(true), jsontext.AllowDuplicateNames(true)}

func Unmarshal(in []byte, out any, opts ...json.Options) error {
	if err := json.Unmarshal(in, out, opts...); err != nil {
		return err
	}
	audit(in, out)
	return nil
}

func UnmarshalRead(r io.Reader, out any, opts ...json.Options) error {
	if os.Getenv("AUDIT_OUT") == "" {
		return json.UnmarshalRead(r, out, opts...)
	}
	bs, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(bs, out, opts...); err != nil {
		return err
	}
	audit(bs, out)
	return nil
}

func UnmarshalDecode(dec *jsontext.Decoder, out any, opts ...json.Options) error {
	if os.Getenv("AUDIT_OUT") == "" {
		return json.UnmarshalDecode(dec, out, opts...)
	}
	v, err := dec.ReadValue()
	if err != nil {
		return err
	}
	bs := bytes.Clone(v)
	// The decoder's own options (such as AllowInvalidUTF8) apply to the value
	// as they would have in json.UnmarshalDecode.
	if err := json.Unmarshal(bs, out, append([]json.Options{dec.Options()}, opts...)...); err != nil {
		return err
	}
	audit(bs, out)
	return nil
}

var (
	mu   sync.Mutex
	file *os.File
	seen = make(map[string]int)
)

type record struct {
	Caller string `json:"caller"`
	Type   string `json:"type"`
	Kind   string `json:"kind"`
	Path   string `json:"path,omitempty"`
	Count  int    `json:"count"`
}

func audit(in []byte, out any) {
	dst := os.Getenv("AUDIT_OUT")
	if dst == "" {
		return
	}

	// runtime.Caller(2) is the fetcher: 0 is audit, 1 the Unmarshal* above.
	_, f, line, _ := runtime.Caller(2)
	if i := strings.Index(f, "/pkg/fetch/"); i >= 0 {
		f = f[i+len("/pkg/fetch/"):]
	}
	caller := fmt.Sprintf("%s:%d", f, line)
	typ := fmt.Sprintf("%T", out)

	lost := make(map[string]int)
	defer func() {
		if r := recover(); r != nil {
			lost = map[string]int{fmt.Sprintf("error\tpanic: %v", r): 1}
		}
		write(dst, caller, typ, lost)
	}()

	bs, err := json.Marshal(out, json.Deterministic(true), jsontext.AllowInvalidUTF8(true))
	if err != nil {
		lost["error\tmarshal: "+err.Error()]++
		return
	}
	if err := compare(in, bs, nil, lost); err != nil {
		lost["error\t"+err.Error()]++
	}
}

// compare records what of the input value a the round trip value b lost. A
// pair that fits in chunkSize is compared as two trees; a larger one is split
// into its members or elements, which are compared the same way in turn.
func compare(a, b []byte, path []string, lost map[string]int) error {
	if len(a) <= chunkSize && len(b) <= chunkSize {
		an, err := parse(jsontext.NewDecoder(bytes.NewReader(a), options...))
		if err != nil {
			return fmt.Errorf("parse original: %w", err)
		}
		bn, err := parse(jsontext.NewDecoder(bytes.NewReader(b), options...))
		if err != nil {
			return fmt.Errorf("parse round trip: %w", err)
		}
		walk(an, bn, path, lost)
		return nil
	}

	// As walk does, for the same cases.
	switch ak, bk := jsontext.Value(a).Kind(), jsontext.Value(b).Kind(); ak {
	case '{':
		if bk != '{' {
			if !rawZeroish(a) {
				lost["definite\t"+pathString(path)+" (object decoded into non-object)"]++
			}
			return nil
		}
		akeys, avals, err := split(a)
		if err != nil {
			return fmt.Errorf("parse original: %w", err)
		}
		bkeys, bvals, err := split(b)
		if err != nil {
			return fmt.Errorf("parse round trip: %w", err)
		}
		index := make(map[string]int, len(bkeys))
		for j, k := range bkeys {
			if _, ok := index[k]; !ok {
				index[k] = j
			}
		}
		for i, k := range akeys {
			p := append(slices.Clip(path), keyLabel(k))
			j, ok := index[k]
			if !ok {
				if rawZeroish(avals[i]) {
					lost["zeroish\t"+pathString(p)]++
				} else {
					lost["definite\t"+pathString(p)]++
					if err := insideRaw(avals[i], p, lost); err != nil {
						return fmt.Errorf("parse original: %w", err)
					}
				}
				continue
			}
			if err := compare(avals[i], bvals[j], p, lost); err != nil {
				return err
			}
		}
	case '[':
		if bk != '[' {
			if !rawZeroish(a) {
				lost["definite\t"+pathString(path)+" (array decoded into non-array)"]++
			}
			return nil
		}
		_, avals, err := split(a)
		if err != nil {
			return fmt.Errorf("parse original: %w", err)
		}
		_, bvals, err := split(b)
		if err != nil {
			return fmt.Errorf("parse round trip: %w", err)
		}
		if len(avals) != len(bvals) {
			lost["definite\t"+pathString(path)+" (array length changed)"]++
			return nil
		}
		for i := range avals {
			if err := compare(avals[i], bvals[i], append(slices.Clip(path), "*"), lost); err != nil {
				return err
			}
		}
	}
	return nil
}

// split returns the members of an object, or the elements of an array (with
// no names), as subslices of v, so that nothing is copied.
func split(v []byte) ([]string, [][]byte, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(v), options...)
	open, err := dec.ReadToken()
	if err != nil {
		return nil, nil, err
	}
	end := jsontext.Kind('}')
	if open.Kind() == '[' {
		end = ']'
	}

	var names []string
	var vals [][]byte
	for dec.PeekKind() != end {
		if end == '}' {
			tok, err := dec.ReadToken()
			if err != nil {
				return nil, nil, err
			}
			names = append(names, tok.String())
		}
		val, err := dec.ReadValue()
		if err != nil {
			return nil, nil, err
		}
		off := dec.InputOffset()
		sub := v[off-int64(len(val)) : off]
		if !bytes.Equal(sub, val) {
			return nil, nil, fmt.Errorf("value before offset %d is not the value read", off)
		}
		vals = append(vals, sub)
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, nil, err
	}
	return names, vals, nil
}

// rawZeroish is node.zeroish for a value not parsed into a node.
func rawZeroish(v []byte) bool {
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return false
	}
	switch v[0] {
	case '{', '[':
		return len(v) >= 2 && len(bytes.TrimSpace(v[1:len(v)-1])) == 0
	case 'n', 'f':
		return true
	case '"':
		return string(v) == `""`
	case '0':
		return string(v) == "0"
	}
	return false
}

func write(dst, caller, typ string, lost map[string]int) {
	mu.Lock()
	defer mu.Unlock()

	if file == nil {
		f, err := os.OpenFile(dst, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return
		}
		file = f
	}

	var rs []record
	k := caller + "\t" + typ
	seen[k]++
	if n := seen[k]; checkpoint(n) {
		rs = append(rs, record{Caller: caller, Type: typ, Kind: "seen", Count: n})
	}
	for _, k := range slices.Sorted(maps.Keys(lost)) {
		kind, p, _ := strings.Cut(k, "\t")
		rs = append(rs, record{Caller: caller, Type: typ, Kind: kind, Path: p, Count: lost[k]})
	}

	var buf bytes.Buffer
	for _, r := range rs {
		bs, err := json.Marshal(r)
		if err != nil {
			continue
		}
		buf.Write(bs)
		buf.WriteByte('\n')
	}
	_, _ = file.Write(buf.Bytes())
}

type node struct {
	kind byte
	keys []string
	vals []*node
	raw  []byte
}

func parse(dec *jsontext.Decoder) (*node, error) {
	switch dec.PeekKind() {
	case '{':
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		n := &node{kind: '{'}
		for dec.PeekKind() != '}' {
			tok, err := dec.ReadToken()
			if err != nil {
				return nil, err
			}
			name := tok.String()
			v, err := parse(dec)
			if err != nil {
				return nil, err
			}
			n.keys = append(n.keys, name)
			n.vals = append(n.vals, v)
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		return n, nil
	case '[':
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		n := &node{kind: '['}
		for dec.PeekKind() != ']' {
			v, err := parse(dec)
			if err != nil {
				return nil, err
			}
			n.vals = append(n.vals, v)
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, err
		}
		return n, nil
	default:
		v, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		return &node{kind: byte(v.Kind()), raw: bytes.Clone(v)}, nil
	}
}

// zeroish reports whether a member could have been dropped by omitempty or
// omitzero rather than for want of a field.
func (n *node) zeroish() bool {
	switch n.kind {
	case '{', '[':
		return len(n.vals) == 0
	case 'n', 'f':
		return true
	case '"':
		return string(n.raw) == `""`
	case '0':
		return string(n.raw) == "0"
	}
	return false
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

// keyLabel folds member names that look like data (IDs, versions, dates,
// URLs) so that one path stands for all of them, and keeps names such as
// cvssV3_1 that a schema declares. Names that are data but look like words
// (package names, say) are folded later, by the report.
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

func pathString(p []string) string {
	if len(p) == 0 {
		return "/"
	}
	return "/" + strings.Join(p, "/")
}

func walk(a, b *node, path []string, lost map[string]int) {
	switch a.kind {
	case '{':
		if b == nil || b.kind != '{' {
			if !a.zeroish() {
				lost["definite\t"+pathString(path)+" (object decoded into non-object)"]++
			}
			return
		}
		for i, k := range a.keys {
			p := append(slices.Clip(path), keyLabel(k))
			j := slices.Index(b.keys, k)
			if j < 0 {
				if a.vals[i].zeroish() {
					lost["zeroish\t"+pathString(p)]++
				} else {
					lost["definite\t"+pathString(p)]++
					insideNode(a.vals[i], p, lost)
				}
				continue
			}
			walk(a.vals[i], b.vals[j], p, lost)
		}
	case '[':
		if b == nil || b.kind != '[' {
			if !a.zeroish() {
				lost["definite\t"+pathString(path)+" (array decoded into non-array)"]++
			}
			return
		}
		if len(a.vals) != len(b.vals) {
			lost["definite\t"+pathString(path)+" (array length changed)"]++
			return
		}
		for i := range a.vals {
			walk(a.vals[i], b.vals[i], append(slices.Clip(path), "*"), lost)
		}
	}
}

// insideNode records the members and elements under a lost value, each with
// the kind of its own value.
func insideNode(n *node, path []string, lost map[string]int) {
	switch n.kind {
	case '{':
		for i, k := range n.keys {
			p := append(slices.Clip(path), keyLabel(k))
			lost["inside\t"+pathString(p)+kindLabel(n.vals[i].kind)]++
			insideNode(n.vals[i], p, lost)
		}
	case '[':
		p := append(slices.Clip(path), "*")
		for _, v := range n.vals {
			lost["inside\t"+pathString(p)+kindLabel(v.kind)]++
			insideNode(v, p, lost)
		}
	}
}

// insideRaw is insideNode for a value not parsed into a node, which it reads
// as a stream, so that a large one is not held as a tree.
func insideRaw(v []byte, path []string, lost map[string]int) error {
	dec := jsontext.NewDecoder(bytes.NewReader(v), options...)
	var walk func(path []string) error
	walk = func(path []string) error {
		switch dec.PeekKind() {
		case '{', '[':
			open, err := dec.ReadToken()
			if err != nil {
				return err
			}
			end := jsontext.Kind('}')
			if open.Kind() == '[' {
				end = ']'
			}
			for dec.PeekKind() != end {
				p := append(slices.Clip(path), "*")
				if end == '}' {
					tok, err := dec.ReadToken()
					if err != nil {
						return err
					}
					p[len(p)-1] = keyLabel(tok.String())
				}
				lost["inside\t"+pathString(p)+kindLabel(byte(dec.PeekKind()))]++
				if err := walk(p); err != nil {
					return err
				}
			}
			_, err = dec.ReadToken()
			return err
		default:
			_, err := dec.ReadValue()
			return err
		}
	}
	return walk(path)
}

func kindLabel(k byte) string {
	switch k {
	case '{':
		return " (object)"
	case '[':
		return " (array)"
	case '"':
		return " (string)"
	case '0':
		return " (number)"
	case 't', 'f':
		return " (boolean)"
	case 'n':
		return " (null)"
	}
	return ""
}
