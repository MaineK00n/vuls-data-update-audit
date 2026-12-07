package audityaml

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// version decodes itself, as ModuleStreamVersion does in the fetchers.
type version int64

func (v *version) UnmarshalYAML(n *yaml.Node) error {
	var s struct {
		Major int64 `yaml:"major"`
	}
	if err := n.Decode(&s); err != nil {
		return err
	}
	*v = version(s.Major)
	return nil
}

type pkg struct {
	Name     string `yaml:"name"`
	Versions []string
}

type advisory struct {
	ID       string            `yaml:"id"`
	Packages []pkg             `yaml:"packages"`
	Labels   map[string]string `yaml:"labels"`
	Extra    struct {
		Note string `yaml:"note"`
	} `yaml:",inline"`
	Version version `yaml:"version"`
	Any     any     `yaml:"any"`
}

const doc = `id: GHSA-1
severity: high
packages:
  - name: a
    versions: ["1"]
    arch: x86_64
  - &b
    name: b
    epoch: 0
  - <<: *b
    vendor: x
labels: {CVE-2024-1234: x, other: y}
note: kept by the inline struct
version: {major: 3, minor: 1}
any: {whatever: [1, 2]}
references: []
"CVE-2024-1234": dropped too
`

var docRecords = []string{
	"definite /packages/*/arch",
	"definite /packages/*/vendor",
	"definite /severity",
	"definite /{key}",
	"seen ",
	"zeroish /packages/*/epoch",
	"zeroish /references",
}

func TestUnmarshal(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	var got, want advisory
	if err := Unmarshal([]byte(doc), &got); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(doc), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) || got.Version != 3 || got.Extra.Note == "" {
		t.Errorf("decoded\n%+v\nwant\n%+v", got, want)
	}
	if lines := readLines(t, out); !slices.Equal(lines, docRecords) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(docRecords, "\n"))
	}
}

// A stream of documents decoded one by one gives what plain Decode does.
func TestDecode(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	stream := doc + "---\nid: GHSA-2\nunknown: 1\n"
	read := func(decode func(*yaml.Decoder, any) error) []advisory {
		dec := yaml.NewDecoder(strings.NewReader(stream))
		var as []advisory
		for {
			var a advisory
			if err := decode(dec, &a); err != nil {
				if err.Error() != "EOF" {
					t.Fatal(err)
				}
				return as
			}
			as = append(as, a)
		}
	}
	got := read(Decode)
	want := read(func(d *yaml.Decoder, v any) error { return d.Decode(v) })
	if !reflect.DeepEqual(got, want) || len(got) != 2 {
		t.Errorf("decoded %+v, want %+v", got, want)
	}
	wantRecords := append(slices.Clone(docRecords), "definite /unknown", "seen ")
	slices.Sort(wantRecords)
	if lines := readLines(t, out); !slices.Equal(lines, wantRecords) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(wantRecords, "\n"))
	}

	var first advisory
	if err := DecodeReader(strings.NewReader(stream), &first); err != nil || first.ID != "GHSA-1" {
		t.Errorf("DecodeReader: %+v, %v", first, err)
	}
}

func TestNodeDecode(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	var m struct {
		Document string    `yaml:"document"`
		Data     yaml.Node `yaml:"data"`
	}
	if err := Unmarshal([]byte("document: modulemd\ndata:\n  name: n\n  stream: s\n  license: {module: [MIT]}\n"), &m); err != nil {
		t.Fatal(err)
	}
	var md struct {
		Name   string `yaml:"name"`
		Stream string `yaml:"stream"`
	}
	if err := NodeDecode(&m.Data, &md); err != nil {
		t.Fatal(err)
	}
	if md.Name != "n" || md.Stream != "s" {
		t.Errorf("decoded %+v", md)
	}
	// The node keeps everything for the first decode; the second drops the
	// license, at the path below the node.
	if lines, want := readLines(t, out), []string{"definite /license", "seen ", "seen "}; !slices.Equal(lines, want) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestEmpty(t *testing.T) {
	for in, want := range map[string]bool{
		"~": true, "null": true, `""`: true, "false": true, "0": true, "0.0": true, "[]": true, "{}": true,
		"x": false, "true": false, "1": false, "-0.5": false, "[0]": false, `"0"`: false,
	} {
		var n yaml.Node
		if err := yaml.Unmarshal([]byte("v: "+in), &n); err != nil {
			t.Fatal(err)
		}
		if got := empty(n.Content[0].Content[1]); got != want {
			t.Errorf("empty(%s) = %v, want %v", in, got, want)
		}
	}
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var ls []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		var l line
		if err := json.Unmarshal(s.Bytes(), &l); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(l.Caller, "audityaml_test.go:") {
			t.Errorf("caller %q does not name this test", l.Caller)
		}
		if l.Kind == "error" {
			t.Errorf("error line: %s", fmt.Sprint(l.Path))
		}
		ls = append(ls, l.Kind+" "+l.Path)
	}
	slices.Sort(ls)
	return ls
}
