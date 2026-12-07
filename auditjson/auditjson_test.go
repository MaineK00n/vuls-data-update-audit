package auditjson

import (
	"bufio"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestKeyLabel(t *testing.T) {
	for k, want := range map[string]string{
		"cvssV3_1":       "cvssV3_1",
		"cvssV2_0":       "cvssV2_0",
		"min_karma":      "min_karma",
		"x509":           "x509",
		"CVE-2024-1234":  "{key}",
		"RHSA-2024:1234": "{key}",
		"1.2.3":          "{key}",
		"v1.2.3":         "{key}",
		"openssl-1.1":    "{key}",
		"2024":           "{key}",
		"https://a.b/c":  "{key}",
		"":               "{key}",
	} {
		if got := keyLabel(k); got != want {
			t.Errorf("keyLabel(%q) = %q, want %q", k, got, want)
		}
	}
}

func TestCheckpoint(t *testing.T) {
	var got []int
	for n := 1; n <= 1200; n++ {
		if checkpoint(n) {
			got = append(got, n)
		}
	}
	if len(got) != 99+90+3 || got[98] != 99 || got[99] != 100 || got[100] != 110 || got[len(got)-1] != 1200 {
		t.Errorf("checkpoints = %v", got)
	}
}

type advisory struct {
	ID       string   `json:"id"`
	Packages []string `json:"packages,omitempty"`
	CVSS     struct {
		Base float64 `json:"baseScore"`
	} `json:"cvss"`
}

func TestAudit(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	in := `{"id":"A-1","packages":[],"upstream":"x","cvss":{"baseScore":5,"temporalScore":4}}`
	var a advisory
	if err := Unmarshal([]byte(in), &a); err != nil {
		t.Fatal(err)
	}
	var b advisory
	dec := jsontext.NewDecoder(strings.NewReader(in))
	if err := UnmarshalDecode(dec, &b); err != nil {
		t.Fatal(err)
	}
	if a.ID != "A-1" || b.CVSS.Base != 5 {
		t.Fatalf("decoded %+v and %+v", a, b)
	}

	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var got []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		var r record
		if err := json.Unmarshal(s.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(r.Caller, "auditjson_test.go:") {
			t.Errorf("caller %q does not name this test", r.Caller)
		}
		got = append(got, r.Kind+" "+r.Path)
	}
	slices.Sort(got)
	want := []string{
		"definite /cvss/temporalScore", "definite /cvss/temporalScore",
		"definite /upstream", "definite /upstream",
		"seen ", "seen ",
		"zeroish /packages", "zeroish /packages",
	}
	if !slices.Equal(got, want) {
		t.Errorf("records = %q, want %q", got, want)
	}
}

// TestCompareChunked checks that a value split into members and elements, as
// one larger than chunkSize is, is compared exactly as the whole tree is.
func TestCompareChunked(t *testing.T) {
	for _, tt := range []struct{ name, a, b string }{
		{"members", `{"id":"A","x":{"y":1,"z":[1,2]},"e":[],"n":null,"s":"","f":false,"o":{}}`, `{"id":"A","x":{"y":1}}`},
		{"elements", `{"l":[{"a":1,"b":2},{"a":3,"b":{"c":[{"d":1}]}}]}`, `{"l":[{"a":1},{"a":3,"b":{"c":[{}]}}]}`},
		{"length", `{"l":[1,2,3],"m":[[1],[2,3]]}`, `{"l":[1,2],"m":[[1],[2]]}`},
		{"kinds", `{"o":{"k":1},"p":[1],"q":{},"r":[]}`, `{"o":"s","p":{"k":1},"q":1,"r":"x"}`},
		{"keys", `{"CVE-2024-1":{"a":1,"b":2},"CVE-2024-2":{"a":1,"b":[]},"7372-1":{"c":"x"}}`, `{"7372-1":{},"CVE-2024-1":{"a":1},"CVE-2024-2":{"a":1}}`},
		{"whitespace", " {\n\t\"a\" : [ {\"b\" : 1 , \"c\" : 2 } ] ,\n\"d\": { } }\n", `{"a":[{"b":1}]}`},
		{"duplicates", `{"a":{"x":1},"a":{"y":2}}`, `{"a":{"y":2}}`},
		{"top-level array", `[{"a":1,"b":2},{"a":2}]`, `[{"a":1},{"a":2}]`},
		{"inside", `{"keep":1,"lost":{"list":[{"id":"x","n":1.5,"t":true,"z":null}],"obj":{"CVE-2024-1":"v"}}}`, `{"keep":1}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			whole := make(map[string]int)
			if err := compare([]byte(tt.a), []byte(tt.b), nil, whole); err != nil {
				t.Fatal(err)
			}

			defer func(n int) { chunkSize = n }(chunkSize)
			chunkSize = 0
			chunked := make(map[string]int)
			if err := compare([]byte(tt.a), []byte(tt.b), nil, chunked); err != nil {
				t.Fatal(err)
			}

			if len(whole) == 0 {
				t.Error("the case loses nothing, so it shows nothing")
			}
			if !maps.Equal(whole, chunked) {
				t.Errorf("chunked = %v, whole = %v", chunked, whole)
			}
		})
	}
}

// TestInside checks what is recorded under a lost value: every member and
// element, with the kind of its value, and never the value.
func TestInside(t *testing.T) {
	lost := make(map[string]int)
	a := `{"keep":1,"lost":{"list":[{"id":"x","n":1.5,"t":true,"z":null},{"id":"y"}],"obj":{"CVE-2024-1":"v"}}}`
	if err := compare([]byte(a), []byte(`{"keep":1}`), nil, lost); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{
		"definite\t/lost":                  1,
		"inside\t/lost/list (array)":       1,
		"inside\t/lost/list/* (object)":    2,
		"inside\t/lost/list/*/id (string)": 2,
		"inside\t/lost/list/*/n (number)":  1,
		"inside\t/lost/list/*/t (boolean)": 1,
		"inside\t/lost/list/*/z (null)":    1,
		"inside\t/lost/obj (object)":       1,
		"inside\t/lost/obj/{key} (string)": 1,
	}
	if !maps.Equal(lost, want) {
		t.Errorf("lost = %v, want %v", lost, want)
	}
}
