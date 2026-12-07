package auditjson

import (
	"bufio"
	"encoding/json/jsontext"
	"encoding/json/v2"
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
