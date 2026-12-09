package auditxml

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type reference struct {
	Source string `xml:"source,attr"`
	RefID  string `xml:"ref_id,attr"`
}

type definition struct {
	XMLName  xml.Name    `xml:"definition"`
	ID       string      `xml:"id,attr"`
	Title    string      `xml:"metadata>title"`
	Refs     []reference `xml:"metadata>reference"`
	Severity struct {
		Value string `xml:",chardata"`
	} `xml:"advisory>severity"`
	Raw struct {
		Inner string `xml:",innerxml"`
	} `xml:"raw"`
	Extra []struct {
		XMLName xml.Name
		Value   string `xml:",chardata"`
	} `xml:",any"`
}

type root struct {
	XMLName     xml.Name     `xml:"http://example.com/ns root"`
	Definitions []definition `xml:"definitions>definition"`
}

const doc = `<?xml version="1.0"?>
<root xmlns="http://example.com/ns" version="2">
  <generator><product>x</product></generator>
  <definitions>
    <definition id="d1" class="patch">
      <metadata>
        <title>T1</title>
        <title>T2</title>
        <reference source="CVE" ref_id="CVE-1" ref_url="https://example.com/1"/>
        <description>dropped text</description>
        <empty/>
      </metadata>
      <advisory from="x"><severity>High</severity><issued date="2024-01-01"/></advisory>
      <raw><anything at="all">kept</anything></raw>
      <unknown>caught by any</unknown>
      stray text
    </definition>
  </definitions>
</root>`

var docRecords = []string{
	"definite /root/@version",
	"definite /root/definitions/definition/#text",
	"definite /root/definitions/definition/@class",
	"definite /root/definitions/definition/advisory/@from",
	"definite /root/definitions/definition/advisory/issued",
	"definite /root/definitions/definition/metadata/description",
	"definite /root/definitions/definition/metadata/reference/@ref_url",
	"definite /root/definitions/definition/metadata/title (repeated into one value)",
	"definite /root/generator",
	"inside /root/definitions/definition/advisory/issued/@date",
	"inside /root/definitions/definition/metadata/description/#text",
	"inside /root/generator/product",
	"inside /root/generator/product/#text",
	"seen ",
	"zeroish /root/definitions/definition/metadata/empty",
}

func TestUnmarshal(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	var got, want root
	if err := Unmarshal([]byte(doc), &got); err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal([]byte(doc), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded\n%+v\nwant\n%+v", got, want)
	}
	if got.Definitions[0].Raw.Inner != `<anything at="all">kept</anything>` {
		t.Errorf("innerxml = %q", got.Definitions[0].Raw.Inner)
	}
	if lines := readLines(t, out); !slices.Equal(lines, docRecords) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(docRecords, "\n"))
	}
}

func TestDecodeReader(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	var got, want root
	if err := DecodeReader(strings.NewReader(doc), &got); err != nil {
		t.Fatal(err)
	}
	if err := xml.NewDecoder(strings.NewReader(doc)).Decode(&want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded\n%+v\nwant\n%+v", got, want)
	}
	if lines := readLines(t, out); !slices.Equal(lines, docRecords) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(docRecords, "\n"))
	}
}

// A stream decoded element by element yields what plain DecodeElement does,
// and each element is walked from the start tag read before it.
func TestDecodeElementStream(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	const stream = `<l:list xmlns:l="urn:l"><l:item><l:name>a</l:name><l:x/></l:item><l:item/><l:item a="1"><l:name>b</l:name></l:item></l:list>`
	type item struct {
		Name string `xml:"name"`
	}
	read := func(d *xml.Decoder, decode func(*xml.Decoder, any, *xml.StartElement) error) []string {
		var names []string
		for {
			tok, err := d.Token()
			if err != nil {
				if err != io.EOF {
					t.Fatal(err)
				}
				return names
			}
			if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "item" {
				var it item
				if err := decode(d, &it, &se); err != nil {
					t.Fatal(err)
				}
				names = append(names, it.Name)
			}
		}
	}
	d := NewDecoder(strings.NewReader(stream))
	got := read(d, DecodeElement)
	want := read(xml.NewDecoder(strings.NewReader(stream)), func(d *xml.Decoder, v any, se *xml.StartElement) error { return d.DecodeElement(v, se) })
	if !slices.Equal(got, want) || len(got) != 3 {
		t.Errorf("names = %q, want %q", got, want)
	}

	wantRecords := []string{"definite /item/@a", "seen ", "seen ", "seen ", "zeroish /item/x"}
	if lines := readLines(t, out); !slices.Equal(lines, wantRecords) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(wantRecords, "\n"))
	}
	tv, _ := taps.Load(d)
	if n := tv.(*tap).buf.Len(); n > len("</l:list>") {
		t.Errorf("the tap still holds %d bytes", n)
	}
}

// After the XML declaration switches the decoder to its CharsetReader, the
// walk follows the converted bytes the decoder counts.
func TestCharset(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	const latin1Doc = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<doc><name>caf\xe9 \xe9\xe9\xe9</name><lost>x</lost><keep>y</keep></doc>"
	type docT struct {
		XMLName xml.Name `xml:"doc"`
		Name    string   `xml:"name"`
		Keep    string   `xml:"keep"`
	}
	latin1 := func(label string, r io.Reader) (io.Reader, error) {
		if !strings.EqualFold(label, "ISO-8859-1") {
			return nil, fmt.Errorf("charset %q", label)
		}
		bs, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		for _, c := range bs {
			b.WriteRune(rune(c))
		}
		return strings.NewReader(b.String()), nil
	}

	var got, want docT
	d := NewDecoder(strings.NewReader(latin1Doc))
	d.CharsetReader = latin1
	if err := Decode(d, &got); err != nil {
		t.Fatal(err)
	}
	pd := xml.NewDecoder(strings.NewReader(latin1Doc))
	pd.CharsetReader = latin1
	if err := pd.Decode(&want); err != nil {
		t.Fatal(err)
	}
	if got != want || got.Name != "café ééé" {
		t.Errorf("decoded %+v, want %+v", got, want)
	}
	if lines, wantRecords := readLines(t, out), []string{"definite /doc/lost", "inside /doc/lost/#text", "seen "}; !slices.Equal(lines, wantRecords) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(wantRecords, "\n"))
	}
}

type Base struct {
	ID string `xml:"id,attr"`
}

type named struct {
	XMLName xml.Name `xml:"item"`
	V       string   `xml:",chardata"`
}

type rules struct {
	XMLName xml.Name `xml:"rules"`
	Base    `xml:"ignored"`
	Items   []named   // the element is "Items": the XMLName of a slice's element is not looked up
	When    time.Time `xml:"when"`
	Any     any       `xml:"any"`
	Inner   struct {
		Kind string `xml:"kind,attr"`
		XML  string `xml:",innerxml"`
	} `xml:"inner"`
	Open struct {
		Attrs []xml.Attr `xml:",any,attr"`
	} `xml:"open"`
	One struct {
		V string `xml:"v"`
	} `xml:"one"`
}

const rulesDoc = `<rules id="r1" extra="e">
  <item>no field takes it</item>
  <when tz="x">2024-01-02T03:04:05Z<sub/></when>
  <any>skipped</any>
  <inner kind="k" other="o"><deep a="1">kept</deep></inner>
  <open anything="goes"/>
  <one><v>1</v></one>
  <one><v>2</v></one>
</rules>`

func TestShapeRules(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	var r rules
	if err := Unmarshal([]byte(rulesDoc), &r); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"definite /rules/@extra",
		"definite /rules/any",
		"definite /rules/inner/@other",
		"definite /rules/item",
		"definite /rules/one (repeated into one value)",
		"definite /rules/when/@tz",
		"inside /rules/any/#text",
		"inside /rules/item/#text",
		"seen ",
		"zeroish /rules/when/sub",
	}
	if lines := readLines(t, out); !slices.Equal(lines, want) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// Shadowed is embedded by shadowing, whose fields take the place of its
// fields of the same names, as the shallower fields do in encoding/xml.
type Shadowed struct {
	Note struct {
		Lang string `xml:"lang,attr"`
		Text string `xml:",chardata"`
	} `xml:"note"`
	Items struct {
		Kind string  `xml:"kind,attr"`
		Item *string `xml:"item"`
	} `xml:"items"`
	Leaf string `xml:"path>leaf"`
	Kept string `xml:"kept"`
}

type shadowing struct {
	XMLName xml.Name `xml:"shadowing"`
	Note    struct {
		Text string `xml:",chardata"`
	} `xml:"note"` // declared before the embedded struct
	Shadowed
	Items struct {
		Item []string `xml:"item"`
	} `xml:"items"` // declared after it
	Path string `xml:"path"` // the element that the embedded path>leaf goes through
}

const shadowingDoc = `<shadowing>
  <note lang="en">text</note>
  <items kind="k"><item>1</item><item>2</item></items>
  <path>p<leaf>x</leaf></path>
  <kept>k</kept>
</shadowing>`

func TestShadowing(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("AUDIT_OUT", out)

	var s shadowing
	if err := Unmarshal([]byte(shadowingDoc), &s); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"definite /shadowing/items/@kind",
		"definite /shadowing/note/@lang",
		"definite /shadowing/path/leaf",
		"inside /shadowing/path/leaf/#text",
		"seen ",
	}
	if lines := readLines(t, out); !slices.Equal(lines, want) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// The walk agrees with encoding/xml: taking out what it reports as dropped
// leaves the decoded value as it was, and taking out anything else changes
// it.
func TestAgreesWithEncodingXML(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		typ  reflect.Type
	}{
		{"doc", doc, reflect.TypeFor[root]()},
		{"rules", rulesDoc, reflect.TypeFor[rules]()},
		{"shadowing", shadowingDoc, reflect.TypeFor[shadowing]()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "audit.jsonl")
			t.Setenv("AUDIT_OUT", out)
			if err := Unmarshal([]byte(tc.doc), reflect.New(tc.typ).Interface()); err != nil {
				t.Fatal(err)
			}
			var dropped []string
			for _, l := range readLines(t, out) {
				kind, p, _ := strings.Cut(l, " ")
				if (kind == "definite" || kind == "zeroish") && !strings.Contains(p, " (") {
					dropped = append(dropped, p)
				}
			}

			decode := func(s string) (any, error) {
				v := reflect.New(tc.typ)
				err := xml.Unmarshal([]byte(s), v.Interface())
				return v.Elem().Interface(), err
			}
			base, err := decode(without(t, tc.doc, ""))
			if err != nil {
				t.Fatal(err)
			}
			same := func(p string) bool {
				v, err := decode(without(t, tc.doc, p))
				return err == nil && reflect.DeepEqual(v, base)
			}

			kept := 0
			defer func() { t.Logf("%d dropped and %d kept paths checked", len(dropped), kept) }()
			for _, p := range dropped {
				if !same(p) {
					t.Errorf("%s is reported dropped, but taking it out changes the decoded value", p)
				}
			}
			for _, p := range nodePaths(t, tc.doc) {
				if slices.ContainsFunc(dropped, func(d string) bool { return p == d || strings.HasPrefix(p, d+"/") }) {
					continue
				}
				kept++
				if same(p) {
					t.Errorf("%s is not reported, but taking it out leaves the decoded value as it was", p)
				}
			}
		})
	}
}

// nodePaths lists the paths of the elements below the root, the attributes
// and the non-blank character data of a document.
func nodePaths(t *testing.T, s string) []string {
	t.Helper()
	var ps, stack []string
	d := xml.NewDecoder(strings.NewReader(s))
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			stack = append(stack, tok.Name.Local)
			p := "/" + strings.Join(stack, "/")
			if len(stack) > 1 {
				ps = append(ps, p)
			}
			for _, a := range attrs(tok) {
				ps = append(ps, p+"/@"+a.Name.Local)
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 && len(bytes.TrimSpace(tok)) > 0 {
				ps = append(ps, "/"+strings.Join(stack, "/")+"/#text")
			}
		}
	}
	slices.Sort(ps)
	return slices.Compact(ps)
}

// without writes a document out again, leaving out the nodes at path p.
func without(t *testing.T, s, p string) string {
	t.Helper()
	var b strings.Builder
	var stack []string
	skip := 0
	qname := func(n xml.Name) string {
		if n.Space != "" {
			return n.Space + ":" + n.Local
		}
		return n.Local
	}
	d := xml.NewDecoder(strings.NewReader(s))
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			return b.String()
		}
		if err != nil {
			t.Fatal(err)
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			stack = append(stack, tok.Name.Local)
			cur := "/" + strings.Join(stack, "/")
			if skip > 0 || cur == p {
				skip++
				continue
			}
			b.WriteString("<" + qname(tok.Name))
			for _, a := range tok.Attr {
				if cur+"/@"+a.Name.Local == p {
					continue
				}
				b.WriteString(" " + qname(a.Name) + `="`)
				_ = xml.EscapeText(&b, []byte(a.Value))
				b.WriteString(`"`)
			}
			b.WriteString(">")
		case xml.EndElement:
			stack = stack[:len(stack)-1]
			if skip > 0 {
				skip--
				continue
			}
			b.WriteString("</" + qname(tok.Name) + ">")
		case xml.CharData:
			if skip > 0 || len(stack) > 0 && "/"+strings.Join(stack, "/")+"/#text" == p {
				continue
			}
			_ = xml.EscapeText(&b, tok)
		case xml.ProcInst:
			b.WriteString("<?" + tok.Target + " " + string(tok.Inst) + "?>")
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
		if !strings.Contains(l.Caller, "auditxml_test.go:") {
			t.Errorf("caller %q does not name this test", l.Caller)
		}
		ls = append(ls, l.Kind+" "+l.Path)
	}
	slices.Sort(ls)
	return ls
}
