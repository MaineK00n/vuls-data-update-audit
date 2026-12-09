// Package auditxml finds, in an audit run, the parts of XML documents that
// the Go types they are decoded into have no place for.
//
// encoding/xml skips unknown elements, attributes and character data
// silently and has no strict mode, and a marshal round trip is too noisy to
// compare against the input (namespace prefixes, empty elements, ",innerxml",
// custom unmarshalers). So each document is decoded exactly as before, and
// the bytes the decoder read for it are then walked token by token alongside
// the xml tags of the destination type, following encoding/xml's rules for
// where an element, an attribute or character data lands. What has no field
// to land in is reported, and so is an element that repeats into a field
// holding a single value, where the last occurrence overwrites the others.
//
// The audit is active only when AUDIT_OUT names a file. It appends the JSON
// lines of auditjson: kind "seen" (documents decoded per call site, to two
// significant digits), "definite" (a dropped element, @attribute or #text),
// "zeroish" (a dropped element that was empty), "inside" (the elements,
// @attributes and #text inside a dropped element, so that what it held is
// known without its values) and "error". Only paths and counts are written,
// never values.
//
// Names are matched by their local part: namespaces are not compared.
package auditxml

import (
	"bytes"
	"encoding"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// Unmarshal is xml.Unmarshal, audited.
func Unmarshal(data []byte, v any) error {
	if err := xml.Unmarshal(data, v); err != nil {
		return err
	}
	if os.Getenv("AUDIT_OUT") != "" {
		walkBytes(callerOf(2), data, v, nil, nil)
	}
	return nil
}

// DecodeReader is xml.NewDecoder(r).Decode(v), audited.
func DecodeReader(r io.Reader, v any) error {
	if os.Getenv("AUDIT_OUT") == "" {
		return xml.NewDecoder(r).Decode(v)
	}
	var buf bytes.Buffer
	d := xml.NewDecoder(io.TeeReader(r, &buf))
	if err := d.Decode(v); err != nil {
		return err
	}
	walkBytes(callerOf(2), buf.Bytes()[:d.InputOffset()], v, nil, nil)
	return nil
}

// tap keeps the bytes a decoder made by NewDecoder has read past the end of
// its last Decode or DecodeElement.
type tap struct {
	buf      bytes.Buffer
	base     int64 // the input offset of buf's first byte
	switched bool  // the decoder reads through its CharsetReader: buf holds what that returns
	wrapped  bool  // the decoder's CharsetReader reports the switch
}

// rawWriter collects the bytes read from the source until the decoder
// switches to a CharsetReader, from where its offsets count converted bytes.
type rawWriter struct{ t *tap }

func (w rawWriter) Write(p []byte) (int, error) {
	if !w.t.switched {
		w.t.buf.Write(p)
	}
	return len(p), nil
}

var taps sync.Map // *xml.Decoder → *tap

// NewDecoder is xml.NewDecoder reading through a tap, so that Decode and
// DecodeElement can walk the bytes of what they decode.
func NewDecoder(r io.Reader) *xml.Decoder {
	if os.Getenv("AUDIT_OUT") == "" {
		return xml.NewDecoder(r)
	}
	t := new(tap)
	d := xml.NewDecoder(io.TeeReader(r, rawWriter{t}))
	taps.Store(d, t)
	return d
}

// Decode is d.Decode(v), audited when d came from NewDecoder.
func Decode(d *xml.Decoder, v any) error {
	return decodeElement(callerOf(2), d, v, nil)
}

// DecodeElement is d.DecodeElement(v, start), audited when d came from
// NewDecoder.
func DecodeElement(d *xml.Decoder, v any, start *xml.StartElement) error {
	return decodeElement(callerOf(2), d, v, start)
}

// decodeElement lets d decode as it would and then walks the bytes d read for
// it: ",innerxml" and the decoder's settings work as without the audit.
func decodeElement(caller string, d *xml.Decoder, v any, start *xml.StartElement) error {
	tv, ok := taps.Load(d)
	if !ok || os.Getenv("AUDIT_OUT") == "" {
		if start == nil {
			return d.Decode(v)
		}
		return d.DecodeElement(v, start)
	}
	t := tv.(*tap)

	if d.CharsetReader != nil && !t.wrapped {
		// The XML declaration is read by the first Decode, so the switch to
		// a CharsetReader set after NewDecoder is seen here.
		t.wrapped = true
		orig := d.CharsetReader
		d.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
			r, err := orig(label, in)
			if err != nil || r == nil {
				return r, err
			}
			t.switched = true
			t.buf.Reset()
			t.base = d.InputOffset()
			return io.TeeReader(r, &t.buf), nil
		}
	}

	from := d.InputOffset()
	var err error
	if start == nil {
		err = d.Decode(v)
	} else {
		err = d.DecodeElement(v, start)
	}
	to := d.InputOffset()
	from = max(from, t.base) // past an XML declaration that switched the charset
	if err == nil && from <= to && to-t.base <= int64(t.buf.Len()) {
		walkBytes(caller, t.buf.Bytes()[from-t.base:to-t.base], v, start, d)
	}
	if n := to - t.base; n > 0 && n <= int64(t.buf.Len()) {
		t.buf.Next(int(n))
		t.base = to
	}
	return err
}

func callerOf(skip int) string {
	_, f, line, _ := runtime.Caller(skip)
	if i := strings.Index(f, "/pkg/fetch/"); i >= 0 {
		f = f[i+len("/pkg/fetch/"):]
	}
	return fmt.Sprintf("%s:%d", f, line)
}

var lineNo = regexp.MustCompile(`line \d+`)

// walkBytes walks the first element in bs against v's type. With start, bs
// is what follows that start tag up to its end tag, as DecodeElement reads
// it. like lends the settings of the decoder that read bs.
//
// The walk reads raw tokens: names keep their prefixes, and an end tag needs
// no start tag before it, as for an element whose start tag was read before
// DecodeElement.
func walkBytes(caller string, bs []byte, v any, start *xml.StartElement, like *xml.Decoder) {
	w := &walker{lost: make(map[string]int)}
	if rv := reflect.ValueOf(v); rv.Kind() == reflect.Pointer {
		w.root = rv.Type().Elem()
	}
	defer func() {
		if r := recover(); r != nil {
			w.lost = map[string]int{fmt.Sprintf("error\twalk: panic: %v", r): 1}
		}
		record(caller, fmt.Sprintf("%T", v), w.lost)
	}()

	d := xml.NewDecoder(bytes.NewReader(bs))
	if like != nil {
		d.Strict, d.AutoClose, d.Entity = like.Strict, like.AutoClose, like.Entity
	}
	fed := 0
	if start != nil {
		w.feed(*start)
	}
	for !w.started || len(w.stack) > 0 {
		tok, err := d.RawToken()
		if err != nil {
			if errors.Is(err, io.EOF) && start != nil && fed == 0 && len(w.stack) == 1 {
				w.feed(xml.EndElement{Name: start.Name}) // <start/>: nothing follows its start tag
				return
			}
			w.lost["error\twalk: "+lineNo.ReplaceAllString(err.Error(), "line N")]++
			return
		}
		fed++
		w.feed(tok)
	}
}

// shape is what a destination accepts, derived from a Go type's xml tags.
type shape struct {
	children  map[string]*shape // child elements by local name
	single    map[string]bool   // the children kept in a single value
	anyChild  *shape            // ",any"
	anySingle bool
	attrs     map[string]bool // attributes by local name
	anyAttr   bool            // ",any,attr"
	text      bool            // character data is kept
	inner     bool            // ",innerxml": the content is kept as it is
	opaque    bool            // UnmarshalXML: the element is the method's business
	skip      bool            // an interface: encoding/xml skips the element
}

func newShape() *shape {
	return &shape{children: make(map[string]*shape), single: make(map[string]bool), attrs: make(map[string]bool)}
}

var (
	unmarshalerType     = reflect.TypeFor[xml.Unmarshaler]()
	textUnmarshalerType = reflect.TypeFor[encoding.TextUnmarshaler]()
	nameType            = reflect.TypeFor[xml.Name]()

	// shapes are built under shapesMu and never change once shapeFor has
	// returned, so walkers read them without locking.
	shapesMu sync.Mutex
	shapes   = make(map[reflect.Type]*shape)
)

func shapeFor(t reflect.Type) *shape {
	shapesMu.Lock()
	defer shapesMu.Unlock()
	return shapeOf(t)
}

func shapeOf(t reflect.Type) *shape {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if s, ok := shapes[t]; ok {
		return s
	}
	if t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8 && !reflect.PointerTo(t).Implements(unmarshalerType) && !reflect.PointerTo(t).Implements(textUnmarshalerType) {
		s := shapeOf(t.Elem()) // each element of the slice is one occurrence
		shapes[t] = s
		return s
	}

	// A recursive type finds its own shape here while it is being built.
	s := newShape()
	shapes[t] = s
	switch {
	case reflect.PointerTo(t).Implements(unmarshalerType):
		s.opaque = true
	case reflect.PointerTo(t).Implements(textUnmarshalerType):
		s.text = true // and no attribute or child element
	case t.Kind() == reflect.Interface:
		s.skip = true
	case t == nameType:
		// keeps the element's name only
	case t.Kind() == reflect.Struct:
		addFields(s, t)
	case t.Kind() == reflect.Map:
		s.opaque = true // encoding/xml fails on a map, so a decoded document holds none
	default:
		s.text = true // strings, []byte, numbers, bools
	}
	return s
}

// multi reports whether a field of type t keeps every occurrence of its
// element, rather than one value that each occurrence overwrites.
func multi(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(unmarshalerType) {
		return true // up to the method
	}
	return t.Kind() == reflect.Slice && t.Elem().Kind() != reflect.Uint8 && !reflect.PointerTo(t).Implements(textUnmarshalerType)
}

// addFields follows getTypeInfo and structFieldInfo of encoding/xml.
func addFields(s *shape, t reflect.Type) {
	for _, f := range fieldsOf(t) {
		switch f.mode {
		case "any,attr":
			s.anyAttr = true
		case "attr":
			s.attrs[f.name] = true
		case "chardata", "cdata":
			s.text = true
		case "innerxml":
			s.inner = true
		case "comment":
		case "any":
			if s.anyChild == nil {
				s.anyChild = shapeOf(f.typ)
				s.anySingle = !multi(f.typ)
			}
		default:
			cur := s
			for _, p := range f.parents {
				next, ok := cur.children[p]
				if !ok {
					next = newShape()
					cur.children[p] = next
				}
				cur = next
			}
			if _, ok := cur.children[f.name]; !ok {
				cur.children[f.name] = shapeOf(f.typ)
				cur.single[f.name] = !multi(f.typ)
			}
		}
	}
}

// field is a struct field that encoding/xml decodes into.
type field struct {
	typ     reflect.Type
	depth   int    // 1 for a field of the type, 2 for one of a struct it embeds, and so on
	mode    string // element, attr, any,attr, chardata, cdata, innerxml, comment or any
	xmlns   string
	parents []string // the elements above an element field: "a>b>c" has a and b
	name    string
}

// fieldsOf lists the fields of the struct type t as getTypeInfo of
// encoding/xml does. The fields of an embedded struct count as the type's
// own, one level deeper, so a field of the type takes the place of a field
// of an embedded struct with the same name, wherever each is declared.
func fieldsOf(t reflect.Type) []field {
	var fs []field
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Tag.Get("xml") == "-" {
			continue
		}
		if f.Anonymous {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				for _, inner := range fieldsOf(ft) { // embedded whatever its tag says
					inner.depth++
					fs = addField(fs, inner)
				}
				continue
			}
		}
		if !f.IsExported() || f.Name == "XMLName" {
			continue
		}
		fs = addField(fs, parseField(f))
	}
	return fs
}

// parseField reads the xml tag of f as structFieldInfo of encoding/xml does.
func parseField(f reflect.StructField) field {
	name, flags, _ := strings.Cut(f.Tag.Get("xml"), ",")
	fd := field{typ: f.Type, depth: 1, mode: "element"}
	if i := strings.Index(name, " "); i >= 0 {
		fd.xmlns, name = name[:i], name[i+1:] // "namespace-URL name"
	}
	fl := make(map[string]bool)
	for x := range strings.SplitSeq(flags, ",") {
		fl[x] = true
	}
	switch {
	case fl["attr"] && fl["any"]:
		fd.mode = "any,attr"
	case fl["attr"]:
		fd.mode = "attr"
	case fl["chardata"]:
		fd.mode = "chardata"
	case fl["cdata"]:
		fd.mode = "cdata"
	case fl["innerxml"]:
		fd.mode = "innerxml"
	case fl["comment"]:
		fd.mode = "comment"
	case fl["any"]:
		fd.mode = "any"
	}
	if name == "" {
		fd.name = defaultName(f)
		return fd
	}
	path := strings.Split(name, ">")
	if path[0] == "" {
		path[0] = f.Name // ">b" is "Field>b"
	}
	fd.parents, fd.name = path[:len(path)-1], path[len(path)-1]
	return fd
}

// addField adds f to fs as addFieldInfo of encoding/xml does. Two fields of
// one mode clash when they take the same element, or when one takes an
// element on the path of the other. The shallower of the two is kept. If they
// are as deep, encoding/xml decodes nothing into the type, so which one stays
// does not matter.
func addField(fs []field, f field) []field {
	var clashes []int
	for i, o := range fs {
		if o.mode == f.mode && (o.xmlns == "" || f.xmlns == "" || o.xmlns == f.xmlns) && clash(o, f) {
			clashes = append(clashes, i)
		}
	}
	if len(clashes) == 0 {
		return append(fs, f)
	}
	for _, i := range clashes {
		if fs[i].depth <= f.depth {
			return fs
		}
	}
	kept := make([]field, 0, len(fs))
	for i, o := range fs {
		if !slices.Contains(clashes, i) {
			kept = append(kept, o)
		}
	}
	return append(kept, f)
}

// clash reports whether the paths of two fields collide, as addFieldInfo of
// encoding/xml decides it.
func clash(a, b field) bool {
	n := min(len(a.parents), len(b.parents))
	if !slices.Equal(a.parents[:n], b.parents[:n]) {
		return false
	}
	switch {
	case len(a.parents) > len(b.parents):
		return a.parents[len(b.parents)] == b.name
	case len(a.parents) < len(b.parents):
		return b.parents[len(a.parents)] == a.name
	default:
		return a.name == b.name && a.xmlns == b.xmlns
	}
}

// defaultName is the name of a field whose tag names none: the name in the
// XMLName tag of its type, pointers aside (not slices, as lookupXMLName in
// encoding/xml), else the field's own name.
func defaultName(f reflect.StructField) string {
	t := f.Type
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Struct {
		if xn, ok := t.FieldByName("XMLName"); ok {
			if n, _, _ := strings.Cut(xn.Tag.Get("xml"), ","); n != "" {
				if i := strings.Index(n, " "); i >= 0 {
					n = n[i+1:]
				}
				return n
			}
		}
	}
	return f.Name
}

type frame struct {
	shape   *shape // nil inside a dropped element or one kept as it is
	path    string
	dropped bool           // this element was dropped; its subtree is not walked
	content bool           // a dropped element held attributes, text or elements
	counts  map[string]int // occurrences of the children kept in a single value
}

type walker struct {
	root    reflect.Type
	started bool
	stack   []*frame
	lost    map[string]int
}

func (w *walker) feed(tok xml.Token) {
	switch t := tok.(type) {
	case xml.StartElement:
		if !w.started {
			w.started = true
			var s *shape
			if w.root != nil {
				s = shapeFor(w.root)
			}
			w.enter(&frame{shape: s, path: "/" + t.Name.Local}, t)
			return
		}
		parent := w.stack[len(w.stack)-1]
		path := parent.path + "/" + t.Name.Local
		ps := parent.shape
		if ps == nil || ps.inner || ps.opaque {
			if d := w.droppedFrame(); d != nil {
				d.content = true
				w.inside(path, t)
			}
			w.stack = append(w.stack, &frame{path: path})
			return
		}

		key := t.Name.Local
		s, single := ps.children[key], ps.single[key]
		if s == nil {
			key = "\x00any"
			s, single = ps.anyChild, ps.anySingle
		}
		if s == nil || s.skip {
			w.stack = append(w.stack, &frame{path: path, dropped: true, content: len(attrs(t)) > 0})
			for _, a := range attrs(t) {
				w.lost["inside\t"+path+"/@"+a.Name.Local]++
			}
			return
		}
		if single {
			if parent.counts == nil {
				parent.counts = make(map[string]int)
			}
			if parent.counts[key]++; parent.counts[key] == 2 {
				w.lost["definite\t"+path+" (repeated into one value)"]++
			}
		}
		w.enter(&frame{shape: s, path: path}, t)

	case xml.EndElement:
		if len(w.stack) == 0 {
			return
		}
		f := w.stack[len(w.stack)-1]
		w.stack = w.stack[:len(w.stack)-1]
		if f.dropped {
			if f.content {
				w.lost["definite\t"+f.path]++
			} else {
				w.lost["zeroish\t"+f.path]++
			}
		}

	case xml.CharData:
		if len(w.stack) == 0 || len(bytes.TrimSpace(t)) == 0 {
			return
		}
		f := w.stack[len(w.stack)-1]
		switch s := f.shape; {
		case s == nil:
			if d := w.droppedFrame(); d != nil {
				d.content = true
				w.lost["inside\t"+f.path+"/#text"]++
			}
		case !s.text && !s.inner && !s.opaque:
			w.lost["definite\t"+f.path+"/#text"]++
		}
	}
}

// enter pushes an element that landed in a field and checks its attributes.
func (w *walker) enter(f *frame, t xml.StartElement) {
	w.stack = append(w.stack, f)
	if f.shape == nil || f.shape.opaque || f.shape.anyAttr {
		return
	}
	for _, a := range attrs(t) {
		if !f.shape.attrs[a.Name.Local] {
			w.lost["definite\t"+f.path+"/@"+a.Name.Local]++
		}
	}
}

// inside records an element within a dropped one, with its attributes.
func (w *walker) inside(path string, t xml.StartElement) {
	w.lost["inside\t"+path]++
	for _, a := range attrs(t) {
		w.lost["inside\t"+path+"/@"+a.Name.Local]++
	}
}

// droppedFrame is the innermost dropped element on the stack.
func (w *walker) droppedFrame() *frame {
	for i := len(w.stack) - 1; i >= 0; i-- {
		if w.stack[i].dropped {
			return w.stack[i]
		}
	}
	return nil
}

// attrs are an element's attributes but namespace declarations and XML
// Schema locations, which say how to read a document rather than what it
// says.
func attrs(t xml.StartElement) []xml.Attr {
	var as []xml.Attr
	for _, a := range t.Attr {
		switch {
		case a.Name.Space == "xmlns", a.Name.Space == "" && a.Name.Local == "xmlns":
		case a.Name.Space != "" && (a.Name.Local == "schemaLocation" || a.Name.Local == "noNamespaceSchemaLocation"):
		default:
			as = append(as, a)
		}
	}
	return as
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
