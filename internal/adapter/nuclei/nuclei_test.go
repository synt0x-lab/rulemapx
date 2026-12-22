package nuclei

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/gob"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const fieldsJSON = `{"$ref":"#/$defs/T","$defs":{
"T":{"additionalProperties":false,"properties":{"id":{},"info":{},"http":{"items":{"$ref":"#/$defs/R"}},"headless":{},"code":{},"file":{},"javascript":{},"self-contained":{},"workflows":{}}},
"R":{"additionalProperties":false,"properties":{"path":{},"fuzzing":{},"global-matchers":{},"self-contained":{}}}}}`

func parsed(t *testing.T, body string, key *ecdsa.PublicKey) *template {
	t.Helper()
	dir := t.TempDir()
	schema, file := filepath.Join(dir, "schema.json"), filepath.Join(dir, "x.yaml")
	for name, data := range map[string]string{schema: fieldsJSON, file: body} {
		if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fields, err := readSchema(schema)
	if err != nil {
		t.Fatal(err)
	}
	out, err := parse(dir, file, key, fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const head = "# comment\nid: demo\ninfo:\n  name: Demo\n  tags: a, FUZZ\n"

// TestConfigurations lists the scans each kind of template runs in.
func TestConfigurations(t *testing.T) {
	for body, want := range map[string]string{
		"http:\n- path: [x]\n":                "default headless code self-contained global-matchers file",
		"headless:\n- {}\n":                   "headless",
		"headless:\n- fuzzing: [{}]\n":        "",
		"http:\n- fuzzing: [{}]\n":            "dast",
		"self-contained: true\nhttp:\n- {}\n": "code self-contained",
		"http:\n- self-contained: true\n":     "code self-contained",
		"http:\n- global-matchers: true\n":    "global-matchers",
		"file:\n- {}\n":                       "file",
		"code:\n- {}\n":                       "", // unsigned
		"javascript:\n- {}\n":                 "", // unsigned
	} {
		tpl := parsed(t, head+body, nil)
		var got []string
		for _, c := range configurations {
			if tpl.runs(c.enables) {
				got = append(got, c.name)
			}
		}
		if strings.Join(got, " ") != want || tpl.unknown != "" || tpl.line != 2 {
			t.Errorf("%q: %v (unknown %q, line %d), want %s", body, got, tpl.unknown, tpl.line, want)
		}
	}
	if f := parsed(t, head+"http:\n- path: [x]\n  payload-threads: 1\n", nil).unknown; f != "payload-threads" {
		t.Errorf("unknown field: %q", f)
	}
}

func TestIgnore(t *testing.T) {
	tpl := parsed(t, head, nil)
	for want, i := range map[bool]ignore{true: {Tags: []string{"fuzz"}}, false: {Tags: []string{"fuz"}, Files: []string{"y.yaml"}}} {
		if i.matches(tpl) != want {
			t.Errorf("%+v: %t", i, !want)
		}
	}
	if !(&ignore{Files: []string{"x.yaml"}}).matches(tpl) {
		t.Error("ignored file runs")
	}
}

func TestSignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := head + "code:\n- {}"
	sum := sha256.Sum256([]byte(body))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(sig); err != nil {
		t.Fatal(err)
	}
	signed := fmt.Sprintf("%s\n# digest: %x:abc", body, b.Bytes())
	if tpl := parsed(t, signed, &key.PublicKey); tpl.untrusted() || !tpl.runs([]string{code}) {
		t.Error("valid signature refused")
	}
	if !parsed(t, strings.Replace(signed, "Demo", "Dem0", 1), &key.PublicKey).untrusted() {
		t.Error("changed template accepted")
	}
}

func TestCWEs(t *testing.T) {
	ids, odd := cwes([]string{"CWE-79", "cwe-798", "NVD-CWE-Other", "CWE-0", "CWE-79x"})
	if !slices.Equal(ids, []int{79, 798}) || !slices.Equal(odd, []string{"NVD-CWE-Other", "CWE-0", "CWE-79x"}) {
		t.Errorf("got %v, %v", ids, odd)
	}
}
