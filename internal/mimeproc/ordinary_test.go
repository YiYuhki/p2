package mimeproc

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

// ordinaryMail is what testdata/ordinary/expect.json says of a message (see
// testdata/ordinary/gen/generate.py). The Rust tests read the same corpus.
type ordinaryMail struct {
	raw         []byte
	Attachments []string
	Body        []string
	Inline      []string
	Signed      bool
}

func ordinaryCorpus(t *testing.T) map[string]*ordinaryMail {
	t.Helper()
	b, err := os.ReadFile("testdata/ordinary/expect.json")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]*ordinaryMail
	if err := json.Unmarshal(b, &out); err != nil || len(out) < 90 {
		t.Fatalf("corpus: %d messages, %v", len(out), err)
	}
	for name, m := range out {
		if m.raw, err = os.ReadFile("testdata/ordinary/" + name + ".mime"); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func blockedDefault(n string) bool {
	return slices.Contains([]string{".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse", ".vbs", ".wsf", ".hta"},
		strings.ToLower(path.Ext(n)))
}

// Mail as ordinary software writes it: without an attachment it is relayed
// byte for byte, and with one exactly that is extracted, while the body and
// the inline images stay.
func TestOrdinaryMail(t *testing.T) {
	for name, m := range ordinaryCorpus(t) {
		for _, pass := range []bool{false, true} {
			root := mustParse(t, m.raw)
			res, err := Extract(root, Options{KeepInlineImages: true, SignedPassthrough: pass, Blocked: blockedDefault})
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			want := m.Attachments
			if pass && m.Signed {
				want = nil
				if res.Skipped != "signed" {
					t.Errorf("%s: signature not recognised", name)
				}
			}
			if got := names(res); !slices.Equal(got, want) && len(got)+len(want) > 0 {
				t.Errorf("%s (passthrough %v): extracted %q, want %q", name, pass, got, want)
				continue
			}
			if res.SignatureRemoved != (m.Signed && len(want) > 0) || res.Defanged > 0 {
				t.Errorf("%s (passthrough %v): %+v", name, pass, res)
			}
			if len(want) > 0 {
				InsertBanner(root, banner)
			}
			out, err := root.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if len(want) == 0 {
				if !bytes.Equal(out, m.raw) {
					t.Errorf("%s (passthrough %v): changed:\n%s", name, pass, out)
				}
				continue
			}
			var leaves []*Part
			leavesOf(mustParse(t, out), &leaves)
			for _, s := range m.Body {
				if !slices.ContainsFunc(leaves, func(p *Part) bool {
					mt, params := p.MediaType()
					b, err := ToUTF8(params["charset"], p.DecodeBody())
					return strings.HasPrefix(mt, "text/") && err == nil && strings.Contains(string(b), s)
				}) {
					t.Errorf("%s: body lost:\n%s", name, out)
				}
			}
			var before []*Part
			leavesOf(mustParse(t, m.raw), &before)
			for _, cid := range m.Inline {
				has := func(p *Part) bool { return p.Header.Get("Content-Id") == "<"+cid+">" }
				i, j := slices.IndexFunc(before, has), slices.IndexFunc(leaves, has)
				if j < 0 || !bytes.Equal(before[i].Body, leaves[j].Body) {
					t.Errorf("%s: inline image lost:\n%s", name, out)
				}
			}
		}
	}
}

// The sections of a cut name are read by themselves only to find a program's
// extension; parameters that merely end in "name" are none.
func TestCutNames(t *testing.T) {
	png := ordinaryCorpus(t)["gmail-attachment"].raw
	i := bytes.Index(png, []byte("iVBOR"))
	body := string(png[i : i+bytes.Index(png[i:], []byte("\r\n--"))])
	for cd, want := range map[string]struct {
		keep  bool
		names []string // some of the names the blocked-extension check sees
	}{
		`filename*0="a.v1"; filename*1=".2.png"`:                                   {true, nil},
		`filename*00="lo"; filename*01="go.png"`:                                   {true, nil},
		`filename*1="go.png"; filename*0="lo"`:                                     {false, []string{"logo.png"}},
		`filename*x="logo.png"`:                                                    {true, nil},
		`filename="logo.png"; x-name=foo; X-FileName="a.dat"`:                      {true, nil},
		`filename*0="evil.exe"; filename*1=".png"`:                                 {false, []string{"evil.exe", "evil.exe.png"}},
		`filename*0*=utf-8''evil%2Eexe; filename*1=".png"`:                         {false, []string{"evil.exe", "evil.exe.png"}},
		`filename*0="evil.odd"; filename*1=".png"`:                                 {false, []string{"evil.odd"}},
		`filename*0="logo.png"; filename*1=".odt"`:                                 {false, []string{"logo.png.odt"}},
		`filename*0="logo.odt"; filename*2=".png"`:                                 {false, []string{"logo.odt"}},
		`filename*0="logo.odt"; filename*0*=".png"`:                                {false, []string{"logo.odt"}},
		`filename*00="logo"; filename*01=".odt"`:                                   {false, []string{"logo.odt"}},
		`filename*x="logo.odt"`:                                                    {false, []string{"logo.odt"}},
		`(c)filename="logo.odt"`:                                                   {false, []string{"logo.odt"}},
		`x="; filename=logo.odt"`:                                                  {false, []string{"logo.odt"}},
		`filename="logo.png" name=logo.odt`:                                        {false, []string{"logo.odt"}},
		`x` + strings.Repeat(`; filename*9="a.png"`, 70):                           {false, nil},
		`filename*0="` + strings.Repeat("x", 40) + `.exe"; filename*1="_logo.png"`: {false, nil},
	} {
		raw := "Content-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\nhi\r\n--B\r\n" +
			"Content-Type: image/png\r\nContent-ID: <x>\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: inline; " + cd +
			"\r\n\r\n" + body + "\r\n--B--\r\n"
		res, out := rewrite(t, []byte(raw), Options{KeepInlineImages: true, Blocked: func(n string) bool { return path.Ext(n) == ".odd" }})
		if keep := len(res.Attachments) == 0; keep != want.keep || keep != (out == raw) {
			t.Errorf("%.80s: kept %v, want %v", cd, keep, want.keep)
			continue
		}
		for _, n := range want.names {
			if !slices.Contains(res.Attachments[0].Names, n) {
				t.Errorf("%s: names %q lack %q", cd, res.Attachments[0].Names, n)
			}
		}
	}
}

// Detached signatures under the names mail software gives them stay, in any
// case, unless the operator blocks the name; so do no other names, and no
// other content.
func TestSignatureNames(t *testing.T) {
	msg := func(name, sig string) []byte {
		return crlf("From: a@x.org\nMIME-Version: 1.0\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\n\n" +
			"--S\nContent-Type: text/plain\n\nhello\n--S\nContent-Type: application/pgp-signature; name=\"" + name +
			"\"\nContent-Disposition: attachment; filename=\"" + name + "\"\n\n" + sig + "\n--S--\n")
	}
	asc := func(n string) bool { return strings.EqualFold(path.Ext(n), ".asc") }
	for _, pass := range []bool{false, true} {
		for _, tc := range []struct {
			name, sig string
			blocked   func(string) bool
			keep      bool
		}{
			{"signature.asc", pgpSig, blockedDefault, true},
			{"OpenPGP_signature.asc", pgpSig, blockedDefault, true},
			{"OpenPGP_signature", pgpSig, blockedDefault, true},
			{"openpgp-digital-signature.asc", pgpSig, blockedDefault, true},
			{"OpenPGP-Digital-Signature.ASC", pgpSig, blockedDefault, true},
			{"mail.sig", pgpSig, blockedDefault, true},
			{"notes.asc", pgpSig, blockedDefault, false},
			{"OpenPGP_signature.asc", pgpSig, asc, false},
			{"OpenPGP_signature.asc", "hello", blockedDefault, false},
			{"OpenPGP_signature.asc", pgpSig + strings.Repeat("\n", maxSignatureBytes), blockedDefault, false},
		} {
			raw := msg(tc.name, tc.sig)
			res, out := rewrite(t, raw, Options{SignedPassthrough: pass, Blocked: tc.blocked})
			if kept := !res.SignatureRemoved && out == string(raw); kept != tc.keep || (res.Skipped == "signed") != (tc.keep && pass) {
				t.Errorf("%s (passthrough %v): kept %v, want %v: %+v", tc.name, pass, kept, tc.keep, res)
			}
		}
	}
}
