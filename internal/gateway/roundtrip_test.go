package gateway

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/yiyuhki/p2/internal/mimeproc"
)

// bodyOf is what follows the header block of a message.
func bodyOf(t *testing.T, msg []byte) []byte {
	t.Helper()
	for i := 0; i < len(msg); {
		j := bytes.IndexByte(msg[i:], '\n')
		if j < 0 {
			break
		}
		line := msg[i : i+j+1]
		i += j + 1
		if string(line) == "\r\n" || string(line) == "\n" {
			return msg[i:]
		}
	}
	t.Fatalf("no header end in %q", msg)
	return nil
}

func corpus(t *testing.T) map[string][]byte {
	t.Helper()
	files, _ := filepath.Glob("../mimeproc/testdata/roundtrip/*.mime")
	if len(files) == 0 {
		t.Fatal("no round-trip corpus")
	}
	out := map[string][]byte{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = b
	}
	return out
}

// MEDIUM regression: the processor always relayed the re-serialised tree,
// which was not byte-identical (preamble trimmed, nested close delimiters
// given an extra CRLF): a DKIM-signed PHPMailer message with no attachment
// failed body-hash verification after relay, and multipart/signed content
// with a blank-line preamble got different signed bytes. Unmodified mail
// now carries its original body exactly, and its own DKIM signature (simple
// body canonicalisation, the strictest) still verifies.
func TestUnmodifiedMailRelayedByteExact(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, opts := range []ProcessorOptions{
		{Rewrite: mimeproc.Options{KeepInlineImages: true}},
		{Rewrite: mimeproc.Options{KeepInlineImages: true, SignedPassthrough: true}, StripOrigDKIM: true},
	} {
		opts.Hostname, opts.GatewayID, opts.LinkTTL = "gw.example.com", "test-gw", time.Hour
		proc := NewProcessor(stubQ{}, opts, slog.New(slog.NewTextHandler(io.Discard, nil)))
		env := Envelope{MailFrom: "alice@example.org", RcptTo: []string{"bob@example.com"}, RemoteAddr: "203.0.113.9:2500"}
		for name, raw := range corpus(t) {
			out, err := proc.Process(context.Background(), env, raw)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !bytes.Equal(bodyOf(t, out), bodyOf(t, raw)) {
				t.Errorf("%s: body changed:\n%q\n%q", name, bodyOf(t, raw), bodyOf(t, out))
			}
			if !strings.Contains(string(out), "attachments=0") {
				t.Errorf("%s: not processed as attachment-free:\n%s", name, out)
			}
			if !strings.Contains(string(raw), "\r\n") {
				continue // DKIM is over CRLF mail
			}
			var signed bytes.Buffer
			if err := dkim.Sign(&signed, bytes.NewReader(raw), &dkim.SignOptions{
				Domain: "example.com", Selector: "sel", Signer: key, Hash: crypto.SHA256,
				HeaderCanonicalization: dkim.CanonicalizationSimple, BodyCanonicalization: dkim.CanonicalizationSimple,
				HeaderKeys: []string{"From", "To", "Subject", "Date", "Message-Id", "Mime-Version", "Content-Type"},
			}); err != nil {
				t.Fatal(err)
			}
			out, err = proc.Process(context.Background(), env, signed.Bytes())
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			vs := verifyGatewayDKIM(t, out, &key.PublicKey)
			if len(vs) != 1 || vs[0].Err != nil {
				t.Errorf("%s: DKIM does not verify after relay: %+v", name, vs)
			}
		}
	}
}

// Signed content bytes are unchanged after relay, with the signature
// passed through or not.
func TestSignedContentRelayedUnchanged(t *testing.T) {
	raw := corpus(t)["pgp-signed-nested.mime"]
	root, err := mimeproc.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	content := root.Children[0].Raw
	for _, pass := range []bool{false, true} {
		proc := NewProcessor(stubQ{}, ProcessorOptions{Hostname: "gw.example.com", GatewayID: "gw", LinkTTL: time.Hour,
			Rewrite: mimeproc.Options{SignedPassthrough: pass}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		out, err := proc.Process(context.Background(), Envelope{RcptTo: []string{"bob@example.com"}}, raw)
		if err != nil {
			t.Fatal(err)
		}
		q, err := mimeproc.Parse(out)
		if err != nil {
			t.Fatal(err)
		}
		if mt, _ := q.MediaType(); mt != "multipart/signed" || !bytes.Equal(q.Children[0].Raw, content) {
			t.Errorf("passthrough=%v: signed content changed:\n%s", pass, out)
		}
	}
}
