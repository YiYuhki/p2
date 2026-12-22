package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/queue"
	"github.com/yiyuhki/p2/internal/service"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
)

func limitsProcessor(t *testing.T) (*Processor, *[]service.Link, *store.Memory, *storage.FS, *queue.Memory) {
	t.Helper()
	obj, err := storage.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	st, q, links := store.NewMemory(), queue.NewMemory(), new([]service.Link)
	svc := service.New(st, obj, q, service.Options{
		PublicBaseURL: "https://sec-mail.example.com", LinkTTL: time.Hour, AnalysisTimeout: time.Minute, MaxAttempts: 3,
	}, log)
	return NewProcessor(linkRecorder{svc, links}, ProcessorOptions{Hostname: "gw.example.com", GatewayID: "gw", LinkTTL: time.Hour,
		Rewrite: mimeproc.Options{KeepInlineImages: true}}, log), links, st, obj, q
}

var limitsEnvelope = Envelope{MailFrom: "a@ext.org", RcptTo: []string{"u@example.com"}, RemoteAddr: "192.0.2.1:25"}

// Mail with a hundred attachments goes through as mail with one does.
func TestHundredAttachments(t *testing.T) {
	proc, links, st, obj, q := limitsProcessor(t)
	var raw strings.Builder
	raw.WriteString("From: a@ext.org\r\nSubject: files\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" +
		"--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n")
	name := func(i int) string { return fmt.Sprintf("%d차 분기별 매출 현황 보고서 최종본.hwp", i) }
	data := func(i int) []byte { return bytes.Repeat([]byte{byte(i), 'x', 0xff}, 5000+i) }
	for i := range 100 {
		fmt.Fprintf(&raw, "--B\r\nContent-Type: application/x-hwp\r\nContent-Disposition: %s\r\nContent-Transfer-Encoding: base64\r\n\r\n%s\r\n",
			mime.FormatMediaType("attachment", map[string]string{"filename": name(i)}), base64.StdEncoding.EncodeToString(data(i)))
	}
	raw.WriteString("--B--\r\n")
	out, err := proc.Process(context.Background(), limitsEnvelope, []byte(raw.String()))
	if err != nil || len(*links) != 100 || len(q.Snapshot()) != 100 {
		t.Fatalf("%d links, %d jobs, %v", len(*links), len(q.Snapshot()), err)
	}
	text := relayedText(t, out)
	for i, l := range *links {
		if l.Filename != name(i) || !strings.Contains(text, fmt.Sprintf(" %d. %s (", i+1, name(i))) || !strings.Contains(text, l.URL) {
			t.Fatalf("%d: %+v", i, l)
		}
		a, err := st.GetAttachment(context.Background(), l.AttachmentID)
		if err != nil {
			t.Fatal(err)
		}
		r, err := obj.Get(context.Background(), a.StorageKey)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r)
		r.Close()
		if !bytes.Equal(got, data(i)) {
			t.Fatalf("%d: stored %d bytes", i, len(got))
		}
	}
}

// A mail of nothing but attachments gets a bounded number of them and a
// notice of sane size, in which every one has its link.
func TestManyAttachmentsAreBounded(t *testing.T) {
	proc, links, _, _, q := limitsProcessor(t)
	long := mime.QEncoding.Encode("utf-8", strings.Repeat("가", 60)+".hwp")
	for _, name := range []string{"x", long} {
		*links = nil
		before := len(q.Snapshot())
		raw := "From: a@ext.org\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" +
			strings.Repeat("--B\r\nContent-Type: a/b;name=\""+name+"\"\r\n\r\n\r\n", 9990) + "--B--\r\n"
		out, err := proc.Process(context.Background(), limitsEnvelope, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if n, jobs := len(*links), len(q.Snapshot())-before; n != mimeproc.MaxAttachments || jobs != n {
			t.Errorf("%d attachments, %d jobs", n, jobs)
		}
		if len(out) > 600<<10 {
			t.Errorf("%d bytes relayed", len(out))
		}
		text := relayedText(t, out)
		for _, l := range *links {
			if strings.Count(text, l.URL) != 2 {
				t.Fatalf("no link to %s", l.URL)
			}
		}
	}
}

type waitingProc struct{ started chan struct{} }

func (p waitingProc) Process(ctx context.Context, _ Envelope, _ []byte) ([]byte, error) {
	close(p.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

// The work on a message ends when its sender is gone.
func TestLogoutEndsProcessing(t *testing.T) {
	up := &upstream{}
	proc := waitingProc{make(chan struct{})}
	be := NewBackend(proc, BackendOptions{Upstream: UpstreamOptions{Addr: serve(t, up), Timeout: 5 * time.Second}}, slog.New(slog.DiscardHandler))
	s := &session{b: be, remote: "192.0.2.1:25"}
	if err := s.Mail("a@ext.org", &smtp.MailOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Rcpt("u@example.com", nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Data(strings.NewReader("Subject: x\r\n\r\nx\r\n")) }()
	<-proc.started
	s.Logout()
	select {
	case err := <-done:
		if err == nil {
			t.Error("relayed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still processing")
	}
}
