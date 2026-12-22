package internalapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/queue"
	"github.com/yiyuhki/p2/internal/service"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
)

const secret = "0123456789abcdef-secret"

func setup(t *testing.T) (*httptest.Server, string, *store.Memory) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.NewMemory()
	obj, _ := storage.NewFS(t.TempDir())
	svc := service.New(st, obj, queue.NewMemory(), service.Options{LinkTTL: time.Hour, MaxAttempts: 1}, log)
	links, err := svc.Quarantine(context.Background(), &model.Message{}, []*mimeproc.Extracted{
		{Filename: "x.doc", ContentType: "application/msword", Data: []byte("DOCDATA")},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, obj, svc, secret, log).Handler())
	t.Cleanup(srv.Close)
	return srv, links[0].AttachmentID, st
}

func do(t *testing.T, method, url, tok, body string) (int, string) {
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestAuthRequired(t *testing.T) {
	srv, id, _ := setup(t)
	if code, _ := do(t, "GET", srv.URL+"/internal/v1/attachments/"+id, "", ""); code != 401 {
		t.Fatalf("want 401, got %d", code)
	}
	if code, _ := do(t, "GET", srv.URL+"/internal/v1/attachments/"+id, "wrong-token-xxxxxxxx", ""); code != 401 {
		t.Fatalf("want 401, got %d", code)
	}
}

func TestContentAndVerdict(t *testing.T) {
	srv, id, st := setup(t)
	base := srv.URL + "/internal/v1/attachments/" + id

	code, body := do(t, "GET", base+"/content", secret, "")
	if code != 200 || body != "DOCDATA" {
		t.Fatalf("content: %d %q", code, body)
	}
	code, body = do(t, "GET", base, secret, "")
	if code != 200 || !strings.Contains(body, `"status":"PENDING"`) {
		t.Fatalf("meta: %d %s", code, body)
	}
	if code, _ = do(t, "POST", base+"/verdict", secret, `{"status":"BOGUS"}`); code != 400 {
		t.Fatalf("bogus status: %d", code)
	}
	code, _ = do(t, "POST", base+"/verdict", secret, `{"status":"MALICIOUS","threat_name":"Macro.Downloader","detail":{"yara":["m1"]}}`)
	if code != 200 {
		t.Fatalf("verdict: %d", code)
	}
	if code, _ = do(t, "POST", base+"/verdict", secret, `{"status":"CLEAN"}`); code != 409 {
		t.Fatalf("duplicate verdict: %d", code)
	}
	a, _ := st.GetAttachment(context.Background(), id)
	if a.Status != model.StatusMalicious || !strings.Contains(string(a.VerdictDetail), "m1") {
		t.Fatalf("%+v", a)
	}
	if code, _ = do(t, "GET", srv.URL+"/internal/v1/attachments/not-a-uuid", secret, ""); code != 404 {
		t.Fatalf("bad id: %d", code)
	}
}

func TestContentFetchRecordsPickedAt(t *testing.T) {
	srv, id, st := setup(t)
	if code, _ := do(t, "GET", srv.URL+"/internal/v1/attachments/"+id+"/content", secret, ""); code != 200 {
		t.Fatal(code)
	}
	if a, _ := st.GetAttachment(context.Background(), id); a.PickedAt == nil {
		t.Fatal("content fetch did not record picked_at")
	}
}

func TestReanalyzeAdminEndpoint(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.NewMemory()
	obj, _ := storage.NewFS(t.TempDir())
	q := queue.NewMemory()
	svc := service.New(st, obj, q, service.Options{LinkTTL: time.Hour, MaxAttempts: 1}, log)
	links, err := svc.Quarantine(context.Background(), &model.Message{}, []*mimeproc.Extracted{
		{Filename: "x.doc", ContentType: "application/msword", Data: []byte("DOCDATA")},
	})
	if err != nil {
		t.Fatal(err)
	}
	id := links[0].AttachmentID
	const admin = "fedcba9876543210-admin"
	api := New(st, obj, svc, secret, log)
	api.EnableAttachmentAdmin(admin)
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	url := srv.URL + "/internal/v1/attachments/" + id + "/reanalyze"

	if code, _ := do(t, "POST", url, secret, ""); code != 401 {
		t.Fatalf("analyzer token must not reanalyze: %d", code)
	}
	if code, _ := do(t, "POST", url, admin, ""); code != 409 {
		t.Fatalf("PENDING: want 409, got %d", code)
	}
	svc.ApplyVerdict(context.Background(), model.Verdict{AttachmentID: id, Status: model.StatusError})
	if code, body := do(t, "POST", url, admin, `{"by":"sec@example.com"}`); code != 200 {
		t.Fatalf("reanalyze: %d %s", code, body)
	}
	if a, _ := st.GetAttachment(context.Background(), id); a.Status != model.StatusPending || len(q.Snapshot()) != 2 {
		t.Fatalf("%+v jobs=%d", a, len(q.Snapshot()))
	}
	acts, _ := st.ListAdminActions(context.Background(), 10, store.Page{})
	if len(acts) != 2 || acts[0].Action != "reanalyze" || acts[0].Actor != "sec@example.com" || acts[0].Result != "ok" {
		t.Fatalf("audit: %+v", acts)
	}
	if code, _ := do(t, "POST", srv.URL+"/internal/v1/attachments/00000000-0000-0000-0000-000000000000/reanalyze", admin, ""); code != 404 {
		t.Fatalf("missing: %d", code)
	}
	// Without an admin token the route does not exist.
	srv2 := httptest.NewServer(New(st, obj, svc, secret, log).Handler())
	t.Cleanup(srv2.Close)
	if code, _ := do(t, "POST", srv2.URL+"/internal/v1/attachments/"+id+"/reanalyze", secret, ""); code == 200 {
		t.Fatal("reanalyze reachable without admin token")
	}
}

// A stale duplicate job (re-queued attempt) used to download the content of
// an already decided attachment and analyze it for a verdict that could only
// get 409. Content is now served only while a verdict can still apply:
// PENDING, or ERROR from the analysis timeout (late verdicts keep working).
func TestContentOnlyWhileAnalyzable(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		prepare func(st store.Store, id string)
		code    int
		late    int // HTTP code of a late CLEAN verdict afterwards
	}{
		{"pending", func(store.Store, string) {}, 200, 200},
		{"timed out", func(st store.Store, id string) {
			if err := st.MarkTimedOut(ctx, id, nil, time.Now()); err != nil {
				t.Fatal(err)
			}
		}, 200, 200},
		{"clean", func(st store.Store, id string) {
			st.SetVerdict(ctx, id, model.StatusClean, "", nil, time.Now())
		}, 409, 409},
		{"malicious", func(st store.Store, id string) {
			st.SetVerdict(ctx, id, model.StatusMalicious, "x", nil, time.Now())
		}, 409, 409},
		{"analyzer error", func(st store.Store, id string) {
			st.SetVerdict(ctx, id, model.StatusError, "", nil, time.Now())
		}, 409, 409},
	} {
		srv, id, st := setup(t)
		tc.prepare(st, id)
		base := srv.URL + "/internal/v1/attachments/" + id
		code, body := do(t, "GET", base+"/content", secret, "")
		if code != tc.code || (code == 200 && body != "DOCDATA") {
			t.Errorf("%s: content %d %q, want %d", tc.name, code, body, tc.code)
		}
		if code, _ := do(t, "POST", base+"/verdict", secret, `{"status":"CLEAN"}`); code != tc.late {
			t.Errorf("%s: late verdict %d, want %d", tc.name, code, tc.late)
		}
	}
}
