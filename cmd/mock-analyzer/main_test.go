package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/yiyuhki/p2/internal/model"
)

// A 409 (decided) or 410 (expired) content response is a stale job: no
// verdict is sent (it used to send an ERROR verdict).
func TestStaleJobSendsNoVerdict(t *testing.T) {
	for _, code := range []int{http.StatusConflict, http.StatusGone} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		base, _ := url.Parse(srv.URL)
		job := model.Job{AttachmentID: "a", ContentURL: srv.URL + "/internal/v1/attachments/a/content"}
		if _, ok := analyze(context.Background(), job, base, "tok", 0); ok {
			t.Errorf("HTTP %d: a verdict would be sent", code)
		}
		srv.Close()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	v, ok := analyze(context.Background(), model.Job{AttachmentID: "a", ContentURL: srv.URL + "/c"}, base, "tok", 0)
	if !ok || v.Status != model.StatusError {
		t.Errorf("HTTP 404: ok=%v status=%s, want an ERROR verdict", ok, v.Status)
	}
}
