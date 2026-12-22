// Package internalapi is the authenticated API used by the external analysis
// engine. It should only be reachable from the analysis network.
//
//	GET  /internal/v1/attachments/{id}          metadata
//	GET  /internal/v1/attachments/{id}/content  raw file bytes (409 once decided, 410 expired)
//	POST /internal/v1/attachments/{id}/verdict  {"status":"CLEAN|MALICIOUS|ERROR","threat_name":"...","detail":{...}}
//
// With an admin token (EnableAttachmentAdmin), also:
//
//	POST /internal/v1/attachments/{id}/reanalyze  {"by":"sec@example.com"}  ERROR -> PENDING, re-queued
package internalapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/yiyuhki/p2/internal/metrics"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/service"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
)

type VerdictApplier interface {
	ApplyVerdict(ctx context.Context, v model.Verdict) error
}

type API struct {
	store    store.Store
	storage  storage.Storage
	verdicts VerdictApplier
	token    []byte
	log      *slog.Logger

	adminToken []byte
	holds      HoldReviewer
}

// Reanalyzer is implemented by service.Service.
type Reanalyzer interface {
	Reanalyze(ctx context.Context, id string) error
}

// EnableAttachmentAdmin mounts the attachment admin action (re-analysis of an
// ERROR attachment), authenticated with the admin token. The verdict applier
// passed to New must implement Reanalyzer.
func (a *API) EnableAttachmentAdmin(adminToken string) {
	a.adminToken = []byte(adminToken)
}

func New(st store.Store, obj storage.Storage, v VerdictApplier, token string, log *slog.Logger) *API {
	return &API{store: st, storage: obj, verdicts: v, token: []byte(token), log: log}
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/v1/attachments/{id}", a.auth(a.meta))
	mux.HandleFunc("GET /internal/v1/attachments/{id}/content", a.auth(a.content))
	mux.HandleFunc("POST /internal/v1/attachments/{id}/verdict", a.auth(a.verdict))
	if r, ok := a.verdicts.(Reanalyzer); ok && len(a.adminToken) > 0 {
		mux.HandleFunc("POST /internal/v1/attachments/{id}/reanalyze", a.admin(a.reanalyze(r)))
	}
	a.mountDLP(mux)
	mux.Handle("GET /metrics", metrics.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /readyz", a.ready)
	return mux
}

// ready checks the critical dependencies (database, object storage). It is
// unauthenticated so orchestrators can probe it, but reveals only pass/fail
// per dependency.
func (a *API) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	checks := map[string]string{"database": "ok", "storage": "ok"}
	code := http.StatusOK
	if err := a.store.Ping(ctx); err != nil {
		checks["database"] = "fail"
		code = http.StatusServiceUnavailable
	}
	if err := a.storage.Ping(ctx); err != nil {
		checks["storage"] = "fail"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, checks)
}

func (a *API) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		// A misconfigured empty token must never authenticate anyone.
		if len(a.token) == 0 || !ok || subtle.ConstantTimeCompare([]byte(got), a.token) != 1 {
			writeJSON(w, http.StatusUnauthorized, errBody("unauthorized"))
			return
		}
		next(w, r)
	}
}

type metaJSON struct {
	ID          string          `json:"id"`
	MessageID   string          `json:"message_id"`
	Filename    string          `json:"filename"`
	ContentType string          `json:"content_type"`
	Size        int64           `json:"size"`
	SHA256      string          `json:"sha256"`
	Status      model.Status    `json:"status"`
	ThreatName  string          `json:"threat_name,omitempty"`
	Detail      json.RawMessage `json:"detail,omitempty"`
	Attempts    int             `json:"attempts"`
	CreatedAt   time.Time       `json:"created_at"`
	AnalyzedAt  *time.Time      `json:"analyzed_at,omitempty"`
	ExpiresAt   time.Time       `json:"expires_at"`
}

func (a *API) get(w http.ResponseWriter, r *http.Request) (*model.Attachment, bool) {
	id := r.PathValue("id")
	if _, err := uuid.Parse(id); err != nil {
		writeJSON(w, http.StatusNotFound, errBody("not found"))
		return nil, false
	}
	att, err := a.store.GetAttachment(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, errBody("not found"))
		return nil, false
	}
	if err != nil {
		a.log.Error("internalapi: get", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal error"))
		return nil, false
	}
	return att, true
}

func (a *API) meta(w http.ResponseWriter, r *http.Request) {
	att, ok := a.get(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, metaJSON{
		ID: att.ID, MessageID: att.MessageID, Filename: att.Filename, ContentType: att.ContentType,
		Size: att.Size, SHA256: att.SHA256, Status: att.Status, ThreatName: att.ThreatName,
		Detail: att.VerdictDetail, Attempts: att.Attempts, CreatedAt: att.CreatedAt,
		AnalyzedAt: att.AnalyzedAt, ExpiresAt: att.ExpiresAt,
	})
}

func (a *API) content(w http.ResponseWriter, r *http.Request) {
	att, ok := a.get(w, r)
	if !ok {
		return
	}
	if att.Status == model.StatusExpired {
		writeJSON(w, http.StatusGone, errBody("expired"))
		return
	}
	// Only an attachment that can still take a verdict is served: PENDING, or
	// ERROR from the analysis timeout (a late CLEAN/MALICIOUS still replaces
	// it). Anything else is decided, so a stale duplicate job (a re-queued
	// attempt, a redelivered message) is told to skip before it downloads and
	// analyzes the file for a verdict that would only get 409.
	if att.Status != model.StatusPending && !(att.Status == model.StatusError && att.TimedOut) {
		writeJSON(w, http.StatusConflict, errBody("attachment already has a final status"))
		return
	}
	if att.Status == model.StatusPending {
		// Heartbeat: an analyzer is working on it, so the stale-job sweep
		// measures the timeout from now instead of from queued_at.
		if err := a.store.MarkPicked(r.Context(), att.ID, time.Now().UTC()); err != nil {
			a.log.Warn("internalapi: record picked_at", "attachment", att.ID, "err", err)
		}
	}
	obj, err := a.storage.Get(r.Context(), att.StorageKey)
	if err != nil {
		a.log.Error("internalapi: open object", "attachment", att.ID, "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("storage error"))
		return
	}
	defer obj.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(att.Size, 10))
	w.Header().Set("X-SHA256", att.SHA256)
	io.Copy(w, obj)
}

func (a *API) verdict(w http.ResponseWriter, r *http.Request) {
	var v model.Verdict
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&v); err != nil {
		writeJSON(w, http.StatusBadRequest, errBody("invalid JSON"))
		return
	}
	v.AttachmentID = r.PathValue("id")
	err := a.verdicts.ApplyVerdict(r.Context(), v)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]string{"result": "applied"})
	case errors.Is(err, service.ErrInvalidVerdict):
		writeJSON(w, http.StatusBadRequest, errBody(err.Error()))
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, errBody("not found"))
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, http.StatusConflict, errBody("attachment already has a final status"))
	default:
		a.log.Error("internalapi: apply verdict", "err", err)
		writeJSON(w, http.StatusInternalServerError, errBody("internal error"))
	}
}

func (a *API) reanalyze(rz Reanalyzer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var body struct{ By string }
		json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body)
		err := rz.Reanalyze(r.Context(), id)
		switch {
		case err == nil:
			a.recordAdmin(r.Context(), body.By, "reanalyze", id, "", "ok")
			writeJSON(w, http.StatusOK, map[string]string{"result": "queued"})
		case errors.Is(err, store.ErrNotFound):
			a.recordAdmin(r.Context(), body.By, "reanalyze", id, "", "notfound")
			writeJSON(w, http.StatusNotFound, errBody("not found"))
		case errors.Is(err, store.ErrConflict):
			a.recordAdmin(r.Context(), body.By, "reanalyze", id, "", "conflict")
			writeJSON(w, http.StatusConflict, errBody("only ERROR attachments can be re-analyzed"))
		default:
			a.recordAdmin(r.Context(), body.By, "reanalyze", id, "", "error")
			a.log.Error("internalapi: reanalyze", "attachment", id, "err", err)
			writeJSON(w, http.StatusInternalServerError, errBody("internal error"))
		}
	}
}

func errBody(msg string) map[string]string { return map[string]string{"error": msg} }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
