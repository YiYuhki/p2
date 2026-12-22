package portal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/yiyuhki/p2/internal/config"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/store"
)

// The admin dashboard lists held DLP mail and lets a configured admin release or
// reject it from one page, instead of opening each per-hold review link.
//
//	GET  /dlp/admin                      dashboard page
//	GET  /dlp/admin/holds                JSON list (status, cursor)
//	POST /dlp/admin/auth                 OTP login (otp mode)
//	POST /dlp/admin/logout               end session
//	POST /dlp/admin/holds/{id}/release   release by id
//	POST /dlp/admin/holds/{id}/reject    reject by id (reason form field)
//
// It is only available when recipient authentication is enabled (otp/header),
// because in "none" mode there is no identity to check against DLPAdmins and the
// dashboard would expose every held message to anyone who reached the URL.

// adminGuard restricts access to the configured DLP admins (full control:
// release/reject). Used for state-changing endpoints.
func (s *Server) adminGuard() guard {
	return guard{
		base:     "/dlp/admin",
		eligible: s.eligibleFrom(s.opts.DLPAdmins),
		logID:    "dlp-admin",
	}
}

// viewerGuard restricts read-only endpoints (list, events, export, audit, the
// dashboard page) to DLP admins OR auditors — the read-only compliance role.
func (s *Server) viewerGuard() guard {
	return guard{
		base:     "/dlp/admin",
		eligible: s.eligibleFrom(append(append([]string{}, s.opts.DLPAdmins...), s.opts.DLPAuditors...)),
		logID:    "dlp-admin",
	}
}

func (s *Server) eligibleFrom(allowed []string) func(context.Context, string) (bool, error) {
	return func(_ context.Context, u string) (bool, error) {
		for _, a := range allowed {
			if NormalizeEmail(a) == u {
				return true, nil
			}
		}
		return false, nil
	}
}

// adminAuthDisabled reports whether the dashboard cannot identify admins.
func (s *Server) adminAuthDisabled() bool {
	return s.opts.Auth.Mode == config.AuthNone || s.opts.Auth.Mode == ""
}

type adminHoldJSON struct {
	ID       string   `json:"id"`
	From     string   `json:"from"`
	To       []string `json:"to"`
	Subject  string   `json:"subject"`
	Status   string   `json:"status"`
	Severity string   `json:"severity"` // top finding severity: high|medium|low|""
	Findings int      `json:"findings"`
	Created  string   `json:"created"`
	Expires  string   `json:"expires"`
}

// adminHolds serves the JSON list the dashboard page fetches.
func (s *Server) adminHolds(w http.ResponseWriter, r *http.Request) {
	if s.adminAuthDisabled() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "admin dashboard requires recipient auth"})
		return
	}
	if !s.limiter.Allow(r) {
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return
	}
	if _, ok := s.authorizeGuard(w, r, s.viewerGuard(), true); !ok {
		return
	}
	status := model.HoldStatus(strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("status"))))
	if status == "ALL" {
		status = ""
	} else if status == "" {
		status = model.HoldHeld
	}
	const limit = 50
	hs, err := s.store.ListHolds(r.Context(), status, limit, decodeHoldCursor(r.URL.Query().Get("cursor")))
	if err != nil {
		s.log.Error("portal: admin list holds", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	out := make([]adminHoldJSON, 0, len(hs))
	for _, h := range hs {
		sev, n := summarizeFindings(h.Findings)
		row := adminHoldJSON{
			ID: h.ID, From: h.MailFrom, To: h.RcptTo, Subject: h.Subject, Status: string(h.Status),
			Severity: sev, Findings: n,
			Created: h.CreatedAt.In(s.opts.Location).Format("2006-01-02 15:04"),
			Expires: h.ExpiresAt.In(s.opts.Location).Format("2006-01-02 15:04"),
		}
		out = append(out, row)
	}
	resp := map[string]any{"holds": out}
	if len(hs) == limit {
		last := hs[len(hs)-1]
		resp["next"] = encodeHoldCursor(last.CreatedAt, last.ID)
	}
	writeJSON(w, http.StatusOK, resp)
}

type adminEventJSON struct {
	ID       string   `json:"id"`
	At       string   `json:"at"`
	MailFrom string   `json:"mail_from"`
	To       []string `json:"to"`
	Subject  string   `json:"subject"`
	Action   string   `json:"action"`
	Severity string   `json:"severity"`
	HoldID   string   `json:"hold_id,omitempty"`
}

// adminEvents serves the audit-log (dlp_events) view with action/severity
// filters and cursor pagination.
func (s *Server) adminEvents(w http.ResponseWriter, r *http.Request) {
	if s.adminAuthDisabled() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "admin dashboard requires recipient auth"})
		return
	}
	if !s.limiter.Allow(r) {
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return
	}
	if _, ok := s.authorizeGuard(w, r, s.viewerGuard(), true); !ok {
		return
	}
	const limit = 50
	filter := store.EventFilter{
		Action:   strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action"))),
		Severity: strings.ToLower(strings.TrimSpace(r.URL.Query().Get("severity"))),
	}
	evs, err := s.store.ListDLPEvents(r.Context(), filter, limit, decodeHoldCursor(r.URL.Query().Get("cursor")))
	if err != nil {
		s.log.Error("portal: admin list events", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	out := make([]adminEventJSON, 0, len(evs))
	for _, e := range evs {
		out = append(out, adminEventJSON{
			ID: e.ID, At: e.At.In(s.opts.Location).Format("2006-01-02 15:04"), MailFrom: e.MailFrom,
			To: e.RcptTo, Subject: e.Subject, Action: e.Action, Severity: e.Severity, HoldID: e.HoldID,
		})
	}
	resp := map[string]any{"events": out}
	if len(evs) == limit {
		last := evs[len(evs)-1]
		resp["next"] = encodeHoldCursor(last.At, last.ID)
	}
	writeJSON(w, http.StatusOK, resp)
}

type adminAuditJSON struct {
	ID     string `json:"id"`
	At     string `json:"at"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Target string `json:"target,omitempty"`
	Detail string `json:"detail,omitempty"`
	Source string `json:"source,omitempty"`
	Result string `json:"result,omitempty"`
}

// adminAudit serves the admin-action audit trail (release/reject/export/login),
// newest first with cursor paging. Read-only: auditors and admins.
func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request) {
	if s.adminAuthDisabled() {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "admin dashboard requires recipient auth"})
		return
	}
	if !s.limiter.Allow(r) {
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return
	}
	if _, ok := s.authorizeGuard(w, r, s.viewerGuard(), true); !ok {
		return
	}
	const limit = 50
	acts, err := s.store.ListAdminActions(r.Context(), limit, decodeHoldCursor(r.URL.Query().Get("cursor")))
	if err != nil {
		s.log.Error("portal: admin list audit", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	out := make([]adminAuditJSON, 0, len(acts))
	for _, a := range acts {
		out = append(out, adminAuditJSON{
			ID: a.ID, At: a.At.In(s.opts.Location).Format("2006-01-02 15:04"), Actor: a.Actor,
			Action: a.Action, Target: a.Target, Detail: a.Detail, Source: a.Source, Result: a.Result,
		})
	}
	resp := map[string]any{"actions": out}
	if len(acts) == limit {
		last := acts[len(acts)-1]
		resp["next"] = encodeHoldCursor(last.At, last.ID)
	}
	writeJSON(w, http.StatusOK, resp)
}

// csvSafe neutralizes spreadsheet formula injection (CWE-1236). encoding/csv
// quotes commas/quotes/newlines but leaves a leading =, +, -, @, tab or CR
// intact, so a mail field like `=HYPERLINK(...)` would run as a formula when an
// admin opens the export in Excel/LibreOffice. Prefix any such field with a
// single quote, which spreadsheets treat as a literal-text marker.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

// adminExport sends a CSV of holds or the audit log (?kind=holds|events). It
// is collected whole before anything is sent: an export cut short by a store
// error must not look like a complete file, to the client or in the audit log.
func (s *Server) adminExport(w http.ResponseWriter, r *http.Request) {
	if s.adminAuthDisabled() {
		http.NotFound(w, r)
		return
	}
	user, ok := s.authorizeGuard(w, r, s.viewerGuard(), true)
	if !ok {
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind != "holds" && kind != "events" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be holds or events"})
		return
	}
	if !s.exportLim.Allow(user) {
		w.Header().Set("Retry-After", "30")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "export rate limit exceeded, retry later"})
		return
	}
	body, err := s.exportCSV(r, kind)
	if err != nil {
		s.log.Error("portal: admin export", "kind", kind, "err", err)
		s.recordAdmin(context.WithoutCancel(r.Context()), user, "export", kind, kind, "error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "export failed"})
		return
	}
	s.recordAdmin(r.Context(), user, "export", kind, kind, "ok")
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="dlp-`+kind+`.csv"`)
	w.Write(body)
}

// exportCSV pages through the store up to a safety cap.
func (s *Server) exportCSV(r *http.Request, kind string) ([]byte, error) {
	var buf bytes.Buffer
	cw := csv.NewWriter(&buf)
	done := func() ([]byte, error) {
		cw.Flush()
		return buf.Bytes(), cw.Error()
	}
	const cap = 50000
	page := store.Page{}
	n := 0
	if kind == "holds" {
		cw.Write([]string{"id", "created_at", "expires_at", "status", "mail_from", "rcpt_to", "subject", "decided_by", "reason"})
		st := model.HoldStatus(strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("status"))))
		if st == "ALL" {
			st = ""
		}
		for n < cap {
			hs, err := s.store.ListHolds(r.Context(), st, 500, page)
			if err != nil {
				return nil, err
			}
			for _, h := range hs {
				cw.Write([]string{h.ID, h.CreatedAt.Format(time.RFC3339), h.ExpiresAt.Format(time.RFC3339),
					string(h.Status), csvSafe(h.MailFrom), csvSafe(strings.Join(h.RcptTo, " ")), csvSafe(h.Subject), csvSafe(h.DecidedBy), csvSafe(h.Reason)})
				n++
			}
			if len(hs) < 500 {
				return done()
			}
			last := hs[len(hs)-1]
			page = store.Page{Before: last.CreatedAt, BeforeID: last.ID}
		}
		return done()
	}
	cw.Write([]string{"id", "at", "action", "severity", "mail_from", "rcpt_to", "subject", "hold_id"})
	filter := store.EventFilter{
		Action:   strings.ToLower(strings.TrimSpace(r.URL.Query().Get("action"))),
		Severity: strings.ToLower(strings.TrimSpace(r.URL.Query().Get("severity"))),
	}
	for n < cap {
		evs, err := s.store.ListDLPEvents(r.Context(), filter, 500, page)
		if err != nil {
			return nil, err
		}
		for _, e := range evs {
			cw.Write([]string{e.ID, e.At.Format(time.RFC3339), csvSafe(e.Action), csvSafe(e.Severity), csvSafe(e.MailFrom),
				csvSafe(strings.Join(e.RcptTo, " ")), csvSafe(e.Subject), e.HoldID})
			n++
		}
		if len(evs) < 500 {
			return done()
		}
		last := evs[len(evs)-1]
		page = store.Page{Before: last.At, BeforeID: last.ID}
	}
	return done()
}

// adminDecide releases or rejects a hold by id (admin dashboard action).
func (s *Server) adminDecide(release bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.adminAuthDisabled() {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "admin dashboard requires recipient auth"})
			return
		}
		user, ok := s.authorizeGuard(w, r, s.adminGuard(), true)
		if !ok {
			return
		}
		id := r.PathValue("id")
		if _, err := uuid.Parse(id); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad id"})
			return
		}
		action := "release"
		reason := ""
		var err error
		if release {
			err = s.opts.Holds.Release(r.Context(), id, user)
		} else {
			action = "reject"
			reason = model.TruncateReason(strings.TrimSpace(r.PostFormValue("reason")))
			err = s.opts.Holds.Reject(r.Context(), id, user, reason)
		}
		switch {
		case err == nil:
			st := model.HoldReleased
			if !release {
				st = model.HoldRejected
			}
			s.recordAdmin(r.Context(), user, action, id, reason, "ok")
			s.log.Info("portal: admin hold decision", "hold", id, "by", user, "status", st)
			writeJSON(w, http.StatusOK, map[string]string{"status": string(st)})
		case errors.Is(err, store.ErrConflict):
			s.recordAdmin(r.Context(), user, action, id, reason, "conflict")
			writeJSON(w, http.StatusConflict, map[string]string{"error": "already decided"})
		case errors.Is(err, store.ErrNotFound):
			s.recordAdmin(r.Context(), user, action, id, reason, "notfound")
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		default:
			s.recordAdmin(r.Context(), user, action, id, reason, "error")
			s.log.Error("portal: admin hold decision failed", "hold", id, "err", err)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "decision failed"})
		}
	}
}

// recordAdmin appends an admin-action audit record (best-effort: a store
// failure is logged, never blocks the response).
func (s *Server) recordAdmin(ctx context.Context, actor, action, target, detail, result string) {
	err := s.store.RecordAdminAction(ctx, model.AdminAction{
		ID: uuid.NewString(), At: time.Now().UTC(), Actor: actor,
		Action: action, Target: target, Detail: model.TruncateReason(detail), Source: "portal", Result: result,
	})
	if err != nil {
		s.log.Warn("portal: admin audit record failed", "action", action, "err", err)
	}
}

// adminAuth handles the OTP login for the dashboard (otp mode only).
func (s *Server) adminAuth(w http.ResponseWriter, r *http.Request) {
	if s.opts.Auth.Mode != config.AuthOTP {
		http.NotFound(w, r)
		return
	}
	s.otpLogin(w, r, s.viewerGuard())
}

// isFullAdmin reports whether user has release/reject rights (vs read-only
// auditor access).
func (s *Server) isFullAdmin(user string) bool {
	for _, a := range s.opts.DLPAdmins {
		if NormalizeEmail(a) == user {
			return true
		}
	}
	return false
}

// adminLogout clears the session and returns to the dashboard.
func (s *Server) adminLogout(w http.ResponseWriter, r *http.Request) {
	s.clearSession(w)
	http.Redirect(w, r, "/dlp/admin", http.StatusSeeOther)
}

// adminDashboard renders the dashboard shell; data is fetched by its script.
func (s *Server) adminDashboard(w http.ResponseWriter, r *http.Request) {
	n := nonce()
	user := ""
	if s.adminAuthDisabled() {
		s.renderAdmin(w, http.StatusOK, n, "", true, false)
		return
	}
	var ok bool
	if user, ok = s.authorizeGuard(w, r, s.viewerGuard(), false); !ok {
		return // the guard rendered the login/forbidden page
	}
	s.renderAdmin(w, http.StatusOK, n, user, false, s.isFullAdmin(user))
}

func (s *Server) renderAdmin(w http.ResponseWriter, code int, nonce, user string, disabled, canDecide bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'; "+
			"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(code)
	d := struct {
		Nonce, User string
		Disabled    bool
		CanLogout   bool
		CanDecide   bool
	}{Nonce: nonce, User: user, Disabled: disabled, CanLogout: user != "" && s.opts.Auth.Mode == config.AuthOTP, CanDecide: canDecide}
	if err := tmpl.ExecuteTemplate(w, "dlp_admin.html", d); err != nil {
		s.log.Error("portal: render admin", "err", err)
	}
}

// summarizeFindings returns the top severity and the finding count of a hold's
// stored findings blob.
func summarizeFindings(raw json.RawMessage) (string, int) {
	var rep struct {
		Findings []struct {
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if json.Unmarshal(raw, &rep) != nil {
		return "", 0
	}
	rank := map[string]int{"low": 1, "medium": 2, "high": 3}
	top := ""
	for _, f := range rep.Findings {
		if rank[f.Severity] > rank[top] {
			top = f.Severity
		}
	}
	return top, len(rep.Findings)
}

// ---- cursor (time + id keyset), opaque base64 ----

func encodeHoldCursor(t time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(t.UnixNano(), 10) + "|" + id))
}

func decodeHoldCursor(s string) store.Page {
	if s == "" {
		return store.Page{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return store.Page{}
	}
	ns, id, ok := strings.Cut(string(raw), "|")
	if !ok {
		return store.Page{}
	}
	n, err := strconv.ParseInt(ns, 10, 64)
	if err != nil {
		return store.Page{}
	}
	return store.Page{Before: time.Unix(0, n).UTC(), BeforeID: id}
}
