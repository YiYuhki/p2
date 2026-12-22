package portal

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/yiyuhki/p2/internal/config"
	"github.com/yiyuhki/p2/internal/metrics"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/smtpclient"
)

// AuthOptions configures recipient authentication (see config.PortalAuthConfig).
type AuthOptions struct {
	Mode             string // config.AuthNone | AuthOTP | AuthHeader
	SessionSecret    []byte
	SessionTTL       time.Duration
	AllowDomainUsers bool
	AcceptedDomains  []string
	TrustedHeader    string
	OTPTTL           time.Duration
	OTPMaxAttempts   int
	OTPResendAfter   time.Duration
	// SecureCookie sets the Secure flag (true when the portal is served over HTTPS).
	SecureCookie bool
}

const sessionCookie = "secmail_session"

// NormalizeEmail lower-cases and strips angle brackets / whitespace.
func NormalizeEmail(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	return strings.ToLower(strings.TrimSpace(s))
}

// validEmail accepts only a plain mailbox with a dotted domain (see
// smtpclient.ValidMailbox). In particular "a@evil.org@example.com",
// "a%evil.org@example.com" and bang paths are refused: their last "@" names an
// accepted domain (so they could pass the domain-user check) while the next
// hop could route the one-time code to the attacker.
func validEmail(s string) bool {
	at := strings.IndexByte(s, '@')
	return smtpclient.ValidMailbox(s) && strings.Contains(s[at+1:], ".")
}

// ---- session cookie: base64(email) "." expiry "." base64(hmac) ----

func (s *Server) signSession(email string, exp time.Time) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(email)) + "." + strconv.FormatInt(exp.Unix(), 10)
	m := hmac.New(sha256.New, s.opts.Auth.SessionSecret)
	m.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Server) verifySession(v string) (string, bool) {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return "", false
	}
	m := hmac.New(sha256.New, s.opts.Auth.SessionSecret)
	m.Write([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(sig, m.Sum(nil)) {
		return "", false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || s.now().Unix() > exp {
		return "", false
	}
	email, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	return string(email), true
}

func (s *Server) setSession(w http.ResponseWriter, email string) {
	exp := s.now().Add(s.opts.Auth.SessionTTL)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: s.signSession(email, exp), Path: "/",
		Expires: exp, HttpOnly: true, Secure: s.opts.Auth.SecureCookie, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.opts.Auth.SecureCookie, SameSite: http.SameSiteLaxMode,
	})
}

// currentUser returns the authenticated address, or "".
func (s *Server) currentUser(r *http.Request) string {
	switch s.opts.Auth.Mode {
	case config.AuthHeader:
		// The identity header is only meaningful when set by our SSO proxy;
		// anyone reaching the portal directly could forge it.
		if !fromTrustedProxy(r, s.opts.TrustedProxies) {
			return ""
		}
		u := NormalizeEmail(r.Header.Get(s.opts.Auth.TrustedHeader))
		if validEmail(u) {
			return u
		}
	case config.AuthOTP:
		if c, err := r.Cookie(sessionCookie); err == nil {
			if u, ok := s.verifySession(c.Value); ok {
				return u
			}
		}
	}
	return ""
}

// eligible reports whether user may access attachment a: an envelope
// recipient of the message, or (optionally) any user of an accepted domain.
func (s *Server) eligible(ctx context.Context, user string, a *model.Attachment) (bool, error) {
	if user == "" {
		return false, nil
	}
	if s.opts.Auth.AllowDomainUsers {
		domain := user[strings.LastIndexByte(user, '@')+1:]
		for _, d := range s.opts.Auth.AcceptedDomains {
			if domain == d || (strings.HasPrefix(d, ".") && strings.HasSuffix(domain, d)) {
				return true, nil
			}
		}
	}
	msg, err := s.store.GetMessage(ctx, a.MessageID)
	if err != nil {
		return false, err
	}
	for _, rc := range msg.RcptTo {
		if NormalizeEmail(rc) == user {
			return true, nil
		}
	}
	return false, nil
}

// guard describes a protected resource: its URL base and who may see it.
type guard struct {
	base     string // "/d/<token>" or "/dlp/<token>"
	eligible func(ctx context.Context, user string) (bool, error)
	logID    string
}

func (s *Server) attachmentGuard(r *http.Request, a *model.Attachment) guard {
	return guard{
		base:     "/d/" + r.PathValue("token"),
		eligible: func(ctx context.Context, u string) (bool, error) { return s.eligible(ctx, u, a) },
		logID:    a.ID,
	}
}

// authorize enforces recipient authentication for a resolved attachment and
// writes the challenge / denial response itself when access is not granted.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, a *model.Attachment, asJSON bool) (string, bool) {
	return s.authorizeGuard(w, r, s.attachmentGuard(r, a), asJSON)
}

func (s *Server) authorizeGuard(w http.ResponseWriter, r *http.Request, g guard, asJSON bool) (string, bool) {
	if s.opts.Auth.Mode == config.AuthNone || s.opts.Auth.Mode == "" {
		return "", true
	}
	user := s.currentUser(r)
	if user == "" {
		if asJSON {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return "", false
		}
		if s.opts.Auth.Mode == config.AuthHeader {
			s.render(w, http.StatusUnauthorized, pageData{State: "AUTHREQ"})
		} else {
			s.render(w, http.StatusOK, pageData{State: "LOGIN", Base: g.base})
		}
		return "", false
	}
	ok, err := g.eligible(r.Context(), user)
	if err != nil {
		s.log.Error("portal: access check", "err", err)
		s.fail(w, r, http.StatusInternalServerError, asJSON, "일시적인 오류가 발생했습니다.")
		return "", false
	}
	if !ok {
		metrics.PortalRequests.WithLabelValues("denied").Inc()
		s.log.Warn("portal: access denied", "user", user, "resource", g.logID)
		if asJSON {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		} else {
			s.render(w, http.StatusForbidden, pageData{State: "FORBIDDEN", Base: g.base, User: user,
				CanLogout: s.opts.Auth.Mode == config.AuthOTP})
		}
		return "", false
	}
	return user, true
}

// authPost handles the OTP login for attachment links.
func (s *Server) authPost(w http.ResponseWriter, r *http.Request) {
	if s.opts.Auth.Mode != config.AuthOTP {
		http.NotFound(w, r)
		return
	}
	a, ok := s.lookup(w, r, false)
	if !ok {
		return
	}
	s.otpLogin(w, r, s.attachmentGuard(r, a))
}

// otpLogin handles both steps of the OTP login:
// email only -> send code; email + code -> verify and start a session.
func (s *Server) otpLogin(w http.ResponseWriter, r *http.Request, g guard) {
	email := NormalizeEmail(r.PostFormValue("email"))
	code := strings.TrimSpace(r.PostFormValue("code"))
	page := pageData{State: "CODE", Base: g.base, Email: email}

	if !validEmail(email) {
		s.render(w, http.StatusOK, pageData{State: "LOGIN", Base: g.base, Error: "올바른 이메일 주소를 입력하세요."})
		return
	}
	eligible, err := g.eligible(r.Context(), email)
	if err != nil {
		s.log.Error("portal: access check", "err", err)
		s.fail(w, r, http.StatusInternalServerError, false, "일시적인 오류가 발생했습니다.")
		return
	}

	if code == "" {
		// Same answer whether or not the address is eligible, so the page
		// does not reveal who received the mail: nor when the code is asked
		// for again too soon.
		page.Notice = fmt.Sprintf("입력한 주소가 이 메일의 수신자(또는 담당자)라면 인증 코드가 발송되었습니다. (유효시간 %d분) "+
			"이미 요청했다면 앞서 받은 코드를 입력하거나 잠시 후 다시 요청하세요.",
			int(s.opts.Auth.OTPTTL.Minutes()))
		if eligible {
			c := newCode()
			sent, err := s.codes.Put(r.Context(), email, c, s.opts.Auth.OTPTTL, s.opts.Auth.OTPResendAfter)
			switch {
			case err != nil:
				s.log.Error("portal: store otp", "err", err)
			case !sent:
				s.log.Info("portal: otp already sent", "user", email, "resource", g.logID)
			default:
				if err := s.mailer.SendCode(r.Context(), email, c, s.opts.Auth.OTPTTL); err != nil {
					s.log.Error("portal: send otp mail", "err", err)
				} else {
					s.log.Info("portal: otp sent", "user", email, "resource", g.logID)
				}
			}
		} else {
			s.log.Warn("portal: otp requested by ineligible address", "user", email, "resource", g.logID)
		}
		s.render(w, http.StatusOK, page)
		return
	}

	valid, err := s.codes.CheckFrom(r.Context(), email, clientNet(s.limiter.clientIP(r)), code, s.opts.Auth.OTPMaxAttempts)
	if err != nil {
		s.log.Error("portal: check otp", "err", err)
	}
	if !valid || !eligible {
		s.log.Warn("portal: otp check failed", "user", email, "resource", g.logID)
		page.Error = "인증 코드가 올바르지 않거나 만료되었습니다."
		s.render(w, http.StatusOK, page)
		return
	}
	s.setSession(w, email)
	s.log.Info("portal: login", "user", email)
	http.Redirect(w, r, g.base, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.clearSession(w)
	base := "/d/"
	if strings.HasPrefix(r.URL.Path, "/dlp/") {
		base = "/dlp/"
	}
	http.Redirect(w, r, base+r.PathValue("token"), http.StatusSeeOther)
}

func newCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func hashKey(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

// ---- one-time code storage ----

// CodeStore keeps one pending code per e-mail address.
type CodeStore interface {
	// Put stores code unless one was issued less than resendAfter ago (at
	// least otpLockedResendAfter while the address is locked down, see
	// CheckFrom), in which case it returns false.
	Put(ctx context.Context, email, code string, ttl, resendAfter time.Duration) (bool, error)
	// Check is CheckFrom with every guess counted as coming from one client
	// network.
	Check(ctx context.Context, email, code string, maxAttempts int) (bool, error)
	// CheckFrom verifies a guess from client (see clientNet) and consumes the
	// code on success. Wrong guesses are limited at these levels:
	//
	//   - Per pending code and client network: after maxAttempts wrong
	//     guesses that network is cut off for this code, but the code stays
	//     valid for every other network.
	//   - Per pending code in total: after otpMaxCodeGuesses wrong guesses
	//     from all networks together the code is destroyed.
	//   - Per (address, client network) over otpLockWindow, surviving
	//     resends: at otpLockPerClient failures every guess from that network
	//     (even a correct one) is refused.
	//   - Per address (all networks, all codes): at otpLockPerAddress
	//     failures the address is locked down. Guesses against a code issued
	//     before the lockdown are refused; new codes are issued at most once
	//     per otpLockedResendAfter and each gets only maxAttempts wrong
	//     guesses in total, from all networks. While failures keep coming the
	//     lockdown is extended (the window slides), so a sustained
	//     distributed attack gets about maxAttempts guesses per
	//     otpLockedResendAfter. The real recipient can still log in with a
	//     freshly issued code, unless the attacker spends that code's guesses
	//     first, in which case they wait for the next code.
	//
	// A guess when no code is pending is not counted.
	CheckFrom(ctx context.Context, email, client, code string, maxAttempts int) (bool, error)
}

// OTP guess limits (see CodeStore.CheckFrom).
const (
	otpLockWindow     = time.Hour
	otpLockPerClient  = 10
	otpLockPerAddress = 50
	// otpMaxCodeGuesses caps the wrong guesses against one pending code
	// from all networks together.
	otpMaxCodeGuesses = 50
	// otpLockedResendAfter is the minimum code resend interval while the
	// address is locked down.
	otpLockedResendAfter = 10 * time.Minute
)

// clientNet keys a client for the OTP lockout: the IPv4 address or the IPv6
// /64 (a single subscriber owns a whole /64).
func clientNet(ip string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

type RedisCodes struct {
	rdb    *redis.Client
	prefix string
}

func NewRedisCodes(rdb *redis.Client, prefix string) *RedisCodes {
	return &RedisCodes{rdb: rdb, prefix: prefix + ":otp:"}
}

// putCodeScript issues a code atomically with the lockdown check (see
// CodeStore). KEYS: pending code, resend throttle, per-address failures.
// ARGV: code hash, resend interval ms, locked resend interval ms,
// otpLockPerAddress, code TTL ms. A locked-down address gets a code marked
// "locked", whose total wrong guesses are capped at maxAttempts.
var putCodeScript = redis.NewScript(`
local locked = tonumber(redis.call('GET', KEYS[3]) or '0') >= tonumber(ARGV[4])
local ra = tonumber(ARGV[2])
if locked then ra = math.max(ra, tonumber(ARGV[3])) end
if ra > 0 and not redis.call('SET', KEYS[2], 1, 'PX', ra, 'NX') then return 0 end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'code', ARGV[1], 'total', 0, 'locked', locked and 1 or 0)
redis.call('PEXPIRE', KEYS[1], ARGV[5])
return 1
`)

func (c *RedisCodes) Put(ctx context.Context, email, code string, ttl, resendAfter time.Duration) (bool, error) {
	k := hashKey(email)
	keys := []string{c.prefix + k, c.prefix + "rl:" + k, c.prefix + "fa:" + k}
	n, err := putCodeScript.Run(ctx, c.rdb, keys, hashKey(email, code), resendAfter.Milliseconds(),
		otpLockedResendAfter.Milliseconds(), otpLockPerAddress, max(ttl.Milliseconds(), 1)).Int()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (c *RedisCodes) Check(ctx context.Context, email, code string, maxAttempts int) (bool, error) {
	return c.CheckFrom(ctx, email, "", code, maxAttempts)
}

// checkCodeLockScript verifies a code atomically: check the lockouts,
// compare, count the miss, and destroy the code on success or once its
// total guess budget is spent. Doing it in one script means parallel guesses
// cannot each read the same counts, and a miss can never recreate a deleted
// key (HINCRBY on an existing key keeps its TTL; the key is not touched when
// it is gone). The values compared are SHA-256 hashes, so a non-constant-time
// compare leaks nothing.
//
// KEYS[1] is the pending code: a hash with the code, whether it was issued
// during a lockdown ("locked"), the total wrong guesses ("total") and the
// wrong guesses per client network ("n:"+ARGV[6]). KEYS[2] counts failures
// per (address, client) in a fixed window (ARGV[5] seconds) started by its
// first failure; KEYS[3] counts failures per address in a window that is
// extended by every failure once it is over the limit (see
// CodeStore.CheckFrom). A guess when no code is pending is not counted.
var checkCodeLockScript = redis.NewScript(`
if tonumber(redis.call('GET', KEYS[2]) or '0') >= tonumber(ARGV[3]) then return -1 end
local stored = redis.call('HGET', KEYS[1], 'code')
if not stored then return 0 end
local lockedCode = redis.call('HGET', KEYS[1], 'locked') == '1'
local lockdown = tonumber(redis.call('GET', KEYS[3]) or '0') >= tonumber(ARGV[4])
if lockdown and not lockedCode then return -1 end
local per = tonumber(ARGV[2])
local nf = 'n:' .. ARGV[6]
if tonumber(redis.call('HGET', KEYS[1], nf) or '0') >= per then return -1 end
if stored == ARGV[1] then
  redis.call('DEL', KEYS[1])
  return 1
end
local cap = tonumber(ARGV[7])
if lockedCode then cap = per end
redis.call('HINCRBY', KEYS[1], nf, 1)
if redis.call('HINCRBY', KEYS[1], 'total', 1) >= cap then redis.call('DEL', KEYS[1]) end
if redis.call('INCR', KEYS[2]) == 1 then redis.call('EXPIRE', KEYS[2], ARGV[5]) end
local fa = redis.call('INCR', KEYS[3])
if fa == 1 or fa > tonumber(ARGV[4]) then redis.call('EXPIRE', KEYS[3], ARGV[5]) end
return 0
`)

func (c *RedisCodes) CheckFrom(ctx context.Context, email, client, code string, maxAttempts int) (bool, error) {
	k := hashKey(email)
	keys := []string{c.prefix + k, c.prefix + "fc:" + hashKey(email, client), c.prefix + "fa:" + k}
	n, err := checkCodeLockScript.Run(ctx, c.rdb, keys, hashKey(email, code), max(maxAttempts, 1),
		otpLockPerClient, otpLockPerAddress, int(otpLockWindow/time.Second), hashKey(client), otpMaxCodeGuesses).Int()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// MemoryCodes is the single-process CodeStore. Expired entries are swept
// periodically so the maps stay bounded by the live codes.
type MemoryCodes struct {
	mu        sync.Mutex
	pending   map[string]*memCode
	sentAt    map[string]time.Time   // resend throttle: until when no new code is sent
	fails     map[string]*failWindow // lockout counters, keyed "a:"+email / "c:"+email+client
	lastSweep time.Time
}

type failWindow struct {
	n     int
	until time.Time
}

// sweep drops expired codes and throttles. Caller holds c.mu.
func (c *MemoryCodes) sweep(now time.Time) {
	if now.Sub(c.lastSweep) < time.Minute {
		return
	}
	c.lastSweep = now
	for k, p := range c.pending {
		if now.After(p.exp) {
			delete(c.pending, k)
		}
	}
	for k, until := range c.sentAt {
		if !now.Before(until) {
			delete(c.sentAt, k)
		}
	}
	for k, f := range c.fails {
		if !now.Before(f.until) {
			delete(c.fails, k)
		}
	}
}

// failCount returns the live failure count for k. Caller holds c.mu.
func (c *MemoryCodes) failCount(k string, now time.Time) int {
	if f, ok := c.fails[k]; ok && now.Before(f.until) {
		return f.n
	}
	return 0
}

// addFail counts a failure for k. With slideOver > 0, a window already at
// slideOver failures or more is extended to a full otpLockWindow from now.
// Caller holds c.mu.
func (c *MemoryCodes) addFail(k string, now time.Time, slideOver int) {
	f, ok := c.fails[k]
	if !ok || !now.Before(f.until) {
		f = &failWindow{until: now.Add(otpLockWindow)}
		c.fails[k] = f
	}
	f.n++
	if slideOver > 0 && f.n > slideOver {
		f.until = now.Add(otpLockWindow)
	}
}

type memCode struct {
	hash   string
	exp    time.Time
	locked bool           // issued while the address was locked down
	total  int            // wrong guesses from all networks
	byNet  map[string]int // wrong guesses per client network (at most otpMaxCodeGuesses entries)
}

func NewMemoryCodes() *MemoryCodes {
	return &MemoryCodes{pending: map[string]*memCode{}, sentAt: map[string]time.Time{}, fails: map[string]*failWindow{}}
}

func (c *MemoryCodes) Put(_ context.Context, email, code string, ttl, resendAfter time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.sweep(now)
	if until, ok := c.sentAt[email]; ok && now.Before(until) {
		return false, nil
	}
	locked := c.failCount("a:"+email, now) >= otpLockPerAddress
	if locked {
		resendAfter = max(resendAfter, otpLockedResendAfter)
	}
	c.sentAt[email] = now.Add(resendAfter)
	c.pending[email] = &memCode{hash: hashKey(email, code), exp: now.Add(ttl), locked: locked, byNet: map[string]int{}}
	return true, nil
}

func (c *MemoryCodes) Check(ctx context.Context, email, code string, maxAttempts int) (bool, error) {
	return c.CheckFrom(ctx, email, "", code, maxAttempts)
}

func (c *MemoryCodes) CheckFrom(_ context.Context, email, client, code string, maxAttempts int) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	ck, ak := "c:"+email+"\x00"+client, "a:"+email
	if c.failCount(ck, now) >= otpLockPerClient {
		return false, nil
	}
	p, ok := c.pending[email]
	if !ok || now.After(p.exp) {
		delete(c.pending, email)
		return false, nil
	}
	if !p.locked && c.failCount(ak, now) >= otpLockPerAddress {
		return false, nil // locked down: only codes issued since then are accepted
	}
	perNet := max(maxAttempts, 1)
	if p.byNet[client] >= perNet {
		return false, nil // this network is cut off for this code; others are not
	}
	if subtle.ConstantTimeCompare([]byte(p.hash), []byte(hashKey(email, code))) == 1 {
		delete(c.pending, email)
		return true, nil
	}
	limit := otpMaxCodeGuesses
	if p.locked {
		limit = perNet
	}
	p.byNet[client]++
	if p.total++; p.total >= limit {
		delete(c.pending, email)
	}
	c.addFail(ck, now, 0)
	c.addFail(ak, now, otpLockPerAddress)
	return false, nil
}
