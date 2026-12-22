package portal

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/smtpclient"
	"github.com/yiyuhki/p2/internal/storage"
	"github.com/yiyuhki/p2/internal/store"
	"github.com/yiyuhki/p2/internal/token"
)

type fakeMailer struct {
	mu    sync.Mutex
	codes map[string]string
}

func (m *fakeMailer) SendCode(_ context.Context, to, code string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[to] = code
	return nil
}

func (m *fakeMailer) code(to string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.codes[to]
}

type authFixture struct {
	srv    *httptest.Server
	store  *store.Memory
	mailer *fakeMailer
	base   string
	id     string
}

func newAuthFixture(t *testing.T, auth AuthOptions) *authFixture {
	t.Helper()
	st := store.NewMemory()
	obj, _ := storage.NewFS(t.TempDir())
	obj.Put(context.Background(), "k", strings.NewReader("secret-bytes"), 12)
	tok := token.New()
	now := time.Now()
	a := &model.Attachment{
		ID: "00000000-0000-0000-0000-00000000000a", MessageID: "msg1", Filename: "plan.xlsx",
		Size: 12, StorageKey: "k", TokenHash: token.Hash(tok), Status: model.StatusClean,
		CreatedAt: now, QueuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	st.CreateMessage(context.Background(),
		&model.Message{ID: "msg1", RcptTo: []string{"Alice@Example.com", "bob@example.com"}},
		[]*model.Attachment{a})

	if auth.SessionTTL == 0 {
		auth.SessionTTL = time.Hour
	}
	auth.SessionSecret = []byte("0123456789abcdef0123456789abcdef")
	auth.OTPTTL, auth.OTPMaxAttempts, auth.OTPResendAfter = 10*time.Minute, 3, time.Minute
	auth.AcceptedDomains = []string{"example.com"}
	m := &fakeMailer{codes: map[string]string{}}
	p := New(st, obj, NewMemoryTickets(), Options{
		TicketTTL: time.Minute, RateLimitRPS: 1000, RateLimitBurst: 1000,
		Auth: auth, Codes: NewMemoryCodes(), Mailer: m,
		// httptest clients connect from loopback, standing in for the SSO proxy.
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(p.Handler())
	t.Cleanup(srv.Close)
	return &authFixture{srv: srv, store: st, mailer: m, base: srv.URL + "/d/" + tok, id: a.ID}
}

func browser(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func fetch(t *testing.T, c *http.Client, method, u string, form url.Values) (*http.Response, string) {
	t.Helper()
	var req *http.Request
	if form != nil {
		req, _ = http.NewRequest(method, u, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// What a modern browser sends with a form post from the portal's own
		// page; the DLP endpoints refuse POSTs that carry no origin evidence.
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		req, _ = http.NewRequest(method, u, nil)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestOTPLoginFlow(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "otp"})
	c := browser(t)

	resp, body := fetch(t, c, "GET", f.base, nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "수신자 본인 확인") || strings.Contains(body, "plan.xlsx") {
		t.Fatalf("expected login page without file details:\n%s", body)
	}
	if resp, _ := fetch(t, c, "GET", f.base+"/status", nil); resp.StatusCode != 401 {
		t.Fatalf("status must require auth, got %d", resp.StatusCode)
	}
	// Download without session is refused.
	if _, body := fetch(t, c, "POST", f.base+"/download", url.Values{}); strings.Contains(body, "secret-bytes") {
		t.Fatal("download without auth")
	}

	// Request a code (case-insensitive recipient match).
	_, body = fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"ALICE@example.com"}})
	if !strings.Contains(body, "인증 코드를 입력") {
		t.Fatalf("code page expected:\n%s", body)
	}
	code := f.mailer.code("alice@example.com")
	if len(code) != 6 {
		t.Fatalf("code not mailed: %q", code)
	}

	// Wrong code.
	_, body = fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"alice@example.com"}, "code": {"000000x"}})
	if !strings.Contains(body, "올바르지 않거나") {
		t.Fatal("wrong code should fail")
	}
	// Right code -> session -> page shows file + user.
	resp, body = fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"alice@example.com"}, "code": {code}})
	if resp.StatusCode != 200 || !strings.Contains(body, "안전한 파일") || !strings.Contains(body, "alice@example.com") {
		t.Fatalf("login failed: %d\n%s", resp.StatusCode, body)
	}
	// Code is single use.
	_, body = fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"alice@example.com"}, "code": {code}})
	if !strings.Contains(body, "올바르지 않거나") {
		t.Fatal("code must be single-use")
	}

	resp, body = fetch(t, c, "POST", f.base+"/download", url.Values{})
	if resp.StatusCode != 200 || body != "secret-bytes" {
		t.Fatalf("download after login failed: %d %q", resp.StatusCode, body)
	}
	if len(f.store.Downloads) != 1 || f.store.Downloads[0].User != "alice@example.com" {
		t.Fatalf("audit event missing user: %+v", f.store.Downloads)
	}

	// Logout clears the session.
	fetch(t, c, "POST", f.base+"/logout", url.Values{})
	if _, body := fetch(t, c, "GET", f.base, nil); !strings.Contains(body, "수신자 본인 확인") {
		t.Fatal("logout did not clear session")
	}
}

func TestOTPNonRecipientGetsNoCode(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "otp"})
	c := browser(t)
	_, body := fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"mallory@evil.com"}})
	if !strings.Contains(body, "라면 인증 코드가 발송되었습니다") {
		t.Fatal("response must not reveal recipient list")
	}
	if f.mailer.code("mallory@evil.com") != "" {
		t.Fatal("code sent to non-recipient")
	}
}

func TestOTPBruteForceLimit(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "otp"})
	c := browser(t)
	fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"bob@example.com"}})
	code := f.mailer.code("bob@example.com")
	for i := 0; i < 3; i++ {
		fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"bob@example.com"}, "code": {"999999"}})
	}
	_, body := fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"bob@example.com"}, "code": {code}})
	if !strings.Contains(body, "올바르지 않거나") {
		t.Fatal("code must be destroyed after max attempts")
	}
}

func TestSessionForOtherRecipientForbidden(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "otp"})
	p := &Server{opts: Options{Auth: AuthOptions{SessionSecret: []byte("0123456789abcdef0123456789abcdef")}}, now: time.Now}
	c := browser(t)
	u, _ := url.Parse(f.srv.URL)
	c.Jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: p.signSession("carol@example.com", time.Now().Add(time.Hour)), Path: "/"}})
	resp, body := fetch(t, c, "GET", f.base, nil)
	if resp.StatusCode != 403 || !strings.Contains(body, "권한이 없습니다") {
		t.Fatalf("non-recipient session: %d", resp.StatusCode)
	}

	// Tampered cookie is ignored -> login page.
	c.Jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: p.signSession("alice@example.com", time.Now().Add(time.Hour)) + "x", Path: "/"}})
	if _, body := fetch(t, c, "GET", f.base, nil); !strings.Contains(body, "수신자 본인 확인") {
		t.Fatal("tampered cookie accepted")
	}
	// Expired cookie is ignored.
	c.Jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: p.signSession("alice@example.com", time.Now().Add(-time.Minute)), Path: "/"}})
	if _, body := fetch(t, c, "GET", f.base, nil); !strings.Contains(body, "수신자 본인 확인") {
		t.Fatal("expired cookie accepted")
	}
}

func TestDomainUsersAllowed(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "header", TrustedHeader: "X-Auth-Request-Email", AllowDomainUsers: true})
	req, _ := http.NewRequest("GET", f.base, nil)
	req.Header.Set("X-Auth-Request-Email", "carol@example.com")
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("domain user should be allowed, got %d", resp.StatusCode)
	}
}

func TestHeaderMode(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "header", TrustedHeader: "X-Auth-Request-Email"})
	get := func(email string) int {
		req, _ := http.NewRequest("GET", f.base, nil)
		if email != "" {
			req.Header.Set("X-Auth-Request-Email", email)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(""); code != 401 {
		t.Fatalf("no header: %d", code)
	}
	if code := get("bob@example.com"); code != 200 {
		t.Fatalf("recipient: %d", code)
	}
	if code := get("carol@example.com"); code != 403 {
		t.Fatalf("non-recipient: %d", code)
	}
	// OTP endpoints are disabled in header mode.
	resp, _ := http.PostForm(f.base+"/auth", url.Values{"email": {"bob@example.com"}})
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("auth endpoint in header mode: %d", resp.StatusCode)
	}
}

func TestCrossOriginPostRejected(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "none"})
	req, _ := http.NewRequest("POST", f.base+"/download", nil)
	req.Header.Set("Origin", "https://evil.example.net")
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin POST: %d", resp.StatusCode)
	}
	for _, h := range []map[string]string{
		{"Origin": f.srv.URL},
		{"Origin": "null", "Sec-Fetch-Site": "same-origin"}, // Chrome form post
	} {
		req, _ = http.NewRequest("POST", f.base+"/download", nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, _ = noRedirect.Do(req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("same-origin POST %v: %d", h, resp.StatusCode)
		}
	}
	for _, h := range []map[string]string{
		{"Sec-Fetch-Site": "cross-site"},
		{"Origin": "null"},
	} {
		req, _ = http.NewRequest("POST", f.base+"/download", nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, _ = noRedirect.Do(req)
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("cross-site POST %v: %d", h, resp.StatusCode)
		}
	}
}

func TestCodeMessage(t *testing.T) {
	msg := string(BuildCodeMessage("no-reply@example.com", "a@example.com", "123456", 10*time.Minute, time.Now()))
	for _, want := range []string{"To: <a@example.com>", "Auto-Submitted: auto-generated", "Content-Transfer-Encoding: base64"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q", want)
		}
	}
}

// Regression: the DLP admin/hold POSTs relied on SameSite=Lax alone; a POST
// without origin evidence, or with a foreign/Host-only Origin, is refused.
func TestStrictOriginForDLPPosts(t *testing.T) {
	base := "https://portal.example.com"
	mk := func(h map[string]string) *http.Request {
		r := httptest.NewRequest("POST", "http://portal.example.com/dlp/admin/auth", nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		return r
	}
	for _, c := range []struct {
		h  map[string]string
		ok bool
	}{
		{map[string]string{}, false},
		{map[string]string{"Sec-Fetch-Site": "same-origin"}, true},
		{map[string]string{"Sec-Fetch-Site": "same-site"}, false},
		{map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": base}, false},
		{map[string]string{"Origin": base}, true},
		{map[string]string{"Origin": "http://portal.example.com"}, false}, // scheme differs
		{map[string]string{"Origin": "https://portal.example.com.evil.net"}, false},
		{map[string]string{"Origin": "null"}, false},
	} {
		if got := strictSameOrigin(mk(c.h), base); got != c.ok {
			t.Errorf("headers %v: got %v, want %v", c.h, got, c.ok)
		}
	}
	if strictSameOrigin(mk(map[string]string{"Origin": base}), "") {
		t.Error("no public_base_url: Origin cannot be validated")
	}
}

// Regression: resending a code reset the attempt budget, so guesses were
// unlimited. Failures now persist across resends per (address, client /64)
// and per address.
func TestOTPLockoutAcrossResends(t *testing.T) {
	ctx := context.Background()
	c := NewMemoryCodes()
	email := "bob@example.com"
	// Guesses with no pending code are not counted.
	for i := 0; i < 20; i++ {
		c.CheckFrom(ctx, email, "198.51.100.1", "000000", 3)
	}
	for i := 0; i < otpLockPerClient; i++ {
		c.Put(ctx, email, "123456", time.Minute, 0) // fresh code each round
		c.CheckFrom(ctx, email, "198.51.100.1", "000000", 3)
	}
	c.Put(ctx, email, "123456", time.Minute, 0)
	if ok, _ := c.CheckFrom(ctx, email, "198.51.100.1", "123456", 3); ok {
		t.Fatal("locked-out client must be refused even with the right code")
	}
	if ok, _ := c.CheckFrom(ctx, email, "203.0.113.5", "123456", 3); !ok {
		t.Fatal("another client is not locked out by the first one's failures")
	}
	if clientNet("2001:db8:1:2::1") != clientNet("2001:db8:1:2:ffff::2") {
		t.Fatal("IPv6 clients are keyed by /64")
	}
}

// Regression (L2): five wrong guesses from anywhere destroyed the pending
// code, so an attacker could burn every code the victim was sent. Now only
// the guessing network is cut off from that code; the code dies only after
// otpMaxCodeGuesses wrong guesses in total.
func TestOTPWrongGuessesDoNotBurnCodeForOthers(t *testing.T) {
	c := NewMemoryCodes()
	testOTPWrongGuessesDoNotBurnCode(t, c, func(email string) {
		c.mu.Lock()
		delete(c.sentAt, email) // skip the resend throttle
		c.mu.Unlock()
	})
}

func testOTPWrongGuessesDoNotBurnCode(t *testing.T, c CodeStore, skipThrottle func(email string)) {
	t.Helper()
	ctx := context.Background()
	const maxAttempts = 3
	put := func(email string) {
		t.Helper()
		skipThrottle(email)
		if ok, err := c.Put(ctx, email, "123456", time.Minute, time.Minute); err != nil || !ok {
			t.Fatalf("put %s: %v %v", email, ok, err)
		}
	}
	attacker, victim := "198.51.100.1", clientNet("2001:db8:aa::1")

	// One network exhausting its attempts is cut off, even with the right
	// code; the victim's network still logs in with the same code.
	email := "burn@example.com"
	put(email)
	for i := 0; i < maxAttempts+5; i++ {
		c.CheckFrom(ctx, email, attacker, "000000", maxAttempts)
	}
	if ok, _ := c.CheckFrom(ctx, email, attacker, "123456", maxAttempts); ok {
		t.Fatal("network over its per-code attempts must be refused")
	}
	if ok, _ := c.CheckFrom(ctx, email, victim, "123456", maxAttempts); !ok {
		t.Fatal("another network's failures must not burn the victim's code")
	}

	// Total guesses per code across networks are capped: the code is
	// destroyed after otpMaxCodeGuesses wrong guesses.
	email = "total@example.com"
	put(email)
	for i := 0; i < otpMaxCodeGuesses-1; i++ {
		c.CheckFrom(ctx, email, clientNet("2001:db8:"+strconv.Itoa(i)+"::1"), "000000", maxAttempts)
	}
	if ok, _ := c.CheckFrom(ctx, email, victim, "123456", maxAttempts); !ok {
		t.Fatal("code must survive below the total guess cap")
	}
	email = "total2@example.com"
	put(email)
	for i := 0; i < otpMaxCodeGuesses; i++ {
		c.CheckFrom(ctx, email, clientNet("2001:db8:1:"+strconv.Itoa(i)+"::1"), "000000", maxAttempts)
	}
	if ok, _ := c.CheckFrom(ctx, email, victim, "123456", maxAttempts); ok {
		t.Fatal("code must be destroyed after the total guess cap")
	}
}

// Regression (M1): with the address-wide resend throttle gone, a distributed
// attacker got otpMaxCodeGuesses guesses per resend interval (~100x more
// than before). Once the address reaches otpLockPerAddress failures it is
// locked down: older codes are refused, new codes are issued at most every
// otpLockedResendAfter and each gets maxAttempts wrong guesses in total.
func TestOTPAddressLockdown(t *testing.T) {
	c := NewMemoryCodes()
	testOTPAddressLockdown(t, c, func(email string) {
		c.mu.Lock()
		delete(c.sentAt, email)
		c.mu.Unlock()
	})
	// The lockdown window slides while failures keep coming.
	email := "slide@example.com"
	c.mu.Lock()
	c.fails["a:"+email] = &failWindow{n: otpLockPerAddress, until: time.Now().Add(time.Second)}
	c.mu.Unlock()
	if ok, _ := c.Put(context.Background(), email, "123456", time.Minute, time.Minute); !ok {
		t.Fatal("put")
	}
	c.CheckFrom(context.Background(), email, "192.0.2.1", "000000", 3)
	c.mu.Lock()
	until := c.fails["a:"+email].until
	c.mu.Unlock()
	if time.Until(until) < otpLockWindow-time.Minute {
		t.Fatalf("lockdown not extended by a failure: %v left", time.Until(until))
	}
}

func testOTPAddressLockdown(t *testing.T, c CodeStore, skipThrottle func(email string)) {
	t.Helper()
	ctx := context.Background()
	const maxAttempts = 3
	email := "lockdown@example.com"
	put := func(code string, resendAfter time.Duration) bool {
		t.Helper()
		ok, err := c.Put(ctx, email, code, time.Minute, resendAfter)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	victim := "192.0.2.200"
	net := func(i int) string { return clientNet("2001:db8:" + strconv.Itoa(i) + "::1") }

	// Below the limit: 49 failures from distinct networks against code A.
	skipThrottle(email)
	put("111111", time.Millisecond)
	for i := 0; i < otpLockPerAddress-1; i++ {
		c.CheckFrom(ctx, email, net(i), "000000", maxAttempts)
	}
	// Code B is issued before the lockdown; the 50th failure locks the
	// address down, after which B is refused even from a clean network.
	skipThrottle(email)
	if !put("222222", time.Millisecond) {
		t.Fatal("code B not issued")
	}
	c.CheckFrom(ctx, email, net(1000), "000000", maxAttempts)
	if ok, _ := c.CheckFrom(ctx, email, victim, "222222", maxAttempts); ok {
		t.Fatal("code issued before the lockdown must be refused")
	}

	// New codes are issued at most every otpLockedResendAfter, even when the
	// configured resend interval is shorter.
	skipThrottle(email)
	if !put("333333", time.Millisecond) {
		t.Fatal("first code after lockdown must be issued")
	}
	time.Sleep(5 * time.Millisecond)
	if put("444444", time.Millisecond) {
		t.Fatal("locked-down address must get codes at most every otpLockedResendAfter")
	}
	// The locked code gets maxAttempts wrong guesses in total, from all
	// networks together; then it is gone.
	for i := 0; i < maxAttempts; i++ {
		c.CheckFrom(ctx, email, net(2000+i), "000000", maxAttempts)
	}
	if ok, _ := c.CheckFrom(ctx, email, victim, "333333", maxAttempts); ok {
		t.Fatal("locked code must be destroyed after maxAttempts wrong guesses in total")
	}
	// The recipient logs in with the next code on the first try, even from
	// a network that failed before.
	skipThrottle(email)
	if !put("555555", time.Millisecond) {
		t.Fatal("next code")
	}
	if ok, _ := c.CheckFrom(ctx, email, net(2000), "555555", maxAttempts); !ok {
		t.Fatal("fresh code must log in during the lockdown")
	}
}

// Regression (Rust parity): with domain users allowed, an address whose last
// "@" names an accepted domain passed the eligibility check while the next
// hop could route the one-time code elsewhere (extra "@", "%" hack, bang
// path). Only plain mailboxes are accepted, and the SMTP mailer refuses the
// rest itself.
func TestOTPRejectsRoutedAddresses(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "otp", AllowDomainUsers: true})
	c := browser(t)
	for _, addr := range []string{
		"attacker@evil.org@example.com", "attacker%evil.org@example.com", "evil.org!attacker@example.com",
		`"attacker@evil.org"@example.com`, "@evil.org:attacker@example.com", "attacker@[192.0.2.1]",
		"at\x01tacker@example.com", "atté@example.com", "a..b@example.com", "attacker@example.com.",
	} {
		_, body := fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {addr}})
		if !strings.Contains(body, "올바른 이메일 주소를 입력하세요") {
			t.Errorf("%q: not rejected as invalid", addr)
		}
		f.mailer.mu.Lock()
		n := len(f.mailer.codes)
		f.mailer.mu.Unlock()
		if n != 0 {
			t.Fatalf("%q: a code was mailed", addr)
		}
	}
	// A plain domain user still gets a code.
	fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {"carol@example.com"}})
	if f.mailer.code("carol@example.com") == "" {
		t.Fatal("domain user got no code")
	}
	// Defense in depth: the SMTP mailer refuses before dialling anything.
	m := NewSMTPMailer(smtpclient.Options{Addr: "127.0.0.1:1"}, "otp@example.com")
	if err := m.SendCode(context.Background(), "attacker@evil.org@example.com", "123456", time.Minute); !errors.Is(err, smtpclient.ErrInvalidRecipient) {
		t.Fatalf("mailer sent to a routed address: %v", err)
	}
}

// The page is the same for a recipient and for anyone else, also when a code is
// asked for again too soon.
func TestOTPResendRevealsNothing(t *testing.T) {
	f := newAuthFixture(t, AuthOptions{Mode: "otp"})
	c := browser(t)
	nonce := regexp.MustCompile(` nonce="[^"]*"`)
	var pages []string
	for _, email := range []string{"alice@example.com", "carol@example.org"} {
		for range 2 {
			_, body := fetch(t, c, "POST", f.base+"/auth", url.Values{"email": {email}})
			body = nonce.ReplaceAllString(body, "") // new on every page
			pages = append(pages, strings.ReplaceAll(body, email, "EMAIL"))
		}
	}
	if f.mailer.code("alice@example.com") == "" || f.mailer.code("carol@example.org") != "" {
		t.Fatal("codes")
	}
	for i, p := range pages {
		if p != pages[0] {
			t.Errorf("page %d differs:\n%s\n%s", i, p, pages[0])
		}
	}
}
