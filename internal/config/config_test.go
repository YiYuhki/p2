package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParsePrefixesUnmapsIPv4Mapped(t *testing.T) {
	got, err := ParsePrefixes([]string{"::ffff:10.1.2.3/120", "::ffff:192.0.2.7/128", "::ffff:198.51.100.9", "10.0.0.0/8", "2001:db8::/32", "::ffff:0:0/95"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.1.2.0/24", "192.0.2.7/32", "198.51.100.9/32", "10.0.0.0/8", "2001:db8::/32", "::fffe:0:0/95"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%d: got %s, want %s", i, got[i], want[i])
		}
	}
}

func TestExampleConfigLoads(t *testing.T) {
	t.Setenv("SECMAIL_INTERNAL_TOKEN", "0123456789abcdef0123")
	t.Setenv("SECMAIL_SESSION_SECRET", strings.Repeat("s", 32))
	for _, k := range []string{"SECMAIL_STORAGE_KEY", "SECMAIL_S3_ACCESS_KEY", "SECMAIL_S3_SECRET_KEY", "SECMAIL_DATABASE_DSN",
		"SECMAIL_REDIS_PASSWORD", "S3_ACCESS_KEY", "S3_SECRET_KEY"} {
		t.Setenv(k, "x")
	}
	t.Setenv("SECMAIL_ADMIN_TOKEN", "fedcba9876543210fedc")
	// As deploy/docker-compose.postfix.yml sets them, without TLS.
	t.Setenv("MAIL_DOMAIN", "example.com")
	t.Setenv("MAIL_TIMEZONE", "Asia/Seoul")
	t.Setenv("PORTAL_BASE_URL", "http://localhost:8080")
	t.Setenv("MAIL_CONTAINER_IP", "172.29.0.10")
	for _, f := range []string{"../../config.example.yaml", "../../deploy/config.docker.yaml", "../../deploy/config.postfix.yaml"} {
		cfg, err := Load(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if cfg.Portal.Auth.Mode != AuthOTP {
			t.Errorf("%s: auth mode %q", f, cfg.Portal.Auth.Mode)
		}
		if len(cfg.Warnings) > 0 {
			t.Errorf("%s: %v", f, cfg.Warnings)
		}
	}
}

func TestValidation(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	base := "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [Example.COM]}\ninternal_api: {listen: ''}\n"
	cfg, err := Load(write(base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTP.AcceptedDomains[0] != "example.com" {
		t.Fatal("domains should be normalised")
	}
	bad := map[string]string{
		"no upstream":              "smtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n",
		"open relay":               "upstream: {addr: 'mx:25'}\ninternal_api: {listen: ''}\n",
		"short secret":             base + "portal: {auth: {mode: otp, session_secret: short, otp_from: a@b.c}}\n",
		"otp without from":         base + "portal: {auth: {mode: otp, session_secret: " + strings.Repeat("x", 32) + "}}\n",
		"header w/o name":          base + "portal: {auth: {mode: header}}\n",
		"header w/o proxies":       base + "portal: {auth: {mode: header, trusted_header: X-Email}}\n",
		"xff w/o proxies":          base + "portal: {trust_proxy_headers: true}\n",
		"bad proxy cidr":           base + "portal: {trusted_proxies: [not-an-ip]}\n",
		"unknown auth mode":        base + "portal: {auth: {mode: magic}}\n",
		"negative portal conn cap": base + "portal: {max_connections_per_ip: -1}\n",
		"negative api conn cap":    "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: '', max_connections_per_ip: -1}\n",
		"weak api token":           "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ':8081', token: x}\n",
		"bad encrypted action": base + "outbound: {enabled: true, allowed_clients: [10.0.0.1]}\n" +
			"dlp: {notify_from: a@b.c, admins: [s@b.c], actions: {high: hold, medium: notify, low: allow, uninspectable: notify, encrypted: magic}}\n",
		"require_tls without starttls": "upstream: {addr: 'mx:25', require_tls: true}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n",
		"require_tls insecure":         "upstream: {addr: 'mx:25', starttls: true, require_tls: true, insecure_skip_verify: true}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n",
	}
	// require_tls with verified starttls is valid.
	if _, err := Load(write("upstream: {addr: 'mx:25', starttls: true, require_tls: true}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n")); err != nil {
		t.Fatalf("require_tls with verified starttls should be valid: %v", err)
	}
	for name, body := range bad {
		if _, err := Load(write(body)); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestEncryptedActionDefaultsToUninspectable(t *testing.T) {
	body := "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n" +
		"outbound: {enabled: true, allowed_clients: [10.0.0.1], next_hop: {addr: 'mx:26'}}\n" +
		"dlp: {notify_from: a@b.c, actions: {high: notify, medium: notify, low: allow, uninspectable: block, encrypted: ''}}\n"
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte(body), 0o600)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DLP.Actions.Encrypted != ActionBlock {
		t.Fatalf("encrypted should default to uninspectable (block), got %q", cfg.DLP.Actions.Encrypted)
	}
}

// The per-IP HTTP connection caps: the portal defaults to
// DefaultPortalMaxConnsPerIP, the internal API to unlimited (0), and both
// are configurable (0 = unlimited).
func TestHTTPConnectionCaps(t *testing.T) {
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(p, []byte(body), 0o600)
		return p
	}
	base := "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\n"
	cfg, err := Load(write(base + "internal_api: {listen: ''}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Portal.MaxConnectionsPerIP != DefaultPortalMaxConnsPerIP || DefaultPortalMaxConnsPerIP != 64 {
		t.Errorf("portal default %d", cfg.Portal.MaxConnectionsPerIP)
	}
	if cfg.InternalAPI.MaxConnectionsPerIP != 0 {
		t.Errorf("internal API default %d, want 0 (unlimited)", cfg.InternalAPI.MaxConnectionsPerIP)
	}
	cfg, err = Load(write(base + "portal: {max_connections_per_ip: 0}\ninternal_api: {listen: '', max_connections_per_ip: 500}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Portal.MaxConnectionsPerIP != 0 || cfg.InternalAPI.MaxConnectionsPerIP != 500 {
		t.Errorf("configured caps not applied: portal %d, internal API %d", cfg.Portal.MaxConnectionsPerIP, cfg.InternalAPI.MaxConnectionsPerIP)
	}
}

// loadBody loads body after a minimal valid configuration.
func loadBody(t *testing.T, body string) (Config, error) {
	t.Helper()
	base := "upstream: {addr: 'mx:25'}\ninternal_api: {listen: ''}\n"
	if !strings.HasPrefix(body, "smtp:") {
		base += "smtp: {accepted_domains: [a.com]}\n"
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(base+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

// rust/src/config.rs env_references has the same cases.
func TestExpandEnv(t *testing.T) {
	t.Setenv("SECMAIL_TEST_SET", "v$1")
	t.Setenv("SECMAIL_TEST_EMPTY", "")
	for in, want := range map[string]string{
		"a: ${SECMAIL_TEST_SET}":                                     "a: v$1",
		"a: ${SECMAIL_TEST_EMPTY}.":                                  "a: .",
		"a: ${SECMAIL_TEST_NONE:-x y}":                               "a: x y",
		"a: ${SECMAIL_TEST_NONE:-}":                                  "a: ",
		"a: ${SECMAIL_TEST_EMPTY:-d}":                                "a: d",
		"a: ${SECMAIL_TEST_SET:-d}":                                  "a: v$1",
		"a: ${ ${SECMAIL_TEST_SET}":                                  "a: ${ v$1",
		"a: 'x # ${SECMAIL_TEST_SET}'":                               "a: 'x # v$1'",
		`a: "x \" # ${SECMAIL_TEST_SET}"`:                            `a: "x \" # v$1"`,
		"a: x#${SECMAIL_TEST_SET}":                                   "a: x#v$1",
		"a: |\n  # ${SECMAIL_TEST_SET}\nb: 1 # ${SECMAIL_TEST_NONE}": "a: |\n  # v$1\nb: 1 # ${SECMAIL_TEST_NONE}",
		// Unchanged: any other "$", and comments.
		"a: pa$word1":                         "",
		`a: '\$100 $$ $5 ${ ${} ${1} ${a b}'`: "",
		"가: 나$다":                              "",
		"# ${SECMAIL_TEST_NONE}\na: 1 # ${SECMAIL_TEST_NONE}\n": "",
		"a: it's # ${SECMAIL_TEST_NONE}":                        "",
	} {
		if want == "" {
			want = in
		}
		if got, err := expandEnv(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v, want %q", in, got, err, want)
		}
	}
	_, err := expandEnv("a: ${SECMAIL_TEST_NONE}\nb: ${SECMAIL_TEST_NONE2} ${SECMAIL_TEST_NONE}")
	if err == nil || !strings.Contains(err.Error(), "not set: SECMAIL_TEST_NONE, SECMAIL_TEST_NONE2 (") {
		t.Errorf("unset variables: %v", err)
	}
}

// Values with "$" arrive as written, and a missing encryption key is an error
// instead of unencrypted storage.
func TestLoadKeepsDollars(t *testing.T) {
	cfg, err := loadBody(t, "redis: {password: pa$word1}\ndlp: {rules: [{id: r, pattern: '\\$100', severity: low}]}\n")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Redis.Password != "pa$word1" || cfg.DLP.Rules[0].Pattern != `\$100` {
		t.Errorf("password %q, pattern %q", cfg.Redis.Password, cfg.DLP.Rules[0].Pattern)
	}
	_, err = loadBody(t, "storage: {encryption_key: ${SECMAIL_TEST_NO_SUCH_KEY}}\n")
	if err == nil || !strings.Contains(err.Error(), "SECMAIL_TEST_NO_SUCH_KEY") {
		t.Errorf("missing encryption key: %v", err)
	}
}

func TestZeroAndNegativeValues(t *testing.T) {
	otp := "mode: otp, session_secret: 0123456789abcdef0123456789abcdef, otp_from: a@b.c"
	for body, want := range map[string]string{
		"analysis: {janitor_interval: 0s}":                        "analysis.janitor_interval must be positive",
		"analysis: {janitor_interval: -1m}":                       "analysis.janitor_interval must not be negative",
		"analysis: {timeout: 0s}":                                 "analysis.timeout must be positive",
		"dlp: {hold_ttl: 0s}":                                     "dlp.hold_ttl must be positive",
		"dlp: {scan_memory_mb: -1}":                               "dlp.scan_memory_mb must not be negative",
		"dlp: {parser_timeout: -1s}":                              "dlp.parser_timeout must not be negative",
		"outbound: {max_concurrent_per_sender: -1}":               "outbound.max_concurrent_per_sender must not be negative",
		"dlp: {ocr: {timeout: -1s}}":                              "dlp.ocr.timeout must not be negative",
		"portal: {link_ttl: 0s}":                                  "portal.link_ttl must be positive",
		"portal: {ticket_ttl: 0s}":                                "portal.ticket_ttl must be positive",
		"portal: {rate_limit_burst: 0}":                           "portal.rate_limit_burst must be positive",
		"portal: {auth: {" + otp + ", otp_ttl: 0s}}":              "portal.auth.otp_ttl must be positive",
		"portal: {auth: {" + otp + ", session_ttl: 0s}}":          "portal.auth.session_ttl must be positive",
		"smtp: {accepted_domains: [a.com], max_line_length: -1}":  "smtp.max_line_length must not be negative",
		"smtp: {accepted_domains: [a.com], max_message_bytes: 0}": "smtp.max_message_bytes must be positive",
		"smtp: {accepted_domains: [a.com], read_timeout: -1s}":    "smtp.read_timeout must not be negative",
	} {
		if _, err := loadBody(t, body+"\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
	// Zero means unlimited, off or the default here.
	if _, err := loadBody(t, "analysis: {verdict_reuse_window: 0s, audit_retention: 0s}\nspf: {timeout: 0s}\n"+
		"portal: {rate_limit_rps: 0, rate_limit_burst: 0, auth: {otp_ttl: 0s}}\n"); err != nil {
		t.Error(err)
	}
}

func TestUnknownKeysAreWarnings(t *testing.T) {
	cfg, err := loadBody(t, "bogus_top: {a: 1}\ndlp:\n  hold_tll: 1h\n  min_counts: {kr_mobile: 3}\n  rules:\n    - {id: r, pattern: x, severity: low, patern: y}\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bogus_top (line 4)", "dlp.hold_tll (line 6)", "dlp.rules[0].patern (line 9)"}
	if len(cfg.Warnings) != len(want) {
		t.Fatalf("warnings %q", cfg.Warnings)
	}
	for i, w := range want {
		if !strings.Contains(cfg.Warnings[i], w) {
			t.Errorf("warning %q, want %q", cfg.Warnings[i], w)
		}
	}
	// An empty file has no keys at all (and fails validation, not parsing).
	p := filepath.Join(t.TempDir(), "empty.yaml")
	os.WriteFile(p, nil, 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "upstream.addr") {
		t.Errorf("empty file: %v", err)
	}
}

func TestSenderSlots(t *testing.T) {
	for _, c := range []struct{ set, slots, want int }{{0, 32, 8}, {0, 0, 8}, {0, 2, 1}, {5, 32, 5}} {
		if got := (OutboundConfig{MaxConcurrentPerSender: c.set}).SenderSlots(c.slots); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
	}
}
