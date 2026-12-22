package tlsreload

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// writePair writes a self-signed certificate named cn to cert/key files.
func writePair(t *testing.T, certFile, keyFile, cn string, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func cn(t *testing.T, r *Reloader) string {
	t.Helper()
	c, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	return c.Leaf.Subject.CommonName
}

// Regression (M3): certificates were loaded once at start, so a renewal was
// only served after a restart. The reloader picks up a replaced pair at the
// next check and keeps the served one if the replacement is broken.
func TestReloadOnChangeKeepsOldOnError(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	expA, expB := time.Now().Add(24*time.Hour).Truncate(time.Second), time.Now().Add(90*24*time.Hour).Truncate(time.Second)
	writePair(t, cf, kf, "A", expA)
	var loaded []time.Time
	r, err := New(cf, kf, slog.New(slog.NewTextHandler(io.Discard, nil)), func(c *tls.Certificate) {
		loaded = append(loaded, c.Leaf.NotAfter)
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.now = func() time.Time { return now }
	r.lastCheck = now
	if got := cn(t, r); got != "A" {
		t.Fatalf("initial cert %s", got)
	}

	writePair(t, cf, kf, "B", expB)
	// Not re-checked before the interval has passed.
	now = now.Add(r.interval / 2)
	if got := cn(t, r); got != "A" {
		t.Fatalf("reloaded before the interval: %s", got)
	}
	now = now.Add(r.interval)
	if got := cn(t, r); got != "B" {
		t.Fatalf("after reload got %s, want B", got)
	}
	if len(loaded) != 2 || !loaded[0].Equal(expA) || !loaded[1].Equal(expB) {
		t.Fatalf("onLoad expiries %v", loaded)
	}

	// A broken replacement keeps B and is retried later.
	if err := os.WriteFile(cf, []byte("-----BEGIN CERTIFICATE-----\ngarbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * r.interval)
	if got := cn(t, r); got != "B" {
		t.Fatalf("broken file replaced the served cert: %s", got)
	}
	writePair(t, cf, kf, "C", expB)
	now = now.Add(2 * r.interval)
	if got := cn(t, r); got != "C" {
		t.Fatalf("fixed file not picked up: %s", got)
	}
	// A missing file also keeps the served cert.
	os.Remove(kf)
	now = now.Add(2 * r.interval)
	if got := cn(t, r); got != "C" {
		t.Fatalf("missing key replaced the served cert: %s", got)
	}
}

func TestNewFailsOnBadPair(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if _, err := New(cf, kf, slog.Default(), nil); err == nil {
		t.Fatal("missing files must fail")
	}
	os.WriteFile(cf, []byte("x"), 0o600)
	os.WriteFile(kf, []byte("y"), 0o600)
	if _, err := New(cf, kf, slog.Default(), nil); err == nil {
		t.Fatal("garbage must fail")
	}
}

// The reloader works as a real tls.Config.GetCertificate.
func TestServesReloadedCertOverTLS(t *testing.T) {
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writePair(t, cf, kf, "A", time.Now().Add(time.Hour))
	r, err := New(cf, kf, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var now atomic.Int64
	now.Store(time.Now().UnixNano())
	r.now = func() time.Time { return time.Unix(0, now.Load()) }
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: r.GetCertificate, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	served := func() string {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	if got := served(); got != "A" {
		t.Fatalf("served %s", got)
	}
	writePair(t, cf, kf, "B", time.Now().Add(time.Hour))
	now.Add(int64(2 * r.interval))
	if got := served(); got != "B" {
		t.Fatalf("served %s after reload, want B", got)
	}
}
