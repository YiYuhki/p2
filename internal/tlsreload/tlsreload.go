// Package tlsreload serves a TLS certificate from files that may be replaced
// while the process runs (e.g. a certbot renewal): the files are re-read when
// their modification time or size changes, checked at most once per interval.
package tlsreload

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// DefaultInterval is how often the files are checked for a change.
const DefaultInterval = time.Minute

type fileStamp struct {
	mod  time.Time
	size int64
}

func stat(path string) (fileStamp, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{mod: fi.ModTime(), size: fi.Size()}, nil
}

// Reloader holds the certificate currently served. Use GetCertificate as
// tls.Config.GetCertificate.
type Reloader struct {
	certFile, keyFile string
	interval          time.Duration
	log               *slog.Logger
	now               func() time.Time
	onLoad            func(*tls.Certificate)

	mu        sync.Mutex
	cert      *tls.Certificate
	stamps    [2]fileStamp // of the files the served cert was loaded from
	lastCheck time.Time
}

// New loads the key pair; it fails if the initial load fails. onLoad, when
// non-nil, is called with each certificate that becomes the served one (the
// initial one and every successful reload), e.g. to publish its expiry.
func New(certFile, keyFile string, log *slog.Logger, onLoad func(*tls.Certificate)) (*Reloader, error) {
	r := &Reloader{certFile: certFile, keyFile: keyFile, interval: DefaultInterval, log: log, now: time.Now, onLoad: onLoad}
	stamps, err := r.stamps2()
	if err != nil {
		return nil, err
	}
	cert, err := load(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r.cert, r.stamps, r.lastCheck = cert, stamps, r.now()
	if onLoad != nil {
		onLoad(cert)
	}
	return r, nil
}

func (r *Reloader) stamps2() ([2]fileStamp, error) {
	c, err := stat(r.certFile)
	if err != nil {
		return [2]fileStamp{}, err
	}
	k, err := stat(r.keyFile)
	if err != nil {
		return [2]fileStamp{}, err
	}
	return [2]fileStamp{c, k}, nil
}

func load(certFile, keyFile string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	if cert.Leaf == nil {
		if len(cert.Certificate) == 0 {
			return nil, errors.New("tls: no certificate")
		}
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, fmt.Errorf("tls: parse leaf: %w", err)
		}
	}
	return &cert, nil
}

// GetCertificate returns the served certificate, reloading it first if the
// interval has passed and the files changed. A replacement that cannot be
// loaded (half-written, mismatched key) is logged and the previous certificate
// is kept; it is retried at the next check.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.Current(), nil
}

// Current is GetCertificate without the handshake argument.
func (r *Reloader) Current() *tls.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.now(); now.Sub(r.lastCheck) >= r.interval {
		r.lastCheck = now
		r.reloadLocked()
	}
	return r.cert
}

func (r *Reloader) reloadLocked() {
	stamps, err := r.stamps2()
	if err != nil {
		r.log.Warn("tls certificate reload: stat failed, keeping the current certificate", "file", r.certFile, "err", err)
		return
	}
	if stamps == r.stamps {
		return
	}
	cert, err := load(r.certFile, r.keyFile)
	if err != nil {
		r.log.Warn("tls certificate reload failed, keeping the current certificate", "file", r.certFile, "err", err)
		return
	}
	r.cert, r.stamps = cert, stamps
	r.log.Info("tls certificate reloaded", "file", r.certFile, "not_after", cert.Leaf.NotAfter)
	if r.onLoad != nil {
		r.onLoad(cert)
	}
}
