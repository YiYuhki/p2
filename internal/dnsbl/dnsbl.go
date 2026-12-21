// Package dnsbl checks a connecting client IP against DNS block lists (RBLs).
// A DNSBL publishes listed addresses as A records under a zone: the client's
// IP is reversed and prefixed to the zone (1.2.0.192.zen.spamhaus.org for
// 192.0.2.1) and a returned A record in 127.0.0.2-127.0.0.255 means the address
// is listed. Answers in 127.255.255.0/24 are list error codes, not listings.
package dnsbl

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Resolver looks up A records for a host. *net.Resolver satisfies it.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Checker queries one or more DNSBL zones.
type Checker struct {
	zones    []string
	resolver Resolver
	timeout  time.Duration
	log      *slog.Logger
	warned   sync.Map // zone -> true once an error code was logged
}

// New returns a Checker, or nil when no zones are configured (disabled).
func New(zones []string, timeout time.Duration, resolver Resolver, log *slog.Logger) *Checker {
	clean := make([]string, 0, len(zones))
	for _, z := range zones {
		z = strings.TrimSpace(strings.TrimSuffix(z, "."))
		if z != "" {
			clean = append(clean, z)
		}
	}
	if len(clean) == 0 {
		return nil
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &Checker{zones: clean, resolver: resolver, timeout: timeout, log: log}
}

// Listed reports whether ip is on any configured DNSBL, returning the first
// zone that lists it. A nil Checker reports not listed, so callers need not
// check whether the feature is enabled. Loopback and private addresses are
// never queried (they are never meaningfully listed and would leak internal
// topology to the DNSBL operator).
func (c *Checker) Listed(ctx context.Context, ip netip.Addr) (bool, string) {
	if c == nil || !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return false, ""
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	prefix := reverse(ip)
	if prefix == "" {
		return false, ""
	}
	for _, zone := range c.zones {
		addrs, err := c.resolver.LookupHost(ctx, prefix+"."+zone)
		if err != nil {
			// NXDOMAIN (the common "not listed" answer) arrives as an error;
			// only log a genuine resolver failure at debug level.
			if !isNotFound(err) && c.log != nil {
				c.log.Debug("dnsbl lookup error", "zone", zone, "err", err)
			}
			continue
		}
		if listedCode(addrs) {
			return true, zone
		}
		c.noteErrorCodes(zone, addrs)
	}
	return false, ""
}

// listedCode reports whether any answer is a genuine listing code:
// 127.0.0.2-127.0.0.255. Everything else is ignored, in particular
// 127.255.255.0/24, which Spamhaus (and others) return as an *error* code
// (e.g. 127.255.255.254 "query via public/open resolver", .252 "typo in zone",
// .255 "excessive queries"); treating those as listings would 554 every client.
func listedCode(addrs []string) bool {
	for _, a := range addrs {
		ip, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() {
			continue
		}
		b := ip.As4()
		if b[0] == 127 && b[1] == 0 && b[2] == 0 && b[3] >= 2 {
			return true
		}
	}
	return false
}

// noteErrorCodes logs (once per zone) a DNSBL answer in 127.255.255.0/24 — the
// list operator's way of saying the query was refused — so the operator learns
// that the DNSBL is silently not working (e.g. queried via a public resolver).
func (c *Checker) noteErrorCodes(zone string, addrs []string) {
	for _, a := range addrs {
		ip, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil {
			continue
		}
		b := ip.Unmap().As16()
		if ip.Unmap().Is4() && b[12] == 127 && b[13] == 255 && b[14] == 255 {
			if _, dup := c.warned.LoadOrStore(zone, true); !dup && c.log != nil {
				c.log.Warn("dnsbl returned an error code; listings from this zone are ignored",
					"zone", zone, "code", ip.String())
			}
			return
		}
	}
}

func isNotFound(err error) bool {
	var d *net.DNSError
	return strings.Contains(err.Error(), "no such host") ||
		(asDNSError(err, &d) && d.IsNotFound)
}

func asDNSError(err error, target **net.DNSError) bool {
	if e, ok := err.(*net.DNSError); ok {
		*target = e
		return true
	}
	return false
}

// reverse builds the reversed-label query prefix for ip: dotted-reversed octets
// for IPv4, reversed nibbles for IPv6. Returns "" for an unexpected form.
func reverse(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return strconv.Itoa(int(b[3])) + "." + strconv.Itoa(int(b[2])) + "." +
			strconv.Itoa(int(b[1])) + "." + strconv.Itoa(int(b[0]))
	}
	if ip.Is6() {
		b := ip.As16()
		const hex = "0123456789abcdef"
		var sb strings.Builder
		for i := len(b) - 1; i >= 0; i-- {
			sb.WriteByte(hex[b[i]&0x0f])
			sb.WriteByte('.')
			sb.WriteByte(hex[b[i]>>4])
			if i > 0 {
				sb.WriteByte('.')
			}
		}
		return sb.String()
	}
	return ""
}
