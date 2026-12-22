package main

import (
	"os"
	"regexp"
	"testing"
)

// The pending-hold expressions of the shipped alert and dashboard subtract
// every event that ends a hold (outbound.Service), and only those.
func TestPendingHoldExpressions(t *testing.T) {
	re := regexp.MustCompile(`event=\\?"created\\?"\}\)\s*- \(sum\(secmail_holds_total\{event=~\\?"([^"\\]+)\\?"\}\) or vector\(0\)\)`)
	for _, f := range []string{"../../deploy/prometheus-alerts.yml", "../../deploy/grafana-dashboard.json"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m := re.FindSubmatch(b)
		if m == nil {
			t.Errorf("%s: no pending-hold expression", f)
			continue
		}
		events := regexp.MustCompile("^(?:" + string(m[1]) + ")$") // Prometheus anchors matchers
		for ev, ends := range map[string]bool{"released": true, "released_partial": true, "relay_unknown": true,
			"rejected": true, "expired": true, "created": false, "release_reopened": false} {
			if events.MatchString(ev) != ends {
				t.Errorf("%s: %q ends a hold: %v, matched %v", f, ev, ends, !ends)
			}
		}
	}
}
