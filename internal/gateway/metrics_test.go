package gateway

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/yiyuhki/p2/internal/metrics"
)

// byBody ends each message as its body says.
type byBody struct{}

func (byBody) Process(_ context.Context, _ Envelope, raw []byte) ([]byte, error) {
	switch {
	case bytes.Contains(raw, []byte("tempfail")):
		return nil, errTempFail
	case bytes.Contains(raw, []byte("rejected")):
		return nil, errMalformed
	}
	return raw, nil
}

func inboundCount(t *testing.T, result string) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.InboundMessages.WithLabelValues(result).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

// Every inbound message is counted once by how it ended, over DATA and BDAT
// (the SecmailInboundTempfailSpike alert); an outbound one is not.
func TestInboundMessagesCounted(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	results := []string{"relayed", "tempfail", "rejected"}
	for _, name := range []string{"inbound", "outbound"} {
		be := NewBackend(byBody{}, BackendOptions{Name: name,
			Upstream: UpstreamOptions{Addr: serve(t, &upstream{}), Timeout: 5 * time.Second}}, log)
		addr := serve(t, be)
		for mode, chunk := range transports {
			for _, sent := range results {
				before := map[string]float64{}
				for _, r := range results {
					before[r] = inboundCount(t, r)
				}
				reply := submit(t, addr, "Subject: s\r\n\r\n"+sent+"\r\n", chunk)
				for _, r := range results {
					want := 0.0
					if r == sent && name == "inbound" {
						want = 1
					}
					if got := inboundCount(t, r) - before[r]; got != want {
						t.Errorf("%s %s, %s message (%s): %s counted %v times, want %v", name, mode, sent, reply, r, got, want)
					}
				}
			}
		}
	}
}
