package config

import (
	"slices"
	"testing"
	"time"
)

func TestRestartNeeded(t *testing.T) {
	old, next := Default(), Default()
	if got := RestartNeeded(&old, &next); len(got) != 0 {
		t.Fatalf("equal configurations: %v", got)
	}
	next.DLP.DryRun = true
	next.DLP.ScanInternal = !old.DLP.ScanInternal
	next.DLP.Actions.High = ActionBlock
	next.DLP.ExemptSenders = []string{"a@example.com"}
	next.DLP.ExemptRecipientDomains = []string{"b.example"}
	next.Rewrite.BlockedExtensions = []string{"exe"}
	next.SMTP.Listen = ":2526"
	next.SMTP.ReadTimeout = 7 * time.Second
	next.DLP.MinCounts = map[string]int{"kr_mobile": 9}
	want := []string{"dlp.min_counts", "smtp.listen", "smtp.read_timeout"}
	if got := RestartNeeded(&old, &next); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
