package service

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yiyuhki/p2/internal/mimeproc"
	"github.com/yiyuhki/p2/internal/model"
	"github.com/yiyuhki/p2/internal/storage"
)

func storedFiles(t *testing.T, dir string) (n int) {
	t.Helper()
	if err := filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// endingStorage ends the context with the third object.
type endingStorage struct {
	storage.Storage
	cancel context.CancelFunc
	puts   int
}

func (s *endingStorage) Put(ctx context.Context, key string, r io.Reader, n int64) error {
	err := s.Storage.Put(ctx, key, r, n)
	if s.puts++; s.puts == 3 {
		s.cancel()
	}
	return err
}

// A sender that is gone, or was told to retry, leaves nothing behind.
func TestQuarantineStopsWithContext(t *testing.T) {
	s, st, q, _, _ := newSvc(t)
	dir := t.TempDir()
	obj, err := storage.NewFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ending := &endingStorage{Storage: obj, cancel: cancel}
	s.storage = ending
	atts := make([]*mimeproc.Extracted, 100)
	for i := range atts {
		atts[i] = &mimeproc.Extracted{Filename: "a.bin", Data: []byte{byte(i)}}
	}
	msg := &model.Message{}
	if _, err := s.Quarantine(ctx, msg, atts); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if ending.puts != 3 || storedFiles(t, dir) != 0 || len(q.Snapshot()) != 0 {
		t.Errorf("%d puts, %d files left, %d jobs", ending.puts, storedFiles(t, dir), len(q.Snapshot()))
	}
	if _, err := st.GetMessage(context.Background(), msg.ID); err == nil {
		t.Error("recorded")
	}
}

// The janitor removes what uploads cut short by a crash left, once a day.
func TestJanitorRemovesStaleUploads(t *testing.T) {
	s, _, _, _, c := newSvc(t)
	dir := t.TempDir()
	obj, err := storage.NewFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.storage = obj
	leave := func(name string, age time.Duration) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, c.t.Add(-age), c.t.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	leave(".upload-1", 25*time.Hour)
	leave(".upload-2", 23*time.Hour)
	for _, step := range []struct {
		after time.Duration
		left  int
	}{{0, 1}, {2 * time.Hour, 1}, {22 * time.Hour, 0}} {
		c.t = c.t.Add(step.after)
		s.SweepOnce(context.Background())
		if n := storedFiles(t, dir); n != step.left {
			t.Errorf("after %v: %d left, want %d", step.after, n, step.left)
		}
	}
}
