package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// syncLog records the directories fs syncs, and how many files.
func syncLog(t *testing.T, fs *FS) (dirs *[]string, files *int) {
	dirs, files = new([]string), new(int)
	fs.sync = func(f *os.File) error {
		if info, err := f.Stat(); err != nil || !info.IsDir() {
			*files++
			return err
		}
		name, err := filepath.Rel(fs.dir, f.Name())
		*dirs = append(*dirs, name)
		return err
	}
	return dirs, files
}

// A batch syncs each file, but the directories once, and those above only
// while they may be new.
func TestBatchSyncsDirectoriesOnce(t *testing.T) {
	fs, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	enc, err := NewEncrypted(fs, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dirs, files := syncLog(t, fs)
	for i, c := range []struct {
		s    Storage
		dir  string
		want []string
	}{
		{fs, "a/2026/1", []string{"a/2026/1", "a/2026", "a", "."}},
		{fs, "a/2026/1", []string{"a/2026/1"}},
		{enc, "a/2026/2", []string{"a/2026/2", "a/2026"}},
		{enc, "a/2026/2", []string{"a/2026/2"}},
	} {
		*dirs, *files = nil, 0
		b := NewBatch(c.s)
		for k := range 50 {
			if err := b.Put(context.Background(), fmt.Sprintf("%s/%d", c.dir, k), strings.NewReader("x"), 1); err != nil {
				t.Fatal(err)
			}
		}
		if len(*dirs) != 0 {
			t.Errorf("%d: synced %q before Commit", i, *dirs)
		}
		b.Commit()
		if !slices.Equal(*dirs, c.want) || *files != 50 {
			t.Errorf("%d: synced %q and %d files, want %q", i, *dirs, *files, c.want)
		}
	}
	// One that was removed and created again is new.
	if err := os.RemoveAll(filepath.Join(fs.dir, "a/2026/1")); err != nil {
		t.Fatal(err)
	}
	*dirs = nil
	if err := fs.Put(context.Background(), "a/2026/1/x", strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	if want := []string{"a/2026/1", "a/2026"}; !slices.Equal(*dirs, want) {
		t.Errorf("synced %q, want %q", *dirs, want)
	}
}

func TestPutStopsWithContext(t *testing.T) {
	fs, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := NewBatch(fs)
	if err := b.Put(ctx, "d/a", strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	// It ends while the object is on its way to the disk.
	fs.sync = func(f *os.File) error { cancel(); return f.Sync() }
	if err := b.Put(ctx, "d/b", strings.NewReader("x"), 1); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := fs.Put(ctx, "d/c", strings.NewReader("x"), 1); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	b.Abort(ctx)
	if left, _ := os.ReadDir(filepath.Join(fs.dir, "d")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestRemoveStaleUploads(t *testing.T) {
	fs, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := NewEncrypted(fs, bytes.Repeat([]byte{1}, 32))
	old := time.Now().Add(-48 * time.Hour)
	dir := filepath.Join(fs.dir, "a/b")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(name string, at time.Time) {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Join(dir, name), at, at); err != nil {
			t.Fatal(err)
		}
	}
	put(".upload-123", old)
	put("obj.upload-"+uuid.NewString(), old) // the Rust implementation's
	put(".upload-456", time.Now())
	put("obj", old)
	put("report.upload-notes", old)
	if n, err := RemoveStaleUploads(context.Background(), enc, time.Now().Add(-24*time.Hour)); n != 2 || err != nil {
		t.Errorf("removed %d, %v", n, err)
	}
	left, _ := os.ReadDir(dir)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	if want := []string{".upload-456", "obj", "report.upload-notes"}; !slices.Equal(names, want) {
		t.Errorf("left %q, want %q", names, want)
	}
}
