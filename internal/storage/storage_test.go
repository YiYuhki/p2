package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/yiyuhki/p2/internal/config"
)

func conformance(t *testing.T, s Storage) {
	ctx := context.Background()
	key := "attachments/test/" + uuid.NewString()
	data := bytes.Repeat([]byte("secmail"), 1000)
	if err := s.Put(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	r, err := s.Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	r.Close()
	if !bytes.Equal(got, data) {
		t.Fatal("content mismatch")
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound after delete, got %v", err)
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Fatalf("deleting a missing object must succeed: %v", err)
	}
}

func TestFSConformance(t *testing.T) {
	fs, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	conformance(t, fs)
	if err := fs.Put(context.Background(), "../escape", bytes.NewReader(nil), 0); err == nil {
		t.Fatal("path traversal accepted")
	}
}

// Put returns once the file and the directories that lead to it are on disk:
// the file before it gets its name, the directories after.
func TestFSPutSyncs(t *testing.T) {
	root := t.TempDir()
	fs, err := NewFS(root + "/")
	if err != nil {
		t.Fatal(err)
	}
	var synced []string
	var fail string
	fs.sync = func(f *os.File) error {
		name, err := filepath.Rel(root, f.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(name, ".upload-") {
			name = "file"
		}
		_, err = os.Stat(filepath.Join(root, "holds/2026/a.eml"))
		synced = append(synced, fmt.Sprint(name, " ", err == nil))
		if name == fail {
			return errors.New("disk error")
		}
		return f.Sync()
	}
	put := func() error {
		synced = nil
		return fs.Put(context.Background(), "holds/2026/a.eml", strings.NewReader("x"), 1)
	}
	fail = "file"
	if err := put(); err == nil {
		t.Error("a file that is not on disk was reported stored")
	}
	if left, _ := os.ReadDir(filepath.Join(root, "holds/2026")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	fail = ""
	if err := put(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"file false", "holds/2026 true", "holds true", ". true"}; !slices.Equal(synced, want) {
		t.Errorf("synced %q, want %q", synced, want)
	}
	// The object is in place by then.
	fail = "holds"
	if err := put(); err != nil {
		t.Error(err)
	}
}

// TestS3Conformance runs against an S3-compatible endpoint (MinIO, RustFS,
// AWS) when SECMAIL_TEST_S3_ENDPOINT is set.
func TestS3Conformance(t *testing.T) {
	ep := os.Getenv("SECMAIL_TEST_S3_ENDPOINT")
	if ep == "" {
		t.Skip("SECMAIL_TEST_S3_ENDPOINT not set")
	}
	s, err := NewS3(context.Background(), config.S3Config{
		Endpoint:  ep,
		Region:    "us-east-1",
		Bucket:    "secmail-test-" + uuid.NewString()[:8],
		AccessKey: os.Getenv("SECMAIL_TEST_S3_ACCESS_KEY"),
		SecretKey: os.Getenv("SECMAIL_TEST_S3_SECRET_KEY"),
	})
	if err != nil {
		t.Fatal(err)
	}
	conformance(t, s)
}
