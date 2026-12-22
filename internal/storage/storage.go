// Package storage abstracts the object store holding quarantined attachments.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/yiyuhki/p2/internal/config"
)

var ErrNotFound = errors.New("storage: object not found")

type Storage interface {
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	// Type and Bucket are published in analysis jobs so an analyzer may read
	// the object directly instead of going through the internal API.
	Type() string
	Bucket() string
	// Ping is a cheap readiness check.
	Ping(ctx context.Context) error
}

// Batch stores the objects of one message: what makes them durable is done
// once for all of them where the backend can (see FS). None counts as stored
// until Commit returns; Abort removes them.
type Batch struct {
	s    Storage
	keys []string
}

func NewBatch(s Storage) *Batch { return &Batch{s: s} }

// batcher is a backend with a part of Put that can wait: put leaves it to
// commit.
type batcher interface {
	put(ctx context.Context, key string, r io.Reader, size int64) error
	commit(keys []string)
}

func (b *Batch) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	put := b.s.Put
	if s, ok := b.s.(batcher); ok {
		put = s.put
	}
	if err := put(ctx, key, r, size); err != nil {
		return err
	}
	b.keys = append(b.keys, key)
	return nil
}

// Commit returns once the objects are on disk.
func (b *Batch) Commit() {
	if s, ok := b.s.(batcher); ok && len(b.keys) > 0 {
		s.commit(b.keys)
	}
}

// Abort removes the objects stored, whether or not ctx has ended.
func (b *Batch) Abort(ctx context.Context) {
	for _, k := range b.keys {
		if err := b.s.Delete(context.WithoutCancel(ctx), k); err != nil {
			slog.Warn("storage: cleanup: delete object", "key", k, "err", err)
		}
	}
	b.keys = nil
}

// uploadCleaner is a backend a crash can leave unfinished uploads in.
type uploadCleaner interface {
	removeStaleUploads(ctx context.Context, before time.Time) (int, error)
}

// RemoveStaleUploads removes what uploads cut short by a crash left in s
// before the given time and returns how many there were.
func RemoveStaleUploads(ctx context.Context, s Storage, before time.Time) (int, error) {
	if c, ok := s.(uploadCleaner); ok {
		return c.removeStaleUploads(ctx, before)
	}
	return 0, nil
}

func New(ctx context.Context, cfg config.StorageConfig) (Storage, error) {
	switch cfg.Type {
	case "fs":
		return NewFS(cfg.FS.Dir)
	case "s3":
		return NewS3(ctx, cfg.S3)
	default:
		return nil, fmt.Errorf("storage: unknown type %q", cfg.Type)
	}
}

// ---- filesystem ----

type FS struct {
	dir  string
	sync func(*os.File) error // (*os.File).Sync, replaced in tests

	mu sync.Mutex
	// durable holds the directories whose own entry in their parent is known
	// to be on disk.
	durable map[string]os.FileInfo
}

// maxDurable bounds FS.durable (there is a directory a day).
const maxDurable = 4096

func NewFS(dir string) (*FS, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &FS{dir: filepath.Clean(dir), sync: (*os.File).Sync, durable: map[string]os.FileInfo{}}, nil
}

func (f *FS) path(key string) (string, error) {
	clean := filepath.Clean("/" + key)
	if strings.Contains(key, "..") || clean == "/" {
		return "", fmt.Errorf("storage: invalid key %q", key)
	}
	return filepath.Join(f.dir, clean), nil
}

// Put returns once the object, and the names that lead to it, would survive a
// crash.
func (f *FS) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := f.put(ctx, key, r, size); err != nil {
		return err
	}
	f.commit([]string{key})
	return nil
}

// ctxReader ends with the error of ctx.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// put stores the object on disk but leaves the directories to commit.
func (f *FS) put(ctx context.Context, key string, r io.Reader, _ int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := f.path(key)
	if err != nil {
		return err
	}
	if err := f.mkdirAll(filepath.Dir(p)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".upload-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, ctxReader{ctx, r}); err != nil {
		tmp.Close()
		return err
	}
	if err := f.sync(tmp); err != nil {
		tmp.Close()
		return fmt.Errorf("storage: fsync %s: %w", tmp.Name(), err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err // the last chance to leave nothing behind
	}
	return os.Rename(tmp.Name(), p)
}

// mkdirAll creates dir and those above it. One that was missing is not
// durable, whoever creates it.
func (f *FS) mkdirAll(dir string) error {
	if _, err := os.Stat(dir); err == nil || dir == f.dir || len(dir) <= len(f.dir) {
		return os.MkdirAll(dir, 0o700)
	}
	if err := f.mkdirAll(filepath.Dir(dir)); err != nil {
		return err
	}
	f.mu.Lock()
	delete(f.durable, dir)
	f.mu.Unlock()
	return os.MkdirAll(dir, 0o700)
}

// commit syncs the directories of keys, each once, and those above them that
// may be new (another Put may just have created one).
func (f *FS) commit(keys []string) {
	type entry struct {
		dir  string
		info os.FileInfo
	}
	var dirs []string // to sync
	var fresh []entry // durable once the directory they are in is synced
	seen := map[string]bool{}
	for _, key := range keys {
		p, err := f.path(key)
		if err != nil {
			continue
		}
		for d := filepath.Dir(p); !seen[d]; d = filepath.Dir(d) {
			seen[d] = true
			dirs = append(dirs, d)
			if d == f.dir || len(d) <= len(f.dir) {
				break
			}
			info, err := os.Stat(d)
			f.mu.Lock()
			known := f.durable[d]
			f.mu.Unlock()
			if err == nil && known != nil && os.SameFile(info, known) {
				break
			}
			if err == nil {
				fresh = append(fresh, entry{d, info})
			}
		}
	}
	failed := map[string]bool{}
	for _, d := range dirs {
		if err := f.syncDir(d); err != nil {
			// The objects are in place: to fail now would leave copies the
			// caller does not know of.
			slog.Warn("storage: fsync of a directory failed", "dir", d, "key", keys[0], "err", err)
			failed[d] = true
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.durable) > maxDurable {
		clear(f.durable)
	}
	for _, e := range fresh {
		if !failed[filepath.Dir(e.dir)] {
			f.durable[e.dir] = e.info
		}
	}
}

// isUpload reports the name of an unfinished upload: ".upload-123" (see put),
// or that of the Rust implementation, "a.upload-<uuid>".
func isUpload(name string) bool {
	i := strings.LastIndex(name, ".upload-")
	if i < 0 {
		return false
	}
	id := name[i+len(".upload-"):]
	if i == 0 && id != "" && strings.Trim(id, "0123456789") == "" {
		return true
	}
	return len(id) == 36 && uuid.Validate(id) == nil
}

func (f *FS) removeStaleUploads(ctx context.Context, before time.Time) (n int, err error) {
	err = filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || !d.Type().IsRegular() || !isUpload(d.Name()) {
			return nil // (a directory that cannot be read is skipped)
		}
		if info, err := d.Info(); err != nil || !info.ModTime().Before(before) {
			return nil
		}
		if err := os.Remove(p); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				slog.Warn("storage: cannot remove an unfinished upload", "file", p, "err", err)
			}
			return nil
		}
		n++
		return nil
	})
	return n, err
}

func (f *FS) syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return f.sync(d)
}

func (f *FS) Get(_ context.Context, key string) (io.ReadCloser, error) {
	p, err := f.path(key)
	if err != nil {
		return nil, err
	}
	fh, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return fh, err
}

func (f *FS) Delete(_ context.Context, key string) error {
	p, err := f.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (f *FS) Ping(context.Context) error {
	_, err := os.Stat(f.dir)
	return err
}

func (f *FS) Type() string   { return "fs" }
func (f *FS) Bucket() string { return "" }

// ---- S3 / MinIO ----

type S3 struct {
	client *minio.Client
	bucket string
}

func NewS3(ctx context.Context, cfg config.S3Config) (*S3, error) {
	var creds *credentials.Credentials
	if cfg.AccessKey != "" {
		creds = credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, "")
	} else {
		creds = credentials.NewIAM("")
	}
	cl, err := minio.New(cfg.Endpoint, &minio.Options{Creds: creds, Secure: cfg.UseSSL, Region: cfg.Region})
	if err != nil {
		return nil, err
	}
	exists, err := cl.BucketExists(ctx, cfg.Bucket)
	if err != nil {
		return nil, fmt.Errorf("s3: check bucket: %w", err)
	}
	if !exists {
		if err := cl.MakeBucket(ctx, cfg.Bucket, minio.MakeBucketOptions{Region: cfg.Region}); err != nil {
			return nil, fmt.Errorf("s3: create bucket: %w", err)
		}
	}
	return &S3{client: cl, bucket: cfg.Bucket}, nil
}

func (s *S3) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	opts := minio.PutObjectOptions{ContentType: "application/octet-stream"}
	if size < 0 {
		// Unknown length: bound the multipart buffer (minio otherwise sizes the
		// part for a 5 TiB object, ~537 MiB of memory per concurrent upload).
		opts.PartSize = 16 << 20
	}
	_, err := s.client.PutObject(ctx, s.bucket, key, r, size, opts)
	return err
}

func (s *S3) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	obj, err := s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	// GetObject is lazy; Stat surfaces missing objects before streaming.
	if _, err := obj.Stat(); err != nil {
		obj.Close()
		if minio.ToErrorResponse(err).Code == "NoSuchKey" {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return obj, nil
}

func (s *S3) Delete(ctx context.Context, key string) error {
	return s.client.RemoveObject(ctx, s.bucket, key, minio.RemoveObjectOptions{})
}

func (s *S3) Ping(ctx context.Context) error {
	_, err := s.client.BucketExists(ctx, s.bucket)
	return err
}

func (s *S3) Type() string   { return "s3" }
func (s *S3) Bucket() string { return s.bucket }
