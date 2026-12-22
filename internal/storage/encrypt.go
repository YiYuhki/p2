package storage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// Encrypted wraps a Storage so object bodies are encrypted at rest with
// AES-256-GCM. The ciphertext is a stream of authenticated frames, so arbitrary
// sizes stream without buffering the whole object:
//
//	magic[8]                          "SMENC\x00\x00\x02" (format v2)
//	prefix[8]                         random per-object nonce prefix
//	then repeated frames:
//	  final[1] ctlen[4 BE] ciphertext  nonce = prefix || uint32(counter)
//
// The last frame has final=1 (and may be empty); a stream that ends without one
// is rejected as truncated. The AAD is the final byte followed by the object
// key, so a dropped or reordered final frame fails authentication, and so does
// an object copied or swapped to another key (e.g. a clean attachment's body
// put under a different attachment's key).
//
// Objects written before v2 have no magic (they start directly with the
// prefix) and an AAD of the final byte only; they are still readable. A v1
// prefix equal to the 8-byte magic has probability 2^-64.
//
// Note: objects are only readable through this wrapper. An analyzer that reads
// the object store directly (via the job's storage pointer) would see
// ciphertext, so with encryption enabled analyzers must use the content API.
type Encrypted struct {
	Storage
	aead cipher.AEAD
}

const encChunk = 64 * 1024

// encMagic starts every v2 object (key-bound AAD).
var encMagic = [8]byte{'S', 'M', 'E', 'N', 'C', 0, 0, 2}

// NewEncrypted wraps inner with AES-256-GCM. key must be exactly 32 bytes.
func NewEncrypted(inner Storage, key []byte) (*Encrypted, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("storage: encryption key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Encrypted{Storage: inner, aead: aead}, nil
}

func (e *Encrypted) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return e.encrypt(ctx, key, r, size, e.Storage.Put)
}

func (e *Encrypted) put(ctx context.Context, key string, r io.Reader, size int64) error {
	put := e.Storage.Put
	if s, ok := e.Storage.(batcher); ok {
		put = s.put
	}
	return e.encrypt(ctx, key, r, size, put)
}

func (e *Encrypted) commit(keys []string) {
	if s, ok := e.Storage.(batcher); ok {
		s.commit(keys)
	}
}

func (e *Encrypted) removeStaleUploads(ctx context.Context, before time.Time) (int, error) {
	return RemoveStaleUploads(ctx, e.Storage, before)
}

func (e *Encrypted) encrypt(ctx context.Context, key string, r io.Reader, size int64,
	put func(ctx context.Context, key string, r io.Reader, size int64) error) error {
	er, err := newEncReader(e.aead, r, key)
	if err != nil {
		return err
	}
	// The frame format makes the ciphertext length a function of the plaintext
	// length, so the backend gets an exact size. Passing -1 instead makes the S3
	// client assume a 5 TiB object and allocate a ~537 MiB part buffer per upload.
	return put(ctx, key, er, ciphertextLen(size, e.aead.Overhead()))
}

// ciphertextLen returns the exact encrypted length of a size-byte plaintext:
// the magic, the nonce prefix, one full frame per complete encChunk and one final frame
// holding the remainder (possibly empty). It returns -1 for an unknown size.
func ciphertextLen(size int64, overhead int) int64 {
	if size < 0 {
		return -1
	}
	const hdr = 5
	full := size / encChunk
	rest := size % encChunk
	return int64(len(encMagic)) + 8 + full*(hdr+encChunk+int64(overhead)) + hdr + rest + int64(overhead)
}

func (e *Encrypted) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	rc, err := e.Storage.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	return &decReadCloser{src: rc, dec: newDecReader(e.aead, rc, key)}, nil
}

// ---- encrypting reader ----

// frameAAD is the additional data of one frame: the final flag, then (v2)
// the object key.
func frameAAD(final byte, key []byte) []byte {
	return append([]byte{final}, key...)
}

type encReader struct {
	aead    cipher.AEAD
	key     []byte // object key, bound into every frame's AAD
	src     io.Reader
	prefix  [8]byte
	counter uint32
	out     []byte // pending ciphertext bytes to emit
	plain   []byte // reusable plaintext chunk buffer
	done    bool   // final frame emitted
	started bool
}

func newEncReader(aead cipher.AEAD, src io.Reader, key string) (*encReader, error) {
	e := &encReader{aead: aead, key: []byte(key), src: src, plain: make([]byte, encChunk)}
	if _, err := rand.Read(e.prefix[:]); err != nil {
		return nil, err
	}
	e.out = append(e.out, encMagic[:]...)
	e.out = append(e.out, e.prefix[:]...) // then the nonce prefix
	e.started = true
	return e, nil
}

func (e *encReader) nonce() []byte {
	var n [12]byte
	copy(n[:8], e.prefix[:])
	binary.BigEndian.PutUint32(n[8:], e.counter)
	e.counter++
	return n[:]
}

func (e *encReader) Read(p []byte) (int, error) {
	for len(e.out) == 0 && !e.done {
		n, rerr := io.ReadFull(e.src, e.plain)
		switch {
		case rerr == nil:
			e.frame(e.plain[:n], false)
		case rerr == io.ErrUnexpectedEOF || rerr == io.EOF:
			e.frame(e.plain[:n], true) // last frame (possibly empty)
			e.done = true
		default:
			return 0, rerr
		}
	}
	if len(e.out) == 0 {
		return 0, io.EOF
	}
	n := copy(p, e.out)
	e.out = e.out[n:]
	return n, nil
}

func (e *encReader) frame(plain []byte, final bool) {
	fb := byte(0)
	if final {
		fb = 1
	}
	ct := e.aead.Seal(nil, e.nonce(), plain, frameAAD(fb, e.key))
	var hdr [5]byte
	hdr[0] = fb
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(ct)))
	e.out = append(e.out, hdr[:]...)
	e.out = append(e.out, ct...)
}

// ---- decrypting reader ----

type decReader struct {
	aead    cipher.AEAD
	key     []byte // object key; nil for a v1 object (AAD = final byte)
	src     io.Reader
	prefix  [8]byte
	counter uint32
	havePfx bool
	out     []byte
	done    bool
}

func newDecReader(aead cipher.AEAD, src io.Reader, key string) *decReader {
	return &decReader{aead: aead, src: src, key: []byte(key)}
}

func (d *decReader) nonce() []byte {
	var n [12]byte
	copy(n[:8], d.prefix[:])
	binary.BigEndian.PutUint32(n[8:], d.counter)
	d.counter++
	return n[:]
}

var errTruncated = errors.New("storage: encrypted stream truncated")

func (d *decReader) Read(p []byte) (int, error) {
	if !d.havePfx {
		if _, err := io.ReadFull(d.src, d.prefix[:]); err != nil {
			return 0, err
		}
		if d.prefix == encMagic {
			// v2: the real prefix follows; the AAD binds the object key.
			if _, err := io.ReadFull(d.src, d.prefix[:]); err != nil {
				return 0, errTruncated
			}
		} else {
			d.key = nil // v1 object: AAD is the final byte only
		}
		d.havePfx = true
	}
	for len(d.out) == 0 && !d.done {
		var hdr [5]byte
		if _, err := io.ReadFull(d.src, hdr[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return 0, errTruncated // ended without a final frame
			}
			return 0, err
		}
		final := hdr[0] == 1
		ctlen := binary.BigEndian.Uint32(hdr[1:])
		if ctlen > encChunk+uint32(d.aead.Overhead()) {
			return 0, errors.New("storage: oversized encrypted frame")
		}
		ct := make([]byte, ctlen)
		if _, err := io.ReadFull(d.src, ct); err != nil {
			return 0, errTruncated
		}
		pt, err := d.aead.Open(nil, d.nonce(), ct, frameAAD(hdr[0], d.key))
		if err != nil {
			return 0, err
		}
		d.out = append(d.out, pt...)
		if final {
			d.done = true
		}
	}
	if len(d.out) == 0 {
		return 0, io.EOF
	}
	n := copy(p, d.out)
	d.out = d.out[n:]
	return n, nil
}

type decReadCloser struct {
	src io.ReadCloser
	dec *decReader
}

func (d *decReadCloser) Read(p []byte) (int, error) { return d.dec.Read(p) }
func (d *decReadCloser) Close() error               { return d.src.Close() }
