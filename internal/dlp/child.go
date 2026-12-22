package dlp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yiyuhki/p2/internal/metrics"
)

// Some file formats are read by libraries that trust the numbers in the file:
// a PDF of 311 bytes can ask for 12 GB, and running out of memory ends the
// process, whatever recovers. Such files are parsed in a child process
// instead: this program, started again as a parser (see childMain) with
// limits on its address space and CPU time. The parent bounds how long it
// waits and what it takes from the child. A child that fails in any way
// leaves the file uninspected (escalated), never clean.
//
// A child serves one file at a time, and is kept for the next one for a
// moment: an archive may hold thousands of PDFs.
//
// Both talk over pipes in frames: a kind (one byte), the length (4 bytes,
// big endian) and the payload. Nothing is written to disk.

const (
	childArg = "dlp-parser-child" // os.Args[1] of a child
	childEnv = "SECMAIL_DLP_PARSER"
)

// ParserLimits bound the parser children.
type ParserLimits struct {
	Procs    int           // children at a time, for the whole process
	MemoryMB int           // address space of one child
	Timeout  time.Duration // one file: CPU time, and time waited for the child
}

// DefaultParserLimits are the limits for a machine with system bytes of
// memory: all children together take at most half of it, from 2 GiB on.
func DefaultParserLimits(system int64) ParserLimits {
	const procs = 4
	return ParserLimits{Procs: procs, MemoryMB: int(min(max(system>>20/(2*procs), 256), 1024)), Timeout: 30 * time.Second}
}

var parsers = newChildPool(DefaultParserLimits(SystemMemory()))

// SetParserLimits configures the parser children; zero fields keep their
// default. Call once at startup before serving. It returns the limits in
// effect.
func SetParserLimits(l ParserLimits) ParserLimits {
	d := DefaultParserLimits(SystemMemory())
	if l.Procs <= 0 {
		l.Procs = d.Procs
	}
	if l.MemoryMB <= 0 {
		l.MemoryMB = d.MemoryMB
	}
	if l.Timeout <= 0 {
		l.Timeout = d.Timeout
	}
	parsers = newChildPool(l)
	return l
}

const (
	// childIdle is how long an idle child is kept.
	childIdle = 5 * time.Second
	// A child that used this much CPU time, or memory (MiB), or read this
	// many files is not kept.
	childMaxCPU   = 5 * time.Second
	childMaxMem   = 64
	childMaxSpace = 256
	childMaxFiles = 200
	// maxChildMemoryMB bounds the address space of any child (large images
	// get more than ParserLimits.MemoryMB, see prepareIsolated).
	maxChildMemoryMB = 2048
	// childSpareMB is what the limit allows on top, for address space that is
	// reserved but not used: heap arenas of 64 MiB, thread stacks. (The Go
	// runtime does not survive running out of it at the wrong moment.)
	childSpareMB = 192
)

type childPool struct {
	lim  ParserLimits
	sem  chan struct{}
	mu   sync.Mutex
	idle []*child
}

func newChildPool(l ParserLimits) *childPool {
	return &childPool{lim: l, sem: make(chan struct{}, l.Procs)}
}

type child struct {
	cmd    *exec.Cmd
	in     *os.File
	out    *os.File
	r      *bufio.Reader
	errOut *headBuffer
	exited chan struct{} // closed when it was waited for
	used   bool          // it read a file before
	timer  *time.Timer   // ends it when idle
}

// headBuffer keeps the start of what is written to it.
type headBuffer struct {
	mu sync.Mutex
	b  []byte
}

func (h *headBuffer) Write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.b = append(h.b, p[:min(len(p), 4<<10-len(h.b))]...)
	return len(p), nil
}

func (h *headBuffer) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return string(h.b)
}

// selfExe names this program: the running image, whatever became of its
// file since.
func selfExe() (string, error) {
	const self = "/proc/self/exe"
	if _, err := os.Stat(self); err == nil {
		return self, nil
	}
	return os.Executable()
}

func startChild() (*child, error) {
	exe, err := selfExe()
	if err != nil {
		return nil, err
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	c := &child{in: inW, out: outR, errOut: &headBuffer{}, exited: make(chan struct{})}
	c.cmd = exec.Command(exe, childArg)
	c.cmd.Env = []string{childEnv + "=1", "GOMAXPROCS=2", "GOTRACEBACK=none", "MALLOC_ARENA_MAX=1", "LC_ALL=C.UTF-8"}
	c.cmd.Dir = "/"
	c.cmd.Stdin, c.cmd.Stdout, c.cmd.Stderr = inR, outW, c.errOut
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	err = c.cmd.Start()
	inR.Close()
	outW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		return nil, err
	}
	c.r = bufio.NewReaderSize(outR, 64<<10)
	go func() {
		_ = c.cmd.Wait()
		close(c.exited)
	}()
	return c, nil
}

func (c *child) kill() { _ = c.cmd.Process.Kill() }

// end kills the child and waits until it is gone.
func (c *child) end() {
	c.kill()
	c.in.Close()
	c.out.Close()
	<-c.exited
}

// get returns an idle child or starts one, within the limit on their number.
func (p *childPool) get(ctx context.Context) (*child, error) {
	select {
	case p.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	for {
		p.mu.Lock()
		n := len(p.idle)
		if n == 0 {
			p.mu.Unlock()
			break
		}
		c := p.idle[n-1]
		p.idle = p.idle[:n-1]
		p.mu.Unlock()
		if c.timer.Stop() {
			return c, nil
		}
	}
	c, err := startChild()
	if err != nil {
		<-p.sem
		return nil, err
	}
	return c, nil
}

// put takes back a child; it is ended unless keep.
func (p *childPool) put(c *child, keep bool) {
	if !keep {
		c.end()
		<-p.sem
		return
	}
	p.mu.Lock()
	c.timer = time.AfterFunc(childIdle, func() {
		p.mu.Lock()
		for i, o := range p.idle {
			if o == c {
				p.idle = append(p.idle[:i], p.idle[i+1:]...)
				break
			}
		}
		p.mu.Unlock()
		c.end()
	})
	p.idle = append(p.idle, c)
	p.mu.Unlock()
	<-p.sem
}

// childRequest asks a child to read one file; its data follows.
type childRequest struct {
	Kind     string `json:"kind"` // see childMain
	MemoryMB int    `json:"memory_mb"`
	CPU      int    `json:"cpu"` // seconds
	Loc      string `json:"loc,omitempty"`
	Limits   Limits `json:"limits"`
	// The state of the parent's extractor.
	Budget     int64        `json:"budget,omitempty"`
	Start      int64        `json:"start,omitempty"`
	Size       int          `json:"size,omitempty"`
	Overlap    int          `json:"overlap,omitempty"`
	Img        childImgOpts `json:"img"`
	ImgLeft    int64        `json:"img_left,omitempty"`
	ImgDecoded int          `json:"img_decoded,omitempty"`
	Images     int          `json:"images,omitempty"`
	MaxPixels  int          `json:"max_pixels,omitempty"`
}

type childImgOpts struct{ OCR, Decode, MinPixels int }

// childResult ends the answer to a request.
type childResult struct {
	Err        string   `json:"err,omitempty"`
	Problems   []string `json:"problems,omitempty"`
	Encrypted  []string `json:"encrypted,omitempty"`
	Truncated  bool     `json:"truncated,omitempty"`
	Over       bool     `json:"over,omitempty"`
	Budget     int64    `json:"budget,omitempty"`
	ImgLeft    int64    `json:"img_left,omitempty"`
	ImgDecoded int      `json:"img_decoded,omitempty"`
	Retire     bool     `json:"retire,omitempty"` // do not use this child again
}

// Frames of a child.
const (
	frameOpen   = 'O' // stream id, location: a new text
	frameText   = 'T' // stream id, lo, hi, last, text: a chunk of it
	frameImage  = 'I' // JSON header, data
	frameStream = 'S' // key, data: a stream of a compound file, or an image
	frameEnd    = 'E' // childResult
)

// errChild is why a child did not finish.
type errChild struct{ why string }

func (e errChild) Error() string { return e.why }

// call has a child read data. Every frame but the last goes to frame, which
// may stop the child with an error; the time it takes does not count
// against the child. maxOut bounds what the child may send.
func (p *childPool) call(ctx context.Context, req childRequest, data []byte, maxOut int64,
	frame func(kind byte, b []byte) error) (*childResult, error) {
	answered := false
	try := func() (*childResult, bool, error) {
		return p.callOnce(ctx, req, data, maxOut, func(kind byte, b []byte) error {
			answered = true
			return frame(kind, b)
		})
	}
	res, used, err := try()
	var dead errChild
	if used && !answered && errors.As(err, &dead) && dead.why == childDied {
		// It may have died of something else since its last file.
		res, _, err = try()
	}
	return res, err
}

// callOnce is call with one child; used says that it had read files before.
func (p *childPool) callOnce(ctx context.Context, req childRequest, data []byte, maxOut int64,
	frame func(kind byte, b []byte) error) (res *childResult, used bool, err error) {
	c, err := p.get(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		return nil, false, errChild{"분석 프로세스 시작 실패"}
	}
	keep := false
	defer func() { p.put(c, keep) }() // also when frame panics
	used, c.used = c.used, true
	defer metrics.Time("parser_" + req.Kind)()
	if req.MemoryMB == 0 {
		req.MemoryMB = p.lim.MemoryMB
	}
	req.CPU = int((p.lim.Timeout + time.Second - 1) / time.Second)
	stop := context.AfterFunc(ctx, c.kill)
	res, err = c.exchange(req, data, p.lim.Timeout, maxOut, frame)
	keep = stop() && err == nil && !res.Retire
	if err != nil {
		c.end()
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.EPIPE) {
			err = c.died(p.lim.Timeout)
		}
	}
	return res, used, err
}

const childDied = "분석 프로세스 비정상 종료"

// died says what ended the child on its own.
func (c *child) died(timeout time.Duration) error {
	st := c.cmd.ProcessState
	switch msg := c.errOut.String(); {
	case strings.Contains(msg, "out of memory") || strings.Contains(msg, "cannot allocate memory"):
		return errChild{"분석 프로세스 메모리 한도 초과"}
	case st != nil && st.UserTime()+st.SystemTime() >= timeout-time.Second:
		return errChild{"분석 프로세스 CPU 시간 한도 초과"}
	}
	return errChild{childDied}
}

func (c *child) exchange(req childRequest, data []byte, timeout time.Duration, maxOut int64,
	frame func(byte, []byte) error) (*childResult, error) {
	head, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	left := timeout
	// timed runs an exchange with the child on its time.
	timed := func(f *os.File, do func() error) error {
		start := time.Now()
		if err := errors.Join(f.SetDeadline(start.Add(max(left, 0)))); err != nil {
			return err
		}
		err := do()
		left -= time.Since(start)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return errChild{"분석 프로세스 시간 한도 초과"}
		}
		return err
	}
	if err := timed(c.in, func() error {
		if err := writeFrame(c.in, 'R', head); err != nil {
			return err
		}
		return writeFrame(c.in, 'D', data)
	}); err != nil {
		return nil, err
	}
	for {
		var kind byte
		var b []byte
		if err := timed(c.out, func() (err error) {
			kind, b, err = readFrame(c.r, maxOut)
			return err
		}); err != nil {
			return nil, err
		}
		maxOut -= int64(len(b))
		if kind != frameEnd {
			if err := frame(kind, b); err != nil {
				return nil, err
			}
			continue
		}
		var res childResult
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, errChild{"분석 프로세스 응답 오류"}
		}
		return &res, nil
	}
}

func writeFrame(w io.Writer, kind byte, parts ...[]byte) error {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	h := [5]byte{kind}
	binary.BigEndian.PutUint32(h[1:], uint32(n))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	for _, p := range parts {
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return nil
}

// readFrame reads a frame of at most limit bytes.
func readFrame(r *bufio.Reader, limit int64) (kind byte, b []byte, err error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int64(binary.BigEndian.Uint32(h[1:]))
	if n > limit {
		return 0, nil, errChild{"분석 프로세스 출력 한도 초과"}
	}
	b = make([]byte, n)
	_, err = io.ReadFull(r, b)
	return h[0], b, err
}

// ---- the parent's side of each kind ----

// childFailed records that the child reading loc failed: nothing (more) of
// it was inspected.
func (x *extractor) childFailed(loc string, err error) {
	if x.cancelled(loc) {
		return
	}
	why := "분석 프로세스 오류"
	if e, ok := err.(errChild); ok {
		why = e.why
	}
	x.limit(loc, why+" (검사 불가)")
}

// errNoMemory stops a child whose output finds no room.
var errNoMemory = errors.New("no memory")

func (x *extractor) childRequest(kind, loc string) childRequest {
	ocr := 0
	if x.img.ocr {
		ocr = 1
	}
	return childRequest{Kind: kind, Loc: loc, Limits: x.lim, Budget: x.budget, Start: x.start, Size: x.size,
		Overlap: x.overlap, Img: childImgOpts{ocr, x.img.max, x.img.minPixels},
		ImgLeft: x.imgLeft, ImgDecoded: x.imgDecoded, Images: len(x.images)}
}

// took takes over what a child used and reported.
func (x *extractor) took(r *childResult) {
	x.problems = append(x.problems, r.Problems...)
	x.encrypted = append(x.encrypted, r.Encrypted...)
	x.truncated = x.truncated || r.Truncated
	x.over = x.over || r.Over
	x.budget = min(x.budget, r.Budget)
	x.imgLeft = min(x.imgLeft, r.ImgLeft)
	x.imgDecoded = max(x.imgDecoded, r.ImgDecoded)
}

// pdfIsolated reads the text and the images of a PDF (pdf, pdfImages) in a
// child.
func (x *extractor) pdfIsolated(loc string, data []byte) {
	if x.cancelled(loc) {
		return
	}
	open := map[uint32]func(string, int, int, bool){}
	defer func() {
		// What a child that failed has read counts.
		for _, out := range open {
			out("", 0, 0, true)
		}
	}()
	images := x.imgLeft + int64(len(data)) + 64<<20
	// The text comes in two readings of at most the budget each (see
	// newPDFText), in overlapping chunks.
	maxOut := 3*max(x.budget, 0) + images + 64<<20
	res, err := parsers.call(x.ctx, x.childRequest("pdf", loc), data, maxOut, func(kind byte, b []byte) error {
		bad := errChild{"분석 프로세스 응답 오류"}
		switch kind {
		case frameOpen:
			if len(b) < 4 {
				return bad
			}
			open[binary.BigEndian.Uint32(b)] = x.sink(string(b[4:]))
		case frameText:
			if len(b) < 13 {
				return bad
			}
			id, lo, hi := binary.BigEndian.Uint32(b), int(binary.BigEndian.Uint32(b[4:])), int(binary.BigEndian.Uint32(b[8:]))
			out, text := open[id], string(b[13:])
			if out == nil || lo > hi || hi > len(text) {
				return bad
			}
			last := b[12] != 0
			if last {
				delete(open, id)
			}
			out(text, lo, hi, last)
		case frameImage:
			head, img, ok := bytes.Cut(b, []byte{0})
			var im Image
			if !ok || json.Unmarshal(head, &im) != nil {
				return bad
			}
			if im.Kind == KindPDF {
				x.addPDFRender(im.Location, data, im.Reason, im.NeedText)
				return nil
			}
			if images -= int64(len(img)); images < 0 {
				return errChild{"분석 프로세스 출력 한도 초과"}
			}
			if !x.addImage(im.Location, img) {
				return errNoMemory
			}
		default:
			return bad
		}
		return nil
	})
	if err != nil {
		x.childFailed(loc, err)
		return
	}
	x.took(res)
}

// oleStream is a stream of a compound file.
type oleStream struct {
	key  string
	data []byte
}

// oleStreams reads the streams of a compound file in a child. Their size is
// charged to the budget, and held until x.drop(held).
func (x *extractor) oleStreams(loc string, data []byte) (out []oleStream, held int64, ok bool) {
	if x.exhausted(loc) {
		return nil, 0, false
	}
	res, err := parsers.call(x.ctx, x.childRequest("ole", loc), data, x.budget+64<<20, func(kind byte, b []byte) error {
		key, rest, ok := bytes.Cut(b, []byte{0})
		if kind != frameStream || !ok {
			return errChild{"분석 프로세스 응답 오류"}
		}
		if !x.hold(loc, int64(len(b))) {
			return errNoMemory
		}
		held += int64(len(b))
		out = append(out, oleStream{string(key), rest})
		return nil
	})
	if err != nil {
		x.childFailed(loc, err)
		x.drop(held)
		return nil, 0, false
	}
	x.took(res)
	if res.Err != "" {
		x.problem(loc, res.Err)
	}
	if res.Err != "" || res.Over {
		x.drop(held)
		return nil, 0, false
	}
	return out, held, true
}

// prepareIsolated is prepare in a child whose memory fits the image.
func prepareIsolated(ctx context.Context, img []byte, maxPixels int) ([]byte, error) {
	w, h, err := imageSize(img)
	if err != nil {
		return nil, err
	}
	if tooManyPixels(w, h, maxPixels) {
		return nil, errTooLarge
	}
	// Decoded (up to 8 bytes a pixel), and scaled to at most 4000 across
	// with 32 bytes for each pixel in between (see prepare).
	across := min(w, 4000)
	if long := max(w, h); long > 4000 {
		across = w * 4000 / long
	}
	need := int64(8*w*h+32*max(across, 1)*h)>>20 + 64
	mb := int(min(max(need*5/4, 256), maxChildMemoryMB))
	if need >= 64+16 { // small ones are within what every child may take
		l := leaseFrom(ctx)
		if l == nil {
			l = scanMemory.lease()
			defer l.close()
		}
		if !l.acquire(ctx, need<<20) {
			return nil, ctx.Err()
		}
		defer l.release(need << 20)
	}
	var out []byte
	res, err := parsers.call(ctx, childRequest{Kind: "image", MemoryMB: mb, MaxPixels: maxPixels}, img, 64<<20,
		func(kind byte, b []byte) error {
			_, out, _ = bytes.Cut(b, []byte{0})
			return nil
		})
	if err != nil {
		return nil, err
	}
	if res.Err != "" || len(out) == 0 {
		return nil, errors.New("image: " + res.Err)
	}
	return out, nil
}

// ---- the child ----

// The child is this program (or a test binary) started with childArg: it
// never gets as far as main.
func init() {
	if len(os.Args) == 2 && os.Args[1] == childArg && os.Getenv(childEnv) == "1" {
		childMain()
		os.Exit(0)
	}
}

// childMain answers requests on stdin until it ends.
func childMain() {
	set := func(what int, n uint64) {
		if err := syscall.Setrlimit(what, &syscall.Rlimit{Cur: n, Max: n}); err != nil {
			fmt.Fprintln(os.Stderr, "rlimit:", err)
			os.Exit(1)
		}
	}
	set(syscall.RLIMIT_CORE, 0)
	set(syscall.RLIMIT_FSIZE, 0) // no files; pipes are not limited
	base, _ := memoryNow()
	factor := uint64(1)
	if raceEnabled {
		factor = 16 // the race detector keeps several times what is used
	}
	r, w := bufio.NewReaderSize(os.Stdin, 64<<10), bufio.NewWriterSize(os.Stdout, 64<<10)
	for n := 1; ; n++ {
		kind, head, err := readFrame(r, 16<<20)
		if err != nil {
			return
		}
		var req childRequest
		if kind != 'R' || json.Unmarshal(head, &req) != nil || req.MemoryMB <= 0 || req.CPU <= 0 {
			os.Exit(2)
		}
		if n == 1 {
			// On top of what earlier files may take (childMaxCPU).
			set(syscall.RLIMIT_CPU, uint64(req.CPU)+uint64(childMaxCPU/time.Second))
		}
		mem := uint64(req.MemoryMB) << 20
		// What earlier files took is still mapped, and is used again.
		now, _ := memoryNow()
		lim := syscall.Rlimit{Cur: max(base+factor*mem, now) + factor*childSpareMB<<20, Max: base + factor*(maxChildMemoryMB+2*childSpareMB)<<20}
		if err := syscall.Setrlimit(syscall.RLIMIT_AS, &lim); err != nil {
			fmt.Fprintln(os.Stderr, "rlimit:", err)
			os.Exit(1)
		}
		debug.SetMemoryLimit(int64(mem / 4 * 3))
		kind, data, err := readFrame(r, 1<<32)
		if err != nil || kind != 'D' {
			os.Exit(2)
		}
		res := childServe(req, data, w)
		res.Retire = childSpent(n, base+factor*childMaxSpace<<20)
		b, err := json.Marshal(res)
		if err == nil {
			err = writeFrame(w, frameEnd, b)
		}
		if err != nil || w.Flush() != nil {
			os.Exit(3)
		}
	}
}

// memoryNow is the size of the address space, and of what is in memory.
// (Getrusage would say what the parent used.)
func memoryNow() (space, resident uint64) {
	if b, err := os.ReadFile("/proc/self/statm"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 1 {
			n, err1 := strconv.ParseUint(f[0], 10, 64)
			m, err2 := strconv.ParseUint(f[1], 10, 64)
			if err1 == nil && err2 == nil {
				page := uint64(os.Getpagesize())
				return n * page, m * page
			}
		}
	}
	return 2 << 30, 0
}

// childSpent reports a child not to use again after n files, or when its
// address space has grown past space.
func childSpent(n int, space uint64) bool {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return true
	}
	cpu := time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	now, mem := memoryNow()
	return n >= childMaxFiles || cpu > childMaxCPU/2 || mem > childMaxMem<<20 || now > space
}

// childServe reads one file.
func childServe(req childRequest, data []byte, w io.Writer) (res childResult) {
	must := func(err error) {
		if err != nil {
			os.Exit(3) // the parent is gone
		}
	}
	defer func() {
		if r := recover(); r != nil {
			res = childResult{Err: fmt.Sprintf("분석 중 오류 (%v)", r)}
		}
	}()
	x := &extractor{ctx: context.Background(), lim: req.Limits, overlap: req.Overlap, budget: req.Budget, start: req.Start,
		size: req.Size, img: pdfImageOpts{ocr: req.Img.OCR != 0, max: req.Img.Decode, minPixels: req.Img.MinPixels},
		imgLeft: req.ImgLeft, imgDecoded: req.ImgDecoded, images: make([]Image, req.Images)}
	switch req.Kind {
	case "pdf":
		id := uint32(0)
		x.sink = func(loc string) func(string, int, int, bool) {
			id++
			key := binary.BigEndian.AppendUint32(nil, id)
			must(writeFrame(w, frameOpen, key, []byte(loc)))
			return func(text string, lo, hi int, last bool) {
				h := binary.BigEndian.AppendUint32(slices.Clone(key), uint32(lo))
				h = append(binary.BigEndian.AppendUint32(h, uint32(hi)), 0)
				if last {
					h[12] = 1
				}
				must(writeFrame(w, frameText, h, []byte(text)))
			}
		}
		x.onImage = func(im Image) {
			b := im.Data
			if im.Kind == KindPDF {
				b = nil // the parent has it
			}
			im.Data = nil
			head, err := json.Marshal(im)
			must(err)
			must(writeFrame(w, frameImage, head, []byte{0}, b))
		}
		x.guarded(req.Loc, func() {
			x.pdf(req.Loc, data)
			x.pdfImages(req.Loc, data)
		})
	case "ole":
		if err := x.oleRead(req.Loc, data, func(key string, b []byte) {
			must(writeFrame(w, frameStream, []byte(key), []byte{0}, b))
		}); err != nil {
			res.Err = err.Error()
		}
	case "image":
		b, err := prepare(data, req.MaxPixels)
		if err != nil {
			return childResult{Err: err.Error()}
		}
		must(writeFrame(w, frameStream, []byte{0}, b))
	default:
		os.Exit(2)
	}
	res.Problems, res.Encrypted, res.Truncated, res.Over = x.problems, x.encrypted, x.truncated, x.over
	res.Budget, res.ImgLeft, res.ImgDecoded = x.budget, x.imgLeft, x.imgDecoded
	return res
}
