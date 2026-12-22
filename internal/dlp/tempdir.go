package dlp

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Attachments handed to external tools are written, decrypted, into a
// directory of their own below one that belongs to this process
// (tempPrefix*). The process holds a lock (flock) on it, so after a crash
// the next one can tell it from the directory of a process that runs,
// also one in another container that shares the file system.
const (
	tempPrefix = "secmail-conv-"
	// tempNew names the directory until it is locked.
	tempNew = ".secmail-new-"
	// tempStale is the age from which a directory of an older version (which
	// holds no lock) is taken to be left over: no tool runs that long.
	tempStale = time.Hour
)

var tempBase struct {
	sync.Mutex
	dir   string
	lock  *os.File
	users int
}

// tempWorkDir creates an empty private directory, and returns what removes
// it.
func tempWorkDir() (dir string, remove func(), err error) {
	t := &tempBase
	t.Lock()
	defer t.Unlock()
	if t.dir != "" {
		dir, err = os.MkdirTemp(t.dir, "")
	}
	if t.dir == "" || err != nil { // also: somebody cleaned up /tmp
		if err := newTempBase(); err != nil {
			return "", nil, err
		}
		if dir, err = os.MkdirTemp(t.dir, ""); err != nil {
			return "", nil, err
		}
	}
	t.users++
	return dir, func() {
		os.RemoveAll(dir)
		t.Lock()
		defer t.Unlock()
		if t.users--; t.users == 0 {
			os.Remove(t.dir)
			t.lock.Close()
			t.dir, t.lock = "", nil
		}
	}, nil
}

func newTempBase() error {
	t := &tempBase
	dir, err := os.MkdirTemp("", tempNew)
	if err != nil {
		return err
	}
	lock, err := os.Open(dir)
	if err != nil {
		os.Remove(dir)
		return err
	}
	// Where the file system has no locks, RemoveStaleTemp gets none either
	// and leaves the directory alone.
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	base := filepath.Join(filepath.Dir(dir), tempPrefix+strings.TrimPrefix(filepath.Base(dir), tempNew))
	if err := os.Rename(dir, base); err != nil {
		lock.Close()
		os.Remove(dir)
		return err
	}
	if t.lock != nil {
		t.lock.Close()
	}
	t.dir, t.lock = base, lock
	return nil
}

// RemoveStaleTemp removes the directories of decrypted attachments that dead
// processes left behind, and returns how many. Call it at startup.
func RemoveStaleTemp() int {
	n := 0
	for _, prefix := range []string{tempPrefix, tempNew} {
		dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), prefix+"*"))
		for _, dir := range dirs {
			if removeStale(dir) {
				n++
			}
		}
	}
	return n
}

func removeStale(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return false
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	if syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false // its process runs
	}
	// Not locked: a directory of the present layout belongs to a dead process,
	// anything else only by its age.
	if !tempLayout(dir) && time.Since(fi.ModTime()) < tempStale {
		return false
	}
	return os.RemoveAll(dir) == nil
}

// tempLayout reports a process directory (it holds directories only), which
// was locked before it got its name. Older versions kept the files in it.
func tempLayout(dir string) bool {
	if !strings.HasPrefix(filepath.Base(dir), tempPrefix) {
		return false
	}
	es, err := os.ReadDir(dir)
	if err != nil || len(es) == 0 {
		return false
	}
	for _, e := range es {
		if !e.IsDir() {
			return false
		}
	}
	return true
}
