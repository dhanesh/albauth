// Package respfile keeps response bodies that are too large to hand to the
// model in private local files.
//
// The bodies come from servers albauth does not control, so nothing a server
// sends decides anything here but the bytes inside a file: the name is random,
// the directory is the configured domain's, the mode is never executable, and
// the size of one file, the total per domain and the total overall are bounded. Every
// operation goes through an os.Root, so neither a name nor a symlink can reach
// outside the directory.
package respfile

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"albauth/internal/flock"
)

const (
	dirMode  fs.FileMode = 0o700
	fileMode fs.FileMode = 0o600

	// Retention is how long a saved response is kept.
	Retention = 24 * time.Hour

	// protected is how long a saved response is safe from making way for
	// another, so that whoever was given its path has the time to use it.
	protected = 10 * time.Minute

	forgetAttempts = 10

	// lockName is the store's lock file. No domain can have this name.
	lockName    = ".lock"
	lockTimeout = 10 * time.Second

	// quotaFactor and totalFactor bound what one domain and all of them may
	// keep, in multiples of the largest response allowed. The oldest files make
	// way for the newest. The total matters because an agent can add domains.
	quotaFactor = 4
	totalFactor = 16

	// The extension is fixed rather than taken from the content type, so a
	// server cannot choose what a double click or a file handler does with it.
	bodyExt    = ".body"
	partialExt = ".partial"
)

// ErrTooLarge reports a body longer than the store accepts.
var ErrTooLarge = errors.New("response is too large to save")

// errNoRoom tells an agent what it can do about a full store.
var errNoRoom = fmt.Errorf("the space for saved responses is taken by those of the last %d minutes; "+
	"delete the files no longer needed, or wait, before the next large request", protected/time.Minute)

// ReadError reports a body that broke off. Its text may be the server's own (an
// HTTP/2 GOAWAY carries a message), so it is not for showing to a model.
type ReadError struct{ Err error }

func (e *ReadError) Error() string { return "reading the response: " + e.Err.Error() }
func (e *ReadError) Unwrap() error { return e.Err }

// bodyReader marks the errors of a body, to tell them from those of the disk.
type bodyReader struct{ io.Reader }

func (b bodyReader) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err != nil && err != io.EOF { // io.Copy compares with ==, as Reader documents
		err = &ReadError{err}
	}
	return n, err
}

// Store saves response bodies under one directory, one subdirectory a domain.
type Store struct {
	dir      string
	maxBytes int64
	now      func() time.Time

	lockTimeout time.Duration
}

// New returns a Store under dir that accepts bodies of up to maxBytes. The
// directory is created by the first Save.
func New(dir string, maxBytes int64, now func() time.Time) *Store {
	return &Store{dir: dir, maxBytes: maxBytes, now: now, lockTimeout: lockTimeout}
}

// Save streams body to a new file and returns its path and size. It fails
// rather than keep part of a body: a partial file would look like a whole one.
//
// keep is asked, once the file is in place, whether it is still wanted. Asking
// any earlier would leave a gap in which Forget finds nothing to delete and the
// file then appears.
func (s *Store) Save(domain string, body io.Reader, keep func() error) (string, int64, error) {
	root, err := s.create(domain)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = root.Close() }()

	name := path.Join(domain, rand.Text())
	partial, final := name+partialExt, name+bodyExt
	file, err := s.begin(root, partial)
	var size int64
	if err == nil {
		// One byte past the limit tells a body that fits from one that does
		// not, without reading the rest of a body that may never end.
		size, err = io.Copy(file, io.LimitReader(bodyReader{body}, s.maxBytes+1))
	}
	if err == nil && size > s.maxBytes {
		err = fmt.Errorf("%w: over %d bytes", ErrTooLarge, s.maxBytes)
	}
	if err == nil {
		err = s.commit(root, file, partial, final, size)
	}
	_ = file.Close() // a second time after commit, and harmless
	if err == nil {
		err = keep()
	}
	if err == nil {
		// A logout may have deleted it already.
		_, err = root.Stat(final)
	}
	if err != nil {
		_ = root.Remove(partial)
		_ = root.Remove(final)
		return "", 0, err
	}
	return filepath.Join(s.dir, filepath.FromSlash(final)), size, nil
}

// begin creates the partial file of a download and locks it. The lock is what
// tells a download in progress from the remains of a killed process, whose
// locks the system released. Holding the store's lock meanwhile keeps another
// process from finding the file before it is locked.
func (s *Store) begin(root *os.Root, partial string) (*os.File, error) {
	l, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer func() { _ = l.Unlock() }()
	s.clean(root)
	file, err := root.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err == nil {
		_, err = flock.TryLockFile(file)
	}
	return file, err
}

// commit makes room for a finished download and puts it in place. The file is
// closed first, as Windows wants, and that releases its lock; the store's lock
// covers it until the rename.
func (s *Store) commit(root *os.Root, file *os.File, partial, final string, size int64) error {
	l, err := s.lock()
	if err != nil {
		return err
	}
	defer func() { _ = l.Unlock() }()
	err = errors.Join(file.Close(), s.makeRoom(root, path.Dir(final), size))
	if err == nil {
		// A file's age counts from when its path is handed out. A server can
		// hold back the end of a body long after the last write.
		err = root.Chtimes(partial, s.now(), s.now())
	}
	if err == nil {
		err = root.Rename(partial, final)
	}
	return err
}

// lock takes the lock on the store's bookkeeping, shared by every albauth
// process. It is never held while a body downloads.
func (s *Store) lock() (*flock.Lock, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.lockTimeout)
	defer cancel()
	l, err := flock.Acquire(ctx, filepath.Join(s.dir, lockName))
	if errors.Is(err, context.DeadlineExceeded) {
		err = errors.New("the folder for saved responses stayed busy with other downloads")
	}
	return l, err
}

// create opens the store's directory, making it and the domain's if needed.
func (s *Store) create(domain string) (*os.Root, error) {
	// MkdirAll leaves the mode of an existing directory alone, so set it.
	if err := errors.Join(os.MkdirAll(s.dir, dirMode), os.Chmod(s.dir, dirMode)); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(s.dir)
	if err == nil {
		// Already there is the usual case, and any other failure shows up
		// again, with a better message, when the file is created.
		_ = root.Mkdir(domain, dirMode)
	}
	return root, err
}

// Forget deletes every response saved for a domain.
func (s *Store) Forget(domain string) error {
	root, err := os.OpenRoot(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// A save finishing in the meantime can leave the directory not empty. It
	// deletes its own file once it sees the logout, so trying again is enough.
	for range forgetAttempts {
		if err = root.RemoveAll(domain); err == nil {
			break
		}
	}
	return err
}

// Clean deletes every file older than Retention, for every domain that ever
// saved one, including domains no longer configured.
func (s *Store) Clean() {
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	l, err := s.lock()
	if err != nil {
		return
	}
	defer func() { _ = l.Unlock() }()
	s.clean(root)
}

// CleanEvery runs Clean now and then at each interval until ctx is done, so a
// server left running for days still honours Retention.
func (s *Store) CleanEvery(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		s.Clean()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// clean is best effort: a file that cannot be removed now is tried again at
// the next one, and must not fail the request that happened to trigger it. The
// caller holds the store's lock.
func (s *Store) clean(root *os.Root) {
	expired := s.now().Add(-Retention)
	for _, f := range list(root) {
		if f.partial() && abandoned(root, f.name) || !f.partial() && f.modified.Before(expired) {
			_ = root.Remove(f.name)
		}
	}
}

// abandoned reports whether nobody is writing a partial file any more.
func abandoned(root *os.Root, name string) bool {
	file, err := root.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	free, _ := flock.TryLockFile(file)
	return free
}

// makeRoom deletes the oldest responses until one more of size bytes fits in
// the domain's limit and in the store's. A file younger than protected is never
// deleted, because an agent has only just been told its path: the new response
// is refused instead, and then nothing is deleted. The caller holds the store's
// lock.
//
// Downloads in progress are not counted. Counting them would make parallel ones
// refuse each other although some would fit.
func (s *Store) makeRoom(root *os.Root, domain string, size int64) error {
	var files []savedFile
	inDomain, total := size, size
	for _, f := range list(root) {
		if f.partial() {
			continue
		}
		files = append(files, f)
		total += f.size
		if path.Dir(f.name) == domain {
			inDomain += f.size
		}
	}
	slices.SortFunc(files, func(a, b savedFile) int { return a.modified.Compare(b.modified) })

	evictable := s.now().Add(-protected)
	var evict []string
	for _, f := range files {
		mine := path.Dir(f.name) == domain
		domainFull, storeFull := inDomain > s.maxBytes*quotaFactor, total > s.maxBytes*totalFactor
		if f.modified.After(evictable) || !storeFull && !(domainFull && mine) {
			continue
		}
		evict = append(evict, f.name)
		total -= f.size
		if mine {
			inDomain -= f.size
		}
	}
	if inDomain > s.maxBytes*quotaFactor || total > s.maxBytes*totalFactor {
		return errNoRoom
	}
	for _, name := range evict {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

type savedFile struct {
	name     string // relative to the root, slash-separated
	size     int64
	modified time.Time
}

func (f savedFile) partial() bool { return strings.HasSuffix(f.name, partialExt) }

// list returns the files of every domain. What cannot be read, such as a
// symlink leading outside the root, is left out.
func list(root *os.Root) []savedFile {
	var out []savedFile
	domains, _ := fs.ReadDir(root.FS(), ".")
	for _, domain := range domains {
		entries, _ := fs.ReadDir(root.FS(), domain.Name())
		for _, entry := range entries {
			// A file another process removed in the meantime has no info.
			if info, err := entry.Info(); err == nil {
				out = append(out, savedFile{path.Join(domain.Name(), entry.Name()), info.Size(), info.ModTime()})
			}
		}
	}
	return out
}
