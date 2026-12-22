package respfile

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"albauth/internal/flock"
)

func newStore(t *testing.T, maxBytes int64) *Store {
	t.Helper()
	return New(filepath.Join(t.TempDir(), "state", "responses"), maxBytes, time.Now)
}

func always() error { return nil }

func save(t *testing.T, s *Store, domain, body string) string {
	t.Helper()
	path, size, err := s.Save(domain, strings.NewReader(body), always)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if size != int64(len(body)) {
		t.Fatalf("size = %d, want %d", size, len(body))
	}
	return path
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// files lists everything under the store, so a test can prove nothing was left.
func files(t *testing.T, s *Store) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(s.dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() != lockName {
			out = append(out, path)
		}
		return nil
	})
	return out
}

func TestSaveKeepsTheBytesExactly(t *testing.T) {
	s := newStore(t, 100)
	body := "\x00\xff<script>\r\n\u2028end"
	path := save(t, s, "api", body)
	got, err := os.ReadFile(path)
	if err != nil || string(got) != body {
		t.Fatalf("file = %q, %v", got, err)
	}
	if filepath.Dir(path) != filepath.Join(s.dir, "api") {
		t.Fatalf("path = %s, want it inside the domain's directory", path)
	}
}

func TestSavedFilesAreOwnerOnlyAndNotExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX modes")
	}
	s := newStore(t, 100)
	// A directory someone loosened earlier is tightened again.
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := save(t, s, "api", "x")
	for p, want := range map[string]os.FileMode{s.dir: 0o700, filepath.Dir(path): 0o700, path: 0o600} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s mode = %v, want %v (%v)", p, info.Mode().Perm(), want, err)
		}
	}
}

func TestSaveNeverReusesAName(t *testing.T) {
	s := newStore(t, 100)
	if a, b := save(t, s, "api", "a"), save(t, s, "api", "b"); a == b {
		t.Fatalf("both responses were saved to %s", a)
	}
}

func TestABodyExactlyAtTheLimitIsSaved(t *testing.T) {
	save(t, newStore(t, 10), "api", strings.Repeat("x", 10))
}

// endless is a response that never finishes, counting what was read of it.
type endless struct{ read int64 }

func (e *endless) Read(p []byte) (int, error) { e.read += int64(len(p)); return len(p), nil }

func TestAnEndlessBodyIsRefusedAndLeavesNothingBehind(t *testing.T) {
	s := newStore(t, 1000)
	body := &endless{}
	path, _, err := s.Save("api", body, always)
	if !errors.Is(err, ErrTooLarge) || path != "" {
		t.Fatalf("Save = %q, %v, want ErrTooLarge", path, err)
	}
	if body.read > 1001 {
		t.Fatalf("read %d bytes past a 1000-byte limit", body.read)
	}
	if left := files(t, s); len(left) != 0 {
		t.Fatalf("left behind %v", left)
	}
}

func TestAnInterruptedBodyLeavesNothingBehind(t *testing.T) {
	s := newStore(t, 1000)
	reset := errors.New("connection reset")
	broken := io.MultiReader(strings.NewReader("half"), iotest.ErrReader(reset))
	path, _, err := s.Save("api", broken, always)
	if _, ok := errors.AsType[*ReadError](err); !ok || !errors.Is(err, reset) || path != "" ||
		!strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("Save = %q, %v", path, err)
	}
	if left := files(t, s); len(left) != 0 {
		t.Fatalf("left behind %v", left)
	}
}

// The domain name is validated by the config, but the store must hold its
// boundary on its own.
func TestADomainCannotEscapeTheDirectory(t *testing.T) {
	s := newStore(t, 100)
	victim := filepath.Join(filepath.Dir(s.dir), "sessions")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	if path, _, err := s.Save("../sessions", strings.NewReader("x"), always); err == nil {
		t.Fatalf("saved outside the directory: %s", path)
	}
	if err := s.Forget("../sessions"); err == nil {
		t.Fatal("Forget reached outside the directory")
	}
	if !exists(victim) {
		t.Fatal("the neighbouring directory was removed")
	}
}

func TestASymlinkedDomainDirectoryIsNotFollowed(t *testing.T) {
	s := newStore(t, 100)
	save(t, s, "other", "x")
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(keep, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(s.dir, "api")); err != nil {
		t.Skipf("no symlinks: %v", err)
	}
	if path, _, err := s.Save("api", strings.NewReader("x"), always); err == nil {
		t.Fatalf("saved through a symlink: %s", path)
	}
	s.Clean()
	if err := s.Forget("api"); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	if !exists(keep) {
		t.Fatal("cleanup followed the symlink and removed a file outside")
	}
}

func TestCleanRemovesOnlyExpiredFiles(t *testing.T) {
	s := newStore(t, 100)
	stale, fresh := save(t, s, "api", "old"), save(t, s, "api", "new")
	removedDomain := save(t, s, "gone", "old")
	old := time.Now().Add(-Retention - time.Minute)
	for _, p := range []string{stale, removedDomain} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	s.Clean()
	if exists(stale) || exists(removedDomain) || !exists(fresh) {
		t.Fatalf("stale=%v removed-domain=%v fresh=%v", exists(stale), exists(removedDomain), exists(fresh))
	}
}

func TestCleanDoesNotCreateTheDirectory(t *testing.T) {
	s := newStore(t, 100)
	s.Clean()
	if err := s.Forget("api"); err != nil {
		t.Fatalf("Forget with nothing saved: %v", err)
	}
	if exists(s.dir) {
		t.Fatal("cleaning up created the directory")
	}
}

// One hostile domain may only push out its own files, never fill the disk or
// another domain's.
func TestADomainIsHeldToItsQuota(t *testing.T) {
	s := newStore(t, 10)
	other := save(t, s, "other", strings.Repeat("o", 10))
	var paths []string
	for i := range 6 {
		p := save(t, s, "api", strings.Repeat("x", 10))
		at := time.Now().Add(time.Duration(i-60) * time.Minute)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	for i, p := range paths {
		if want := i >= 6-quotaFactor; exists(p) != want {
			t.Errorf("file %d exists = %v, want %v", i, exists(p), want)
		}
	}
	if !exists(other) {
		t.Error("another domain's file was evicted")
	}
}

// killed starts a download in another process and kills it half-way.
func killed(t *testing.T, s *Store) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperDownload$")
	cmd.Env = append(os.Environ(), "RESPFILE_HELPER_DIR="+s.dir)
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(out, make([]byte, 1)); err != nil {
		t.Fatalf("the helper never got going: %v", err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}

// TestHelperDownload is the process killed() kills, not a test of its own.
func TestHelperDownload(t *testing.T) {
	dir := os.Getenv("RESPFILE_HELPER_DIR")
	if dir == "" {
		t.Skip("only runs as a helper process")
	}
	_, _, _ = New(dir, 1000, time.Now).Save("api", io.MultiReader(strings.NewReader("half"), stuck{}), always)
}

// stuck tells the parent the first half has been written, then never ends.
type stuck struct{}

func (stuck) Read([]byte) (int, error) {
	_, _ = os.Stdout.WriteString("x")
	time.Sleep(time.Minute)
	return 0, io.EOF
}

// Repeated kills must not add up, so the remains go at the next save or
// cleaning rather than after some time.
func TestAKilledDownloadIsRemovedAtOnce(t *testing.T) {
	for name, next := range map[string]func(*Store){
		"next save":     func(s *Store) { save(t, s, "other", "x") },
		"next cleaning": func(s *Store) { s.Clean() },
	} {
		s := newStore(t, 1000)
		killed(t, s)
		if left := files(t, s); len(left) != 1 {
			t.Fatalf("%s: the kill left %v, want one partial file", name, left)
		}
		next(s)
		for _, f := range files(t, s) {
			if strings.HasSuffix(f, partialExt) {
				t.Errorf("%s: %s is still there", name, f)
			}
		}
	}
}

// A slow download is not a dead one, however long since its last write.
func TestARunningDownloadIsLeftAlone(t *testing.T) {
	s := newStore(t, 100)
	finish := startSave(t, s, "api", "slow")
	old := time.Now().Add(-2 * Retention)
	for _, f := range files(t, s) {
		if err := os.Chtimes(f, old, old); err != nil {
			t.Fatal(err)
		}
	}
	s.Clean()
	save(t, s, "api", "another")
	if path, err := finish(); err != nil || !exists(path) {
		t.Fatalf("Save = %q, %v", path, err)
	}
}

// startSave begins a save whose body is still arriving, and returns what
// finishes it.
func startSave(t *testing.T, s *Store, domain, body string) func() (string, error) {
	t.Helper()
	r, w := io.Pipe()
	type result struct {
		path string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		path, _, err := s.Save(domain, r, always)
		done <- result{path, err}
	}()
	if _, err := io.WriteString(w, body); err != nil {
		t.Fatal(err)
	}
	return func() (string, error) {
		_ = w.Close()
		res := <-done
		return res.path, res.err
	}
}

// A path an agent has just been given must stay good, so with no room left it
// is the newcomer that is refused.
func TestParallelSavesDoNotRemoveEachOthersFiles(t *testing.T) {
	s := newStore(t, 10)
	full := strings.Repeat("x", 10)
	var finish []func() (string, error)
	for range quotaFactor + 2 {
		finish = append(finish, startSave(t, s, "api", full))
	}
	var kept []string
	for i, f := range finish {
		path, err := f()
		if i < quotaFactor {
			if err != nil {
				t.Fatalf("save %d: %v", i, err)
			}
			kept = append(kept, path)
		} else if !errors.Is(err, errNoRoom) || path != "" {
			t.Errorf("save %d = %q, %v, want errNoRoom", i, path, err)
		}
	}
	for i, p := range kept {
		if !exists(p) {
			t.Errorf("returned file %d is gone", i)
		}
	}
	if left := files(t, s); len(left) != quotaFactor {
		t.Errorf("%d files left, want %d", len(left), quotaFactor)
	}
}

// Nothing is deleted for a save that is refused anyway.
func TestARefusedSaveEvictsNothing(t *testing.T) {
	s := newStore(t, 10)
	old := save(t, s, "api", "x")
	age(t, old, time.Hour)
	for range quotaFactor - 1 {
		save(t, s, "api", strings.Repeat("x", 10))
	}
	save(t, s, "api", strings.Repeat("x", 9))
	if _, _, err := s.Save("api", strings.NewReader("xx"), always); !errors.Is(err, errNoRoom) {
		t.Fatalf("Save = %v, want errNoRoom", err)
	}
	if !exists(old) {
		t.Fatal("an older file was deleted for nothing")
	}
}

// A file that cannot be deleted would let the store grow past its limit.
func TestASaveFailsWhenRoomCannotBeMade(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs directory permissions that bind")
	}
	s := newStore(t, 10)
	for i := range totalFactor {
		age(t, save(t, s, "d"+string(rune('a'+i)), strings.Repeat("x", 10)), time.Hour)
	}
	locked := filepath.Join(s.dir, "da")
	age(t, files(t, s)[0], 2*time.Hour) // the oldest, so the first to go
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	if _, _, err := s.Save("new", strings.NewReader("x"), always); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Save = %v, want a permission error", err)
	}
}

func TestAnUnusableLockIsReported(t *testing.T) {
	s := newStore(t, 10)
	if err := os.MkdirAll(filepath.Join(s.dir, lockName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Save("api", strings.NewReader("x"), always); err == nil {
		t.Fatal("saved without the lock")
	}
	s.Clean() // best effort: must not panic or hang
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestALockLostDuringTheDownloadIsReported(t *testing.T) {
	s := newStore(t, 10)
	lock := filepath.Join(s.dir, lockName)
	body := readerFunc(func([]byte) (int, error) {
		if err := errors.Join(os.Remove(lock), os.Mkdir(lock, 0o700)); err != nil {
			t.Error(err)
		}
		return 0, io.EOF
	})
	if path, _, err := s.Save("api", body, always); err == nil || path != "" || len(files(t, s)) != 0 {
		t.Fatalf("Save = %q, %v, left %v", path, err, files(t, s))
	}
}

// What cannot be opened cannot be shown to be abandoned.
func TestAnUnreadablePartialIsLeftAlone(t *testing.T) {
	s := newStore(t, 10)
	odd := filepath.Join(s.dir, "api", "odd"+partialExt)
	if err := os.MkdirAll(odd, 0o700); err != nil {
		t.Fatal(err)
	}
	s.Clean()
	if !exists(odd) {
		t.Fatal("it was removed")
	}
}

func age(t *testing.T, path string, by time.Duration) {
	t.Helper()
	at := time.Now().Add(-by)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

// Domains can be added by an agent, so they must not add up without limit.
func TestAllDomainsTogetherAreBounded(t *testing.T) {
	s := newStore(t, 10)
	var paths []string
	for i := range totalFactor + 3 {
		p := save(t, s, "d"+string(rune('a'+i)), strings.Repeat("x", 10))
		at := time.Now().Add(time.Duration(i-60) * time.Minute)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	for i, p := range paths {
		if want := i >= 3; exists(p) != want {
			t.Errorf("file %d exists = %v, want %v", i, exists(p), want)
		}
	}
}

func TestAResponseNoLongerWantedIsDeleted(t *testing.T) {
	s := newStore(t, 100)
	refused := errors.New("logged out")
	path, _, err := s.Save("api", strings.NewReader("x"), func() error {
		if len(files(t, s)) != 1 {
			t.Error("keep must be asked once the file is in place, or a logout in between is missed")
		}
		return refused
	})
	if !errors.Is(err, refused) || path != "" || len(files(t, s)) != 0 {
		t.Fatalf("Save = %q, %v, left %v", path, err, files(t, s))
	}
}

func TestAFileAlreadyGoneIsNotReturned(t *testing.T) {
	s := newStore(t, 100)
	path, _, err := s.Save("api", strings.NewReader("x"), func() error { return s.Forget("api") })
	if err == nil || path != "" {
		t.Fatalf("Save = %q, %v, want an error for a file that is gone", path, err)
	}
}

func TestForgetRemovesOneDomain(t *testing.T) {
	s := newStore(t, 100)
	mine, other := save(t, s, "api", "x"), save(t, s, "other", "x")
	if err := s.Forget("api"); err != nil {
		t.Fatal(err)
	}
	if exists(mine) || !exists(other) {
		t.Fatalf("mine=%v other=%v", exists(mine), exists(other))
	}
}

// A save finishing while its domain is forgotten must not turn the logout into
// a failure.
func TestForgetToleratesASaveFinishing(t *testing.T) {
	s := newStore(t, 100)
	failed := 0
	for i := range 400 {
		save(t, s, "api", "x")
		done := make(chan struct{})
		go func() { defer close(done); _, _, _ = s.Save("api", strings.NewReader("y"), always) }()
		time.Sleep(time.Duration(i%40) * 5 * time.Microsecond)
		if err := s.Forget("api"); err != nil {
			failed++
			t.Logf("round %d: %v", i, err)
		}
		<-done
	}
	if failed > 0 {
		t.Fatalf("%d of 400 failed", failed)
	}
}

func TestAnUnusableDirectoryIsReported(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(filepath.Join(file, "responses"), 10, time.Now)
	if _, _, err := s.Save("api", strings.NewReader("x"), always); err == nil {
		t.Fatal("Save should report that it cannot create its directory")
	}
	// Windows reports a path below a regular file as not found, which Forget
	// rightly reads as nothing saved, so only Unix has an error to report.
	if err := s.Forget("api"); err == nil && runtime.GOOS != "windows" {
		t.Fatal("Forget should report that it cannot open its directory")
	}
}

func TestCleanEveryCleansAtOnceAndUntilCancelled(t *testing.T) {
	s := newStore(t, 100)
	old := time.Now().Add(-Retention - time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	first := save(t, s, "api", "x")
	_ = os.Chtimes(first, old, old)
	go func() { s.CleanEvery(ctx, time.Millisecond); close(done) }()
	waitGone(t, first)
	second := save(t, s, "api", "y")
	_ = os.Chtimes(second, old, old)
	waitGone(t, second)
	cancel()
	<-done
}

func waitGone(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); exists(path); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s was never cleaned up", path)
		}
	}
}

// A server can send a whole body and hold back its end. The time a file is
// protected must start when its path is handed out, not at its last write.
func TestProtectionStartsWhenTheDownloadEnds(t *testing.T) {
	s := newStore(t, 10)
	full := strings.Repeat("x", 10)
	finish := startSave(t, s, "api", full)
	age(t, files(t, s)[0], time.Hour)
	slow, err := finish()
	if err != nil {
		t.Fatal(err)
	}
	for range quotaFactor {
		_, _, _ = s.Save("api", strings.NewReader(full), always)
	}
	if !exists(slow) {
		t.Fatal("a file just returned was evicted")
	}
}

func TestABusyStoreIsNamedInTheError(t *testing.T) {
	s := newStore(t, 10)
	s.lockTimeout = time.Millisecond
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	held, ok, err := flock.TryLock(filepath.Join(s.dir, lockName))
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	defer func() { _ = held.Unlock() }()
	if _, _, err := s.Save("api", strings.NewReader("x"), always); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("Save = %v, want it to say the store is busy", err)
	}
}
