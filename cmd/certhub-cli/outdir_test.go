package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestPublishMaterialOutDirLayouts(t *testing.T) {
	tests := []struct {
		name string
		// layout prepares the working directory, which only the test user can
		// change, and returns out_dir.
		layout func(t *testing.T) string
		// wantDir gets the material. It is empty when out_dir must be refused.
		wantDir string
	}{
		{
			name:    "missing directories are created",
			layout:  func(*testing.T) string { return "a/b/tls" },
			wantDir: "a/b/tls",
		},
		{
			name: "above the working directory",
			layout: func(t *testing.T) string {
				makeDir(t, "work", 0o750)
				t.Chdir("work")
				return "../tls"
			},
			wantDir: "../tls",
		},
		{
			name: "below directories that others can change",
			layout: func(t *testing.T) string {
				makeDir(t, "shared", 0o777)
				makeDir(t, "shared/app", 0o775)
				return "shared/app/conf/tls/"
			},
			wantDir: "shared/app/conf/tls",
		},
		{
			name: "below a directory that the CLI user cannot list",
			layout: func(t *testing.T) string {
				makeDir(t, "private/tls", 0o750)
				makeDir(t, "private", 0o100)
				t.Cleanup(func() { _ = os.Chmod("private", 0o700) })
				return "private/tls"
			},
			wantDir: "private/tls",
		},
		{
			name: "links that only the CLI user can replace",
			layout: func(t *testing.T) string {
				makeDir(t, "data/certs", 0o750)
				makeLink(t, "data/../data", "first")
				makeLink(t, "./first/certs/", "second")
				return "second/site/tls"
			},
			wantDir: "data/certs/site/tls",
		},
		{
			name: "link with a slash",
			layout: func(t *testing.T) string {
				makeDir(t, "data", 0o750)
				makeDir(t, "base", 0o750)
				makeLink(t, "base", "first")
				makeLink(t, "../second", "base/site")
				makeLink(t, "data", "second")
				return "first/site/"
			},
			wantDir: "data",
		},
		{
			name: "link with a slash and a dot",
			layout: func(t *testing.T) string {
				makeDir(t, "data", 0o750)
				makeLink(t, "data", "tls")
				return "tls/."
			},
			wantDir: "data",
		},
		{
			name: "own link in a sticky directory",
			layout: func(t *testing.T) string {
				makeDir(t, "data", 0o750)
				makeDir(t, "sticky", 0o777|os.ModeSticky)
				makeLink(t, "../data", "sticky/link")
				return "sticky/link/tls"
			},
			wantDir: "data/tls",
		},
		{
			name: "link that others can replace",
			layout: func(t *testing.T) string {
				makeDir(t, "data", 0o750)
				makeDir(t, "shared", 0o775)
				makeLink(t, "../data", "shared/link")
				return "shared/link/tls"
			},
		},
		{
			name: "link with a slash that others can replace",
			layout: func(t *testing.T) string {
				makeDir(t, "data", 0o750)
				makeDir(t, "shared", 0o775)
				makeLink(t, "../data", "shared/link")
				return "shared/link/"
			},
		},
		{
			name: "link below a directory that others can replace",
			layout: func(t *testing.T) string {
				makeDir(t, "shared", 0o777)
				makeDir(t, "shared/app/data", 0o750)
				makeLink(t, "data", "shared/app/link")
				return "shared/app/link/tls"
			},
		},
		{
			name: "dangling link",
			layout: func(t *testing.T) string {
				makeLink(t, "missing", "link")
				return "link/tls"
			},
		},
		{
			name: "link loop",
			layout: func(t *testing.T) string {
				makeLink(t, "link", "link")
				return "link/tls"
			},
		},
		{
			name: "out_dir is a link",
			layout: func(t *testing.T) string {
				makeDir(t, "data", 0o750)
				makeLink(t, "data", "tls")
				return "tls"
			},
		},
		{
			name: "out_dir is writable for others",
			layout: func(t *testing.T) string {
				makeDir(t, "tls", 0o770)
				return "tls"
			},
		},
		{
			name: "file above out_dir",
			layout: func(t *testing.T) string {
				if err := os.WriteFile("file", nil, 0o600); err != nil {
					t.Fatal(err)
				}
				return "file/tls"
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			makeDir(t, dir, 0o700)
			t.Chdir(dir)
			outDir := tt.layout(t)
			if tt.wantDir == "" {
				before := listTree(t, dir)
				if err := PublishMaterial(t.Context(), outDir, testMaterial("CERT"), time.Unix(1, 0)); err == nil {
					t.Fatalf("PublishMaterial accepted %s", outDir)
				}
				if after := listTree(t, dir); !slices.Equal(after, before) {
					t.Fatalf("refused out_dir changed the files from %q to %q", before, after)
				}
				return
			}
			if err := PublishMaterial(t.Context(), outDir, testMaterial("CERT"), time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
			if metadata, err := ReadMetadata(outDir); err != nil || metadata.MaterialETag == "" {
				t.Fatalf("metadata = %#v, %v", metadata, err)
			}
			if got := fileMode(t, filepath.Join(tt.wantDir, "current", "privkey.pem")); got != 0o600 {
				t.Fatalf("private key mode = %o; want 600", got)
			}
			if got := fileMode(t, tt.wantDir); got&^0o750 != 0 {
				t.Fatalf("out_dir mode = %o; want at most 750", got)
			}
		})
	}
}

func TestOpenOutDirFollowsAbsoluteLink(t *testing.T) {
	dir := t.TempDir()
	makeDir(t, dir, 0o700)
	if _, names, err := trustedPath(filepath.Join(dir, "tls"), true); err != nil || len(names) > 0 {
		t.Skip("another user can change a directory above the temporary directory")
	}
	makeDir(t, filepath.Join(dir, "data"), 0o750)
	makeLink(t, filepath.Join(dir, "data"), filepath.Join(dir, "link"))
	root, err := openOutDir(filepath.Join(dir, "link", "tls"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := os.Lstat(filepath.Join(dir, "data", "tls")); err != nil {
		t.Fatal(err)
	}
}

// The kernel does not use the text of a link in /proc, so the walk cannot either.
func TestOpenOutDirRefusesLinkWithOtherText(t *testing.T) {
	deleted := filepath.Join(t.TempDir(), "deleted")
	makeDir(t, deleted, 0o750)
	f, err := os.Open(deleted)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(deleted); err != nil {
		t.Fatal(err)
	}
	link := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	if _, err := os.Stat(link); err != nil {
		t.Skip("needs /proc")
	}
	if root, err := openOutDir(link+"/tls", true); err == nil {
		t.Fatalf("openOutDir opened %s", root.Name())
	}
}

func TestOpenOutDirDoesNotCreateWithoutRequest(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "a", "tls")
	if _, err := openOutDir(outDir, false); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("openOutDir error = %v; want not exist", err)
	}
	if _, err := os.Lstat(filepath.Dir(outDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("directory above out_dir was created: %v", err)
	}
}

// replacingParent replaces the directory right before it is opened.
type replacingParent struct {
	directory
	replace func()
}

func (p replacingParent) OpenRoot(name string) (*os.Root, error) {
	p.replace()
	return p.directory.OpenRoot(name)
}

func TestOpenRealDirRefusesReplacedDirectory(t *testing.T) {
	for _, tt := range []struct {
		name     string
		byHandle bool
		replace  func(path string) error
	}{
		{"link by path", false, func(path string) error { return os.Symlink("other", path) }},
		{"link by handle", true, func(path string) error { return os.Symlink("other", path) }},
		{"named pipe by path", false, func(path string) error { return syscall.Mkfifo(path, 0o600) }},
		{"named pipe by handle", true, func(path string) error { return syscall.Mkfifo(path, 0o600) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "tls")
			makeDir(t, path, 0o750)
			makeDir(t, filepath.Join(dir, "other"), 0o750)
			parent, name := directory(byPath{}), path
			if tt.byHandle {
				root, err := os.OpenRoot(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				parent, name = root, "tls"
			}
			replacing := replacingParent{parent, func() {
				if err := errors.Join(os.Rename(path, filepath.Join(dir, "moved")), tt.replace(path)); err != nil {
					t.Error(err)
				}
			}}
			done := make(chan error, 1)
			go func() {
				root, err := openRealDir(replacing, name, false)
				if err == nil {
					_ = root.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("openRealDir opened what replaced the directory")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("openRealDir blocks")
			}
		})
	}
}

// ownedInfo is a file of any owner, which only root could create.
type ownedInfo struct {
	os.FileInfo
	uid  int
	mode os.FileMode
}

func (i ownedInfo) Mode() os.FileMode { return i.mode }
func (i ownedInfo) Sys() any          { return &syscall.Stat_t{Uid: uint32(i.uid)} }

func TestReplaceable(t *testing.T) {
	self := os.Geteuid()
	other := self + 1
	tests := []struct {
		name       string
		dir, entry ownedInfo
		want       bool
	}{
		{"root directory", ownedInfo{uid: 0, mode: 0o755}, ownedInfo{uid: other, mode: 0o755}, false},
		{"own directory", ownedInfo{uid: self, mode: 0o755}, ownedInfo{uid: other, mode: 0o755}, false},
		{"directory of another user", ownedInfo{uid: other, mode: 0o700}, ownedInfo{uid: 0, mode: 0o755}, true},
		{"group-writable directory", ownedInfo{uid: 0, mode: 0o775}, ownedInfo{uid: 0, mode: 0o755}, true},
		{"world-writable directory", ownedInfo{uid: 0, mode: 0o777}, ownedInfo{uid: 0, mode: 0o755}, true},
		{"own entry in a sticky directory", ownedInfo{uid: 0, mode: 0o777 | os.ModeSticky}, ownedInfo{uid: self, mode: 0o755}, false},
		{"entry of another user in a sticky directory", ownedInfo{uid: 0, mode: 0o777 | os.ModeSticky}, ownedInfo{uid: other, mode: 0o755}, true},
		{"sticky directory of another user", ownedInfo{uid: other, mode: 0o777 | os.ModeSticky}, ownedInfo{uid: self, mode: 0o755}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := replaceable(tt.dir, tt.entry); got != tt.want {
				t.Fatalf("replaceable = %v; want %v", got, tt.want)
			}
		})
	}
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func listTree(t *testing.T, dir string) []string {
	t.Helper()
	var paths []string
	if err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return paths
}

func makeDir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0o750); err != nil {
		t.Fatal(err)
	}
	// The umask does not apply to chmod.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func makeLink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}
