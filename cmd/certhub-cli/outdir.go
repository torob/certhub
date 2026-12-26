package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const pathSeparator = string(os.PathSeparator)

// directory has the methods of os.Root that the walk to out_dir needs.
type directory interface {
	Name() string
	Lstat(name string) (os.FileInfo, error)
	Mkdir(name string, perm os.FileMode) error
	OpenRoot(name string) (*os.Root, error)
}

// byPath is a directory whose names are complete paths.
type byPath struct{}

func (byPath) Name() string                              { return "" }
func (byPath) Lstat(name string) (os.FileInfo, error)    { return os.Lstat(name) }
func (byPath) Mkdir(name string, perm os.FileMode) error { return os.Mkdir(name, perm) }
func (byPath) OpenRoot(name string) (*os.Root, error)    { return os.OpenRoot(name) }

// openOutDir opens and checks out_dir, and makes missing directories when create
// is set. All work below out_dir goes through the returned handle, so nobody can
// redirect it by replacing a part of the path.
//
// A directory above out_dir may belong to another user, for example to the
// service that reads the certificate. From there on the walk goes from handle
// to handle and refuses symlinks, because that user could point them anywhere.
func openOutDir(outDir string, create bool) (*os.Root, error) {
	if outDir == "" {
		return nil, fmt.Errorf("out_dir is required")
	}
	path := filepath.Clean(outDir)
	if strings.HasSuffix(outDir, pathSeparator) || strings.HasSuffix(outDir, pathSeparator+".") {
		// A slash at the end selects the directory that a symlink points to.
		path += pathSeparator
	}
	path, names, err := trustedPath(path, create)
	if err != nil {
		return nil, err
	}
	root, err := openRealDir(byPath{}, path, create)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if name == "" || name == "." {
			continue
		}
		next, err := openRealDir(root, name, create)
		_ = root.Close()
		if err != nil {
			return nil, err
		}
		root = next
	}
	if err := safeExistingDir(root, "."); err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

// trustedPath follows path, also through symlinks such as /var/run, up to and
// including the first name that another user can replace. It returns that part
// and the names that remain. It uses paths, because a handle would need read
// permission on every directory, and nobody else can replace the names so far.
func trustedPath(path string, create bool) (string, []string, error) {
	dir := "."
	if filepath.IsAbs(path) {
		dir = pathSeparator
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return "", nil, fmt.Errorf("stat out_dir: %w", err)
	}
	names := strings.Split(path, pathSeparator)
	for i, name := range names {
		if name == "" || name == "." {
			continue
		}
		next, rest := filepath.Join(dir, name), names[i+1:]
		info, err := lookup(byPath{}, next, create)
		if err != nil {
			return "", nil, err
		}
		if name != ".." && replaceable(dirInfo, info) {
			return next, rest, nil
		}
		// Without a slash after it, a symlink at the end is out_dir itself. The
		// caller refuses it.
		if info.Mode()&os.ModeSymlink != 0 && len(rest) > 0 {
			target, err := symlinkTarget(next)
			if err != nil {
				return "", nil, err
			}
			return trustedPath(target+pathSeparator+strings.Join(rest, pathSeparator), create)
		}
		// Without "/." an automount point shows the owner of the mount point, not
		// of the directory that is mounted there.
		if dirInfo, err = os.Lstat(next + pathSeparator + "."); err != nil {
			return "", nil, fmt.Errorf("stat out_dir: %w", err)
		}
		dir = next
	}
	return dir, nil, nil
}

// symlinkTarget returns the path that the symlink at path points to.
func symlinkTarget(path string) (string, error) {
	// This fails on a dangling symlink. Its target must not be created, because
	// it can be on a file system that is not mounted at the moment.
	want, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat out_dir: %w", err)
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", fmt.Errorf("read symlink above out_dir: %w", err)
	}
	if !filepath.IsAbs(target) {
		target = filepath.Dir(path) + pathSeparator + target
	}
	// The text of a symlink in /proc can name another directory than it opens.
	if got, err := os.Stat(target); err != nil || !os.SameFile(got, want) {
		return "", fmt.Errorf("%s does not point to %s", path, target)
	}
	return target, nil
}

// replaceable reports whether a user other than root and the CLI user can
// replace entry in the directory dir. In a sticky directory, such as /tmp, only
// the owner of an entry can do that.
func replaceable(dir, entry os.FileInfo) bool {
	if ownerIsCurrentOrRoot(dir, "") != nil {
		return true
	}
	if dir.Mode().Perm()&0o022 == 0 {
		return false
	}
	return dir.Mode()&os.ModeSticky == 0 || ownerIsCurrentOrRoot(entry, "") != nil
}

// lookup returns the entry name of parent. When it is missing and create is set,
// lookup makes a directory.
func lookup(parent directory, name string, create bool) (os.FileInfo, error) {
	info, err := parent.Lstat(name)
	if create && errors.Is(err, fs.ErrNotExist) {
		if err := parent.Mkdir(name, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("create out_dir: %w", err)
		}
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, fmt.Errorf("stat out_dir: %w", err)
	}
	return info, nil
}

// openRealDir opens the directory name of parent and refuses a symlink, also
// when another user replaces name at the same time.
func openRealDir(parent directory, name string, create bool) (*os.Root, error) {
	path := filepath.Join(parent.Name(), name)
	info, err := lookup(parent, name, create)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s must be a non-symlink directory", path)
	}
	// Without "/." the open of a named pipe waits for a writer.
	root, err := parent.OpenRoot(name + pathSeparator + ".")
	if err != nil {
		return nil, fmt.Errorf("open out_dir: %w", err)
	}
	opened, err := root.Lstat(".")
	if err == nil {
		info, err = parent.Lstat(name)
	}
	if err == nil && !os.SameFile(opened, info) {
		err = fmt.Errorf("%s must be a non-symlink directory", path)
	}
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}
