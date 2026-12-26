package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/torob/certhub/pkg/material"
)

type Metadata struct {
	Domains           []string  `json:"domains"`
	KeyType           string    `json:"key_type"`
	Issuer            string    `json:"issuer,omitempty"`
	CertificateID     string    `json:"certificate_id"`
	Version           int       `json:"version"`
	MaterialETag      string    `json:"material_etag"`
	SerialNumber      string    `json:"serial_number"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	LastSyncedAt      time.Time `json:"last_synced_at"`
}

// maxMetadataSize is far more than the metadata of any certificate needs.
const maxMetadataSize = 1 << 20

// lockPollInterval is the time between two attempts to lock out_dir.
const lockPollInterval = 100 * time.Millisecond

// ReadMetadata returns the metadata of the current release. It is empty when
// there is no usable metadata: the CLI then publishes the material again. An
// error means that out_dir itself is not usable.
func ReadMetadata(outDir string) (Metadata, error) {
	root, err := openOutDir(outDir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return Metadata{}, nil
	}
	if err != nil {
		return Metadata{}, err
	}
	defer root.Close()
	data, err := readRegularFile(root, filepath.Join("current", ".certhub-material.json"), maxMetadataSize)
	if err != nil {
		return Metadata{}, nil
	}
	var metadata Metadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return Metadata{}, nil
	}
	return metadata, nil
}

// readRegularFile reads at most limit bytes of the file name. It refuses a
// symlink and does not wait for the writer of a named pipe.
func readRegularFile(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular non-symlink file", name)
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular non-symlink file", name)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// PublishMaterial writes mat as a new release and switches current to it. ctx
// limits only the wait for the lock, so an update that started is completed.
func PublishMaterial(ctx context.Context, outDir string, mat material.TLSMaterial, now time.Time) error {
	root, err := openOutDir(outDir, true)
	if err != nil {
		return err
	}
	defer root.Close()
	unlock, err := lockOutDir(ctx, root)
	if err != nil {
		return err
	}
	defer unlock()
	if err := safeCurrentSymlink(root); err != nil {
		return err
	}
	const releasesDir, stagingRoot = "releases", ".certhub-staging"
	if err := root.MkdirAll(releasesDir, 0o750); err != nil {
		return fmt.Errorf("create releases: %w", err)
	}
	if err := root.MkdirAll(stagingRoot, 0o750); err != nil {
		return fmt.Errorf("create staging root: %w", err)
	}
	if err := safeExistingDir(root, releasesDir); err != nil {
		return err
	}
	if err := safeExistingDir(root, stagingRoot); err != nil {
		return err
	}
	generation := releaseName(mat, now)
	stagingDir := filepath.Join(stagingRoot, generation)
	releaseDir := filepath.Join(releasesDir, generation)
	if err := root.Mkdir(stagingDir, 0o750); err != nil {
		return fmt.Errorf("create staging release: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.RemoveAll(stagingDir)
		}
	}()
	files := []struct {
		name string
		data string
		mode os.FileMode
	}{
		{"cert.pem", mat.CertPEM, 0o644},
		{"chain.pem", mat.ChainPEM, 0o644},
		{"fullchain.pem", mat.FullchainPEM, 0o644},
		{"privkey.pem", mat.PrivateKeyPEM, 0o600},
	}
	for _, file := range files {
		if err := writeReleaseFile(root, stagingDir, file.name, []byte(file.data), file.mode); err != nil {
			return err
		}
	}
	metadata := Metadata{
		Domains:           mat.Domains,
		KeyType:           mat.KeyType,
		Issuer:            mat.IssuerName,
		CertificateID:     mat.CertificateID,
		Version:           mat.Version,
		MaterialETag:      mat.MaterialETag,
		SerialNumber:      mat.SerialNumber,
		FingerprintSHA256: mat.FingerprintSHA256,
		NotBefore:         mat.NotBefore,
		NotAfter:          mat.NotAfter,
		LastSyncedAt:      now.UTC(),
	}
	data, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return fmt.Errorf("encode metadata: %w", err)
	}
	if err := writeReleaseFile(root, stagingDir, ".certhub-material.json", append(data, '\n'), 0o644); err != nil {
		return err
	}
	if err := fsyncDir(root, stagingDir); err != nil {
		return err
	}
	if err := root.Rename(stagingDir, releaseDir); err != nil {
		return fmt.Errorf("publish release: %w", err)
	}
	cleanup = false
	if err := fsyncDir(root, releasesDir); err != nil {
		return err
	}
	if err := safeCurrentSymlink(root); err != nil {
		return err
	}
	linkName := ".current-" + generation
	if err := root.Symlink(releaseDir, linkName); err != nil {
		return fmt.Errorf("create current symlink: %w", err)
	}
	if err := root.Rename(linkName, "current"); err != nil {
		_ = root.Remove(linkName)
		return fmt.Errorf("switch current symlink: %w", err)
	}
	return fsyncDir(root, ".")
}

func safeExistingDir(root *os.Root, name string) error {
	path := filepath.Join(root.Name(), name)
	info, err := root.Lstat(name)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%s must be a non-symlink directory", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has unsafe permissions", path)
	}
	if err := ownerIsCurrentOrRoot(info, path); err != nil {
		return err
	}
	return nil
}

func safeCurrentSymlink(root *os.Root) error {
	current := filepath.Join(root.Name(), "current")
	info, err := root.Lstat("current")
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat current symlink: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("%s must be a symlink", current)
	}
	target, err := root.Readlink("current")
	if err != nil {
		return fmt.Errorf("read current symlink: %w", err)
	}
	if filepath.IsAbs(target) {
		return fmt.Errorf("%s must use a relative target", current)
	}
	clean := filepath.Clean(target)
	if clean == "." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) || clean == ".." {
		return fmt.Errorf("%s target escapes out_dir", current)
	}
	if filepath.Dir(clean) != "releases" {
		return fmt.Errorf("%s must point at a release", current)
	}
	return nil
}

func writeReleaseFile(root *os.Root, dir, name string, data []byte, mode os.FileMode) error {
	path := filepath.Join(dir, name)
	if filepath.Dir(path) != dir || strings.Contains(name, string(os.PathSeparator)) {
		return fmt.Errorf("unsafe release filename")
	}
	if info, err := root.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s must not be a symlink", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat release file: %w", err)
	}
	f, err := root.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create release file: %w", err)
	}
	// The umask can clear bits of mode. A chmod by path could hit another file.
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("set release file mode: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write release file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync release file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close release file: %w", err)
	}
	return nil
}

func lockOutDir(ctx context.Context, root *os.Root) (func(), error) {
	const lockName = ".certhub.lock"
	lockPath := filepath.Join(root.Name(), lockName)
	if info, err := root.Lstat(lockName); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s must be a regular non-symlink file", lockPath)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s has unsafe permissions", lockPath)
		}
		if err := ownerIsCurrentOrRoot(info, lockPath); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat lock: %w", err)
	}
	f, err := root.OpenFile(lockName, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if info, err := f.Stat(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat lock: %w", err)
	} else if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		return nil, fmt.Errorf("%s has unsafe permissions or type", lockPath)
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("lock out_dir: %w", err)
		}
		if !sleepWithContext(ctx, lockPollInterval) {
			_ = f.Close()
			return nil, fmt.Errorf("lock out_dir: another process holds %s: %w", lockPath, ctx.Err())
		}
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func fsyncDir(root *os.Root, name string) error {
	f, err := root.Open(name)
	if err != nil {
		return fmt.Errorf("open directory for sync: %w", err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}

func releaseName(mat material.TLSMaterial, now time.Time) string {
	etag := strings.Trim(mat.MaterialETag, `"`)
	if len(etag) > 16 {
		etag = etag[len(etag)-16:]
	}
	replacer := strings.NewReplacer(".", "_", "/", "_")
	return fmt.Sprintf("%s-v%d-%d", replacer.Replace(etag), mat.Version, now.UTC().UnixNano())
}
