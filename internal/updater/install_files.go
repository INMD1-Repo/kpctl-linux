// 이 파일: 설치 파일과 디렉터리를 준비한 뒤 원자적으로 교체합니다.
package updater

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"kpctl/internal/fsutil"
)

type installLog struct {
	sysRoot string
	items   []string
}

func (l *installLog) record(dst string) {
	l.items = append(l.items, dst)
}

func (l *installLog) copy(src, dst string, mode os.FileMode) error {
	path := sysPath(l.sysRoot, dst)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := fsutil.CopyFileAtomic(src, path, mode); err != nil {
		return err
	}
	l.record(dst)
	return nil
}

func (l *installLog) write(dst string, data []byte, mode os.FileMode) error {
	path := sysPath(l.sysRoot, dst)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(path, data, mode); err != nil {
		return err
	}
	l.record(dst)
	return nil
}

func copyDirTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return fsutil.CopyFileAtomic(path, target, info.Mode().Perm())
	})
}

// replaceDir는 새 디렉터리를 준비한 뒤 기존 디렉터리와 교체하고 실패하면 백업을 복구합니다.
func (l *installLog) replaceDir(dir string, populate func(tmpDir string) error) error {
	dst := sysPath(l.sysRoot, dir)
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".kpctl-dir-*")
	if err != nil {
		return err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := populate(tmp); err != nil {
		return err
	}
	backup := ""
	if pathExists(dst) {
		backup = fmt.Sprintf("%s.bak-%d", dst, os.Getpid())
		_ = os.RemoveAll(backup)
		if err := os.Rename(dst, backup); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		if backup != "" {
			_ = os.Rename(backup, dst)
		}
		return err
	}
	cleanupTmp = false
	if backup != "" {
		_ = os.RemoveAll(backup)
	}
	l.record(dir)
	return nil
}
