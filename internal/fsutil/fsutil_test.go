// 이 파일: fsutil 의 원자적 쓰기·복사와 SHA256 계산을 시험합니다.
package fsutil

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// leftovers 는 dir 안에 남은 임시 파일(.tmp-*) 이름을 돌려줍니다.
func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			names = append(names, e.Name())
		}
	}
	return names
}

func TestWriteFileAtomicWritesContentAndExactMode(t *testing.T) {
	writers := map[string]func(string, []byte, os.FileMode) error{
		"sync":   WriteFileAtomic,
		"nosync": WriteFileAtomicNoSync,
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "out.json")
			if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := write(path, []byte("new"), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != "new" {
				t.Fatalf("내용 = %q, %v", got, err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o644 {
				t.Fatalf("권한 = %o, 기대 644", info.Mode().Perm())
			}
			if left := leftovers(t, dir); len(left) != 0 {
				t.Fatalf("임시 파일이 남았습니다: %v", left)
			}
		})
	}
}

func TestWriteFileAtomicFailureKeepsOriginalAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	// 대상이 비어 있지 않은 디렉터리면 rename 이 실패합니다.
	target := filepath.Join(dir, "target")
	if err := os.MkdirAll(filepath.Join(target, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(target, []byte("x"), 0o600); err == nil {
		t.Fatal("디렉터리 위에 쓰기가 성공하면 안 됩니다")
	}
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		t.Fatalf("원래 대상이 바뀌었습니다: %v", err)
	}
	if left := leftovers(t, dir); len(left) != 0 {
		t.Fatalf("실패 뒤 임시 파일이 남았습니다: %v", left)
	}
}

func TestWriteFileAtomicMissingDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "out")
	if err := WriteFileAtomic(path, []byte("x"), 0o600); err == nil {
		t.Fatal("없는 디렉터리에 쓰기가 성공하면 안 됩니다")
	}
}

func TestCopyFileAtomic(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CopyFileAtomic(src, dst, 0o640); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "payload" {
		t.Fatalf("복사 내용 = %q, %v", got, err)
	}
	if info, _ := os.Stat(dst); info.Mode().Perm() != 0o640 {
		t.Fatalf("권한 = %o, 기대 640", info.Mode().Perm())
	}
	if err := CopyFileAtomic(filepath.Join(dir, "none"), dst, 0o640); err == nil {
		t.Fatal("없는 원본 복사가 성공하면 안 됩니다")
	}
	if got, _ := os.ReadFile(dst); string(got) != "payload" {
		t.Fatalf("실패한 복사가 대상을 바꿨습니다: %q", got)
	}
}

func TestSHA256File(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := SHA256File(path)
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if err != nil || got != want {
		t.Fatalf("SHA256File = %q, %v", got, err)
	}
	if _, err := SHA256File(path + ".none"); err == nil {
		t.Fatal("없는 파일의 해시가 성공하면 안 됩니다")
	}
}

func TestWriteStreamAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stream")
	err := WriteStreamAtomic(path, 0o640, func(w io.Writer) error {
		_, err := io.WriteString(w, "streamed")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "streamed" {
		t.Fatalf("내용 = %q, %v", got, err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o640 {
		t.Fatalf("권한 = %o, 기대 640", info.Mode().Perm())
	}

	// write 가 실패하면 원래 파일은 그대로이고 임시 파일도 남지 않아야 합니다.
	failure := errors.New("write failed")
	err = WriteStreamAtomic(path, 0o640, func(w io.Writer) error {
		_, _ = io.WriteString(w, "partial")
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("write 오류를 그대로 돌려주지 않음: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "streamed" {
		t.Fatalf("실패한 쓰기가 대상을 바꿨습니다: %q", got)
	}
	if left := leftovers(t, dir); len(left) != 0 {
		t.Fatalf("실패 뒤 임시 파일이 남았습니다: %v", left)
	}
}

// umaskChildEnv 가 설정되어 있으면 지금 프로세스는 하위 프로세스입니다 (값은 8진수 umask).
// umask 는 프로세스 전체 값이라 다른 시험에 영향을 주지 않도록 하위 프로세스에서만 바꿉니다.
const umaskChildEnv = "KPCTL_TEST_FSUTIL_UMASK"

func TestWriteFileAtomicWithUmask(t *testing.T) {
	if os.Getenv(umaskChildEnv) != "" {
		t.Skip("하위 프로세스에서는 부모 시험을 돌리지 않습니다")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWriteFileAtomicUmaskChild$", "-test.v")
	cmd.Env = append(os.Environ(), umaskChildEnv+"=077")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("하위 프로세스 실패: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestWriteFileAtomicUmaskChild") {
		t.Fatalf("하위 프로세스에서 시험이 돌지 않았습니다:\n%s", out)
	}
}

// TestWriteFileAtomicUmaskChild 는 하위 프로세스에서만 실제로 돕니다.
// umask 077 이면 WriteFileAtomicWithUmask 는 0600, WriteFileAtomic 은 요청한 0640 그대로여야 합니다.
func TestWriteFileAtomicUmaskChild(t *testing.T) {
	raw := os.Getenv(umaskChildEnv)
	if raw == "" {
		t.Skip("TestWriteFileAtomicWithUmask 가 하위 프로세스로 실행합니다")
	}
	umask, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		t.Fatal(err)
	}
	syscall.Umask(int(umask))

	dir := t.TempDir()
	checks := []struct {
		name  string
		write func(string, []byte, os.FileMode) error
		want  os.FileMode
	}{
		{"with_umask", WriteFileAtomicWithUmask, 0o600},
		{"exact", WriteFileAtomic, 0o640},
	}
	for _, c := range checks {
		path := filepath.Join(dir, c.name)
		if err := c.write(path, []byte("x"), 0o640); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != c.want {
			t.Fatalf("%s: umask %s 에서 권한 = %o, 기대 %o", c.name, raw, got, c.want)
		}
	}
	if left := leftovers(t, dir); len(left) != 0 {
		t.Fatalf("임시 파일이 남았습니다: %v", left)
	}
}
