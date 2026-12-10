// 이 파일: 같은 디렉터리의 임시 파일을 거쳐 파일을 원자적으로 쓰고 복사하며, 파일 SHA256 을 계산합니다.
//
// 원자적 쓰기는 "임시 파일에 다 쓴 뒤 rename" 순서라서, 중간에 멈춰도 읽는 쪽은
// 예전 내용이나 새 내용 중 하나만 보게 됩니다 (반쯤 쓴 파일을 보지 않음).
// 임시 파일 이름은 점(.)으로 시작하므로 디렉터리 목록을 훑는 코드가 무시할 수 있습니다.
package fsutil

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
)

// tempPattern 은 같은 디렉터리에 만드는 임시 파일 이름 모양입니다 (점으로 시작).
const tempPattern = ".tmp-*"

// WriteFileAtomic 은 data 를 path 에 원자적으로 쓰고, 디스크에 내려간 뒤(fsync) 교체합니다.
// 파일 권한은 umask 와 관계없이 정확히 perm 이 됩니다.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return writeAtomic(path, perm, writeOptions{sync: true, exactPerm: true}, writeBytes(data))
}

// WriteFileAtomicWithUmask 는 WriteFileAtomic 과 같지만 권한에 프로세스 umask 를 적용합니다
// (os.WriteFile 과 같은 규칙). 예: perm 0640 이라도 umask 0077 이면 0600 으로 만들어집니다.
// 운영자가 umask 로 더 좁힌 권한을 존중해야 하는 설정 파일에 씁니다.
func WriteFileAtomicWithUmask(path string, data []byte, perm os.FileMode) error {
	return writeAtomic(path, perm, writeOptions{sync: true}, writeBytes(data))
}

// WriteStreamAtomic 은 write 가 임시 파일에 직접 쓰게 한 뒤 fsync 하고 path 로 교체합니다.
// 큰 내용을 메모리에 모으지 않고 흘려 쓸 때 씁니다. 권한은 WriteFileAtomic 처럼 정확히 perm 입니다.
// write 가 오류를 돌려주면 임시 파일을 지우고 path 는 그대로 둡니다.
// write 안에서 감싼 writer(gzip 등)는 write 가 끝나기 전에 직접 Close/Flush 해야 합니다.
func WriteStreamAtomic(path string, perm os.FileMode, write func(io.Writer) error) error {
	return writeAtomic(path, perm, writeOptions{sync: true, exactPerm: true}, write)
}

// WriteFileAtomicNoSync 는 WriteFileAtomic 과 같지만 fsync 를 생략합니다.
// 실시간 빌드 로그처럼 자주 덮어쓰고 전원이 나가면 잃어도 되는 파일에 씁니다.
func WriteFileAtomicNoSync(path string, data []byte, perm os.FileMode) error {
	return writeAtomic(path, perm, writeOptions{exactPerm: true}, writeBytes(data))
}

// CopyFileAtomic 은 src 내용을 dst 에 원자적으로 복사합니다 (fsync 포함).
func CopyFileAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeAtomic(dst, perm, writeOptions{sync: true, exactPerm: true}, func(w io.Writer) error {
		_, err := io.Copy(w, in)
		return err
	})
}

// SHA256File 은 파일 내용의 SHA256 을 소문자 16진수 문자열로 돌려줍니다.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// writeBytes 는 data 를 그대로 쓰는 write 함수를 돌려줍니다.
func writeBytes(data []byte) func(io.Writer) error {
	return func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}
}

// writeOptions 는 writeAtomic 의 동작을 고릅니다.
type writeOptions struct {
	sync      bool // rename 전에 fsync 할지
	exactPerm bool // true 면 umask 와 관계없이 정확히 perm, false 면 os.WriteFile 처럼 perm 에 umask 적용
}

// writeAtomic 은 임시 파일 만들기 → (권한 고정) → 쓰기 → (fsync) → 닫기 → rename 순서로 진행합니다.
// 어느 단계에서든 실패하면 임시 파일을 지우고 원래 path 는 건드리지 않습니다.
func writeAtomic(path string, perm os.FileMode, opts writeOptions, write func(io.Writer) error) (err error) {
	f, err := createTemp(filepath.Dir(path), perm)
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close() // 이미 닫혔으면 무시되는 오류
			_ = os.Remove(tmp)
		}
	}()

	if opts.exactPerm {
		if err = f.Chmod(perm); err != nil {
			return err
		}
	}
	if err = write(f); err != nil {
		return err
	}
	if opts.sync {
		if err = f.Sync(); err != nil {
			return err
		}
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// createTemp 는 dir 안에 겹치지 않는 이름(.tmp-숫자)으로 새 파일을 만듭니다.
//
// os.CreateTemp 는 권한을 항상 0600 으로 만들지만, 여기서는 perm 으로 만들므로 커널이
// 프로세스 umask 를 적용합니다 (os.WriteFile 과 같은 규칙). O_EXCL 이라 이미 있는 이름이면
// 실패하고, 그때는 다른 이름으로 다시 시도합니다.
func createTemp(dir string, perm os.FileMode) (*os.File, error) {
	for range 10000 {
		name := filepath.Join(dir, ".tmp-"+strconv.FormatUint(uint64(rand.Uint32()), 10))
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, err
	}
	return nil, &fs.PathError{Op: "createtemp", Path: filepath.Join(dir, tempPattern), Err: fs.ErrExist}
}
