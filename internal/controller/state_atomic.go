// 이 파일: 상태 복제본을 원자적으로 저장하고 실패 시 이전 파일을 복구합니다.
package controller

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// UpdateAtomic은 승인처럼 저장 실패에도 live 상태를 변경하면 안 되는 경로용입니다.
// 기존 Update의 동작은 유지하고, JSON 깊은 복제본의 저장을 끝낸 뒤에만 교체합니다.
func (s *Store) UpdateAtomic(fn func(st *State) error) error {
	return s.updateAtomic(fn, nil, defaultStateAtomicIO())
}

// UpdateAtomicWithRollback 은 fn 이 상태 밖(패치 내용 파일 등)에 남긴 부수 효과를
// 실패 시 store 잠금을 쥔 채 되돌립니다. 잠금 해제 뒤에 정리하면 같은 ID 를 받은
// 동시 요청이 커밋한 파일을 지울 수 있으므로 반드시 이 경로를 씁니다.
// 디스크에 새 상태가 남았을 수 있는 불확실한 실패(errStateCommitUncertain)에는
// 참조될 수 있는 파일을 지우지 않도록 rollback 을 부르지 않습니다.
func (s *Store) UpdateAtomicWithRollback(fn func(st *State) error, rollback func()) error {
	return s.updateAtomic(fn, rollback, defaultStateAtomicIO())
}

func defaultStateAtomicIO() stateAtomicIO {
	return stateAtomicIO{createTemp: os.CreateTemp, rename: os.Rename, syncDir: (*os.File).Sync}
}

// errStateCommitUncertain 은 rename 뒤 복구가 확정되지 않아 디스크에 새 상태가
// 남았을 수 있음을 뜻합니다. 메시지는 원래 오류를 그대로 보여 줍니다.
var errStateCommitUncertain = errors.New("상태 커밋 여부 불확실")

type uncertainCommitError struct{ err error }

// Error는 파일 작업이 실패한 원래 사유를 그대로 표시합니다.
func (e uncertainCommitError) Error() string { return e.err.Error() }

// Unwrap은 파일 오류와 커밋 여부 불확실성을 각각 errors.Is로 확인하게 합니다.
func (e uncertainCommitError) Unwrap() []error {
	return []error{e.err, errStateCommitUncertain}
}

// stateAtomicIO는 rename 이후 directory fsync 실패까지 같은 경로로 재현하기 위한
// 좁은 파일 시스템 경계입니다. 운영에서는 os.Rename과 실제 File.Sync를 사용합니다.
type stateAtomicIO struct {
	createTemp func(string, string) (*os.File, error)
	rename     func(string, string) error
	syncDir    func(*os.File) error
}

func (s *Store) updateAtomic(fn func(st *State) error, rollback func(), ops stateAtomicIO) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rollback != nil {
		defer func() {
			if err != nil && !errors.Is(err, errStateCommitUncertain) {
				rollback()
			}
		}()
	}
	data, err := json.Marshal(s.st)
	if err != nil {
		return fmt.Errorf("상태 깊은 복제 직렬화 실패: %w", err)
	}
	staged := &State{}
	if err := json.Unmarshal(data, staged); err != nil {
		return fmt.Errorf("상태 깊은 복제 해석 실패: %w", err)
	}
	if err := fn(staged); err != nil {
		return err
	}
	data, err = json.MarshalIndent(staged, "", "  ")
	if err != nil {
		return fmt.Errorf("변경 상태 직렬화 실패: %w", err)
	}
	if err := persistAtomicState(s.path, data, ops); err != nil {
		return err
	}
	s.st = staged
	return nil
}

// persistAtomicState는 새 바이트와 이전 이름의 복구 경로를 모두 fsync합니다.
// rename 뒤 directory fsync가 실패하면 이전 inode를 복구합니다. 파일 시스템이
// 복구 rename/fsync도 거부하면 디스크·전원 장애 후 상태를 보장할 수 없으므로
// 보존한 백업과 불확실성을 오류로 명시하며 성공으로 처리하지 않습니다.
//
// 순서: ① 새 내용을 임시 파일에 fsync → ② 이전 파일을 하드 링크로 백업 →
// ③ rename 으로 교체 → ④ 디렉터리 fsync (실패하면 ②의 백업으로 되돌림)
func persistAtomicState(path string, data []byte, ops stateAtomicIO) error {
	dir := filepath.Dir(path)
	directory, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("상태 저장 디렉터리 열기 실패: %w", err)
	}
	defer directory.Close()

	temp, err := stageStateFile(dir, data, ops)
	if err != nil {
		return err
	}
	defer os.Remove(temp) // rename 에 성공했으면 이미 없는 이름이라 무해합니다.

	backup, err := backupPreviousState(path, directory, ops)
	if err != nil {
		return err
	}
	keepBackup := false
	defer func() {
		if backup != "" && !keepBackup {
			_ = os.Remove(backup)
		}
	}()

	if err := ops.rename(temp, path); err != nil {
		return fmt.Errorf("상태 atomic rename 실패: %w", err)
	}
	if commitErr := ops.syncDir(directory); commitErr != nil {
		// 복구를 시도한 뒤에는 백업 이름을 지우지 않습니다. 복구에 성공했으면 백업은
		// 이미 path 로 옮겨졌고, 실패했으면 관리자가 수동으로 복구할 수 있게 남깁니다.
		keepBackup = true
		return restorePreviousState(path, backup, directory, ops, commitErr)
	}
	return nil
}

// stageStateFile 은 새 상태를 같은 디렉터리의 임시 파일에 쓰고 fsync 한 뒤 이름을 돌려줍니다.
// 실패하면 임시 파일을 지웁니다.
func stageStateFile(dir string, data []byte, ops stateAtomicIO) (name string, err error) {
	temp, err := ops.createTemp(dir, ".state-stage-*")
	if err != nil {
		return "", fmt.Errorf("상태 임시 파일 생성 실패: %w", err)
	}
	defer func() {
		if err != nil {
			_ = temp.Close()
			_ = os.Remove(temp.Name())
		}
	}()
	if _, err = temp.Write(data); err != nil {
		return "", fmt.Errorf("상태 임시 파일 기록 실패: %w", err)
	}
	if err = temp.Sync(); err != nil {
		return "", fmt.Errorf("상태 임시 파일 fsync 실패: %w", err)
	}
	if err = temp.Close(); err != nil {
		return "", fmt.Errorf("상태 임시 파일 닫기 실패: %w", err)
	}
	return temp.Name(), nil
}

// backupPreviousState 는 지금 상태 파일을 하드 링크(.state-previous-*)로 남기고 디렉터리를 fsync 합니다.
// 이전 파일이 없으면 "" 를 돌려줍니다. 실패하면 만든 백업 이름을 지웁니다.
//
// 주의: 백업 경로는 반환값이 아닌 지역 변수(backup)에 둡니다. 이름 있는 반환값에 두면
// `return "", err` 가 defer 실행 전에 그 값을 "" 로 덮어써서 정리 코드가 백업을 못 지웁니다.
func backupPreviousState(path string, directory *os.File, ops stateAtomicIO) (_ string, err error) {
	info, statErr := os.Lstat(path)
	if os.IsNotExist(statErr) {
		return "", nil
	}
	if statErr != nil {
		return "", fmt.Errorf("이전 상태 확인 실패: %w", statErr)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("기존 상태가 일반 파일이 아니므로 원자 갱신을 중단합니다")
	}
	// 겹치지 않는 이름을 얻으려고 임시 파일을 만들었다가 지우고, 그 이름으로 링크합니다.
	placeholder, err := os.CreateTemp(filepath.Dir(path), ".state-previous-*")
	if err != nil {
		return "", fmt.Errorf("이전 상태 백업 이름 생성 실패: %w", err)
	}
	backup := placeholder.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(backup)
		}
	}()
	if err = placeholder.Close(); err != nil {
		return "", fmt.Errorf("이전 상태 백업 이름 닫기 실패: %w", err)
	}
	if err = os.Remove(backup); err != nil {
		return "", fmt.Errorf("이전 상태 백업 이름 준비 실패: %w", err)
	}
	if err = os.Link(path, backup); err != nil {
		return "", fmt.Errorf("이전 상태 inode 백업 실패: %w", err)
	}
	if err = ops.syncDir(directory); err != nil {
		return "", fmt.Errorf("이전 상태 백업 directory fsync 실패 (상태 교체 전): %w", err)
	}
	return backup, nil
}

// restorePreviousState 는 rename 뒤 디렉터리 fsync 가 실패했을 때 이전 상태로 되돌립니다.
// 이전 파일이 없었으면 새 파일을 지웁니다. 어떤 경우든 저장은 실패이므로 항상 오류를 돌려주며,
// 되돌리기마저 확정하지 못했으면 uncertainCommitError 입니다.
func restorePreviousState(path, backup string, directory *os.File, ops stateAtomicIO, commitErr error) error {
	var restoreErr error
	if backup != "" {
		restoreErr = ops.rename(backup, path)
	} else {
		restoreErr = os.Remove(path)
	}
	if restoreErr != nil {
		return uncertainCommitError{fmt.Errorf("상태 rename 후 directory fsync 실패 (%v), 이전 이름 복구도 실패 (%v); 디스크 상태를 확인해야 합니다. 이전 inode 백업=%q", commitErr, restoreErr, backup)}
	}
	if err := ops.syncDir(directory); err != nil {
		return uncertainCommitError{fmt.Errorf("상태 rename 후 directory fsync 실패 (%v); 이전 이름은 복구했으나 복구 directory fsync도 실패하여 전원 장애 후 지속성은 미확인: %w", commitErr, err)}
	}
	return fmt.Errorf("상태 rename 후 directory fsync 실패; 이전 상태 복구·fsync 완료: %w", commitErr)
}
