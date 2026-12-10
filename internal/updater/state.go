// 이 파일: 마지막 설치 경로와 버전 상태를 시스템 루트 기준으로 읽고 저장합니다.
package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"kpctl/internal/fsutil"
)

func sysPath(sysRoot string, elems ...string) string {
	if sysRoot == "" {
		sysRoot = "/"
	}
	parts := append([]string{sysRoot}, elems...)
	return filepath.Join(parts...)
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// LoadState 는 /etc/kpctl/update.json 을 읽습니다. 파일이 없으면 빈 상태를 돌려줍니다.
func LoadState(sysRoot string) (*State, error) {
	p := sysPath(sysRoot, StateRelPath)
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("업데이트 상태 파일(%s) 읽기 실패: %w", p, err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("업데이트 상태 파일(%s) 해석 실패: %w", p, err)
	}
	return &st, nil
}

// SaveState 는 /etc/kpctl/update.json 을 원자적으로 기록합니다.
func SaveState(sysRoot string, st *State) error {
	p := sysPath(sysRoot, StateRelPath)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(p, data, 0o644)
}
