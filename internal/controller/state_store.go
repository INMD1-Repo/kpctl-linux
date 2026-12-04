// 이 파일: 컨트롤러 상태 파일을 열고 잠금 안에서 읽거나 저장합니다.
package controller

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"kpctl/internal/model"
)

// Store 는 State 를 잠금과 함께 보관하고 파일에 저장합니다.
//
// 사용법:
//
//	store.View(func(st *State) { ...읽기만... })
//	err := store.Update(func(st *State) error { ...고치기... })
//
// Update 규칙: 검사를 먼저 하고, 오류를 돌려줄 거라면 State 를 고치기 전에 돌려주세요.
// (오류를 돌려주면 파일에는 저장되지 않지만, 메모리에서 이미 고친 내용은 되돌아가지 않습니다.)
type Store struct {
	mu   sync.Mutex
	path string
	st   *State
}

// OpenStore는 저장된 상태를 읽고 이전 형식에서 비어 있을 수 있는 맵을 초기화합니다.
func OpenStore(path string) (*Store, error) {
	st := &State{}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, st); err != nil {
			return nil, err
		}
	case os.IsNotExist(err):
		// 처음 실행: 빈 상태로 시작
	default:
		return nil, err
	}
	if st.Tracks == nil {
		st.Tracks = map[string]*model.Track{}
	}
	if st.Hosts == nil {
		st.Hosts = map[string]*model.Host{}
	}
	return &Store{path: path, st: st}, nil
}

// View는 상태를 조회하는 동안 잠금을 유지합니다.
func (s *Store) View(fn func(st *State)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.st)
}

// Update는 현재 상태를 직접 갱신하고 콜백이 성공하면 파일에 저장합니다.
func (s *Store) Update(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(s.st); err != nil {
		return err
	}
	return s.save()
}

// save 는 임시 파일에 쓴 뒤 이름을 바꿔서, 저장 중 죽어도 파일이 깨지지 않게 합니다.
func (s *Store) save() error {
	data, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(tmp, s.path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
