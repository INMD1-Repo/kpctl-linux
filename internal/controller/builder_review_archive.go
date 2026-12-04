// 이 파일: 과거에 근거 없이 패치 불가로 기록한 커밋을 보관하고 재검토 대상으로 되돌립니다.
package controller

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"kpctl/internal/buildlog"
	"kpctl/internal/model"
)

// reviewUnpatchable 은 근거가 없는 과거 "불가" 판정을 원본 로그와 함께 보관하고
// 다시 시험할 수 있게 합니다. 자동 배포는 관리자가 검토할 때까지 멈춥니다.
// 시작할 때만 호출하며, 기록을 보관하지 못하면 상태를 바꾸지 않습니다.
func (s *Server) reviewUnpatchable() error {
	var review []*model.Unpatchable
	s.store.View(func(st *State) {
		for _, u := range st.Unpatchable {
			if u.Decision == nil && !buildlog.Unpatchable(u.Reason) {
				review = append(review, u)
			}
		}
	})
	if len(review) == 0 {
		return nil
	}
	f, err := os.CreateTemp(s.cfg.DataDir, "unpatchable-review-*.json")
	if err != nil {
		return err
	}
	encodeErr := json.NewEncoder(f).Encode(review)
	syncErr := f.Sync()
	closeErr := f.Close()
	if encodeErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(f.Name())
		return fmt.Errorf("기존 판정 기록 보관 실패: 인코딩=%v 동기화=%v 닫기=%v", encodeErr, syncErr, closeErr)
	}
	dir, err := os.Open(s.cfg.DataDir)
	if err != nil {
		return err
	}
	err = dir.Sync()
	_ = dir.Close()
	if err != nil {
		return fmt.Errorf("기존 판정 보관 디렉터리 동기화 실패: %w", err)
	}
	removed := map[string]int{}
	err = s.store.Update(func(st *State) error {
		var kept []*model.Unpatchable
		for _, u := range st.Unpatchable {
			if u.Decision == nil && !buildlog.Unpatchable(u.Reason) {
				removed[u.Kernel]++
				continue
			}
			kept = append(kept, u)
		}
		st.Unpatchable = kept
		for kernel, count := range removed {
			problem := fmt.Sprintf("과거 시험 빌드 %d건의 불가 판정 재검토 필요 (기록: %s)", count, filepath.Base(f.Name()))
			u := st.upstream(kernel)
			u.Problem, u.ProblemAt, u.CollectedTag = problem, time.Now(), ""
			u.ProblemKind, u.ProblemResolvedRef = "", ""
			u.ProblemFailure, u.ProblemResolution = nil, ""
			upstreamHold(st.track(kernel), u)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for k, n := range removed {
		s.audit("controller", "미확인 '라이브패치 불가' %d건을 재검토로 전환 kernel=%s 기록=%s (재시험 가능, 자동 배포 멈춤)", n, k, f.Name())
	}
	return nil
}
