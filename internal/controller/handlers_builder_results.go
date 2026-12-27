// 이 파일: 현재 빌드 시도의 결과와 로그를 저장하고 미서명 모듈의 해시를 기록합니다.
package controller

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"kpctl/internal/klpcheck"
	"kpctl/internal/model"
)

var errBuildResultIgnored = errors.New("빌드 결과 무시")

// POST /api/builder/jobs/{id}/result — 빌드 결과 업로드
func (s *Server) handleBuilderResult(w http.ResponseWriter, r *http.Request) {
	id, err := requestJobID(r)
	if err != nil {
		writeErr(w, err)
		return
	}
	var res model.BuildResult
	if !decodeRequest(w, r, &res) {
		return
	}

	if res.Deferred && (res.Success || res.ModuleName != "" || res.ModuleBase64 != "") {
		writeErr(w, fail(http.StatusBadRequest, "빌드 대기 응답에는 결과 모듈을 넣을 수 없습니다"))
		return
	}

	var kernel, ignoredReason string
	err = s.store.UpdateAtomic(func(st *State) error {
		j := st.job(id)
		if j == nil {
			return fail(http.StatusNotFound, "작업 %d 이 없습니다", id)
		}
		if j.Status != model.JobRunning {
			ignoredReason = "작업 상태가 " + j.Status
			return errBuildResultIgnored
		}
		if res.Builder == "" || res.JobStartedAt == nil || res.JobStartedAt.IsZero() {
			return fail(http.StatusBadRequest, "빌드 결과에는 배정받은 빌더·시작 시각이 필요합니다")
		}
		if j.Builder != res.Builder || !j.StartedAt.Equal(*res.JobStartedAt) {
			ignoredReason = "현재 빌드 시도가 아님"
			return errBuildResultIgnored
		}
		kernel = j.Kernel

		return s.applyBuildResult(st, j, &res)
	})
	if errors.Is(err, errBuildResultIgnored) {
		writeJSON(w, http.StatusOK, map[string]string{"result": "ignored", "reason": ignoredReason})
		return
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	if res.Deferred {
		s.audit("builder", "빌드 대기 job %d kernel=%s · 빌드 자원 확보 후 재시도", id, kernel)
		writeJSON(w, http.StatusOK, map[string]string{"result": "deferred"})
		return
	}
	if res.Success {
		s.audit("builder", "빌드 성공 job %d kernel=%s module=%s — 승인 대기", id, kernel, res.ModuleName)
	} else {
		s.audit("builder", "빌드 실패 job %d kernel=%s: %s", id, kernel, firstLine(res.Error))
	}
	writeOK(w)
}

// 빌드 시도가 일치한 뒤 저장소 잠금 안에서 로그와 산출물을 함께 갱신합니다.
func (s *Server) applyBuildResult(st *State, job *model.Job, res *model.BuildResult) error {
	_ = saveLiveLog(s.logFile(job.ID), res.Log)
	_ = os.Remove(s.liveLogFile(job.ID))
	if res.Deferred {
		job.Status = model.JobQueued
		job.StartedAt, job.HeartbeatAt, job.FinishedAt = time.Time{}, time.Time{}, time.Time{}
		job.Builder, job.Error = "", ""
		return nil
	}

	job.FinishedAt = time.Now()
	if reason := model.KernelBuildBlock(job.Kernel); res.Success && reason != "" {
		res.Success = false
		res.Error = reason
	}
	if res.Success && model.IsNativeTrack(job.Kernel) && (!res.DistributionProof.Valid(job.Kernel) || res.ModuleName != model.NativeModuleName(job.Kernel, job.Version)) {
		res.Success = false
		res.Error = "공식 배포판 서명 패키지·Git revision·대상 모듈 일치 증거 필요"
	}
	// 원본과 서명 사본 경로가 커널·모듈명으로 결정되므로 다른 작업의 이름은 재사용할 수 없습니다.
	if res.Success && res.ModuleName != "" {
		for _, other := range st.Jobs {
			if other.ID != job.ID && other.Kernel == job.Kernel && other.ModuleName == res.ModuleName {
				res.Success = false
				res.Error = fmt.Sprintf("모듈 이름 %q은 작업 %d에서 이미 사용했습니다", res.ModuleName, other.ID)
				break
			}
		}
	}
	if res.Success {
		checksum, moduleErr := s.saveArtifact(job.Kernel, res.ModuleName, res.ModuleBase64)
		if moduleErr == nil {
			job.Status = model.JobBuilt
			job.ModuleName = res.ModuleName
			job.UnsignedSHA256 = checksum
			job.DistributionProof = res.DistributionProof
			return nil
		}
		res.Success = false
		res.Error = moduleErr.Error()
	}
	job.Status = model.JobFailed
	job.Error = res.Error
	// 누적 빌드 실패만으로 어느 패치가 원인인지 확정할 수 없습니다.
	// 패치는 보존하고, 관리자가 로그를 검토할 때까지 해당 커널의 자동 배포를 멈춥니다.
	if t := st.track(job.Kernel); t.AutoHold == "" || t.AutoHoldKind == holdBuild {
		setAutoHold(t, fmt.Sprintf("job %d 누적 빌드 실패 — 패치 보존, 로그 검토 필요", job.ID), holdBuild, strconv.Itoa(job.ID))
	}
	return nil
}

func (s *Server) saveArtifact(kernel, module, b64 string) (string, error) {
	if !model.ValidModuleName(module) {
		return "", fmt.Errorf("모듈 이름이 잘못됐습니다: %q", module)
	}
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("모듈 저장 실패: %w", err)
	}
	if len(data) == 0 {
		return "", fmt.Errorf("모듈 저장 실패: 모듈 파일이 비어 있습니다")
	}
	path := s.artifactFile(kernel, module)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", fmt.Errorf("모듈 저장 실패: %w", err)
	}
	// 모듈 검사(klpcheck)가 파일 경로를 받으므로 임시 파일에 먼저 쓰고, 통과하면 제자리로 옮깁니다.
	tmp := path + ".tmp"
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return "", fmt.Errorf("모듈 저장 실패: %w", err)
	}
	// 방금 쓴 바이트가 이미 메모리에 있으므로 디스크에서 다시 읽지 않고 해시합니다.
	sum := sha256.Sum256(data)
	checksum := hex.EncodeToString(sum[:])
	abi := kernel
	if k, ok := model.DistributionTrack(kernel); ok {
		abi = k.ABI
	}
	if err := klpcheck.CheckTarget(tmp, abi, module); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", fmt.Errorf("모듈 저장 실패: %w", err)
	}
	return checksum, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
