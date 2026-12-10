// 이 파일: 에이전트 설치 묶음과 호스트에 배포가 승인된 모듈을 제공합니다.
package controller

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"kpctl/internal/model"
)

// GET /api/bootstrap/agent.tar.gz — 에이전트 설치 묶음. 등록 토큰으로 받습니다.
// VM 이 스스로 등록할 때 kpctl bootstrap 이 만든 스크립트가 부릅니다.
func (s *Server) handleBootstrapBundle(w http.ResponseWriter, r *http.Request) {
	enroll := s.enrollByToken(bearer(r))
	if enroll == nil {
		writeErr(w, fail(http.StatusUnauthorized, "등록 토큰이 맞지 않습니다"))
		return
	}
	data, err := bundleArchive(s.cfg.AgentBundleDir)
	if err != nil {
		writeErr(w, fail(http.StatusServiceUnavailable, "에이전트 묶음을 만들지 못했습니다 (agent_bundle_dir 확인): %v", err))
		return
	}
	s.audit("enroll:"+enroll.Name, "에이전트 묶음 전달 → %s", r.RemoteAddr)
	w.Header().Set("Content-Type", "application/gzip")
	_, _ = w.Write(data)
}

// bundleArchive 는 묶음 디렉터리의 일반 파일을 agent/<파일> 로 담은 tar.gz 를 만듭니다.
func bundleArchive(dir string) ([]byte, error) {
	for _, need := range []string{"kpctl-agent", "install-agent.sh"} {
		if _, err := os.Stat(filepath.Join(dir, need)); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() { // 심볼릭 링크로 묶음 밖 파일이 나가지 않도록
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		hdr := &tar.Header{Name: "agent/" + e.Name(), Mode: int64(info.Mode().Perm()), Size: int64(len(data)), ModTime: info.ModTime()}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GET /artifacts/{kernel}/{file} — 패치 모듈(.ko) 다운로드
func (s *Server) handleArtifact(w http.ResponseWriter, r *http.Request) {
	kernel := r.PathValue("kernel")
	file := r.PathValue("file")
	module := strings.TrimSuffix(file, ".ko")
	if !validKernel(kernel) || !strings.HasSuffix(file, ".ko") || !model.ValidModuleName(module) {
		writeErr(w, fail(http.StatusBadRequest, "잘못된 경로입니다"))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	key := r.URL.Query().Get("key")
	if key != "" && !model.ValidSigningKeyID(key) {
		writeErr(w, fail(http.StatusBadRequest, "서명 키 ID 가 잘못됐습니다"))
		return
	}
	path := s.signingArtifactFile(kernel, module, key)
	_, native := model.DistributionTrack(kernel)
	if reason := model.KernelBuildBlock(kernel); reason != "" {
		writeErr(w, fail(http.StatusConflict, "%s", reason))
		return
	}
	// 승인 전(JobBuilt)·폐기된 모듈도 같은 경로에 남으므로 무키 경로도 배포 승인과
	// SHA256 검증을 거쳐야 합니다. artifactFile 은 승인 시 active 서명 사본(j.SHA256)으로 교체됩니다.
	var expected string
	// 배포판 패키지들은 uname -r가 같을 수 있어 호스트의 현재 보고와 링이 가리키는 사본만 허용합니다.
	hostID := ""
	if native && s.adminName(bearer(r)) == "" {
		hostID = s.hostIDByToken(bearer(r))
		if hostID == "" {
			writeErr(w, fail(http.StatusUnauthorized, "인증이 필요합니다"))
			return
		}
	}
	s.store.View(func(st *State) {
		if hostID != "" {
			h := st.Hosts[hostID]
			if h == nil {
				return
			}
			desired := s.desired(st, h)
			if desired.Blocked || desired.Track != kernel || desired.ModuleName != module || desired.URL != r.URL.RequestURI() {
				return
			}
			expected = desired.SHA256
			return
		}
		for _, job := range st.Jobs {
			if job.Kernel == kernel && job.ModuleName == module && job.Status == model.JobReleased && (!native || job.CandidateProofVerified) {
				if key == "" {
					expected = job.SHA256
				} else if artifact, ok := job.SigningArtifacts[key]; ok {
					expected = artifact.SHA256
				}
			}
		}
	})
	if expected == "" {
		writeErr(w, fail(http.StatusNotFound, "승인된 서명 사본이 없습니다"))
		return
	}
	serveVerifiedModule(w, r, path, module, expected)
}

// 연 파일의 해시를 확인하고 같은 파일을 전송해 경로 교체 중에도 검증된 바이트를 제공합니다.
func serveVerifiedModule(w http.ResponseWriter, r *http.Request, path, module, expected string) {
	moduleFile, err := os.Open(path)
	if err != nil {
		writeErr(w, fail(http.StatusNotFound, "승인된 서명 사본을 읽지 못했습니다"))
		return
	}
	defer moduleFile.Close()
	info, err := moduleFile.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeErr(w, fail(http.StatusConflict, "서명 사본 파일 상태를 확인하지 못했습니다"))
		return
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, moduleFile); err != nil || fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		writeErr(w, fail(http.StatusConflict, "승인된 서명 사본 SHA256 불일치"))
		return
	}
	if _, err := moduleFile.Seek(0, io.SeekStart); err != nil {
		writeErr(w, err)
		return
	}
	// 검증한 같은 파일 descriptor로 제공해 atomic rename과의 경합에도 바이트를 고정합니다.
	http.ServeContent(w, r, module+".ko", info.ModTime(), moduleFile)
}
