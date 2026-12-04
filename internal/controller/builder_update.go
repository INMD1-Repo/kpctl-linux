// 이 파일: 빌드 서버 자동 업데이트
//
// 컨트롤러에 새 kpctl-builder(builder_binary)를 두면, 빌드 서버들이 10분마다 확인해서 스스로 바꿉니다.
//
//	POST /api/builder/update   {"sha256": 지금 실행 파일}  → {"update": true, "sha256": 새 파일}
//	GET  /api/builder/binary   새 실행 파일
//
// 빌드 서버는 받은 파일의 sha256 을 확인하고 작업 디렉터리에 둔 뒤 종료합니다.
// systemd 가 다시 시작하면서 root 로 /usr/local/bin 에 설치합니다 (kpctl-builder.service 의 ExecStartPre).
package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"kpctl/internal/model"
)

// builderBinCache 는 Server 별 builder_binary 해시 캐시입니다. 경로·mtime·크기가 모두 같을 때만 재사용합니다.
type builderBinCache struct {
	sync.Mutex
	path  string
	mtime time.Time
	size  int64
	sum   string
}

// builderBinarySHA 는 builder_binary 의 sha256 입니다. 파일이 없으면 "" (자동 업데이트 안 함).
// 파일이 바뀌지 않았으면 다시 계산하지 않습니다.
func (s *Server) builderBinarySHA() (string, int64) {
	fi, err := os.Stat(s.cfg.BuilderBinary)
	if err != nil || !fi.Mode().IsRegular() {
		return "", 0
	}
	binCache := &s.binCache
	binCache.Lock()
	defer binCache.Unlock()
	if binCache.sum != "" && binCache.path == s.cfg.BuilderBinary && fi.ModTime().Equal(binCache.mtime) && fi.Size() == binCache.size {
		return binCache.sum, binCache.size
	}
	f, err := os.Open(s.cfg.BuilderBinary)
	if err != nil {
		return "", 0
	}
	defer f.Close()
	// 캐시 메타데이터는 경로 Stat 이 아니라 실제로 해시한 열린 파일(f.Stat) 기준입니다.
	// Stat 과 Open 사이에 파일이 교체되면 새 내용의 해시가 옛 mtime·크기로 기록되어
	// 다음 교체를 놓칠 수 있기 때문입니다. 해시 도중 내용이 바뀌면 캐시하지 않습니다.
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return "", 0
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0
	}
	after, err := f.Stat()
	if err != nil || n != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return "", 0 // 쓰는 중인 파일: 다음 요청에서 다시 계산
	}
	binCache.path, binCache.mtime, binCache.size, binCache.sum = s.cfg.BuilderBinary, before.ModTime(), before.Size(), hex.EncodeToString(h.Sum(nil))
	return binCache.sum, binCache.size
}

// POST /api/builder/update
func (s *Server) handleBuilderUpdate(w http.ResponseWriter, r *http.Request) {
	var req model.BuilderUpdateRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	sum, size := s.builderBinarySHA()
	if sum == "" || req.SHA256 == "" || sum == req.SHA256 {
		writeJSON(w, http.StatusOK, model.BuilderUpdateResponse{})
		return
	}
	writeJSON(w, http.StatusOK, model.BuilderUpdateResponse{Update: true, SHA256: sum, Size: size})
}

// GET /api/builder/binary
func (s *Server) handleBuilderBinary(w http.ResponseWriter, r *http.Request) {
	if sum, _ := s.builderBinarySHA(); sum == "" {
		writeErr(w, fail(http.StatusNotFound, "컨트롤러에 kpctl-builder 가 없습니다 (%s)", s.cfg.BuilderBinary))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, s.cfg.BuilderBinary)
}
