// 이 파일: 관리자가 호스트 설정, 즉시 업데이트와 신규 VM 배치 허용 여부를 변경합니다.
package controller

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"kpctl/internal/model"
)

// POST /api/hosts/{id} — 링, 재부팅 정책, 웹 콘솔 주소 변경
func (s *Server) handleHostUpdate(w http.ResponseWriter, r *http.Request, who string) {
	s.rebootMu.Lock()
	defer s.rebootMu.Unlock()
	id := r.PathValue("id")
	var req model.HostUpdateRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	if req.Ring != nil && !s.cfg.hasRing(*req.Ring) {
		writeErr(w, fail(http.StatusBadRequest, "링 %d 은 설정에 없습니다 (rings: %v)", *req.Ring, s.cfg.Rings))
		return
	}
	if req.RebootPolicy != nil && !validRebootPolicy(*req.RebootPolicy) {
		writeErr(w, fail(http.StatusBadRequest, "reboot_policy 는 drain 또는 never 입니다"))
		return
	}
	if req.ConsoleURL != nil && *req.ConsoleURL != "" && !validConsoleURL(*req.ConsoleURL) {
		writeErr(w, fail(http.StatusBadRequest, "인증 정보가 없는 HTTPS 웹 콘솔 주소를 입력하세요"))
		return
	}
	var name string
	err := s.store.Update(func(st *State) error {
		h := st.Hosts[id]
		if h == nil {
			return fail(http.StatusNotFound, "호스트 %s 가 없습니다", id)
		}
		name = h.Hostname
		if req.ConsoleURL != nil {
			h.ConsoleURL = *req.ConsoleURL
		}
		if req.Ring != nil {
			h.Ring = *req.Ring
		}
		if req.RebootPolicy != nil {
			h.RebootPolicy = *req.RebootPolicy
			if *req.RebootPolicy == model.RebootNever && h.RebootApproval != nil && h.RebootApproval.DispatchedAt == nil {
				finishReboot(h, "cancelled", "관리자가 재부팅 정책을 never로 변경했습니다")
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(who, "호스트 %s(%s) 설정 변경 ring=%v policy=%v console_url_changed=%t", name, id, deref(req.Ring), derefS(req.RebootPolicy), req.ConsoleURL != nil)
	writeOK(w)
}

// 관리자가 저장하는 콘솔 북마크의 주소 형식만 검사하고 접속 세션은 만들지 않습니다.
func validConsoleURL(raw string) bool {
	if strings.ContainsRune(raw, '\\') || strings.IndexFunc(raw, unicode.IsControl) >= 0 || strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || strings.Contains(u.Host, "%") {
		return false
	}
	if strings.ContainsAny(u.Hostname(), "[]:") || strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.Is6() || !strings.HasPrefix(u.Host, "[") {
			return false
		}
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return false
		}
	}
	// Console deep links commonly carry VM and node identifiers. Reject
	// session parameters, including those supplied in a single-page route.
	fragmentParams := u.EscapedFragment()
	if _, after, found := strings.Cut(fragmentParams, "?"); found {
		fragmentParams = after
	}
	for _, section := range []string{u.RawQuery, fragmentParams} {
		params, err := url.ParseQuery(section)
		if err != nil {
			return false
		}
		for key := range params {
			name := strings.ToLower(key)
			for _, suffix := range []string{"token", "ticket", "password", "passwd", "secret", "signature", "apikey", "api_key", "authcookie", "authorization"} {
				if strings.HasSuffix(name, suffix) {
					return false
				}
			}
		}
	}
	return true
}

// POST /api/hosts/{id}/update-now — 이 호스트에만 지금 배포된 가장 새 패치를 바로 적용
// 링 순서(카나리 → 일반)를 건너뜁니다. 에이전트는 다음 보고(기본 1분 안)에 받아 적용합니다.
// 본문 {"cancel": true} 이면 취소하고 다시 링 목표를 따릅니다.
func (s *Server) handleHostUpdateNow(w http.ResponseWriter, r *http.Request, who string) {
	id := r.PathValue("id")
	var req model.UpdateNowRequest
	if err := readOptionalJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	var name, kernel, msg string
	var version int
	err := s.store.Update(func(st *State) error {
		h := st.Hosts[id]
		if h == nil {
			return fail(http.StatusNotFound, "호스트 %s 가 없습니다", id)
		}
		name, kernel = h.Hostname, h.Status.TrackKey()
		if req.Cancel {
			h.UpdateNowKernel, h.UpdateNowVersion = "", 0
			msg = name + ": 즉시 업데이트를 취소했습니다. 다시 링 목표를 따릅니다."
			return nil
		}
		if model.HWEWithGAName(h.Status) {
			return fail(http.StatusBadRequest, "%s 는 HWE 커널이라 패치를 줄 수 없습니다", name)
		}
		if req.Version < 0 {
			return fail(http.StatusBadRequest, "버전은 0 이상이어야 합니다")
		}
		if t := st.Tracks[kernel]; t != nil && t.PrereleaseRingVersions[h.Ring] != 0 {
			return fail(http.StatusConflict, "이 호스트는 출시 전 누적본 배포 중입니다. 정식 승인·링 승급 또는 명시적 롤백으로 전환하세요")
		}
		if req.Kernel != "" && req.Kernel != kernel {
			return fail(http.StatusConflict, "호스트 커널이 바뀌었습니다. 현재 커널 %s 를 다시 확인하세요", kernel)
		}
		j := st.latestReleased(kernel)
		if j == nil {
			return fail(http.StatusBadRequest, "%s 커널(%s)에 배포된 패치가 아직 없습니다. 빌드를 승인하면 생깁니다", name, kernel)
		}
		version = j.Version
		if req.Version > 0 && req.Version != version {
			return fail(http.StatusConflict, "최신 승인 버전이 v%d 로 바뀌었습니다. 누적본을 다시 확인하세요", version)
		}
		if version < h.Status.Version {
			return fail(http.StatusConflict, "현재 v%d 보다 낮은 버전으로는 업데이트할 수 없습니다. 롤백 기능을 사용하세요", h.Status.Version)
		}
		ringV := 0
		if t := st.Tracks[kernel]; t != nil {
			ringV = t.RingVersions[h.Ring]
		}
		if ringV >= version {
			h.UpdateNowKernel, h.UpdateNowVersion = "", 0
			msg = fmt.Sprintf("%s: 링 %d 목표가 이미 최신(v%d)입니다. 다음 보고 때 적용됩니다.", name, h.Ring, version)
			return nil
		}
		h.UpdateNowKernel, h.UpdateNowVersion = kernel, version
		msg = fmt.Sprintf("%s: v%d → 최신 누적 v%d 를 중간 버전 설치 없이 바로 적용합니다 (링 %d 목표 v%d 보다 앞섬). 에이전트 다음 보고 때 적용됩니다.", name, h.Status.Version, version, h.Ring, ringV)
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	if req.Cancel {
		s.audit(who, "호스트 %s(%s) 즉시 업데이트 취소", name, id)
	} else {
		s.audit(who, "호스트 %s(%s) 즉시 업데이트 kernel=%s → v%d", name, id, kernel, version)
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": "ok", "message": msg, "version": version})
}

// DELETE /api/hosts/{id} — 호스트 등록 삭제 (서버 폐기 시)
func (s *Server) handleHostDelete(w http.ResponseWriter, r *http.Request, who string) {
	id := r.PathValue("id")
	var name string
	err := s.store.Update(func(st *State) error {
		h := st.Hosts[id]
		if h == nil {
			return fail(http.StatusNotFound, "호스트 %s 가 없습니다", id)
		}
		name = h.Hostname
		st.deleteHost(id)
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.audit(who, "호스트 삭제 %s(%s)", name, id)
	writeOK(w)
}

// POST /api/hosts/{id}/cordon — 신규 VM 배치 차단/해제 (스케줄러 명령 실행)
func (s *Server) handleHostCordon(w http.ResponseWriter, r *http.Request, who string) {
	s.rebootMu.Lock()
	defer s.rebootMu.Unlock()
	id := r.PathValue("id")
	var req model.CordonRequest
	if err := readJSON(r, &req); err != nil {
		writeErr(w, err)
		return
	}
	var hostname string
	var dispatched bool
	s.store.View(func(st *State) {
		if h := st.Hosts[id]; h != nil {
			hostname = h.Hostname
			dispatched = h.RebootApproval != nil && h.RebootApproval.DispatchedAt != nil
		}
	})
	if hostname == "" {
		writeErr(w, fail(http.StatusNotFound, "호스트 %s 가 없습니다", id))
		return
	}

	if !req.On && dispatched {
		writeErr(w, fail(http.StatusConflict, "재부팅 실행 전달 후에는 부팅 결과를 먼저 확인하세요"))
		return
	}
	cmd := s.cfg.Scheduler.UncordonCommand
	if req.On {
		cmd = s.cfg.Scheduler.CordonCommand
	}
	if len(cmd) > 0 {
		if out, err := runCommand(cmd, map[string]string{"host": hostname}, time.Minute); err != nil {
			writeErr(w, fail(http.StatusBadGateway, "스케줄러 명령 실패: %v\n%s", err, out))
			return
		}
	}

	err := s.store.Update(func(st *State) error {
		h := st.Hosts[id]
		if h == nil {
			return fail(http.StatusNotFound, "호스트 %s 가 없습니다", id)
		}
		if !req.On && h.RebootApproval != nil && h.RebootApproval.DispatchedAt != nil {
			return fail(http.StatusConflict, "재부팅 실행을 전달한 상태입니다. 실제 부팅 결과 확인 후 uncordon 하세요")
		}
		h.Cordoned = req.On
		h.VMCount = -1 // 드레인 검사가 다시 셀 때까지 모름
		if len(s.cfg.Scheduler.VMCountCommand) == 0 {
			if h.Status.LocalVMCount != nil {
				h.VMCount = *h.Status.LocalVMCount
				h.VMCountCheckedAt = h.LastSeen
			}
		}
		if !req.On {
			finishReboot(h, "cancelled", "관리자가 cordon을 해제했습니다")
		}
		return nil
	})
	if err != nil {
		writeErr(w, err)
		return
	}
	s.background.Add(1)
	go func() { // VM 수를 바로 한 번 확인
		defer s.background.Done()
		s.checkDrain()
	}()
	s.audit(who, "호스트 %s(%s) cordon=%v", hostname, id, req.On)
	writeOK(w)
}

func deref(p *int) any {
	if p == nil {
		return "-"
	}
	return *p
}

func derefS(p *string) string {
	if p == nil {
		return "-"
	}
	return *p
}
