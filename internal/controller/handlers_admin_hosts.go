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

// findHost 는 등록된 호스트를 id 로 찾습니다. 없으면 404 오류입니다.
func (st *State) findHost(id string) (*model.Host, error) {
	h := st.Hosts[id]
	if h == nil {
		return nil, fail(http.StatusNotFound, "호스트 %s 가 없습니다", id)
	}
	return h, nil
}

// POST /api/hosts/{id} — 링, 재부팅 정책, PCI 장치 용도, 웹 콘솔 주소 변경
func (s *Server) handleHostUpdate(w http.ResponseWriter, r *http.Request, who string) {
	s.rebootMu.Lock()
	defer s.rebootMu.Unlock()
	id := r.PathValue("id")
	var req model.HostUpdateRequest
	if !decodeRequest(w, r, &req) {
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
	err := s.store.UpdateAtomic(func(st *State) error {
		h, err := st.findHost(id)
		if err != nil {
			return err
		}
		name = h.Hostname
		if req.DeviceRoles != nil {
			if !h.Status.PCIScanOK || h.RebootApproval != nil || h.RebootRequestID != 0 {
				return fail(http.StatusConflict, "PCI 장치 확인과 진행 중인 재부팅 승인이 끝난 뒤 변경하세요")
			}
			known := make(map[string]bool, len(h.Status.PCIDevices))
			for _, d := range h.Status.PCIDevices {
				known[d.Address] = true
			}
			for address, role := range req.DeviceRoles {
				if !known[address] || (role != "host" && role != "passthrough" && role != "rdma") {
					return fail(http.StatusBadRequest, "현재 PCI 주소와 host, passthrough, rdma 중 하나를 지정하세요")
				}
			}
			h.DeviceRoles = req.DeviceRoles
		}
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
	if req.DeviceRoles != nil {
		s.audit(who, "호스트 %s(%s) PCI 장치 용도 변경 %v", name, id, req.DeviceRoles)
	}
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
		h, err := st.findHost(id)
		if err != nil {
			return err
		}
		name, kernel = h.Hostname, h.Status.TrackKey()
		if req.Cancel {
			h.UpdateNowKernel, h.UpdateNowVersion = "", 0
			msg = name + ": 즉시 업데이트를 취소했습니다. 다시 링 목표를 따릅니다."
			return nil
		}
		if version, err = updateNowTarget(st, h, kernel, req); err != nil {
			return err
		}
		msg = scheduleUpdateNow(st, h, kernel, version)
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

// updateNowTarget 은 호스트 h 에 바로 줄 최신 승인 버전을 고릅니다.
// 줄 수 없는 이유(HWE 커널, 출시 전 배포 중, 요청과 다른 커널·버전, 버전 낮추기)가 있으면 오류입니다.
func updateNowTarget(st *State, h *model.Host, kernel string, req model.UpdateNowRequest) (int, error) {
	name := h.Hostname
	if model.HWEWithGAName(h.Status) {
		return 0, fail(http.StatusBadRequest, "%s 는 HWE 커널이라 패치를 줄 수 없습니다", name)
	}
	if req.Version < 0 {
		return 0, fail(http.StatusBadRequest, "버전은 0 이상이어야 합니다")
	}
	if t := st.Tracks[kernel]; t != nil && t.PrereleaseRingVersions[h.Ring] != 0 {
		return 0, fail(http.StatusConflict, "이 호스트는 출시 전 누적본 배포 중입니다. 정식 승인·링 승급 또는 명시적 롤백으로 전환하세요")
	}
	if req.Kernel != "" && req.Kernel != kernel {
		return 0, fail(http.StatusConflict, "호스트 커널이 바뀌었습니다. 현재 커널 %s 를 다시 확인하세요", kernel)
	}
	j := st.latestReleased(kernel)
	if j == nil {
		return 0, fail(http.StatusBadRequest, "%s 커널(%s)에 배포된 패치가 아직 없습니다. 빌드를 승인하면 생깁니다", name, kernel)
	}
	if req.Version > 0 && req.Version != j.Version {
		return 0, fail(http.StatusConflict, "최신 승인 버전이 v%d 로 바뀌었습니다. 누적본을 다시 확인하세요", j.Version)
	}
	if j.Version < h.Status.Version {
		return 0, fail(http.StatusConflict, "현재 v%d 보다 낮은 버전으로는 업데이트할 수 없습니다. 롤백 기능을 사용하세요", h.Status.Version)
	}
	return j.Version, nil
}

// scheduleUpdateNow 는 호스트가 링 목표보다 앞서 version 을 받도록 예약하고 안내 문구를 돌려줍니다.
// 링 목표가 이미 version 이상이면 예약을 지우고 링 목표를 따르게 합니다.
func scheduleUpdateNow(st *State, h *model.Host, kernel string, version int) string {
	ringV := 0
	if t := st.Tracks[kernel]; t != nil {
		ringV = t.RingVersions[h.Ring]
	}
	if ringV >= version {
		h.UpdateNowKernel, h.UpdateNowVersion = "", 0
		return fmt.Sprintf("%s: 링 %d 목표가 이미 최신(v%d)입니다. 다음 보고 때 적용됩니다.", h.Hostname, h.Ring, version)
	}
	h.UpdateNowKernel, h.UpdateNowVersion = kernel, version
	return fmt.Sprintf("%s: v%d → 최신 누적 v%d 를 중간 버전 설치 없이 바로 적용합니다 (링 %d 목표 v%d 보다 앞섬). 에이전트 다음 보고 때 적용됩니다.", h.Hostname, h.Status.Version, version, h.Ring, ringV)
}

// DELETE /api/hosts/{id} — 호스트 등록 삭제 (서버 폐기 시)
func (s *Server) handleHostDelete(w http.ResponseWriter, r *http.Request, who string) {
	id := r.PathValue("id")
	var name string
	err := s.store.Update(func(st *State) error {
		h, err := st.findHost(id)
		if err != nil {
			return err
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
	if !decodeRequest(w, r, &req) {
		return
	}
	hostname, dispatched := s.hostRebootState(id)
	if hostname == "" {
		writeErr(w, fail(http.StatusNotFound, "호스트 %s 가 없습니다", id))
		return
	}
	if !req.On && dispatched {
		writeErr(w, fail(http.StatusConflict, "재부팅 실행 전달 후에는 부팅 결과를 먼저 확인하세요"))
		return
	}
	if err := s.runSchedulerCordon(hostname, req.On); err != nil {
		writeErr(w, err)
		return
	}
	if err := s.store.Update(func(st *State) error { return s.applyCordon(st, id, req.On) }); err != nil {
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

// hostRebootState 는 호스트 이름과 재부팅 실행이 이미 에이전트에 전달됐는지를 읽습니다.
// 호스트가 없으면 이름이 "" 입니다.
func (s *Server) hostRebootState(id string) (hostname string, dispatched bool) {
	s.store.View(func(st *State) {
		if h := st.Hosts[id]; h != nil {
			hostname = h.Hostname
			dispatched = rebootDispatched(h)
		}
	})
	return hostname, dispatched
}

// rebootDispatched 는 승인된 재부팅 실행을 에이전트에 이미 전달했는지 봅니다.
func rebootDispatched(h *model.Host) bool {
	return h.RebootApproval != nil && h.RebootApproval.DispatchedAt != nil
}

// runSchedulerCordon 은 설정된 스케줄러 cordon/uncordon 명령을 실행합니다 (없으면 아무것도 안 함).
func (s *Server) runSchedulerCordon(hostname string, on bool) error {
	cmd := s.cfg.Scheduler.UncordonCommand
	if on {
		cmd = s.cfg.Scheduler.CordonCommand
	}
	if len(cmd) == 0 {
		return nil
	}
	if out, err := runCommand(cmd, map[string]string{"host": hostname}, time.Minute); err != nil {
		return fail(http.StatusBadGateway, "스케줄러 명령 실패: %v\n%s", err, out)
	}
	return nil
}

// applyCordon 은 저장소 잠금 안에서 호스트의 cordon 상태를 바꿉니다.
// VM 수는 드레인 검사가 다시 셀 때까지 모름(-1)으로 두되, 스케줄러 VM 수 명령이 없으면
// 에이전트가 보고한 로컬 VM 수를 씁니다. uncordon 하면 대기 중인 재부팅 승인을 취소합니다.
func (s *Server) applyCordon(st *State, id string, on bool) error {
	h, err := st.findHost(id)
	if err != nil {
		return err
	}
	if !on && rebootDispatched(h) {
		return fail(http.StatusConflict, "재부팅 실행을 전달한 상태입니다. 실제 부팅 결과 확인 후 uncordon 하세요")
	}
	h.Cordoned = on
	h.VMCount = -1
	if len(s.cfg.Scheduler.VMCountCommand) == 0 && h.Status.LocalVMCount != nil {
		h.VMCount = *h.Status.LocalVMCount
		h.VMCountCheckedAt = h.LastSeen
	}
	if !on {
		finishReboot(h, "cancelled", "관리자가 cordon을 해제했습니다")
	}
	return nil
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
