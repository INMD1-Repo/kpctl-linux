// 이 파일: 등록 토큰과 호스트 식별 정보를 검증하고 호스트 전용 토큰을 발급합니다.
package controller

import (
	"net/http"
	"os"
	"strings"
	"time"

	"kpctl/internal/model"
)

// POST /api/agent/register — 등록 토큰으로 호스트 등록, 호스트 전용 토큰 발급
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req model.RegisterRequest
	if err := readJSONLimit(r, &req, maxSmallBody); err != nil {
		writeErr(w, err)
		return
	}
	enroll := s.enrollByToken(req.EnrollToken)
	if enroll == nil {
		writeErr(w, fail(http.StatusUnauthorized, "등록 토큰이 맞지 않습니다"))
		return
	}
	who := "enroll:" + enroll.Name
	ip := remoteIP(r.RemoteAddr)
	reject := func(err error) {
		if isClientError(err) {
			s.audit(who, "등록 거부: %s %s", err, auditHostInfo(req.Hostname, req.Kernel, ip, req.Info))
		}
		writeErr(w, err)
	}
	req.Hostname = strings.TrimSpace(req.Hostname)
	if err := s.validateRegistration(req); err != nil {
		reject(err)
		return
	}

	token := randHex(32)
	now := time.Now()
	host := model.Host{
		ID: "h-" + randHex(4), Hostname: req.Hostname, Info: req.Info,
		Addr: ip, RegisteredFrom: ip, Status: registrationStatus(req.Kernel, req.Info),
		Ring: enroll.Ring, RebootPolicy: enroll.RebootPolicy, VMCount: -1,
		TokenHash: hashToken(token), RegisteredAt: now, LastSeen: now,
	}
	incomingID := machineID(req.Info)
	warnings := registrationWarnings(host.Status, req.Info)
	var replaced []string
	var firstID, duplicate bool
	err := s.store.UpdateAtomic(func(st *State) error {
		for id, old := range st.Hosts {
			if old.Hostname != host.Hostname {
				if incomingID != "" && machineID(old.Info) == incomingID {
					duplicate = true
				}
				continue
			}
			if err := checkRegistrationMachine(old, incomingID); err != nil {
				return err
			}
			firstID = machineID(old.Info) == "" && incomingID != ""
			host.Ring, host.RebootPolicy, host.Cordoned = old.Ring, old.RebootPolicy, old.Cordoned
			st.deleteHost(id)
			replaced = append(replaced, id)
		}
		// 저장소에 별도 사본을 넘겨 잠금 밖의 감사 기록에는 등록 시점의 값을 사용합니다.
		registered := host
		st.Hosts[host.ID] = &registered
		return nil
	})
	if err != nil {
		reject(err)
		return
	}
	if duplicate {
		warnings = append(warnings, "동일 기계 식별자 감지: 이름 변경 또는 이미지 복제 확인 필요")
	}
	warning := strings.Join(warnings, " / ")
	s.audit(who, "호스트 등록 %s %s ring=%d policy=%s 대체=%v 식별자_최초_기록=%t 경고=%q",
		host.ID, auditHostInfo(host.Hostname, host.Status.Kernel, ip, req.Info), host.Ring, host.RebootPolicy, replaced, firstID, warning)
	writeJSON(w, http.StatusOK, model.RegisterResponse{HostID: host.ID, HostToken: token, Warning: warning})
}

// 호스트 이름과 커널, 컨트롤러 자기 등록 정책을 확인한 뒤 추가 식별 정보를 검증합니다.
func (s *Server) validateRegistration(req model.RegisterRequest) error {
	if req.Hostname == "" || !validKernel(req.Kernel) {
		return fail(http.StatusBadRequest, "hostname 과 kernel 이 필요합니다")
	}
	if !validHostname(req.Hostname) {
		return fail(http.StatusBadRequest, "hostname 이 잘못됐습니다 (영문·숫자·'.'·'-'·'_', %d자 이하, '-'·'.' 로 시작 불가)", maxHostnameLen)
	}
	if !s.cfg.AllowSelfEnroll && isSelfHostname(req.Hostname) {
		return fail(http.StatusForbidden, "컨트롤러(%s)는 호스트로 등록할 수 없습니다. 패치 대상이 아니니 에이전트를 지우세요 (uninstall-agent.sh)", req.Hostname)
	}
	return validateAgentInfo(req.Info, req.Kernel)
}

// isSelfHostname 은 이 이름이 컨트롤러 자신인지 봅니다. 대소문자와 도메인은 무시합니다.
func isSelfHostname(name string) bool {
	self, err := os.Hostname()
	if err != nil {
		return false
	}
	short := func(n string) string {
		n, _, _ = strings.Cut(strings.ToLower(n), ".")
		return n
	}
	return short(name) == short(self)
}

func (s *Server) enrollByToken(token string) *EnrollToken {
	var enroll *EnrollToken
	for i := range s.cfg.EnrollTokens {
		if token != "" && sameSecret(s.cfg.EnrollTokens[i].Token, token) {
			enroll = &s.cfg.EnrollTokens[i]
		}
	}
	return enroll
}
