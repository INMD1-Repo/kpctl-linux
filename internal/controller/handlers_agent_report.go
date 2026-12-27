// 이 파일: 에이전트 보고의 식별자를 검증하고 호스트 상태와 다음 작업을 응답합니다.
package controller

import (
	"net/http"
	"strings"
	"time"

	"kpctl/internal/model"
)

type hostReportChanges struct {
	hostname, oldKernel, scheduledMOK                 string
	jumped                                            *model.RebootApproval
	firstID, rebootDone, kernelChanged, blockedLegacy bool
}

// POST /api/agent/report — 상태 보고. 응답으로 "있어야 할 패치 버전"과 재부팅 지시를 돌려줌
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request, hostID string) {
	var req model.ReportRequest
	if !decodeRequest(w, r, &req) {
		return
	}
	var changes hostReportChanges
	ip := remoteIP(r.RemoteAddr)
	reject := func(err error) {
		if isClientError(err) {
			s.audit("agent", "보고 거부: %s id=%s %s", err, hostID, auditHostInfo(changes.hostname, req.Status.Kernel, ip, req.Info))
		}
		writeErr(w, err)
	}
	if err := validateReportInfo(&req); err != nil {
		reject(err)
		return
	}
	incomingID := machineID(req.Info)
	// 재부팅을 승인할 수 있는 호스트는 수동 승인과 같은 잠금 안에서 응답까지 마칩니다.
	if req.Status.ManagementBlock() == "" && s.autoJumpKernelHost(hostID) {
		s.rebootMu.Lock()
		defer s.rebootMu.Unlock()
		if req.Status.BootTarget != nil {
			var err error
			s.store.View(func(st *State) { err = changes.checkIdentity(st.Hosts[hostID], incomingID) })
			if err != nil {
				reject(err)
				return
			}
			s.refreshRebootDrain(hostID)
		}
	}
	var resp model.ReportResponse
	certs, certErr := s.signingCerts()
	resp.SigningCerts = certs
	update := s.store.Update
	if s.autoJumpKernelHost(hostID) {
		// 자동 승인과 결과는 디스크 반영 후에만 다른 호스트의 승인 판단에 사용합니다.
		update = s.store.UpdateAtomic
	} else if incomingID != "" {
		// 식별자를 처음 연결할 때는 저장에 성공해야 이후 보고에서 그 연결을 사용합니다.
		s.store.View(func(st *State) {
			if h := st.Hosts[hostID]; h != nil && machineID(h.Info) == "" {
				update = s.store.UpdateAtomic
			}
		})
	}
	err := update(func(st *State) error {
		h := st.Hosts[hostID]
		if err := changes.checkIdentity(h, incomingID); err != nil {
			return err
		}
		s.applyHostReport(st, h, hostID, ip, incomingID, req, certErr, &resp, &changes)
		return nil
	})
	if err != nil {
		reject(err)
		return
	}
	s.writeHostReport(w, hostID, ip, req, resp, changes)
}

// 거부된 보고도 감사 기록에 올바른 호스트 이름을 남길 수 있도록 식별자보다 이름을 먼저 읽습니다.
func (changes *hostReportChanges) checkIdentity(h *model.Host, incomingID string) error {
	if h == nil {
		return fail(http.StatusNotFound, "호스트 등록이 지워졌습니다")
	}
	changes.hostname = h.Hostname
	if boundID := machineID(h.Info); incomingID != "" && boundID != "" && incomingID != boundID {
		return fail(http.StatusConflict, "기계 식별자 불일치")
	}
	return nil
}

// 저장소 잠금 안에서 보고 내용과 MOK·재부팅 상태를 반영한 뒤 다음 작업을 계산합니다.
func (s *Server) applyHostReport(st *State, h *model.Host, hostID, ip, incomingID string, req model.ReportRequest, certErr error, resp *model.ReportResponse, changes *hostReportChanges) {
	if req.Info != nil {
		changes.firstID = machineID(h.Info) == "" && incomingID != ""
		// 이번 보고에서 식별자를 읽지 못해도 이미 등록된 연결을 보존합니다.
		if req.Info.MachineID == "" {
			req.Info.MachineID = machineID(h.Info)
		}
		h.Info = req.Info
	}
	h.Addr = ip
	changes.oldKernel = h.Status.TrackKey()
	changes.kernelChanged = changes.oldKernel != "" && changes.oldKernel != req.Status.TrackKey()

	h.Status = req.Status
	// 보고된 정책 값을 보존하고 구형 에이전트의 기본값은 배포 자격·상태 조회에서 계산합니다.
	if certErr != nil {
		h.Status.SecurityWarning = joinSecurityWarnings(h.Status.SecurityWarning, "서명 인증서 목록을 읽지 못했습니다: 관리자 확인 필요")
	}
	if record := st.MOKRequests[hostID]; record != nil && req.Status.MOKImport != nil && record.Request.ID == req.Status.MOKImport.ID && record.Request.KeyID == req.Status.MOKImport.KeyID {
		cp := *req.Status.MOKImport
		record.Result = &cp
	}
	h.LastSeen = time.Now()
	// 에이전트가 재부팅 요청을 실행하고 돌아왔으면 요청을 지움 (재부팅 반복 방지)
	before := h.RebootRequestID
	reconcileReboot(h, req)
	changes.rebootDone = before != 0 && h.RebootRequestID == 0
	resp.RebootResult = h.RebootResult
	if h.Status.ManagementBlock() != "" {
		resp.Desired = s.desired(st, h)
		changes.blockedLegacy = req.Info == nil && req.Status.IdentityError == "" && req.Status.Distribution == nil
		return
	}
	changes.scheduledMOK = s.scheduleReportedMOK(st, h, req, resp.SigningCerts)
	if record := st.MOKRequests[hostID]; record != nil && record.Result == nil {
		cp := record.Request
		resp.MOKImport = &cp
	}
	if len(s.cfg.Scheduler.VMCountCommand) == 0 {
		h.VMCount = -1
		if req.Status.LocalVMCount != nil {
			h.VMCount = *req.Status.LocalVMCount
		}
		h.VMCountCheckedAt = h.LastSeen
	}

	changes.jumped = s.maybeApproveKernelJump(st, h, time.Now())

	resp.Desired = s.desired(st, h)
	if req.Info == nil && req.Status.Distribution == nil && resp.Desired.Blocked && len(req.Status.EnrolledCerts) == 0 && req.Status.Version != 0 && resp.Desired.Version == 0 {
		changes.blockedLegacy = true
	}
	s.setKernelInstructions(st, h, resp)
}

// 호스트가 받을 준비·재부팅 지시에는 현재 확인할 수 있는 대상과 승인 사본만 담습니다.
func (s *Server) setKernelInstructions(st *State, h *model.Host, resp *model.ReportResponse) {
	resp.PrepareKernel = s.shouldPrepareKernel(st, h)
	if req := h.KernelPrepareRequest; resp.PrepareKernel && req != nil && req.TargetTrack != "" {
		if proof, ok := s.hasValidBaseProof(req.TargetTrack); ok {
			resp.PrepareDistribution = &proof
		} else {
			resp.PrepareKernel = false
		}
	}
	if r := h.KernelPrepareRequest; resp.PrepareKernel && r != nil {
		at := r.RequestedAt
		resp.PrepareKernelRequest = &at
	}
	resp.PrepareKernelTargetID = s.kernelRefreshTargetID(st, h)
	if resp.PrepareKernelTargetID != "" {
		resp.PrepareKernel = true
	}
	// ID만 이해하는 구형 에이전트에는 새 대상 지정 재부팅 승인을 전달하지 않습니다.
	resp.RebootID = 0
	if h.RebootApproval != nil {
		cp := *h.RebootApproval
		resp.Reboot = &cp
	}
	if h.RebootResult != nil {
		cp := *h.RebootResult
		resp.RebootResult = &cp
	}
}

// 보고에 따른 감사 기록을 남기고 구형 에이전트의 보호 유지 여부를 응답에 반영합니다.
func (s *Server) writeHostReport(w http.ResponseWriter, hostID, ip string, req model.ReportRequest, resp model.ReportResponse, changes hostReportChanges) {
	if changes.firstID {
		s.audit("agent", "호스트 보고 id=%s 식별자_최초_기록=true %s", hostID, auditHostInfo(changes.hostname, req.Status.Kernel, ip, req.Info))
	}
	if changes.scheduledMOK != "" {
		s.audit("agent", "MOK 인증서 자동 예약 host=%s key=%s", hostID, changes.scheduledMOK)
	}
	if changes.blockedLegacy {
		writeErr(w, fail(http.StatusConflict, "배포 제외: 기존 보호를 유지하세요. 에이전트 갱신과 서명 설정 확인 필요"))
		return
	}
	if changes.kernelChanged {
		s.audit("agent", "%s 커널 변경 %s → %s", changes.hostname, changes.oldKernel, req.Status.TrackKey())
	}
	if changes.jumped != nil {
		s.audit("auto-kernel-jump", "%s 공식 커널 자동 점프 승인 요청 #%d %s → %s target=%s expires=%s", changes.hostname, changes.jumped.ID, changes.jumped.FromKernel, changes.jumped.Target.Kernel, changes.jumped.Target.ID, changes.jumped.ExpiresAt.Format(time.RFC3339))
	}
	if changes.rebootDone {
		s.audit("agent", "%s 재부팅 요청 처리 보고 (현재 kernel=%s, 오류=%q). 확인 후 kpctl host uncordon 하세요",
			changes.hostname, req.Status.Kernel, req.Status.Error)
	}
	writeJSON(w, http.StatusOK, resp)
}

// 자동 등록을 허용한 호스트에 실제로 예약된 키만 감사 기록으로 전달합니다.
func (s *Server) scheduleReportedMOK(st *State, h *model.Host, req model.ReportRequest, certs []model.SigningCert) string {
	fleetEnroll := s.cfg.AutoEnrollMOK && !req.ManualMOK && h.Status.Firmware == "uefi" &&
		h.Status.MOKListEmpty && !h.Status.MOKPending
	if !(req.AutoImportCert || fleetEnroll) || !hostSignatureRequired(h.Status) || s.signingConfig().Mode == "never" || h.RebootApproval != nil || h.RebootRequestID != 0 {
		return ""
	}
	var scheduledMOK string
	for _, cert := range certs {
		if !cert.Active || h.Status.EnrolledCerts[cert.ID] != "not_enrolled" {
			continue
		}
		if scheduled, warning, err := s.scheduleMOK(st, h, cert, false, ""); err != nil {
			h.Status.SecurityWarning = joinSecurityWarnings(h.Status.SecurityWarning, "MOK 자동 예약 미지원: 수동 등록 필요")
		} else if warning != "" {
			h.Status.SecurityWarning = joinSecurityWarnings(h.Status.SecurityWarning, warning)
		} else if scheduled {
			scheduledMOK = cert.ID
		}
	}
	return scheduledMOK
}

func (s *Server) shouldPrepareKernel(st *State, h *model.Host) bool {
	if r := h.KernelPrepareRequest; r != nil && (r.Kernel != h.Status.Kernel || r.FromTrack != "" && r.FromTrack != h.Status.TrackKey() || h.Status.BootTarget != nil) {
		h.KernelPrepareRequest = nil // 준비가 끝났거나 커널이 바뀜
	}
	if (!s.cfg.AutoPrepareKernel && h.KernelPrepareRequest == nil) || h.RebootPolicy != model.RebootDrain ||
		h.Status.BootTarget != nil || h.RebootApproval != nil || h.RebootRequestID != 0 ||
		h.Status.ManagementBlock() != "" ||
		model.IsHWESignature(h.Status.KernelSignature) {
		return false
	}
	if h.Status.Distribution != nil {
		req := h.KernelPrepareRequest
		if !h.Status.CanPrepareNative || req == nil || req.FromTrack != h.Status.TrackKey() {
			return false
		}
		k, ok := model.DistributionTrack(req.TargetTrack)
		return ok && model.NewerNativeABI(h.Status.Kernel, k.ABI)
	}
	if model.LTSForKernel(h.Status.Kernel) == nil {
		return false
	}
	// BootProblem 은 준비 기록이 없는 정상 상태에서도 설정됩니다. 손상 여부와
	// 실제 준비 가능 여부는 에이전트와 공식 커널 준비 도우미가 디스크에서 확인합니다.
	if manual := h.KernelPrepareRequest; manual != nil && manual.Kernel == h.Status.Kernel {
		return true
	}
	u := st.Upstream[h.Status.Kernel]
	return u != nil && strings.TrimSpace(u.Outside) != ""
}
