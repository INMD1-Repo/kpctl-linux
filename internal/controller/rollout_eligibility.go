// 이 파일: 호스트의 서명 정책과 등록 키를 대조해 적용할 서명 사본 또는 제외 사유를 정합니다.
package controller

import (
	"kpctl/internal/model"
)

// hostSecurityPolicy는 이전 에이전트의 빈 신호도 공통 정책으로 정규화합니다.
func hostSecurityPolicy(status model.HostStatus) (bool, string) {
	required, warning := model.SignaturePolicy(status.SecureBoot, status.Lockdown, status.SigEnforce)
	return required || status.SignatureRequired, warning
}
func hostSignatureRequired(status model.HostStatus) bool {
	required, _ := hostSecurityPolicy(status)
	return required
}

// Older agents omitted all signing fields. An explicit "unknown" is still a report.
func reportedSigningStatus(h model.HostStatus) bool {
	return h.SignatureRequired || h.SecureBoot != "" || h.Lockdown != "" || h.SigEnforce != "" ||
		h.Firmware != "" || h.ModuleSHA256 != "" || len(h.EnrolledCerts) != 0 || h.MOKPending || h.MOKImport != nil
}

// rolloutEligibility는 키 선택과 제외 사유를 결정합니다.
func (s *Server) rolloutEligibility(h *model.Host, j *model.Job) model.RolloutEligibility {
	if reason := h.Status.ManagementBlock(); reason != "" {
		return model.RolloutEligibility{Status: "blocked_unsupported", Reason: reason}
	}
	if h.Status.Distribution != nil && j != nil && j.Status == model.JobReleased && !j.CandidateProofVerified {
		return model.RolloutEligibility{Status: "blocked_unverified", Reason: "과거 승인에 후보 본문 핀이 없습니다. 독립 candidate-proof로 누적본을 다시 승인하세요."}
	}
	result := model.RolloutEligibility{Status: "eligible"}
	required, warning := hostSecurityPolicy(h.Status)
	result.Warning = warning
	cfg := s.signingConfig()
	active := ""
	for _, key := range cfg.Keys {
		if key.Active {
			active = key.ID
		}
	}
	result.KeyID = active
	if !required {
		if j != nil && j.ActiveSigningKey != "" {
			result.KeyID = j.ActiveSigningKey
		}
		return result
	}
	if cfg.Mode == "never" {
		result.Status, result.Reason = "blocked_signing_disabled", "서명이 필요한 호스트: signing.mode=never로 배포 제외"
		result.Warning = result.Reason
		return result
	}
	if reportedSigningStatus(h.Status) {
		if len(cfg.Keys) == 0 {
			result.Status, result.Reason = "blocked_signing_disabled", "서명이 필요한 호스트: 컨트롤러 서명 키·명령 설정 필요"
			return result
		}
		if j != nil && len(j.SigningArtifacts) == 0 {
			result.Status, result.Reason = "blocked_artifact", "서명 사본을 확인할 수 없는 이전 작업: 새 누적 빌드·승인 필요"
			return result
		}
	}
	if h.Status.Distribution != nil {
		enrolled := false
		for _, key := range cfg.Keys {
			enrolled = enrolled || h.Status.EnrolledCerts[key.ID] == "enrolled"
		}
		if !enrolled {
			result.Status, result.Reason = "blocked_mok_missing", "배포용 MOK 등록 확인 필요"
			return result
		}
	}
	// 설치 해시와 키 등록 상태가 없는 이전 에이전트는 첫 적용부터 작업의 기본 사본을 씁니다.
	// 처음에는 현재 active, 적용 후에는 작업 기본 키를 고르면 같은 이름의 설치 SHA가 바뀝니다.
	if j != nil && h.Status.ModuleSHA256 == "" && len(h.Status.EnrolledCerts) == 0 {
		return s.legacySigningEligibility(j, result)
	}
	if retained, ok := installedSigningEligibility(h, j, cfg, active, result); ok {
		return retained
	}
	return enrolledSigningEligibility(h, j, cfg, active, result)
}

// 설치 해시가 없는 구형 에이전트에는 작업이 승인된 시점의 기본 사본을 유지합니다.
func (s *Server) legacySigningEligibility(j *model.Job, result model.RolloutEligibility) model.RolloutEligibility {
	if len(j.SigningArtifacts) > 0 {
		artifact, ok := j.SigningArtifacts[j.ActiveSigningKey]
		// 서명 설정을 생략한 기존 경로는 이름 없는 미서명 사본 하나를 기록합니다.
		// 이 호환 형식만 보존하며 이름 있는 키나 명시 signing의 unsigned는 허용하지 않습니다.
		legacyUnsigned := s.cfg.Signing == nil && len(s.cfg.SignCommand) == 0 && j.ActiveSigningKey == "" && len(j.SigningArtifacts) == 1 && artifact.KeyID == ""
		if !ok || !artifact.Signed && !legacyUnsigned {
			result.Status, result.Reason = "blocked_artifact", "기본 키의 서명 사본이 없어 새 누적 빌드·승인 필요"
			return result
		}
	}
	result.KeyID = j.ActiveSigningKey
	result.Warning = joinSecurityWarnings(result.Warning, "인증서 등록 상태와 설치 해시를 확인하지 못해 승인 작업의 기본 사본 배포 (이전 에이전트; active 키는 새 누적본부터 반영)")
	return result
}

// 같은 버전에서는 이미 설치한 해시와 일치하는 서명 사본을 우선합니다.
func installedSigningEligibility(h *model.Host, j *model.Job, cfg SigningConfig, active string, result model.RolloutEligibility) (model.RolloutEligibility, bool) {
	if j == nil || h.Status.Version != j.Version || j.Version == 0 {
		return result, false
	}
	for _, key := range cfg.Keys {
		artifact, ok := j.SigningArtifacts[key.ID]
		if ok && artifact.Signed && artifact.SHA256 == h.Status.ModuleSHA256 && (h.Status.EnrolledCerts[key.ID] == "enrolled" || h.Status.Distribution == nil && h.Status.EnrolledCerts[key.ID] != "not_enrolled") {
			result.KeyID = key.ID
			if h.Status.EnrolledCerts[key.ID] != "enrolled" {
				result.Warning = joinSecurityWarnings(result.Warning, "기존 서명 사본의 인증서 등록 상태 미확인")
			}
			if key.ID != active {
				result.Warning = joinSecurityWarnings(result.Warning, "동일 버전의 기존 서명 사본 유지: active 키는 새 누적본부터 반영")
			}
			return result, true
		}
	}
	return result, false
}

// 활성 키부터 호스트의 등록 상태와 작업별 사본을 확인해 배포 자격을 결정합니다.
func enrolledSigningEligibility(h *model.Host, j *model.Job, cfg SigningConfig, active string, result model.RolloutEligibility) model.RolloutEligibility {
	knownMissing := false
	enrolledWithoutArtifact := false
	unknown := len(cfg.Keys) == 0
	candidates := []string{active}
	for _, key := range cfg.Keys {
		if key.ID != active {
			candidates = append(candidates, key.ID)
		}
	}
	for _, id := range candidates {
		switch h.Status.EnrolledCerts[id] {
		case "enrolled":
			if j != nil && len(j.SigningArtifacts) > 0 {
				if artifact, ok := j.SigningArtifacts[id]; !ok || !artifact.Signed {
					enrolledWithoutArtifact = true
					continue
				}
			}
			if j != nil && h.Status.Version == j.Version && h.Status.ModuleSHA256 != "" {
				if artifact, ok := j.SigningArtifacts[id]; ok && artifact.SHA256 != h.Status.ModuleSHA256 {
					result.Status, result.Reason = "blocked_artifact", "동일 버전의 서명 사본 교체 대신 새 누적본 빌드·승인 필요"
					return result
				}
			}
			result.KeyID = id
			return result
		case "not_enrolled":
			knownMissing = true
		default:
			unknown = true
		}
	}
	if enrolledWithoutArtifact {
		result.Status, result.Reason = "blocked_artifact", "등록된 키의 서명 사본이 없어 재승인 필요"
		return result
	}
	if unknown {
		if j != nil && len(j.SigningArtifacts) > 0 {
			if artifact, ok := j.SigningArtifacts[active]; !ok || !artifact.Signed {
				result.Status, result.Reason = "blocked_artifact", "active 키의 서명 사본이 없어 새 누적 빌드·승인 필요"
				return result
			}
			if h.Status.Version == j.Version && h.Status.ModuleSHA256 != "" && j.SigningArtifacts[active].SHA256 != h.Status.ModuleSHA256 {
				result.Status, result.Reason = "blocked_artifact", "동일 버전의 서명 사본 교체 대신 새 누적본 빌드·승인 필요"
				return result
			}
		}
		result.Warning = joinSecurityWarnings(result.Warning, "인증서 등록 상태를 확인하지 못해 active 사본 배포 (이전 에이전트 포함)")
		return result
	}
	if knownMissing {
		result.Status, result.Reason, result.KeyID = "blocked_mok_missing", "MOK 등록 필요", ""
		if h.Status.MOKPending {
			result.Reason = "다음 계획된 재부팅 때 콘솔에서 MOK 승인 필요"
		}
		return result
	}
	result.Status, result.Reason = "blocked_artifact", "등록된 키의 서명 사본이 없어 재승인 필요"
	return result
}

func joinSecurityWarnings(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "; " + b
}
