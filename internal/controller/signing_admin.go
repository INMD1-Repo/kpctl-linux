// 이 파일: 공개 서명 키 상태를 조회하고 인증서 만료와 제거 시 위험을 감사 기록에 남깁니다.
package controller

import (
	"crypto/sha1"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"kpctl/internal/model"
)

func (s *Server) signingStatus() model.SigningStatus { return s.signingStatusAt(time.Now()) }

func (s *Server) signingStatusAt(now time.Time) model.SigningStatus {
	cfg := s.signingConfig()
	status := model.SigningStatus{Mode: cfg.Mode, Keys: []model.SigningKeyInfo{}}
	configured := map[string]bool{}
	for _, key := range cfg.Keys {
		configured[key.ID] = true
		info := model.SigningKeyInfo{ID: key.ID, Active: key.Active}
		pin, pinned := s.signingCertSHA256[key.ID]
		if key.Cert != "" {
			der, err := os.ReadFile(key.Cert)
			if err != nil {
				info.Warning = "인증서를 읽지 못했습니다"
			} else if cert, err := x509.ParseCertificate(der); err != nil {
				info.Warning = "DER 인증서를 해석하지 못했습니다"
			} else if pin != "" && signingBytesSHA256(der) != pin {
				info.Warning = "서명 키의 공개 인증서가 고정된 지문과 다릅니다"
			} else {
				if pin != "" {
					info.CertSHA256 = pin
					// SHA-1 is only the display format of some MokManager versions.
					info.CertSHA1 = strings.ReplaceAll(fmt.Sprintf("% X", sha1.Sum(der)), " ", ":")
				}
				info.ExpiresAt = &cert.NotAfter
				if !cert.NotAfter.After(now.Add(30 * 24 * time.Hour)) {
					info.Warning = "인증서 만료가 30일 이내입니다"
				}
			}
		}
		if cfg.Mode != "never" && len(key.SignCommand) > 0 && key.Cert == "" {
			info.Warning = joinSecurityWarnings(info.Warning, "서명 승인 불가: 서명자의 공개 DER를 signing.keys[].cert에 지정하세요")
		}
		if pinned && pin == "" {
			info.Warning = joinSecurityWarnings(info.Warning, "공개 DER 복구 후 컨트롤러 재시작 필요: 지문 고정 전 서명 승인·인증서 배포 보류")
		}
		status.Keys = append(status.Keys, info)
	}
	s.store.View(func(st *State) {
		for _, h := range st.Hosts {
			configuredEnrolled := false
			var removed []string
			for keyID, enrollment := range h.Status.EnrolledCerts {
				if enrollment != "enrolled" {
					continue
				}
				if configured[keyID] {
					configuredEnrolled = true
				} else {
					removed = append(removed, keyID)
				}
			}
			for i := range status.Keys {
				if h.Status.EnrolledCerts[status.Keys[i].ID] == "enrolled" {
					status.Keys[i].EnrolledHosts++
				}
			}
			if len(removed) > 0 && !configuredEnrolled {
				sort.Strings(removed)
				status.Warnings = append(status.Warnings, fmt.Sprintf("%s: 등록된 옛 키 %s가 설정에서 빠졌습니다. 현재 키가 미등록이면 blocked_mok_missing으로 배포 제외됩니다", h.Hostname, strings.Join(removed, ", ")))
			}
		}
	})
	sort.Strings(status.Warnings)
	return status
}

// initSigning은 재시작 때에도 만료·옛 키 제거 위험을 감사 기록에 남깁니다.
func (s *Server) initSigning() error {
	certs, certErr := s.signingCerts()
	if certErr != nil {
		if s.cfg.Signing != nil {
			return certErr
		}
		// 기존 sign_command의 .der 추정은 추가 메타데이터 수집입니다.
		// 예전 설정에서 읽지 못하던 경로를 새 시작 실패 조건으로 바꾸지 않습니다.
		s.audit("signing", "기존 서명 설정의 인증서 확인 실패: %s", certErr)
	}
	current := map[string]string{}
	for _, cert := range certs {
		current[cert.ID] = cert.SHA256
	}
	if err := s.store.Update(func(st *State) error {
		for id, sum := range current {
			if pinned := st.SigningCertSHA256[id]; pinned != "" && pinned != sum {
				return fmt.Errorf("서명 키 %s의 인증서 내용이 바뀌었습니다. 이전 호스트 등록 상태를 재사용할 수 없으므로 새 key ID를 사용하세요", id)
			}
		}
		// 삭제한 ID도 보존하여 이후 같은 이름으로 다른 인증서를 등록하지 못하게 합니다.
		pins := map[string]string{}
		for id, sum := range st.SigningCertSHA256 {
			pins[id] = sum
		}
		for id, sum := range current {
			pins[id] = sum
		}
		st.SigningCertSHA256 = pins
		return nil
	}); err != nil {
		return err
	}
	s.signingCertSHA256 = map[string]string{}
	s.store.View(func(st *State) {
		for id, sum := range st.SigningCertSHA256 {
			s.signingCertSHA256[id] = sum
		}
	})
	if certErr != nil && s.signingCertSHA256["default"] == "" {
		// The inferred legacy DER was unavailable during startup. Pin it on
		// the next restart before distributing or signing under this ID.
		s.signingCertSHA256["default"] = ""
	}
	s.auditSigningWarnings(s.signingStatus())
	return nil
}

func (s *Server) handleSigningList(w http.ResponseWriter, r *http.Request, who string) {
	writeJSON(w, http.StatusOK, s.signingStatus())
}

// auditSigningWarnings는 장기 실행 중 만료 경계 진입도 감시하고 같은 경고의 로그 반복을 막습니다.
func (s *Server) auditSigningWarnings(status model.SigningStatus) {
	next := map[string]string{}
	for _, key := range status.Keys {
		if key.Warning != "" {
			next["key:"+key.ID] = "서명 키 " + key.ID + ": " + key.Warning
		}
	}
	for _, warning := range status.Warnings {
		next["fleet:"+warning] = warning
	}
	s.signingWarningMu.Lock()
	var changed []string
	for id, warning := range next {
		if s.signingWarnings[id] != warning {
			changed = append(changed, warning)
		}
	}
	s.signingWarnings = next
	s.signingWarningMu.Unlock()
	sort.Strings(changed)
	for _, warning := range changed {
		s.audit("signing", "%s", warning)
	}
}
