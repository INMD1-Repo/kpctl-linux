// 이 파일: 공통 서명 정책, 공개 인증서, MOK 등록 예약과 배포 자격 보고.
package model

import (
	"regexp"
	"strings"
	"time"
)

var signingKeyID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ValidSigningKeyID는 서명 키를 참조할 때 허용되는 ID 형식을 검사합니다.
func ValidSigningKeyID(id string) bool { return signingKeyID.MatchString(id) }

// SignaturePolicy는 비어 있거나 읽지 못한 신호도 서명 필요로 판단합니다.
// BIOS에서도 lockdown 또는 CONFIG_MODULE_SIG_FORCE가 서명을 요구할 수 있습니다.
func SignaturePolicy(secureBoot, lockdown, sigEnforce string) (required bool, warning string) {
	var missing []string
	for _, signal := range []struct {
		name, value string
		known       []string
	}{
		{"secure_boot", secureBoot, []string{"on", "off"}},
		{"lockdown", lockdown, []string{"none", "integrity", "confidentiality"}},
		{"sig_enforce", sigEnforce, []string{"on", "off"}},
	} {
		known := false
		for _, value := range signal.known {
			known = known || signal.value == value
		}
		if !known {
			missing = append(missing, signal.name)
		}
	}
	required = secureBoot == "on" || lockdown == "integrity" || lockdown == "confidentiality" || sigEnforce == "on" || len(missing) > 0
	if len(missing) > 0 {
		warning = strings.Join(missing, ", ") + " 상태를 읽지 못해 서명 필요로 판단"
	}
	return
}

// SigningCert는 호스트에 배포할 공개 인증서와 지문 및 활성 여부를 전달합니다.
type SigningCert struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	DER    []byte `json:"der"`
	Active bool   `json:"active"`
}

// MOKImportRequest는 호스트에서 등록을 예약할 키와 인증 정보를 지정합니다.
type MOKImportRequest struct {
	ID           string `json:"id"`
	KeyID        string `json:"key_id"`
	PasswordHash string `json:"password_hash"`
}

// MOKImportResult는 어떤 키의 등록 요청을 처리했는지 결과를 보고합니다.
type MOKImportResult struct {
	ID          string `json:"id"`
	KeyID       string `json:"key_id"`
	Status      string `json:"status"`
	Detail      string `json:"detail,omitempty"`
	PasswordSet bool   `json:"password_set,omitempty"` // This request performed the import.
}

// SigningArtifact는 동일한 모듈 이름을 유지하면서 키별 바이트와 해시를 고정합니다.
type SigningArtifact struct {
	KeyID  string        `json:"key_id"`
	File   string        `json:"file"`
	SHA256 string        `json:"sha256"`
	Signed bool          `json:"signed"`
	VMTest *VMTestResult `json:"vm_test,omitempty"`
}

// RolloutEligibility는 호스트의 서명 키를 고려한 배포 자격과 판단 사유를 담습니다.
type RolloutEligibility struct {
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
	KeyID   string `json:"key_id,omitempty"`
	Warning string `json:"warning,omitempty"`
}

// ExcludedHost는 배포에서 제외된 호스트와 그 사유를 식별합니다.
type ExcludedHost struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Reason   string `json:"reason"`
}

// SigningKeyInfo는 서명 키의 인증서 지문과 만료 시각 및 등록 호스트 수를 표시합니다.
type SigningKeyInfo struct {
	ID            string     `json:"id"`
	Active        bool       `json:"active"`
	CertSHA256    string     `json:"cert_sha256,omitempty"`
	CertSHA1      string     `json:"cert_sha1,omitempty"` // MokManager의 인증서 지문과 대조하는 표시용 값
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	EnrolledHosts int        `json:"enrolled_hosts"`
	Warning       string     `json:"warning,omitempty"`
}

// SigningStatus는 서명 모드와 사용 가능한 키들의 운영 상태를 전달합니다.
type SigningStatus struct {
	Mode     string           `json:"mode"`
	Keys     []SigningKeyInfo `json:"keys"`
	Warnings []string         `json:"warnings,omitempty"`
}
