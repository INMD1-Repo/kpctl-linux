// 이 파일: 서명 키 설정과 이전 형식의 호환 규칙을 확인하고 공개 인증서를 읽습니다.
package controller

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"kpctl/internal/model"
)

// SigningKey는 키 식별자와 모듈 서명 명령, 호스트에 제공할 공개 인증서를 연결합니다.
type SigningKey struct {
	ID          string   `json:"id"`
	SignCommand []string `json:"sign_command"`
	Cert        string   `json:"cert,omitempty"`
	Active      bool     `json:"active"`
}

// SigningConfig는 어느 호스트에 서명이 필요한지와 사용할 키 목록을 정의합니다.
type SigningConfig struct {
	Mode string       `json:"mode"`
	Keys []SigningKey `json:"keys"`
}

func (c *Config) validateSigning() error {
	if c.Signing == nil {
		return nil
	}
	if c.SignCommand != nil {
		return fmt.Errorf("signing 과 sign_command 는 함께 사용할 수 없습니다")
	}
	if c.Signing.Mode == "" {
		c.Signing.Mode = "always"
	}
	if c.Signing.Mode != "always" && c.Signing.Mode != "when_required" && c.Signing.Mode != "never" {
		return fmt.Errorf("signing.mode 는 always, when_required, never 중 하나여야 합니다")
	}
	active := 0
	seen := map[string]bool{}
	for _, key := range c.Signing.Keys {
		if !model.ValidSigningKeyID(key.ID) || seen[key.ID] {
			return fmt.Errorf("서명 키 ID 가 잘못됐거나 중복됩니다: %q", key.ID)
		}
		seen[key.ID] = true
		if key.Active {
			active++
		}
		if c.Signing.Mode != "never" && len(key.SignCommand) == 0 {
			return fmt.Errorf("서명 키 %s 의 sign_command 가 필요합니다", key.ID)
		}
	}
	if active != 1 {
		return fmt.Errorf("signing.keys 의 active 키는 정확히 하나여야 합니다 (현재 %d)", active)
	}
	return nil
}

func (s *Server) signingConfig() SigningConfig {
	if s.cfg.Signing != nil {
		c := *s.cfg.Signing
		if c.Mode == "" {
			c.Mode = "always"
		}
		return c
	}
	c := SigningConfig{Mode: "always"}
	if len(s.cfg.SignCommand) > 0 {
		key := SigningKey{ID: "default", SignCommand: s.cfg.SignCommand, Active: true}
		for _, arg := range key.SignCommand {
			if strings.HasSuffix(arg, ".der") && !strings.Contains(arg, "{") {
				key.Cert = arg
			}
		}
		c.Keys = []SigningKey{key}
	}
	return c
}

func (s *Server) signingCerts() ([]model.SigningCert, error) {
	var certs []model.SigningCert
	for _, key := range s.signingConfig().Keys {
		if key.Cert == "" {
			continue
		}
		der, err := os.ReadFile(key.Cert)
		if err != nil {
			return nil, fmt.Errorf("서명 키 %s 인증서를 읽지 못했습니다", key.ID)
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			return nil, fmt.Errorf("서명 키 %s 인증서가 DER X.509 형식이 아닙니다", key.ID)
		}
		h := sha256.Sum256(der)
		pinned, initialized := s.signingCertSHA256[key.ID]
		if initialized && pinned == "" {
			return nil, fmt.Errorf("키 %s의 공개 DER를 준비한 뒤 컨트롤러를 재시작해 지문을 고정하세요", key.ID)
		}
		if pinned != "" && pinned != hex.EncodeToString(h[:]) {
			return nil, fmt.Errorf("서명 키 %s 인증서 변경 감지: 새 키 ID로 교체해야 합니다", key.ID)
		}
		certs = append(certs, model.SigningCert{ID: key.ID, SHA256: hex.EncodeToString(h[:]), DER: der, Active: key.Active})
	}
	return certs, nil
}
