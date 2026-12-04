// 이 파일: 관리형 서명 키 복구와 호스트의 자동 MOK 등록 조건을 시험합니다.
package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"kpctl/internal/model"
)

func TestManagedSigningDefaultAndIdentityRecovery(t *testing.T) {
	dir := t.TempDir()
	cfg, err := ParseConfig([]byte(fmt.Sprintf(`{"admin_tokens":{"ops":"example-admin-token-0123456789"},"builder_token":"example-builder-token-0123456789","data_dir":%q,"sign_command":[]}`, dir)))
	if err != nil || !cfg.AutoSigningKey || !cfg.AutoEnrollMOK {
		t.Fatalf("default config: %v", err)
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := s.signingCerts()
	if err != nil || len(certs) != 1 || !certs[0].Active || certs[0].ID != managedSigningID {
		t.Fatal("missing managed certificate", err)
	}
	pin := certs[0].SHA256
	again, err := NewServer(cfg)
	if err != nil || again.signingCertSHA256[managedSigningID] != pin || cfg.Signing != nil {
		t.Fatal("managed identity changed on restart", err)
	}
	// The exact same DER must verify module signatures with no target headers.
	if _, err := os.Stat(managedModuleSigner()); err == nil {
		module := filepath.Join(dir, "fixture.ko")
		data := []byte("fixture module payload")
		if err := os.WriteFile(module, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := signModule(s.signingConfig().Keys[0], testKernel, module, signingBytesSHA256(data), certs[0].DER); err != nil {
			t.Fatal(err)
		}
	}
	keyDir := filepath.Join(dir, "signing", managedSigningID)
	if err := os.Rename(keyDir, keyDir+".backup"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(cfg); err == nil {
		t.Fatal("regenerated a missing pinned key")
	}
	if _, err := os.Lstat(keyDir); !os.IsNotExist(err) {
		t.Fatal("created a replacement key before checking its pin")
	}
}

func TestFleetEnrollmentRequiresMissingKeyAndEmptyMokNew(t *testing.T) {
	s, _ := rebootFixture(t)
	s.cfg.AutoEnrollMOK = true
	key := testSigningKey(t, "prod", true)
	s.cfg.Signing = &SigningConfig{Mode: "always", Keys: []SigningKey{key}}
	if err := s.initSigning(); err != nil {
		t.Fatal(err)
	}
	report := func(req model.ReportRequest) model.ReportResponse {
		t.Helper()
		var r model.ReportResponse
		if err := json.Unmarshal([]byte(agentRebootAPI(t, s, "/api/agent/report", req, http.StatusOK)), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	base := model.HostStatus{Kernel: testKernel, Firmware: "uefi", SecureBoot: "on", Lockdown: "integrity", SigEnforce: "off", MOKListEmpty: true}
	first := report(model.ReportRequest{Status: base})
	if len(first.SigningCerts) != 1 || first.SigningCerts[0].ID != key.ID || first.MOKImport != nil {
		t.Fatal("first report must receive the public certificate")
	}
	base.EnrolledCerts = map[string]string{key.ID: "not_enrolled"}
	for _, tc := range []string{"bios", "disabled", "enrolled", "firmware db", "unknown", "pending", "unconfirmed list", "manual", "never"} {
		r := model.ReportRequest{Status: base}
		switch tc {
		case "bios":
			r.Status.Firmware = "bios"
		case "disabled":
			r.Status.SecureBoot, r.Status.Lockdown = "off", "none"
		case "enrolled", "unknown":
			r.Status.EnrolledCerts = map[string]string{key.ID: tc}
		case "firmware db":
			r.Status.EnrolledCerts = map[string]string{key.ID: "in_db"}
		case "pending":
			r.Status.MOKPending = true
		case "unconfirmed list":
			r.Status.MOKListEmpty = false
		case "manual":
			r.ManualMOK = true
		case "never":
			s.cfg.Signing.Mode = "never"
		}
		if report(r).MOKImport != nil {
			t.Fatal("unexpected enrollment", tc)
		}
	}
	s.cfg.Signing.Mode = "always"
	req := model.ReportRequest{Status: base}
	scheduled := report(req)
	if scheduled.MOKImport == nil || scheduled.MOKImport.KeyID != key.ID || scheduled.Reboot != nil || scheduled.RebootID != 0 {
		t.Fatal("missing isolated fleet MOK request")
	}
	repeated := report(req)
	if repeated.MOKImport == nil || repeated.MOKImport.ID != scheduled.MOKImport.ID {
		t.Fatal("duplicate automatic reservation")
	}
	req.Status.MOKPending, req.Status.MOKListEmpty = true, false
	req.Status.MOKImport = &model.MOKImportResult{ID: scheduled.MOKImport.ID, KeyID: key.ID, Status: "pending"}
	r := report(req)
	result := currentMOK(s, "node").Result
	if r.MOKImport != nil || result == nil || result.Status != "pending" {
		t.Fatal("pending result should settle the request")
	}
}
