// 이 파일: 에이전트 등록·보고의 식별자 검증과 감사 기록을 시험합니다.
package controller

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kpctl/internal/model"
)

func agentRequest(t *testing.T, s *Server, path, token, addr string, body any, want int) []byte {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/agent/"+path, bytes.NewReader(data))
	req.RemoteAddr = addr
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s = %d, want %d: %s", path, rec.Code, want, rec.Body)
	}
	return rec.Body.Bytes()
}

func TestAgentEnrollmentAndReportIdentity(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	s.cfg.EnrollTokens = []EnrollToken{{Name: "test", Token: "enroll-token", Ring: 2, RebootPolicy: model.RebootDrain}}
	info := &model.AgentInfo{Kernel: testKernel, OS: "ubuntu", OSVersion: "24.04", Arch: "amd64",
		MachineID: strings.Repeat("a", 64), AgentVersion: "v1", KernelSignature: "Ubuntu 6.8.0-85.85-generic 6.8.12",
		Firmware: "bios", SecureBoot: "off"}
	reg := model.RegisterRequest{EnrollToken: "enroll-token", Hostname: "host-01", Kernel: testKernel}
	register := func(want int) model.RegisterResponse {
		t.Helper()
		data := agentRequest(t, s, "register", "", "[::ffff:192.0.2.1]:8200", reg, want)
		var resp model.RegisterResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	legacy := register(200)
	if err := s.store.Update(func(st *State) error {
		h := st.Hosts[legacy.HostID]
		if h.Info != nil || h.RegisteredFrom != "192.0.2.1" {
			t.Fatal("unexpected legacy host", h)
		}
		h.Ring, h.RebootPolicy, h.Cordoned = 1, model.RebootNever, true
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	reg.Info = info
	bound := register(200)
	same := register(200)
	if bound.HostID == same.HostID || same.Warning != "" {
		t.Fatalf("re-enroll: %+v", same)
	}
	status := callAPI(t, s, "GET", "/api/status", "", 200)
	var st model.StatusResponse
	if err := json.Unmarshal([]byte(status), &st); err != nil {
		t.Fatal(err)
	}
	h := st.Hosts[0]
	if len(st.Hosts) != 1 || h.ID != same.HostID || h.Ring != 1 || !h.Cordoned || h.RebootPolicy != model.RebootNever ||
		h.Info == nil || *h.Info != *info || h.Addr != h.RegisteredFrom || h.Addr != "192.0.2.1" ||
		h.Status.KernelSignature != info.KernelSignature || h.Status.Firmware != "bios" || h.Status.SecureBoot != "off" || !h.Status.SignatureRequired {
		t.Fatalf("unexpected pre-report status: %+v", h)
	}
	for _, missing := range []*model.AgentInfo{nil, {OS: "ubuntu"}} {
		reg.Info = missing
		data := agentRequest(t, s, "register", "", "192.0.2.2:8100", reg, 409)
		if !strings.Contains(string(data), "기계 식별자 없음") || !strings.Contains(string(data), "kpctl host delete host-01") {
			t.Fatalf("missing reinstallation guidance: %s", data)
		}
		if s.hostIDByToken(same.HostToken) != same.HostID {
			t.Fatal("rejected downgrade changed the original token")
		}
		s.store.View(func(st *State) {
			h := st.Hosts[same.HostID]
			if len(st.Hosts) != 1 || h == nil || h.Info == nil || *h.Info != *info || !h.Cordoned || h.Ring != 1 {
				t.Fatalf("rejected downgrade changed the registered host: %+v", h)
			}
		})
	}
	other := *info
	other.MachineID = strings.Repeat("b", 64)
	reg.Info = &other
	if got := register(409); got.HostToken != "" {
		t.Fatal("rejected registration issued a token")
	}

	reg.Info, reg.Hostname = info, "renamed-01"
	if warning := register(200).Warning; !strings.Contains(warning, "동일 기계 식별자") {
		t.Fatal("missing duplicate warning", warning)
	}
	report := model.ReportRequest{Info: &other, Status: model.HostStatus{Kernel: testKernel}}
	addr := "[2001:db8::5]:3000"
	agentRequest(t, s, "report", same.HostToken, addr, report, 409)
	report.Info.Kernel = "mismatch"
	agentRequest(t, s, "report", same.HostToken, addr, report, 400)
	s.store.View(func(st *State) {
		h := st.Hosts[same.HostID]
		if h.Addr != "192.0.2.1" || *h.Info != *info || h.Status.Firmware != "bios" {
			t.Fatal("rejected report modified the binding", h)
		}
	})
	report.Info = info
	report.Info.AgentVersion = "v2"
	agentRequest(t, s, "report", same.HostToken, addr, report, 200)
	report.Info.MachineID = ""
	agentRequest(t, s, "report", same.HostToken, addr, report, 200)
	report.Info = nil
	agentRequest(t, s, "report", same.HostToken, addr, report, 200)
	s.store.View(func(st *State) {
		h := st.Hosts[same.HostID]
		if h.Info.AgentVersion != "v2" || h.Info.MachineID != strings.Repeat("a", 64) || h.Addr != "2001:db8::5" || h.RegisteredFrom != "192.0.2.1" {
			t.Fatal("unexpected report identity", h)
		}
	})
	audit, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"info=없음(구버전)", "식별자_최초_기록=true", "등록 거부: 기계 식별자 불일치", "보고 거부: 기계 식별자 불일치", "동일 기계 식별자", "machine=aaaaaaaaaaaa", "os=ubuntu/24.04", "arch=amd64", "agent=v1"} {
		if !strings.Contains(string(audit), part) {
			t.Errorf("missing audit evidence %q", part)
		}
	}
	if strings.Contains(string(audit), strings.Repeat("a", 13)) {
		t.Error("audit exposed more than the digest prefix")
	}
}

func TestUnauthenticatedEnrollmentDoesNotWriteAudit(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	for body, want := range map[string]int{`{"hostname":`: 400, `{"enroll_token":"invalid","hostname":"test","kernel":"bad"}`: 401} {
		req := httptest.NewRequest("POST", "/api/agent/register", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("got %d, want %d", rec.Code, want)
		}
	}
	if data, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "audit.log")); !os.IsNotExist(err) && (err != nil || len(data) != 0) {
		t.Fatalf("unexpected unauthenticated audit output: %q, %v", data, err)
	}
}

func TestReportAuditsFirstBindingAfterSave(t *testing.T) {
	for _, legacy := range []struct {
		name string
		info *model.AgentInfo
	}{{"no-info", nil}, {"no-id", &model.AgentInfo{OS: "ubuntu"}}} {
		t.Run(legacy.name, func(t *testing.T) {
			s := newAutoServer(t, AutoRollout{})
			s.cfg.EnrollTokens = []EnrollToken{{Name: "test", Token: "token"}}
			addr := "192.0.2.4:80"
			req := model.RegisterRequest{Hostname: legacy.name, Kernel: testKernel, EnrollToken: "token", Info: legacy.info}
			data := agentRequest(t, s, "register", "", addr, req, 200)
			var registered model.RegisterResponse
			if err := json.Unmarshal(data, &registered); err != nil {
				t.Fatal(err)
			}

			report := model.ReportRequest{Status: model.HostStatus{Kernel: testKernel}, Info: &model.AgentInfo{MachineID: strings.Repeat("d", 64)}}
			statePath := s.store.path
			s.store.path = filepath.Join(t.TempDir(), "missing-directory", "state.json")
			agentRequest(t, s, "report", registered.HostToken, addr, report, 500)
			s.store.path = statePath
			s.store.View(func(st *State) {
				if id := machineID(st.Hosts[registered.HostID].Info); id != "" {
					t.Fatal("failed save published a binding", id)
				}
			})
			for n := 0; n < 2; n++ {
				agentRequest(t, s, "report", registered.HostToken, addr, report, 200)
			}
			audit, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "audit.log"))
			if err != nil {
				t.Fatal(err)
			}
			want := "호스트 보고 id=" + registered.HostID + " 식별자_최초_기록=true"
			if strings.Count(string(audit), want) != 1 || strings.Contains(string(audit), "보고 거부") || !strings.Contains(string(audit), "machine=dddddddddddd") {
				t.Fatalf("unexpected first-binding audit: %s", audit)
			}
		})
	}
}

func TestInvalidAgentInfo(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	s.cfg.EnrollTokens = []EnrollToken{{Name: "test", Token: "enroll-token"}}
	base := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-3", BuildID: strings.Repeat("b", 40)}
	for name, change := range map[string]func(*model.AgentInfo){
		"digest":    func(i *model.AgentInfo) { i.MachineID = strings.Repeat("F", 64) },
		"os":        func(i *model.AgentInfo) { i.OS = "debian\nspoof" },
		"version":   func(i *model.AgentInfo) { i.AgentVersion = "a b" },
		"pretty":    func(i *model.AgentInfo) { i.PrettyName = strings.Repeat("x", 129) },
		"signature": func(i *model.AgentInfo) { i.KernelSignature = "a\x00" },
		"identity":  func(i *model.AgentInfo) { i.IdentityError = "bad\rline" },
		"kernel":    func(i *model.AgentInfo) { i.Kernel = testKernel },
		"abi":       func(i *model.AgentInfo) { i.Distribution.ABI = testKernel },
		"release":   func(i *model.AgentInfo) { i.Distribution.Release = "13" },
		"distro":    func(i *model.AgentInfo) { i.Distribution.Distro = "ubuntu" },
		"arch":      func(i *model.AgentInfo) { i.Distribution.Arch = "arm64" },
		"package":   func(i *model.AgentInfo) { i.Distribution.Version = "1\ninjected" },
		"family":    func(i *model.AgentInfo) { i.OS, i.Distribution = "ubuntu", nil },
	} {
		t.Run(name, func(t *testing.T) {
			d := base
			i := model.AgentInfo{Kernel: d.ABI, OS: d.Distro, OSVersion: d.Release, Arch: d.Arch, Distribution: &d}
			change(&i)
			reg := model.RegisterRequest{EnrollToken: "enroll-token", Hostname: "fixture", Kernel: base.ABI, Info: &i}
			agentRequest(t, s, "register", "", "192.0.2.9:80", reg, 400)
		})
	}
	if err := validateAgentInfo(&model.AgentInfo{OS: "debian"}, testKernel); err == nil {
		t.Error("accepted an Ubuntu kernel from Debian")
	}
}

func TestEnrollmentWarningsAndBuilderFamilies(t *testing.T) {
	s := newAutoServer(t, AutoRollout{})
	s.cfg.EnrollTokens = []EnrollToken{{Name: "test", Token: "token"}}
	debian12 := model.DistributionKernel{Distro: "debian", Release: "12", Arch: "amd64", ABI: "6.1.0-57-amd64", Version: "6.1.192-3", BuildID: strings.Repeat("c", 40)}
	debian13 := model.DistributionKernel{Distro: "debian", Release: "13", Arch: "amd64", ABI: "6.12.118+deb13-amd64", Version: "6.12.118-1", BuildID: strings.Repeat("e", 40)}
	for _, tc := range []struct {
		name    string
		info    model.AgentInfo
		warning string
	}{
		{"bookworm", model.AgentInfo{OS: "debian", Distribution: &debian12, Kernel: debian12.ABI}, ""},
		{"trixie", model.AgentInfo{OS: "debian", Distribution: &debian13, Kernel: debian13.ABI}, "Debian 13"},
		{"ga", model.AgentInfo{OS: "ubuntu", Kernel: testKernel}, ""},
		{"custom", model.AgentInfo{Kernel: "custom", KernelSignature: "Ubuntu 1.2-generic 1.2"}, ""},
		{"hwe", model.AgentInfo{OS: "ubuntu", Kernel: testKernel, KernelSignature: "Ubuntu 6.8.0-85.85~22.04.1-generic 6.8.12"}, "HWE"},
		{"aws", model.AgentInfo{OS: "ubuntu", Kernel: "6.8.0-85-aws", IdentityError: "unsupported Ubuntu kernel"}, "unsupported Ubuntu kernel"},
		{"arm", model.AgentInfo{OS: "debian", Kernel: "6.1.0-57-arm64", Distribution: &model.DistributionKernel{Distro: "debian", ABI: "6.1.0-57-arm64", Arch: "arm64"}, IdentityError: "unsupported architecture"}, "unsupported architecture"},
	} {
		req := model.RegisterRequest{EnrollToken: "token", Hostname: tc.name, Kernel: tc.info.Kernel, Info: &tc.info}
		data := agentRequest(t, s, "register", "", "192.0.2.1:80", req, 200)
		var resp model.RegisterResponse
		if err := json.Unmarshal(data, &resp); err != nil || !strings.Contains(resp.Warning, tc.warning) || tc.warning == "" && resp.Warning != "" {
			t.Fatalf("%s: %s", tc.name, data)
		}
	}
	for _, tc := range []struct {
		query         string
		count, native int
	}{{"", 3, 0}, {"?family=ubuntu", 3, 0}, {"?family=distribution", 2, 2}, {"?family=all", 5, 2}} {
		data := callBuilderAPI(t, s, "GET", "/api/builder/kernels"+tc.query, "", 200)
		var items model.HostKernelsResponse
		if err := json.Unmarshal([]byte(data), &items); err != nil {
			t.Fatal(err)
		}
		native := 0
		for _, hk := range items.Kernels {
			if model.IsDistributionKernelKey(hk.Kernel) {
				native++
			}
		}
		if len(items.Kernels) != tc.count || native != tc.native {
			t.Errorf("%s: %s", tc.query, data)
		}
	}
	callBuilderAPI(t, s, "GET", "/api/builder/kernels?family=bogus", "", 400)
}
