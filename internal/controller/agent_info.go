// 이 파일: 에이전트가 보낸 기본정보 검증과 등록 감사 기록.
package controller

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"unicode"

	"kpctl/internal/model"
)

var infoToken = regexp.MustCompile(`^[A-Za-z0-9._+~:-]+$`)

func remoteIP(remote string) string {
	addr, _, err := net.SplitHostPort(remote)
	if err != nil {
		addr = remote
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return addr
}

func validateAgentInfo(i *model.AgentInfo, kernel string) error {
	if i == nil {
		return nil
	}
	if i.MachineID != "" && !sha256Hex.MatchString(i.MachineID) {
		return fail(http.StatusBadRequest, "machine_id 는 소문자 64자리 16진수여야 합니다")
	}
	if len(kernel) > 256 || !validKernel(kernel) {
		return fail(http.StatusBadRequest, "실행 커널 이름이 잘못됐습니다")
	}
	type field struct {
		name, value string
		limit       int
	}
	tokens := []field{
		{"os", i.OS, 64}, {"os_version", i.OSVersion, 64}, {"codename", i.Codename, 64},
		{"arch", i.Arch, 32}, {"agent_version", i.AgentVersion, 128}, {"agent_commit", i.AgentCommit, 64},
		{"firmware", i.Firmware, 16}, {"secure_boot", i.SecureBoot, 16}, {"virt", i.Virt, 64},
	}
	d := i.Distribution
	if d != nil {
		tokens = append(tokens, field{"distribution.distro", d.Distro, 64}, field{"distribution.release", d.Release, 64},
			field{"distribution.arch", d.Arch, 32}, field{"distribution.version", d.Version, 128}, field{"distribution.build_id", d.BuildID, 128})
	}
	for _, f := range tokens {
		if len(f.value) > f.limit || f.value != "" && !infoToken.MatchString(f.value) {
			return fail(http.StatusBadRequest, "%s 기본정보의 형식 또는 길이가 잘못됐습니다", f.name)
		}
	}
	for _, f := range []field{
		{"pretty_name", i.PrettyName, model.AgentPrettyNameMaxBytes}, {"kernel_signature", i.KernelSignature, model.AgentKernelSignatureMaxBytes},
		{"kernel_version", i.KernelVersion, model.AgentKernelVersionMaxBytes}, {"identity_error", i.IdentityError, model.AgentIdentityErrorMaxBytes},
	} {
		if len(f.value) > f.limit || strings.IndexFunc(f.value, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return fail(http.StatusBadRequest, "%s 기본정보에 허용되지 않는 문자나 길이가 있습니다", f.name)
		}
	}
	if i.Kernel != "" && i.Kernel != kernel {
		return fail(http.StatusBadRequest, "기본정보의 커널이 실행 커널과 다릅니다")
	}
	if d != nil && (d.ABI != kernel || i.OS != "" && d.Distro != i.OS || i.OSVersion != "" && d.Release != i.OSVersion || i.Arch != "" && d.Arch != i.Arch) {
		return fail(http.StatusBadRequest, "배포판 식별정보가 실행 커널 또는 호스트 기본정보와 다릅니다")
	}
	if i.OS == "ubuntu" && model.IsDistributionKernelKey(kernel) || i.OS == "debian" && model.IsUbuntuKernelKey(kernel) {
		return fail(http.StatusBadRequest, "OS와 커널 계열 불일치")
	}
	return nil
}

// Reports repeat several identity fields in status. Accept optional fields from
// either section, and reject conflicting copies before using status for rollout.
func validateReportInfo(req *model.ReportRequest) error {
	i, st := req.Info, &req.Status
	if !model.ValidPCIDevices(st.PCIDevices) {
		return fail(http.StatusBadRequest, "PCI 장치 식별자·드라이버·인터페이스를 확인하세요")
	}
	if i == nil {
		return nil
	}
	for _, pair := range [][2]*string{
		{&i.KernelSignature, &st.KernelSignature}, {&i.IdentityError, &st.IdentityError},
		{&i.Firmware, &st.Firmware}, {&i.SecureBoot, &st.SecureBoot},
	} {
		a, b := pair[0], pair[1]
		switch {
		case *a == "":
			*a = *b
		case *b == "":
			*b = *a
		case *a != *b:
			return fail(http.StatusBadRequest, "보고 상태와 호스트 기본정보가 서로 다릅니다")
		}
	}
	switch {
	case i.Distribution == nil:
		i.Distribution = st.Distribution
	case st.Distribution == nil:
		st.Distribution = i.Distribution
	case *i.Distribution != *st.Distribution:
		return fail(http.StatusBadRequest, "보고 상태와 기본정보의 배포판 식별정보가 서로 다릅니다")
	}
	return validateAgentInfo(i, st.Kernel)
}

func machineID(i *model.AgentInfo) string {
	if i == nil {
		return ""
	}
	return i.MachineID
}

func checkRegistrationMachine(old *model.Host, incomingID string) error {
	boundID := machineID(old.Info)
	if boundID == "" || boundID == incomingID {
		return nil
	}
	reason := "기계 식별자 불일치"
	if incomingID == "" {
		reason = "기계 식별자 없음"
	}
	return fail(http.StatusConflict, "%s: 기존 등록의 기계 식별자를 확인할 수 없습니다. 교체하려면 kpctl host delete %s 후 다시 설치하세요", reason, old.Hostname)
}

func isClientError(err error) bool {
	var he *httpError
	return errors.As(err, &he) && he.code >= 400 && he.code < 500
}

func registrationStatus(kernel string, i *model.AgentInfo) model.HostStatus {
	st := model.HostStatus{Kernel: kernel}
	if i != nil {
		st.KernelSignature, st.Distribution, st.IdentityError = i.KernelSignature, i.Distribution, i.IdentityError
		st.Firmware, st.SecureBoot = i.Firmware, i.SecureBoot
	}
	return st
}

func registrationWarnings(st model.HostStatus, i *model.AgentInfo) []string {
	if i == nil {
		return nil
	}
	var warnings []string
	if reason := st.ManagementBlock(); reason != "" {
		warnings = append(warnings, reason)
	}
	if model.IsHWESignature(st.KernelSignature) {
		warnings = append(warnings, "HWE 커널은 기본 지원 대상이 아닙니다")
	} else if (i.OS == "ubuntu" || model.IsUbuntuKernelKey(st.Kernel)) && model.LTSForKernel(st.Kernel) == nil {
		warnings = append(warnings, "지원 LTS의 GA generic 커널이 아닙니다")
	}
	return warnings
}

func auditHostInfo(hostname, kernel, ip string, i *model.AgentInfo) string {
	if !validHostname(hostname) {
		hostname = "?"
	}
	if len(kernel) > 256 || !validKernel(kernel) {
		kernel = "?"
	}
	base := fmt.Sprintf("host=%s kernel=%s ip=%q", hostname, kernel, ip)
	if i == nil {
		return base + " info=없음(구버전)"
	}
	// Rejections also pass through here. Log only bounded, printable tokens.
	token := func(v string) string {
		if len(v) > 128 || !infoToken.MatchString(v) {
			return "-"
		}
		return v
	}
	machine := "-"
	if sha256Hex.MatchString(i.MachineID) {
		machine = i.MachineID[:12]
	}
	track := registrationStatus(kernel, i).TrackKey()
	return fmt.Sprintf("%s os=%s/%s arch=%s track=%q agent=%s machine=%s",
		base, token(i.OS), token(i.OSVersion), token(i.Arch), track, token(i.AgentVersion), machine)
}
