// 이 파일: 등록과 상태 보고에 사용하는 호스트 기본정보 수집.
package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"kpctl/internal/model"
	"kpctl/internal/version"
)

// infoText collapses whitespace and unprintable characters into word
// separators, then cuts at a complete UTF-8 character within the wire limit.
func infoText(raw string, limit int) string {
	text := strings.Join(strings.FieldsFunc(strings.ToValidUTF8(raw, " "), func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
	if len(text) <= limit {
		return text
	}
	for !utf8.RuneStart(text[limit]) {
		limit--
	}
	return strings.TrimRight(text[:limit], " ")
}

func (a *Agent) virtualization() string {
	a.virtOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemd-detect-virt").Output()
		name := strings.TrimSpace(string(out))
		var exit *exec.ExitError
		if err == nil || name == "none" && errors.As(err, &exit) && exit.ExitCode() == 1 {
			a.virt = name
		}
	})
	return a.virt
}

func (a *Agent) agentInfo() *model.AgentInfo {
	return a.infoWithSecurity(a.securityStatus())
}

func (a *Agent) infoWithSecurity(security hostSecurity) *model.AgentInfo {
	osInfo, _ := readDistroRelease(a.cfg.DistroReleasePath)
	build := version.Current()
	info := &model.AgentInfo{
		OS: osInfo["ID"], OSVersion: osInfo["VERSION_ID"],
		Codename: osInfo["VERSION_CODENAME"], PrettyName: infoText(osInfo["PRETTY_NAME"], model.AgentPrettyNameMaxBytes),
		Arch: runtime.GOARCH, Kernel: a.kernelRelease(), KernelSignature: infoText(a.kernelSignature(), model.AgentKernelSignatureMaxBytes),
		KernelVersion: infoText(readTrim(filepath.Join(a.cfg.ProcDir, "sys/kernel/version")), model.AgentKernelVersionMaxBytes),
		Distribution:  a.distribution, IdentityError: infoText(a.identityError, model.AgentIdentityErrorMaxBytes),
		AgentVersion: build.Version, AgentCommit: build.Commit,
		Firmware: security.firmware, SecureBoot: security.secureBoot, Virt: a.virtualization(),
	}
	if id := readTrim(a.cfg.MachineIDPath); id != "" {
		mac := hmac.New(sha256.New, []byte(id))
		mac.Write([]byte("kpctl-agent"))
		info.MachineID = hex.EncodeToString(mac.Sum(nil))
	}
	return info
}
