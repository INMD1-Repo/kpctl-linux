// 이 파일: 원격 작업 세션의 호스트 정보와 명령 실행 로그를 관리합니다.
package remote

import (
	"fmt"
	"net"
	"strings"
	"time"

	"kpctl/internal/model"
)

// Session 은 호스트 한 대에 대한 작업입니다. 실행한 명령과 출력이 Log 에 쌓입니다.
type Session struct {
	SSH    *SSH
	Target string // 접속 대상 (user@host, IP, ~/.ssh/config 별칭)
	Facts  Facts  // Preflight 가 채움
	Log    strings.Builder
	OnStep func(target, msg string) // 진행 상황 표시용 (nil 이면 표시 안 함)
}

// Facts 는 사전 점검에서 알아낸 호스트 정보입니다.
type Facts struct {
	Hostname      string // 에이전트가 이 이름으로 컨트롤러에 등록됨
	UID           string
	Distro        string
	NativePackage string
	Release       string
	Arch          string
	Kernel        string
	Sudo          string // ok | no
	Livepatch     string // yes | no
	SecureBoot    string
	Controller    string // 호스트에서 본 컨트롤러 /healthz 응답 코드 (000 = 접속 실패, nocurl = curl 없음)
	Agent         string // installed | none
	Role          string // infra(컨트롤러·빌드 서버) | host
	TestVMGuest   string // yes | no — kpctl testvm setup 으로 준비한 시험 VM 게스트인지
	Codename      string // /etc/os-release 의 VERSION_CODENAME (예: noble)

	// 빌드 서버 설치(kpctl install-builder)용
	BuilderActive string // yes | no — kpctl-builder 서비스가 돌고 있는지
	BuilderConfig string // yes | no — /etc/kpctl/builder.json 이 이미 있는지

	// Debian 네이티브 빌더 설치용 (native_builder.go 의 nativeBuilderChecks 가 판정)
	NativeBuilderActive string // yes | no — kpctl-native-builder.timer 가 켜져 있는지
	NativeBuilderConfig string // yes | no — /etc/kpctl/native-builder/worker.json 이 이미 있는지
	Virt                string // systemd-detect-virt --vm (none = 물리 서버)

	// ControllerIP·ViaIP 는 SSH 로 접속했고 URL 이 이름일 때 채워집니다.
	// ViaIP 는 SSH 로 접속해 온 주소($SSH_CONNECTION 의 첫 칸 = 호스트에서 본 컨트롤러 IP)로 접속한 /healthz 응답 코드.
	// 에이전트 설치용 (hostChecks 가 판정)
	Container    string // none | lxc | docker ... (systemd-detect-virt --container)
	Systemd      string // yes | no
	Modules      string // yes | no — /lib/modules/<실행 커널>
	Lockdown     string // none | integrity | confidentiality | ""(모름)
	OtherPatches string // kpctl_ 이 아닌 라이브패치 이름들 (Canonical lkp_* 등)
	BootFS       string // "<fstype> <장치>" of /boot/grub/grubenv, GRUB 이 없으면 "none ..."
	Archive      string // 마지막으로 시도한 Ubuntu 미러의 HTTP 응답 코드 (000 = 접속 불가, "" = curl 없음)
	ArchiveVia   string // mirrors.list 의 이름 — 접속된(또는 마지막으로 시도한) 미러
	BootFreeKB   string
	VarFreeKB    string
	Python3      string // yes | no
	Dpkg         string // ok | broken
	Now          string // 호스트 시각 (유닉스 초)

	NameResolves string // yes | no | ip(URL 이 IP 라 확인 불필요)
	NameIP       string // 이름이 지금 풀리는 주소 (IPv4 우선). 못 찾으면 ""
	ControllerIP string
	ViaIP        string
}

// OSLabel 은 안내문용 OS 표시입니다. 예: "Ubuntu 24.04 (noble)", "Debian 12 (bookworm)".
func (f Facts) OSLabel() string {
	label := model.DistroLabel(f.Distro)
	if f.Release != "" {
		label += " " + f.Release
	}
	if f.Codename != "" {
		label += " (" + f.Codename + ")"
	}
	return label
}

// HostsEntry 는 설치(등록)할 때 호스트의 /etc/hosts 에 넣을 "IP 이름" 입니다. 고정할 수 없으면 빈 문자열.
// 등록할 때는 DNS 가 풀리더라도 항상 고정합니다. 관리망 DNS(dnsmasq)가 resolv.conf 의 첫 DNS 가 아니면
// 외부 DNS 가 먼저 "없는 이름"이라 답해, DHCP 갱신·재부팅 뒤 DNS 순서가 바뀌는 순간 컨트롤러를 잃기 때문입니다.
// 주소는 접속을 확인한 것만 씁니다: SSH 로 접속해 온 컨트롤러 IP 로 /healthz 가 200 이면 그 IP,
// 아니면 이름으로 접속(200)된 경우 지금 이름이 풀리는 주소. URL 이 IP 면 고정할 이름이 없습니다.
func (f Facts) HostsEntry(controllerURL string) string {
	name, _ := urlHostPort(controllerURL)
	if name == "" || f.NameResolves == "ip" || net.ParseIP(name) != nil {
		return ""
	}
	switch {
	case f.ViaIP == "200" && f.ControllerIP != "":
		return f.ControllerIP + " " + name
	case f.Controller == "200" && f.NameResolves == "yes" && net.ParseIP(f.NameIP) != nil:
		return f.NameIP + " " + name
	}
	return ""
}

func (s *Session) step(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintf(&s.Log, "\n== %s %s\n", time.Now().Format("15:04:05"), msg)
	if s.OnStep != nil {
		s.OnStep(s.Target, msg)
	}
}

// run 은 원격 명령을 실행하고 명령과 출력을 로그에 남깁니다.
// stdin 내용은 로그에 남기지 않습니다 (토큰 같은 비밀값을 넘기는 데 쓰므로).
func (s *Session) run(command, stdin string) (string, error) {
	fmt.Fprintf(&s.Log, "$ %s\n", command)
	out, err := s.SSH.Run(s.Target, command, stdin)
	s.Log.WriteString(out)
	if err != nil {
		fmt.Fprintf(&s.Log, "!! %v\n", err)
		return out, fmt.Errorf("%w\n%s", err, lastLines(out, 15))
	}
	return out, nil
}

// sudo 는 root 가 아니면 "sudo -n " 을 붙입니다. -n: 비밀번호를 묻지 않고 바로 실패.
func (s *Session) sudo() string {
	if s.Facts.UID == "0" {
		return ""
	}
	return "sudo -n "
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, "\n")
}

func baseName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// parseKV는 점검 스크립트의 key=value 출력을 호스트 속성으로 읽습니다.
func parseKV(out string) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = v
		}
	}
	return kv
}
