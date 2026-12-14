// 이 파일: 원격 호스트의 사전 점검 결과를 해석하고 설치를 막는 문제와 경고를 수집합니다.
package remote

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// PreflightOptions 는 점검 기준입니다.
type PreflightOptions struct {
	ForInstall    bool   // 설치용이면 아키텍처, CONFIG_LIVEPATCH, 컨트롤러 접속까지 확인
	Arch          string // 에이전트(또는 빌더) 바이너리 아키텍처
	ControllerURL string // 호스트에서 접속할 컨트롤러 주소
	Mirrors       string // 설치 묶음의 mirrors.list (비우면 저장소 접속을 확인하지 않음)

	// ForBuilder: 빌드 서버 설치용. 아키텍처·컨트롤러 접속에 더해 Ubuntu 시리즈, 실행 중인 빌더, 에이전트 여부를 봅니다.
	ForBuilder     bool
	Series         []string // 지원하는 Ubuntu 코드네임 (model.SupportedLTS)
	StopBuilder    bool     // 실행 중인 빌더를 설치 전에 멈춰도 됨 (아니면 문제로 보고)
	AllowWithAgent bool     // 에이전트가 있는 운영 호스트에도 설치 허용
}

// Preflight 는 접속, sudo, 커널, 컨트롤러 접속 가능 여부를 확인합니다.
// problems 가 하나라도 있으면 설치를 진행하면 안 됩니다. warnings 는 알려만 줍니다.
func (s *Session) Preflight(o PreflightOptions) (problems, warnings []string, err error) {
	s.step("사전 점검")
	url, name, port := "", "", ""
	if o.ForInstall || o.ForBuilder {
		url = o.ControllerURL
		name, port = urlHostPort(url)
	}
	mirrors := ""
	if o.ForInstall {
		mirrors = o.Mirrors
	}
	out, err := s.run("bash -s -- "+shq(url)+" "+shq(name)+" "+shq(port)+" "+shq(mirrors), preflightScript)
	if err != nil {
		return nil, nil, err
	}
	s.Facts = preflightFacts(out)
	f := s.Facts
	if f.Hostname == "" || f.UID == "" {
		return nil, nil, fmt.Errorf("점검 결과를 읽지 못했습니다 (원격 셸이 bash 인지 확인):\n%s", lastLines(out, 10))
	}

	if f.Distro == "debian" && f.Sudo == "ok" && (o.ForInstall || o.ForBuilder) {
		s.step("Debian APT 패키지 목록 갱신")
		if _, err := s.run(s.sudo()+"apt-get -o APT::Update::Error-Mode=any update", ""); err != nil {
			return nil, nil, fmt.Errorf("Debian apt-get update 실패: %w", err)
		}
	}
	problems, warnings = installationChecks(f, o)
	fmt.Fprintf(&s.Log, "점검 결과: %+v\n문제: %v\n경고: %v\n", f, problems, warnings)
	return problems, warnings, nil
}

// preflightFacts는 점검 스크립트의 출력을 호스트 정보로 변환합니다.
func preflightFacts(out string) Facts {
	kv := parseKV(out)
	return Facts{
		Distro:              kv["distro"],
		Release:             kv["release"],
		NativePackage:       kv["nativepackage"],
		Hostname:            kv["hostname"],
		UID:                 kv["uid"],
		Arch:                kv["arch"],
		Kernel:              kv["kernel"],
		Sudo:                kv["sudo"],
		Livepatch:           kv["livepatch"],
		SecureBoot:          kv["secureboot"],
		Controller:          kv["controller"],
		Agent:               kv["agent"],
		Role:                kv["role"],
		TestVMGuest:         kv["testvmguest"],
		Codename:            kv["codename"],
		BuilderActive:       kv["builderactive"],
		BuilderConfig:       kv["builderconfig"],
		NativeBuilderActive: kv["nativebuilderactive"],
		NativeBuilderConfig: kv["nativebuilderconfig"],
		Virt:                kv["virt"],
		NameResolves:        kv["nameresolves"],
		NameIP:              kv["nameip"],
		ControllerIP:        kv["controllerip"],
		ViaIP:               kv["viaip"],
		Container:           kv["container"],
		Systemd:             kv["systemd"],
		Modules:             kv["modules"],
		Lockdown:            kv["lockdown"],
		OtherPatches:        kv["otherpatches"],
		BootFreeKB:          kv["bootfree"],
		VarFreeKB:           kv["varfree"],
		Python3:             kv["python3"],
		Dpkg:                kv["dpkg"],
		Now:                 kv["now"],
		BootFS:              kv["bootfs"],
		Archive:             kv["archive"],
		ArchiveVia:          kv["archivemirror"],
	}
}

// installationChecks는 설치 대상의 종류에 맞춰 문제와 경고를 보고 순서대로 모읍니다.
func installationChecks(f Facts, o PreflightOptions) (problems, warnings []string) {
	if f.Sudo != "ok" {
		problems = append(problems, "root 가 아니고 비밀번호 없는 sudo 도 안 됩니다 (root 로 접속하거나 NOPASSWD sudo 설정)")
	}
	if o.ForInstall || o.ForBuilder {
		what := "에이전트"
		if o.ForBuilder {
			what = "빌더"
		}
		if f.Arch != o.Arch {
			problems = append(problems, fmt.Sprintf("아키텍처 불일치: 호스트 %s, %s 바이너리 %s", f.Arch, what, o.Arch))
		}
		switch {
		case f.Controller == "200":
		case f.Controller == "nocurl":
			warnings = append(warnings, "curl 이 없어 컨트롤러 접속을 미리 확인하지 못했습니다")
		case f.HostsEntry(o.ControllerURL) != "":
			warnings = append(warnings, fmt.Sprintf("호스트가 컨트롤러 이름으로 접속하지 못해 /etc/hosts 에 '%s' 를 추가합니다 (SSH 로 접속한 주소로 접속 확인함)", f.HostsEntry(o.ControllerURL)))
		default:
			problems = append(problems, controllerProblem(o.ControllerURL, f))
		}
	}
	if (o.ForInstall || o.ForBuilder) && f.TestVMGuest == "yes" {
		problems = append(problems, "kpctl testvm setup 으로 준비한 시험 VM 입니다. 시험 VM 에는 에이전트·빌더를 설치하지 않습니다 (운영 호스트로 쓰려면 "+TestVMGuestMarker+" 를 지우고 다시 하세요)")
	}
	if o.ForBuilder {
		supported := false
		for _, c := range o.Series {
			supported = supported || c == f.Codename && f.Distro == "ubuntu"
		}
		switch {
		case supported:
		case f.IsNativeBuilderOS():
			// Debian 는 setup-native-builder.sh 로 설치하는 네이티브 빌더 (native_builder.go)
			p, w := nativeBuilderChecks(f, o)
			problems, warnings = append(problems, p...), append(warnings, w...)
		case f.Distro == "ubuntu":
			problems = append(problems, fmt.Sprintf("지원하지 않는 Ubuntu 시리즈 %s (지원: %s). 빌더는 대상 LTS 와 같은 Ubuntu 에 설치합니다", f.OSLabel(), strings.Join(o.Series, ", ")))
		default:
			problems = append(problems, fmt.Sprintf("지원하지 않는 OS %s 입니다. 빌더는 Ubuntu(%s) 또는 대상과 같은 Debian 12 에 설치합니다", f.OSLabel(), strings.Join(o.Series, ", ")))
		}
		if f.BuilderActive == "yes" && !f.IsNativeBuilderOS() {
			if o.StopBuilder {
				warnings = append(warnings, "실행 중인 kpctl-builder 를 멈추고 다시 설치합니다 (진행 중인 빌드는 실패로 끝납니다)")
			} else {
				problems = append(problems, "kpctl-builder 가 실행 중입니다. 작업이 끝난 뒤 -stop-running 으로 다시 실행하세요")
			}
		}
		if f.Agent == "installed" && !o.AllowWithAgent && !f.IsNativeBuilderOS() { // 네이티브는 NativeBuilderHardBlock
			problems = append(problems, "에이전트가 설치된 운영 호스트입니다. 빌더는 패치 대상과 분리된 서버에 설치하세요 (원인을 알면 -force)")
		}
	}
	if o.ForInstall {
		if f.Role == "infra" {
			problems = append(problems, "컨트롤러 또는 빌드 서버입니다. 에이전트는 패치 대상 호스트에만 설치합니다")
		}
		p, w := hostChecks(f, time.Now())
		problems, warnings = append(problems, p...), append(warnings, w...)
	}
	return problems, warnings
}

// urlHostPort 는 URL 의 호스트 이름과 포트를 돌려줍니다. 호스트가 IP 면 이름은 빈 문자열입니다.
func urlHostPort(raw string) (name, port string) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", ""
	}
	if net.ParseIP(u.Hostname()) != nil {
		return "", ""
	}
	port = u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return u.Hostname(), port
}

// controllerProblem 은 컨트롤러에 접속하지 못한 이유를 점검 결과에 맞춰 설명합니다.
func controllerProblem(ctrlURL string, f Facts) string {
	msg := fmt.Sprintf("호스트에서 컨트롤러 %s 에 접속하지 못했습니다 (HTTP %s)", ctrlURL, f.Controller)
	name, _ := urlHostPort(ctrlURL)
	switch {
	case f.NameResolves == "no" && f.ControllerIP != "":
		return msg + fmt.Sprintf(" — 호스트가 %s 를 찾지 못하고, SSH 로 접속한 주소 %s 로도 접속되지 않습니다 (HTTP %s). 방화벽이나 컨트롤러 listen 주소 확인", name, f.ControllerIP, f.ViaIP)
	case f.NameResolves == "no":
		return msg + fmt.Sprintf(" — 호스트가 %s 를 찾지 못합니다. 호스트 DNS 나 /etc/hosts 확인", name)
	case f.NameResolves == "yes":
		return msg + fmt.Sprintf(" — %s 는 찾았지만 접속되지 않습니다. 방화벽이나 이름이 가리키는 IP 확인", name)
	}
	return msg + " — 방화벽/DNS 확인"
}
