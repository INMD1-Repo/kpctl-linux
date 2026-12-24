// 이 파일: 직접 지정한 커널과 호스트 보고에서 수집할 커널을 고릅니다.
package builder

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"kpctl/internal/client"
	"kpctl/internal/model"
)

// kernels 는 이번 자동 수집 대상 커널 목록입니다.
//
// 설정에 kernels 를 적었으면 그것만 씁니다. 비어 있으면(자동 모드) 컨트롤러에 등록된 호스트들이
// 지금 쓰는 커널 중 이 빌드 서버 시리즈의 GA generic 커널을 모두 대상으로 합니다.
// 그래서 호스트가 새 커널로 재부팅하면 다음 주기부터 그 커널도 저절로 수집됩니다.
func (b *Builder) kernels() []KernelConfig {
	return b.availableKernels(nil)
}

// 이전 컨트롤러는 계열 필터를 무시하므로 받은 목록에서도 네이티브 커널을 제외합니다.
func (b *Builder) hostKernels() ([]model.HostKernel, error) {
	var resp model.HostKernelsResponse
	if err := b.c.Do("GET", "/api/builder/kernels?family=ubuntu", nil, &resp); err != nil {
		return nil, err
	}
	hosts := resp.Kernels[:0]
	for _, hk := range resp.Kernels {
		if !model.IsDistributionKernelKey(hk.Kernel) {
			hosts = append(hosts, hk)
		}
	}
	return hosts, nil
}

// 요청한 커널의 보류 이유를 남기며 이번 주기의 수집 대상을 고릅니다.
func (b *Builder) availableKernels(requested map[string]error) []KernelConfig {
	b.activeKernels = nil
	if !b.cfg.autoKernels() {
		return b.configuredKernels(requested)
	}
	hosts, err := b.hostKernels()
	if err != nil {
		log.Printf("호스트 커널 목록 조회 실패: %v", err)
		if client.Retryable(err) {
			for kernel := range requested {
				requested[kernel] = fmt.Errorf("%w: 호스트 커널 목록 조회 실패: %w", errBuildDeferred, err)
			}
		}
		return nil
	}
	window, windowErr := b.kernelWindow()
	if windowErr == nil {
		b.lastWindow = window
	} else if b.lastWindow.latest > 0 {
		// 범위는 앞으로만 움직이므로 마지막으로 확인한 범위 밖 커널은 여전히 범위 밖입니다.
		// 일시적인 APT·Git 장애로 오래된 커널의 긴 시험 빌드가 다시 시작되지 않게 합니다.
		log.Printf("최근 커널 범위 확인 실패, 마지막으로 확인한 범위(ABI %d 이상) 사용: %v", b.lastWindow.floor, windowErr)
		window, windowErr = b.lastWindow, nil
	} else {
		// 시작 뒤 한 번도 범위를 확인하지 못했으면 모든 호스트 커널을 대상으로 둡니다 (수집 자체도 같은 APT 확인에서 멈춤).
		log.Printf("최근 커널 범위 확인 실패, 이번 주기는 범위 제한 없이 진행: %v", windowErr)
	}
	var ready []KernelConfig
	for _, host := range hosts {
		if b.hostInSeries(host) &&
			window.contains(host.Kernel) {
			b.activeKernels = append(b.activeKernels, host.Kernel)
		}
	}
	if !b.hasKernelSpace(hosts, window, requested) {
		return nil
	}
	b.maintainSandbox()
	for _, host := range hosts {
		if b.hostInSeries(host) && windowErr == nil {
			if !window.contains(host.Kernel) {
				// 디버그 심볼 설치·GCC 프로파일 준비보다 먼저 거릅니다. 수집 문제가 아니므로 자동 배포 보류도 걸지 않습니다.
				reason := window.outsideReason()
				log.Printf("[%s] 자동 수집 대상 아님 (호스트 %d대): %s", host.Kernel, host.Hosts, reason)
				b.reportOutside(host.Kernel, reason, window.latestTag)
				continue
			}
			b.reportOutside(host.Kernel, "", window.latestTag)
		}
		k, skip := b.autoKernel(host)
		mine := k.Kernel != "" || skip != nil && b.hostInSeries(host)
		if skip != nil {
			log.Printf("[%s] 자동 수집 준비 보류 (호스트 %d대): %v", host.Kernel, host.Hosts, skip)
		}
		if mine && skip != nil {
			// 준비 조건이 갖춰져도 이전 시험 빌드 문제가 해결됐다고 볼 수 없습니다.
			// 문제 해제는 discover 가 실제 수집을 끝까지 검증한 뒤에만 보고합니다.
			b.reportKernelPreparation(host.Kernel, skip, requested)
		}
		if skip != nil || k.Kernel == "" {
			continue // 수집할 수 없거나, 다른 시리즈 빌드 서버가 맡는 커널
		}
		ready = append(ready, k)
	}
	return ready
}

// 자동 모드에서는 빌더가 담당하는 시리즈의 GA 커널만 준비합니다.
func (b *Builder) hostInSeries(host model.HostKernel) bool {
	series := model.LTSForKernel(host.Kernel)
	return series != nil && series.Codename == b.cfg.Series && !model.IsHWESignature(host.Signature)
}

// 직접 지정한 커널의 입력과 프로파일을 순서대로 준비합니다.
func (b *Builder) configuredKernels(requested map[string]error) []KernelConfig {
	for _, k := range b.cfg.Kernels {
		b.activeKernels = append(b.activeKernels, k.Kernel)
	}
	if !b.hasKernelSpace(nil, kernelRange{}, requested) {
		return nil
	}
	b.maintainSandbox()
	if b.cfg.Sandbox == nil && !b.cfg.autoControllerInputs() {
		return b.cfg.Kernels
	}
	var ready []KernelConfig
	for _, k := range b.cfg.Kernels {
		if err := b.prepareConfiguredInputs(k); err != nil {
			b.reportProblem(k.Kernel, err.Error())
			log.Printf("[%s] 컨트롤러 입력 준비 실패: %v", k.Kernel, err)
			continue
		}
		if b.cfg.Sandbox != nil {
			if _, err := b.ensureSandboxProfile(k); err != nil {
				b.reportKernelPreparation(k.Kernel, err, requested)
				log.Printf("[%s] 격리 환경 준비 필요: %v", k.Kernel, err)
				continue
			}
		}
		ready = append(ready, k)
	}
	return ready
}

// 디스크 정리 후에도 부족하면 해당 커널의 수집 요청을 보류합니다.
func (b *Builder) hasKernelSpace(hosts []model.HostKernel, window kernelRange, requested map[string]error) bool {
	ready := b.cleanupForDisk(hosts, window)
	if !ready && b.diskBlocked {
		for _, kernel := range b.activeKernels {
			if _, wanted := requested[kernel]; wanted {
				requested[kernel] = errDiskSpace
			}
		}
	}
	return ready
}

// 일시 보류는 요청에 기록하고 다른 준비 오류는 컨트롤러에 보고합니다.
func (b *Builder) reportKernelPreparation(kernel string, err error, requested map[string]error) {
	if errors.Is(err, errBuildDeferred) {
		if _, wanted := requested[kernel]; wanted {
			requested[kernel] = err
		}
		return
	}
	b.reportProblem(kernel, err.Error())
}

// autoKernel 은 호스트 커널 하나의 자동 수집 설정을 만듭니다.
// 준비하지 못한 이유를 돌려줍니다. 다른 시리즈면 빈 설정을 돌려줍니다.
func (b *Builder) autoKernel(hk model.HostKernel) (KernelConfig, error) {
	if model.IsDistributionKernelKey(hk.Kernel) {
		return KernelConfig{}, nil
	}
	s := model.LTSForKernel(hk.Kernel)
	if s == nil {
		return KernelConfig{}, errors.New("지원 LTS 의 GA generic 커널이 아님 (필요하면 kernels 에 직접 적으세요)")
	}
	if model.IsHWESignature(hk.Signature) {
		return KernelConfig{}, fmt.Errorf("HWE 커널 (%s) — 기본 지원 대상이 아님", model.SignatureVersion(hk.Signature))
	}
	if s.Codename != b.cfg.Series {
		return KernelConfig{}, nil
	}

	k := KernelConfig{
		Kernel:  hk.Kernel,
		GitDir:  filepath.Join(b.cfg.GitRoot, "ubuntu-"+s.Codename),
		TagGlob: "Ubuntu-" + s.Kernel + "-*",
		Vmlinux: b.cfg.vmlinuxFor(hk.Kernel),
		Paths:   b.cfg.Paths,
	}
	// 기준 태그: 호스트가 보고한 패키지 버전 그대로. 보고가 없으면(예전 에이전트) git fetch 뒤에 고릅니다.
	if v := model.SignatureVersion(hk.Signature); v != "" {
		k.BaseTag = "Ubuntu-" + v
	}

	if _, err := os.Stat(filepath.Join(k.GitDir, ".git")); err != nil {
		return KernelConfig{}, fmt.Errorf("커널 git 이 없음 → git clone https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/%s %s",
			s.Codename, k.GitDir)
	}
	headersRoot := b.headersRoot
	if headersRoot == "" {
		headersRoot = "/usr/src"
	}
	compileHeader := filepath.Join(headersRoot, "linux-headers-"+hk.Kernel, "include/generated/compile.h")
	_, verr := os.Stat(k.Vmlinux)
	_, herr := os.Stat(compileHeader)
	autoDebug := b.cfg.AutoDebugSymbols != nil && *b.cfg.AutoDebugSymbols
	if verr != nil || (herr != nil && autoDebug) || b.cfg.autoControllerInputs() {
		// 호스트가 오래된 커널을 써도 사람 손 없이 빌드하도록 디버그 심볼·헤더를 직접 설치 (kpctl-kernel-debug)
		if ierr := b.installDebug(hk.Kernel, model.SignatureVersion(hk.Signature)); ierr != nil {
			if verr == nil && herr != nil {
				return KernelConfig{}, fmt.Errorf("커널 헤더 없음 (%s), 자동 설치 실패: %w → 빌드 서버의 kpctl-kernel-debug 도우미·대상 입력 패키지를 확인하세요 (%s)",
					compileHeader, ierr, hk.Kernel)
			}
			return KernelConfig{}, fmt.Errorf("디버그 심볼 없음 (%s), 자동 설치 실패: %w → 빌드 서버의 kpctl-kernel-debug 도우미·대상 입력 패키지를 확인하세요 (%s)",
				k.Vmlinux, ierr, hk.Kernel)
		}
		if _, err := os.Stat(k.Vmlinux); err != nil {
			return KernelConfig{}, fmt.Errorf("디버그 심볼을 설치했지만 %s 이 없습니다", k.Vmlinux)
		}
	}
	// 커널을 빌드한 gcc 와 빌드 서버 gcc 가 다르면 시험 빌드가 모두 실패해서
	// 멀쩡한 CVE 까지 "라이브패치 불가"로 잘못 분류되므로 미리 막습니다.
	if b.cfg.Sandbox != nil {
		if _, err := b.ensureSandboxProfile(k); err != nil {
			return KernelConfig{}, err
		}
	} else if kernelGCC, mine := gccVersions(hk.Kernel); kernelGCC != "" && mine != "" && gccID(kernelGCC) != gccID(mine) {
		return KernelConfig{}, fmt.Errorf("이 커널을 빌드한 컴파일러(%s)가 빌드 서버 컴파일러(%s)와 다릅니다 → 같은 gcc 를 설치하거나 호스트를 새 커널로", kernelGCC, mine)
	}
	return k, nil
}

// resolveKernel 은 빌드 작업의 커널 설정을 찾습니다. 자동 모드면 커널 git·기준 태그까지 채워서
// 소스를 git 에서 꺼낼 수 있게 합니다 (Ubuntu 저장소에는 오래된 커널 소스가 없음).
func (b *Builder) resolveKernel(kernel string) (KernelConfig, error) {
	k := b.cfg.kernelConfig(kernel)
	if k.GitDir != "" || !b.cfg.autoKernels() {
		return k, nil
	}
	deferred := map[string]error{kernel: nil}
	for _, ak := range b.availableKernels(deferred) {
		if ak.Kernel == kernel {
			if ak.BaseTag == "" {
				if tag, err := resolveBaseTag(ak); err == nil {
					ak.BaseTag = tag
				}
			}
			return ak, nil
		}
	}
	return k, deferred[kernel]
}

// resolveBaseTag 는 기준 태그를 모를 때 커널 ABI 에 맞는 첫 태그를 고릅니다.
// 예: 6.8.0-85-generic → "Ubuntu-6.8.0-85.*" 중 가장 낮은 것
func resolveBaseTag(k KernelConfig) (string, error) {
	out, err := git(k.GitDir, "tag", "-l", "Ubuntu-"+model.KernelABI(k.Kernel)+".*", "--sort=v:refname")
	if err != nil {
		return "", err
	}
	tags := lines(out)
	if len(tags) == 0 {
		return "", fmt.Errorf("%s 커널에 맞는 태그(Ubuntu-%s.*)가 git 에 없습니다", k.Kernel, model.KernelABI(k.Kernel))
	}
	return tags[0], nil
}
