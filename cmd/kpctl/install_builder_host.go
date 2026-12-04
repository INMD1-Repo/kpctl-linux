// 이 파일: 호스트 점검 결과로 빌더 종류를 고르고 Ubuntu 빌더를 설치합니다.
package main

import (
	"fmt"
	"strings"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/model"
	"kpctl/internal/remote"
)

type builderHost struct {
	*builderInstallPlan
	session            *remote.Session
	bundle             *remote.Bundle
	problems, warnings []string
}

// 호스트 OS와 커널에 맞는 묶음을 고른 뒤 해당 설치 절차를 실행합니다.
func (plan *builderInstallPlan) installOnHost(c *client.Client, target string) (result hostResult) {
	session := &remote.Session{SSH: plan.remote.loginFor(target), Target: target, OnStep: progress}
	defer func() { result.logFile = saveLog(plan.remote.logDir, target, "install-builder", session) }()
	problems, warnings, err := session.Preflight(remote.PreflightOptions{
		ForBuilder: true, Arch: plan.bundles.Arch, ControllerURL: plan.ctrlURL, Series: plan.series,
		StopBuilder: plan.stopRunning, AllowWithAgent: plan.force,
	})
	result.hostname = session.Facts.Hostname
	if err != nil {
		return result.preflightFailure(err)
	}

	host := builderHost{builderInstallPlan: plan, session: session, problems: problems, warnings: warnings}
	if !host.selectBundle() {
		printHostWarnings(target, host.warnings)
		return result.preflightProblems(host.problems)
	}
	if session.Facts.IsNativeBuilderOS() {
		return host.installNative(c, result)
	}
	return host.installUbuntu(c, result)
}

// 묶음이 없거나 명시한 커널과 호스트 배포판이 다르면 강제 설치도 막습니다.
func (host *builderHost) selectBundle() bool {
	facts := host.session.Facts
	flavor := facts.BuilderFlavor()
	if flavor == "" {
		return true
	}
	if kernelDistro := kernelFlavor(facts.Kernel); kernelDistro != "" && kernelDistro != flavor {
		host.warnings = append(host.warnings, fmt.Sprintf("호스트 OS 는 %s 인데 실행 중인 커널 %s 는 %s 커널 이름입니다. OS 기준으로 %s 빌더를 설치합니다",
			facts.OSLabel(), facts.Kernel, model.DistroLabel(kernelDistro), model.DistroLabel(flavor)))
	}
	compatible := true
	if problem := flavorMismatch(host.kernels, flavor, facts.OSLabel()); problem != "" {
		host.problems = append(host.problems, problem)
		compatible = false
	}
	bundle, err := host.bundles.Flavor(flavor)
	host.bundle = bundle
	if err != nil {
		host.problems = append(host.problems, err.Error())
		compatible = false
	}
	return compatible
}

// Ubuntu 시리즈에 맞는 커널과 설정을 선택한 뒤 설치와 보고를 확인합니다.
func (host *builderHost) installUbuntu(c *client.Client, result hostResult) hostResult {
	session := host.session
	target := session.Target
	// 대상 커널: 지정한 것 중 이 시리즈 → 없으면 등록 호스트 중 이 시리즈
	hostKernels := kernelsForSeries(host.kernels, session.Facts.Codename)
	if len(host.kernels) == 0 {
		hostKernels = kernelsForSeries(host.registered, session.Facts.Codename)
	}
	// Ubuntu 가 아닌 빌드 서버는 Preflight 가 이미 문제로 보고하므로 (빈 시리즈로) 커널 문제를 덧붙이지 않습니다.
	if !host.hostMode && len(hostKernels) == 0 && session.Facts.Distro == "ubuntu" {
		if len(host.kernels) > 0 {
			host.problems = append(host.problems, fmt.Sprintf("지정한 커널 중 %s 시리즈 커널이 없습니다", session.Facts.Codename))
		} else {
			host.problems = append(host.problems, fmt.Sprintf("컨트롤러에 %s 커널을 쓰는 등록 호스트가 없어 대상 커널을 고르지 못했습니다. 대상 호스트의 uname -r 값(%s 모양)을 직접 지정하세요 (예: kpctl install-builder %s %s)", session.Facts.Codename, kernelShape(session.Facts.Codename), target, exampleKernel(session.Facts.Codename)))
		}
	}
	keepConfig := session.Facts.BuilderConfig == "yes" && !host.resetConfig
	if keepConfig {
		host.warnings = append(host.warnings, "기존 /etc/kpctl/builder.json 을 유지합니다 (토큰·주소를 새로 쓰려면 -reset-config)")
	}
	printHostWarnings(target, host.warnings)
	// Ubuntu 도 Debian 도 아닌 빌드 서버는 -force 로도 진행하지 않습니다. setup-builder.sh 가 어차피 거부하며,
	// 그 전에 빌더 토큰이 담긴 builder.json 을 보내거나 (-stop-running 이면) 기존 서비스를 멈추게 됩니다.
	if len(host.problems) > 0 && (host.checkOnly || !host.force || session.Facts.Distro != "ubuntu") {
		return result.preflightProblems(host.problems)
	}
	host.assign(hostKernels...)
	if host.checkOnly {
		result.ok, result.result = true, "점검 통과"
		result.note = fmt.Sprintf("%s %s, Ubuntu 빌더, 커널 %s", session.Facts.Codename, session.Facts.Arch, strings.Join(hostKernels, " "))
		return result
	}

	// 2) 설치
	opts := remote.BuilderInstallOptions{
		ControllerURL: host.ctrlURL, CAFile: host.caFile, Kernels: hostKernels,
		SetupArgs: host.setupArgs, StopRunning: host.stopRunning,
	}
	if !keepConfig {
		opts.Config = host.config
	}
	if err := session.InstallBuilder(host.bundle, opts); err != nil {
		return result.installFailure(err)
	}
	if host.noStart {
		result.ok, result.result = true, "설치 완료"
		result.note = "서비스 시작 안 함 (--no-start): systemctl enable --now kpctl-builder"
		return result
	}

	// 3) 컨트롤러에 빌더가 보고하는지 확인
	progress(target, "컨트롤러에 빌더 보고 확인")
	builder, err := waitBuilder(c, result.hostname, "kpctl-builder", time.Time{}, 2*time.Minute)
	if err != nil {
		result.result, result.note = "보고 미확인", err.Error()
		return result
	}
	result.ok, result.result = true, "설치 완료"
	result.note = fmt.Sprintf("%s, Ubuntu 빌더, 시리즈 %s, 커널 %s", builder.Name, builder.Series, strings.Join(builder.Kernels, " "))
	return result
}
