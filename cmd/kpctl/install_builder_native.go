// 이 파일: Debian 빌더의 커널과 옵션을 점검하고 설치 후 컨트롤러 보고를 확인합니다.
package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/model"
	"kpctl/internal/remote"
)

// nativeSetupArgs 는 setup-native-builder.sh 가 받는 "--" 뒤 옵션입니다 (나머지는 Ubuntu setup-builder.sh 전용).
var nativeSetupArgs = map[string]bool{"--jobs": true, "--no-start": true, "--user": true}

// 네이티브 빌더 전용 옵션과 커널을 점검한 뒤 설치 여부를 결정합니다.
func (host *builderHost) installNative(c *client.Client, result hostResult) hostResult {
	session := host.session
	targets := host.nativeTargets()
	keepConfig := session.Facts.NativeBuilderConfig == "yes" && !host.resetConfig
	if keepConfig {
		host.warnings = append(host.warnings, "기존 /etc/kpctl/native-builder/worker.json·토큰을 유지합니다 (새로 쓰려면 -reset-config)")
	}
	printHostWarnings(session.Target, host.warnings)
	hard := remote.NativeBuilderHardBlock(session.Facts)
	if len(host.problems) > 0 && (host.checkOnly || !host.force || hard != "") {
		return result.preflightProblems(host.problems)
	}
	var labels []string
	for _, target := range targets {
		labels = append(labels, target.ABI)
	}
	host.assign(labels...)
	if host.checkOnly {
		result.ok, result.result = true, "점검 통과"
		result.note = fmt.Sprintf("%s 네이티브 빌더, 커널 %s", session.Facts.OSLabel(), strings.Join(labels, " "))
		return result
	}
	return host.installNativeTargets(c, targets, labels, keepConfig, result)
}

// 호스트와 같은 배포판의 대상 커널을 고르고 track과 설치 옵션을 확인합니다.
func (host *builderHost) nativeTargets() []remote.NativeTarget {
	distro, release := host.session.Facts.Distro, host.session.Facts.NativeRelease()
	targets := nativeTargetsFor(host.kernels, host.registeredNative, distro, release)
	if host.hostMode {
		host.problems = append(host.problems, "--host-mode 는 Ubuntu 빌더 전용입니다 (네이티브 빌더는 항상 호스트의 배포판 패키지로 빌드)")
	}
	for i := 0; i < len(host.setupArgs); i++ {
		option := host.setupArgs[i]
		if !nativeSetupArgs[option] {
			host.problems = append(host.problems, fmt.Sprintf("setup-native-builder.sh 는 %s 옵션을 받지 않습니다 (가능: --jobs N, --no-start, -build-user)", option))
		} else if option == "--jobs" || option == "--user" {
			i++ // 값
		}
	}
	if len(targets) == 0 {
		if len(host.kernels) > 0 {
			host.problems = append(host.problems, fmt.Sprintf("지정한 커널 중 %s %s 커널이 없습니다", model.DistroLabel(distro), release))
		} else {
			host.problems = append(host.problems, fmt.Sprintf("컨트롤러에 %s %s 커널을 쓰는 식별된 등록 호스트가 없어 대상 커널을 고르지 못했습니다. 대상 호스트의 uname -r 값을 직접 지정하세요 (예: kpctl install-builder %s %s)",
				model.DistroLabel(distro), release, host.session.Target, "6.1.0-57-amd64"))
		}
	}
	for _, target := range targets {
		if target.Track == "" {
			host.warnings = append(host.warnings, fmt.Sprintf("%s 를 쓰는 식별된 등록 호스트가 없어 빌드 ID 대조 없이 준비합니다 (호스트 등록 후 다시 설치하면 대조)", target.ABI))
		}
	}
	return targets
}

// 설정과 토큰을 배포한 뒤 승인 핀과 빌더 보고를 확인합니다.
func (host *builderHost) installNativeTargets(c *client.Client, targets []remote.NativeTarget, labels []string, keepConfig bool, result hostResult) hostResult {
	session := host.session
	opts := remote.NativeBuilderInstallOptions{
		ControllerURL: host.ctrlURL, CAFile: host.caFile, Targets: targets, SetupArgs: host.setupArgs, StopRunning: host.stopRunning,
	}
	if !keepConfig {
		worker, err := nativeWorkerConfig(host.ctrlURL, host.caFile, session.Facts.Hostname)
		if err != nil {
			return result.installFailure(err)
		}
		opts.Worker, opts.Token = worker, host.token
	}
	if err := session.InstallNativeBuilder(host.bundle, opts); err != nil {
		return result.installFailure(err)
	}
	if host.manualPins {
		hint := "컨트롤러 승인 핀과 수정 후보 준비 (수동 독립 검증. 자동화는 -auto-pin)" + nativeProofHint(targets)
		progress(session.Target, hint)
		fmt.Fprintln(&session.Log, hint)
	} else if err := autoPinNativeBuilder(c, session, session.Target, targets); err != nil {
		result.result, result.note = "설치됨 · 자동 수집 설정 실패", fmt.Sprintf("%v. 수동 등록 안내:%s", err, nativeProofHint(targets))
		progress(session.Target, result.note)
		fmt.Fprintln(&session.Log, result.note)
		return result
	}
	if host.noStart {
		result.ok, result.result = true, "설치 완료"
		result.note = "서비스 시작 안 함 (--no-start): systemctl enable --now kpctl-native-builder.timer"
		return result
	}
	progress(session.Target, "컨트롤러에 빌더 보고 확인")
	builder, err := waitBuilder(c, result.hostname, "kpctl-native-builder", host.installStarted, 3*time.Minute)
	if err != nil {
		result.result, result.note = "보고 미확인", err.Error()
		return result
	}
	result.ok, result.result = true, "설치 완료"
	result.note = fmt.Sprintf("%s, %s 네이티브 빌더, 커널 %s", builder.Name, session.Facts.OSLabel(), strings.Join(labels, " "))
	return result
}

// nativeWorkerConfig 는 원격 /etc/kpctl/native-builder/worker.json 입니다 (토큰은 token_file 로 따로).
// builder 는 컨트롤러에 보고할 빌더 이름입니다 (hostname).
func nativeWorkerConfig(ctrlURL, caFile, builder string) ([]byte, error) {
	cfg := map[string]string{"controller_url": ctrlURL, "token_file": "/etc/kpctl/native-builder/token", "builder": builder}
	if caFile != "" {
		cfg["ca_file"] = "/etc/kpctl/tls/ca.crt"
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// nativeProofHint 는 설치 후 운영자가 할 일입니다. 승인 핀은 빌더와 독립된 환경에서 만들어 넣어야 합니다.
func nativeProofHint(targets []remote.NativeTarget) string {
	var hint strings.Builder
	for _, t := range targets {
		if t.Track == "" {
			fmt.Fprintf(&hint, "\n  %s: 빌더의 /var/lib/kpctl-native/tracks/ 아래 base-proof.json 에서 track 을 확인하세요.", t.ABI)
		} else {
			fmt.Fprintf(&hint, "\n  %s", t.Track)
		}
	}
	hint.WriteString("\n  독립된 신뢰 환경에 같은 공식 Git 과 키를 준비하고, 빌더의 /var/lib/kpctl-native/tracks/<track>/base.json 과 같은 계획으로 다시 검증하세요.")
	hint.WriteString("\n  mkdir -p cache work && python3 /opt/kpctl/native-builder/kpctl-native-builder.py prepare --plan base.json --cache cache --work-dir work --fetch > base-proof.json")
	hint.WriteString("\n  영수증의 track 과 대상 kpctl-agent -identify 출력을 대조한 뒤 영수증을 컨트롤러 data_dir/distribution-proofs/<track>.json 에 설치하세요.")
	hint.WriteString("\n  검토한 수정의 fixed-proof와 candidate-proof를 같은 컨트롤러에 설치하면 빌더 타이머가 collect, 시험 컴파일과 누적 빌드를 자동 실행합니다 (docs/operations/distribution-kernels.md).")
	return hint.String()
}

// autoPinNativeBuilder 는 네이티브 빌더 설치 직후 생성된 base-proof.json 을 가져와 컨트롤러에 자동 등록하고,
// 이후 새 공식 릴리스의 수정 후보 자동 수집·승인 핀 등록(native_auto_pin)을 켭니다.
func autoPinNativeBuilder(c *client.Client, s *remote.Session, target string, targets []remote.NativeTarget) error {
	progress(target, "컨트롤러 승인 핀 자동 등록 및 자동 수집 활성화")
	proofs, err := s.FetchNativeBaseProofs(targets)
	if err != nil {
		return err
	}
	for _, p := range proofs {
		if err := c.Do("POST", "/api/distribution-proofs/base", p, nil); err != nil {
			return fmt.Errorf("%s 기준 핀 등록 실패: %w", p.Track, err)
		}
		line := fmt.Sprintf("  기준 승인 핀 등록 완료: %s", p.Track)
		progress(target, line)
		fmt.Fprintln(&s.Log, line)
	}
	on := true
	if err := c.Do("POST", "/api/settings", map[string]any{"native_auto_pin": on}, nil); err != nil {
		return fmt.Errorf("네이티브 자동 수집 설정(native_auto_pin) 활성화 실패: %w", err)
	}
	note := "  자동화 활성: 새 공식 릴리스가 나오면 빌더가 시험 컴파일 후 자동으로 핀 등록·누적 빌드합니다"
	progress(target, note)
	fmt.Fprintln(&s.Log, note)
	return nil
}
