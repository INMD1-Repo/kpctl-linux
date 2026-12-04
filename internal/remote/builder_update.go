// 이 파일: 원격 빌더의 설치 역할에 맞는 묶음을 준비하고 전송한 뒤 업데이트 결과를 수집합니다.

// kpctl update 가 컨트롤러를 갱신한 뒤 등록된 원격 빌드 서버의 바이너리·도우미·스크립트·systemd 유닛을
// 원자적으로 교체하고 안전하게 재시작합니다. 설정(/etc/kpctl/*), 토큰, 작업 데이터(/var/lib/kpctl*),
// 기존 서비스 계정(User=/Group=)과 drop-in 설정은 그대로 보존합니다.
package remote

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var builderUpdateTempDir = regexp.MustCompile(`^/tmp/kpctl-builder-update\.[A-Za-z0-9]+$`)

// BuilderUpdateOptions 는 원격 빌드 서버 업데이트 옵션입니다.
type BuilderUpdateOptions struct {
	NoRestart bool   // 파일만 갱신하고 서비스·타이머 재시작 생략
	Busy      bool   // 컨트롤러 기준 작업 진행 중이면 Ubuntu 빌더를 --no-block 으로 재시작
	SysRoot   string // 테스트용 원격 루트 경로 (운영에서는 "")
}

// BuilderUpdateResult 는 원격 빌드 서버 한 대의 업데이트 결과입니다.
type BuilderUpdateResult struct {
	Hostname string
	Flavor   string   // ubuntu | debian | ubuntu+debian
	Roles    []string // 갱신한 역할 ("builder", "native-builder")
	Items    []string // 갱신한 원격 경로 목록
	Restart  string   // 재시작 결과 설명
}

// UpdateBuilder 는 원격 빌드 서버에 설치된 빌더 종류를 감지하고 해당 묶음의 바이너리·도우미·유닛만 갱신합니다.
func (s *Session) UpdateBuilder(bundles *BuilderBundles, opts BuilderUpdateOptions) (res *BuilderUpdateResult, err error) {
	if bundles == nil {
		return nil, fmt.Errorf("빌더 설치 묶음이 비어 있습니다")
	}

	facts, err := s.probeBuilderUpdate(bundles, opts)
	if err != nil {
		return nil, err
	}
	hasUbuntu := facts["has_ubuntu"] == "yes"
	hasNative := facts["has_native"] == "yes"
	if !hasUbuntu && !hasNative {
		return nil, fmt.Errorf("원격 호스트(%s)에 설치된 빌드 서버(kpctl-builder / kpctl-native-builder)를 찾지 못했습니다", s.Target)
	}
	var prepared []builderUpdateBundle
	if hasUbuntu {
		update, err := prepareBuilderUpdateBundle(bundles, FlavorUbuntu, facts["ubuntu_user"], facts["ubuntu_group"])
		if err != nil {
			return nil, err
		}
		prepared = append(prepared, update)
	}
	if hasNative {
		update, err := prepareBuilderUpdateBundle(bundles, FlavorDebian, facts["native_user"], facts["native_group"])
		if err != nil {
			return nil, err
		}
		prepared = append(prepared, update)
	}

	s.step("임시 디렉터리 준비")
	out, err := s.run("mktemp -d /tmp/kpctl-builder-update.XXXXXX", "")
	if err != nil {
		return nil, err
	}
	dir := strings.TrimSpace(out)
	if !builderUpdateTempDir.MatchString(dir) {
		return nil, fmt.Errorf("임시 디렉터리 이름이 이상합니다: %q", dir)
	}
	defer func() {
		if _, cerr := s.run(s.sudo()+"rm -rf -- "+shq(dir), ""); cerr != nil {
			err = errors.Join(err, fmt.Errorf("임시 디렉터리 %s 삭제 실패: %w", dir, cerr))
		}
	}()

	var roles, flavors []string
	for _, update := range prepared {
		if err := s.copyBuilderUpdateBundle(dir, update); err != nil {
			return nil, err
		}
		roles = append(roles, update.role)
		flavors = append(flavors, update.flavor)
	}
	output, err := s.applyBuilderUpdate(dir, opts, hasUbuntu, facts["ubuntu_sandbox"] == "yes", hasNative)
	if err != nil {
		return nil, err
	}
	return builderUpdateResult(s.Facts.Hostname, roles, flavors, output), nil
}

// probeBuilderUpdate는 원격 호스트 정보를 기록하고 권한·아키텍처와 설치된 역할을 확인합니다.
func (s *Session) probeBuilderUpdate(bundles *BuilderBundles, opts BuilderUpdateOptions) (map[string]string, error) {
	s.step("원격 빌드 서버 역할·환경 확인")
	probeOut, err := s.run("bash -s -- "+shq(opts.SysRoot), builderUpdateProbeScript)
	if err != nil {
		return nil, fmt.Errorf("원격 빌드 서버 점검 실패: %w", err)
	}
	kv := parseKV(probeOut)
	s.Facts.Hostname = kv["hostname"]
	s.Facts.UID = kv["uid"]
	s.Facts.Sudo = kv["sudo"]
	s.Facts.Arch = kv["arch"]
	s.Facts.Distro = kv["distro"]
	s.Facts.Release = kv["release"]
	s.Facts.Codename = kv["codename"]

	if s.Facts.UID != "0" && s.Facts.Sudo != "ok" {
		return nil, fmt.Errorf("원격 호스트(%s)에 비밀번호 없는 sudo 권한이 필요합니다", s.Target)
	}
	if bundles.Arch != "" && s.Facts.Arch != "" && s.Facts.Arch != bundles.Arch {
		return nil, fmt.Errorf("아키텍처 불일치: 원격 호스트 %s, 빌더 묶음 %s", s.Facts.Arch, bundles.Arch)
	}

	return kv, nil
}

type builderUpdateBundle struct {
	flavor, role string
	bundle       *Bundle
	unit         []byte
}

// prepareBuilderUpdateBundle은 전송 전에 해당 빌더의 기존 서비스 계정을 유닛에 반영합니다.
func prepareBuilderUpdateBundle(bundles *BuilderBundles, flavor, user, group string) (builderUpdateBundle, error) {
	update := builderUpdateBundle{flavor: flavor, role: "builder"}
	unitName := "kpctl-builder.service"
	render := renderRemoteUbuntuBuilderUnit
	if flavor == FlavorDebian {
		update.role = "native-builder"
		unitName = "kpctl-native-builder.service"
		render = renderRemoteNativeBuilderUnit
	}
	bundle, err := bundles.Flavor(flavor)
	if err != nil {
		return update, err
	}
	user, group, err = validateUnitAccount(user, group)
	if err != nil {
		return update, fmt.Errorf("기존 %s 계정 확인 실패: %w", unitName, err)
	}
	template, err := os.ReadFile(bundle.Path(unitName))
	if err != nil {
		return update, err
	}
	update.bundle = bundle
	update.unit, err = render(template, user, group)
	return update, err
}

// copyBuilderUpdateBundle은 묶음을 원격 임시 디렉터리에 전송한 뒤 준비한 유닛을 추가합니다.
func (s *Session) copyBuilderUpdateBundle(dir string, update builderUpdateBundle) error {
	b, flavor := update.bundle, update.flavor
	sub := dir + "/" + flavor
	if _, err := s.run("mkdir -m 0700 -p "+shq(sub), ""); err != nil {
		return err
	}
	paths, err := b.treePaths()
	if err != nil {
		return err
	}
	s.step("%s 빌더 묶음 전송", flavor)
	fmt.Fprintf(&s.Log, "$ scp -r %s/* → %s\n", b.Dir, sub)
	if err := s.SSH.CopyTree(s.Target, paths, sub); err != nil {
		return err
	}
	if _, err := s.run("umask 022; cat > "+shq(sub+"/.rendered.service"), string(update.unit)); err != nil {
		return err
	}
	return nil
}

// builderUpdateResult는 적용 스크립트가 보고한 파일 경로와 재시작 결과를 수집합니다.
func builderUpdateResult(hostname string, roles, flavors []string, applyOut string) *BuilderUpdateResult {
	var items []string
	restartSummary := ""
	for _, line := range strings.Split(applyOut, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "item="):
			items = append(items, strings.TrimPrefix(line, "item="))
		case strings.HasPrefix(line, "restart="):
			restartSummary = strings.TrimPrefix(line, "restart=")
		}
	}
	return &BuilderUpdateResult{
		Hostname: hostname,
		Flavor:   strings.Join(flavors, "+"),
		Roles:    roles,
		Items:    items,
		Restart:  restartSummary,
	}
}

// applyBuilderUpdate는 전송이 끝난 빌더 역할만 갱신하고 적용 스크립트의 출력을 돌려줍니다.
func (s *Session) applyBuilderUpdate(dir string, opts BuilderUpdateOptions, hasUbuntu, sandbox, hasNative bool) (string, error) {
	s.step("빌더 파일 원자적 교체 및 서비스 반영")
	yesNo := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	cmd := s.sudo() + "bash -s -- " +
		shq(dir) + " " +
		shq(opts.SysRoot) + " " +
		shq(yesNo(hasUbuntu)) + " " +
		shq(yesNo(sandbox)) + " " +
		shq(yesNo(hasNative)) + " " +
		shq(yesNo(opts.NoRestart)) + " " +
		shq(yesNo(opts.Busy))
	applyOut, err := s.run(cmd, builderUpdateApplyScript)
	if err != nil {
		return "", fmt.Errorf("원격 빌드 서버 파일 적용 실패: %w", err)
	}
	return applyOut, nil
}
