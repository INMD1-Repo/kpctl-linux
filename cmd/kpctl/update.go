// 이 파일: 로컬 업데이트 계획을 실행하고 컨트롤러 역할에 맞게 원격 빌더 갱신을 이어갑니다.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kpctl/internal/client"
	"kpctl/internal/updater"
)

const updateUsage = `사용법: kpctl update [옵션]
        kpctl update -dev [옵션]          개발 버전(Dev 브랜치)으로 업데이트
        kpctl update now [옵션]           현재 체크아웃된 자기 브랜치의 최신 커밋으로 업데이트
        kpctl update -builders [옵션]     컨트롤러가 최신이어도 등록된 원격 빌더를 다시 업데이트
        kpctl update -install-hook        git pull 시 자동 업데이트하는 post-merge 훅 설치

  현재 서버에 설치된 역할(컨트롤러 / Ubuntu 빌더 / Debian 네이티브 빌더)을 자동으로 감지해
  Git 에서 새 커밋을 받은 뒤 바이너리·도우미·systemd 유닛을 갱신하고 서비스를 재시작합니다.
  컨트롤러에서 실행하면 등록된 원격 빌더(Ubuntu·Debian 네이티브)도 SSH 로 함께 업데이트합니다
  (건너뛰기: -no-builders, 특정 빌더만: -builder-hosts).
  기본(옵션 없음)은 릴리즈 채널(main)을 기준으로 비교하며, -dev 는 개발 채널(Dev),
  now(또는 -now)는 현재 브랜치의 최신 커밋을 가져옵니다.

  예) sudo kpctl update                     릴리즈 최신 버전으로 컨트롤러·원격 빌더 업데이트
      sudo kpctl update -dev                개발 버전(Dev)으로 컨트롤러·원격 빌더 업데이트
      sudo kpctl update now                 현재 브랜치의 최신 커밋으로 업데이트
      sudo kpctl update -builders           컨트롤러가 최신이어도 등록된 원격 빌더만 다시 갱신
      sudo kpctl update -dev -no-builders   원격 빌더 제외하고 이 서버만 업데이트
      kpctl update -check                   업데이트 가능 여부·감지 역할·원격 빌더 목록만 확인
      kpctl update -install-hook            저장소에 git pull 자동 업데이트 훅 설치
      kpctl update -uninstall-hook          설치한 자동 업데이트 훅 제거

옵션:`

func cmdUpdate(_ *client.Client, args []string) error {
	return runUpdateCommand(args, os.Stdout, os.Stderr, "")
}

func runUpdateCommand(args []string, stdout, stderr io.Writer, sysRoot string) error {
	return runUpdateCommandWith(args, stdout, stderr, sysRoot, nil)
}

// 훅만 관리할 때는 업데이트 계획을 만들거나 원격 빌더에 접속하지 않습니다.
func runUpdateCommandWith(args []string, stdout, stderr io.Writer, sysRoot string, hooks *remoteBuilderUpdateOpts) error {
	if sysRoot == "" {
		_ = loadEnvFile()
	}
	flags, err := parseUpdateFlags(args, stderr)
	if err != nil {
		return err
	}
	if flags.installHook || flags.uninstallHook {
		return runUpdateHookCommand(flags.installHook, flags.local.RepoDir, sysRoot, stdout)
	}
	roles, err := updater.ParseRoles(flags.roleSpec)
	if err != nil {
		return err
	}
	local := flags.local
	local.Roles, local.SysRoot = roles, sysRoot
	local.Stdout, local.Stderr = stdout, stderr
	local.Branch = strings.TrimSpace(local.Branch)
	local.RepoDir = strings.TrimSpace(local.RepoDir)
	local.Remote = strings.TrimSpace(local.Remote)
	local.RemoteURL = strings.TrimSpace(local.RemoteURL)
	plan, err := updater.Run(context.Background(), local)
	if err != nil {
		return err
	}
	remote := flags.builders
	remote.HostSpec = strings.TrimSpace(remote.HostSpec)
	remote.BundleDir = strings.TrimSpace(remote.BundleDir)
	remote.NoRestart = local.NoRestart
	remote.SysRoot, remote.LocalRoles = sysRoot, plan.Roles
	remote.Stdout, remote.Stderr = stdout, stderr
	remote.SSH.parallel = remote.Parallel
	if hooks != nil {
		remote.FetchStatusFn = hooks.FetchStatusFn
		remote.UpdateHostFn = hooks.UpdateHostFn
	}
	return finishBuilderUpdates(plan, local, remote, flags.noBuilders)
}

// 로컬 업데이트가 끝난 뒤 요청과 실제 변경 여부에 따라 원격 빌더를 조회하거나 갱신합니다.
func finishBuilderUpdates(plan *updater.Plan, local updater.Options, remoteOpts remoteBuilderUpdateOpts, noBuilders bool) error {
	hasController := hasUpdaterRole(plan.Roles, updater.RoleController)
	if local.Check {
		if !noBuilders && (hasController || remoteOpts.Explicit) {
			printRemoteBuilderCheck(remoteOpts)
		}
		return nil
	}

	if noBuilders {
		return nil
	}

	if plan.NeedsUpdate() && (hasController || remoteOpts.Explicit) {
		waitForController := !local.NoRestart && hasController
		return runRemoteBuilderUpdates(remoteOpts, waitForController)
	}
	if remoteOpts.Explicit {
		return runRemoteBuilderUpdates(remoteOpts, false)
	}
	if hasController && !local.FromHook {
		fmt.Fprintln(local.Stdout, "원격 빌더만 다시 갱신하려면 -builders 옵션을 붙이세요.")
	}
	return nil
}

func runUpdateHookCommand(install bool, explicitRepo, sysRoot string, stdout io.Writer) error {
	state, _ := updater.LoadState(sysRoot)
	cwd, _ := os.Getwd()
	repoDir := updater.FindRepo(sysRoot, explicitRepo, cwd, state)
	if repoDir == "" {
		if explicitRepo != "" {
			abs, _ := filepath.Abs(explicitRepo)
			return fmt.Errorf("지정한 경로가 kpctl-linux Git 저장소가 아닙니다: %s", abs)
		}
		return fmt.Errorf("kpctl-linux Git 저장소를 찾지 못했습니다 (저장소 디렉터리에서 실행하거나 -repo 로 지정하세요)")
	}
	if install {
		p, err := updater.InstallHook(repoDir)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "git pull 자동 업데이트 훅을 설치했습니다: %s\n", p)
		fmt.Fprintln(stdout, "이제 이 저장소에서 git pull 을 실행하면 설치된 컨트롤러·빌더가 자동으로 업데이트됩니다.")
		fmt.Fprintln(stdout, "(건너뛰기: KPCTL_SKIP_AUTO_UPDATE=1 git pull)")
		return nil
	}
	p, removed, err := updater.UninstallHook(repoDir)
	if err != nil {
		return err
	}
	if !removed {
		fmt.Fprintf(stdout, "제거할 자동 업데이트 훅이 없습니다 (%s)\n", p)
		return nil
	}
	fmt.Fprintf(stdout, "git pull 자동 업데이트 훅을 제거했습니다: %s\n", p)
	return nil
}
