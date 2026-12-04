// 이 파일: kpctl update CLI 인자 조합(-dev, now/-now, -check, -install-hook/-uninstall-hook) 회귀 시험.
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"kpctl/internal/model"
	"kpctl/internal/remote"
	"kpctl/internal/updater"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	bare := filepath.Join(root, "origin.git")
	work := filepath.Join(root, "repo")
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester", "GIT_AUTHOR_EMAIL=t@example.test",
			"GIT_COMMITTER_NAME=Tester", "GIT_COMMITTER_EMAIL=t@example.test",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run(root, "init", "--bare", bare)
	run(root, "init", "-b", "main", work)
	run(work, "remote", "add", "origin", bare)
	if err := os.MkdirAll(filepath.Join(work, "cmd/kpctl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "go.mod"), []byte("module kpctl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "cmd/kpctl/main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(work, "add", "-A")
	run(work, "commit", "-m", "v1.0.0")
	run(work, "tag", "v1.0.0")
	run(work, "push", "-u", "origin", "main", "--tags")
	run(work, "checkout", "-b", "Dev")
	if err := os.WriteFile(filepath.Join(work, "dev.txt"), []byte("dev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(work, "add", "-A")
	run(work, "commit", "-m", "dev commit")
	run(work, "push", "-u", "origin", "Dev")
	run(work, "checkout", "main")
	return work
}

func TestUpdateCLIValidationAndCheck(t *testing.T) {
	repo := initTestRepo(t)
	sysRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sysRoot, "etc/kpctl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysRoot, "etc/kpctl/controller.json"), []byte("{}"), 0o640); err != nil {
		t.Fatal(err)
	}

	// 상호 배타적 옵션 거부
	for _, badArgs := range [][]string{
		{"-dev", "-now"},
		{"now", "-dev"},
		{"-dev", "now"},
		{"-branch", "foo", "-dev"},
		{"-branch", "foo", "-now"},
		{"-install-hook", "-uninstall-hook"},
		{"-builders", "-no-builders"},
		{"-builder-hosts", "10.0.0.165", "-no-builders"},
		{"unknown-arg"},
	} {
		var out, errBuf bytes.Buffer
		if err := runUpdateCommand(badArgs, &out, &errBuf, sysRoot); err == nil {
			t.Errorf("args %v expected error, got nil", badArgs)
		}
	}

	// 릴리즈 -check
	var out, errBuf bytes.Buffer
	if err := runUpdateCommand([]string{"-check", "-repo", repo}, &out, &errBuf, sysRoot); err != nil {
		t.Fatalf("release -check failed: %v", err)
	}
	if !strings.Contains(out.String(), "릴리즈 → v1.0.0") || !strings.Contains(out.String(), "컨트롤러") {
		t.Errorf("unexpected release -check output:\n%s", out.String())
	}

	// -dev -check
	out.Reset()
	if err := runUpdateCommand([]string{"-dev", "-check", "-repo", repo}, &out, &errBuf, sysRoot); err != nil {
		t.Fatalf("-dev -check failed: %v", err)
	}
	if !strings.Contains(out.String(), "개발 (-dev)") || !strings.Contains(out.String(), "Dev") {
		t.Errorf("unexpected -dev -check output:\n%s", out.String())
	}

	// now -check (위치 인자 + 플래그 모두 지원)
	for _, args := range [][]string{
		{"now", "-check", "-repo", repo},
		{"-now", "-check", "-repo", repo},
		{"-check", "-repo", repo, "now"},
	} {
		out.Reset()
		if err := runUpdateCommand(args, &out, &errBuf, sysRoot); err != nil {
			t.Fatalf("%v failed: %v", args, err)
		}
		if !strings.Contains(out.String(), "현재 브랜치 (now)") {
			t.Errorf("%v unexpected output:\n%s", args, out.String())
		}
	}

	// -install-hook / -uninstall-hook
	out.Reset()
	if err := runUpdateCommand([]string{"-install-hook", "-repo", repo}, &out, &errBuf, sysRoot); err != nil {
		t.Fatalf("-install-hook failed: %v", err)
	}
	if !strings.Contains(out.String(), "post-merge") {
		t.Errorf("unexpected -install-hook output:\n%s", out.String())
	}
	out.Reset()
	if err := runUpdateCommand([]string{"-uninstall-hook", "-repo", repo}, &out, &errBuf, sysRoot); err != nil {
		t.Fatalf("-uninstall-hook failed: %v", err)
	}
	if !strings.Contains(out.String(), "제거했습니다") {
		t.Errorf("unexpected -uninstall-hook output:\n%s", out.String())
	}
}

func TestResolveRemoteBuilderTargets(t *testing.T) {
	st := &model.StatusResponse{
		Builders: map[string]*model.BuilderInfo{
			"kpctl-d13-builder": {
				Name:        "kpctl-d13-builder",
				Addr:        "10.0.0.165",
				Environment: "distribution",
				Series:      "debian12",
				Activity:    &model.BuilderActivity{Phase: "idle"},
			},
			"kpctl-u24-builder": {
				Name:        "kpctl-u24-builder",
				Addr:        "10.0.0.191",
				Environment: "isolated",
				Series:      "noble",
				Activity:    &model.BuilderActivity{Phase: "building"},
			},
			"local-builder": {
				Name:        "local-builder",
				Addr:        "127.0.0.1",
				Environment: "host",
			},
		},
	}

	// 로컬에 빌더 역할이 함께 있으면 loopback 빌더는 건너뜀
	targets, skipped := resolveRemoteBuilderTargets(st, "", []updater.Role{updater.RoleController, updater.RoleBuilder})
	if len(skipped) != 1 || skipped[0] != "local-builder" {
		t.Fatalf("skipped = %v, want [local-builder]", skipped)
	}
	if len(targets) != 2 {
		t.Fatalf("targets = %+v, want 2", targets)
	}
	if targets[0].Name != "kpctl-d13-builder" || targets[0].Target != "10.0.0.165" || targets[0].Kind != "Debian 네이티브" || targets[0].Busy {
		t.Fatalf("unexpected target[0]: %+v", targets[0])
	}
	if targets[1].Name != "kpctl-u24-builder" || targets[1].Target != "10.0.0.191" || targets[1].Kind != "Ubuntu" || !targets[1].Busy {
		t.Fatalf("unexpected target[1]: %+v", targets[1])
	}

	// -builder-hosts 로 등록된 이름과 직접 IP 를 섞어 지정
	named, _ := resolveRemoteBuilderTargets(st, "kpctl-u24-builder, 10.0.0.200", []updater.Role{updater.RoleController})
	if len(named) != 2 {
		t.Fatalf("named = %+v, want 2", named)
	}
	if named[0].Name != "kpctl-u24-builder" || named[0].Target != "10.0.0.191" || !named[0].Busy {
		t.Fatalf("unexpected named[0]: %+v", named[0])
	}
	if named[1].Name != "10.0.0.200" || named[1].Target != "10.0.0.200" || named[1].Kind != "자동 감지" {
		t.Fatalf("unexpected named[1]: %+v", named[1])
	}
}

func TestUpdateCommandRunsRemoteBuilders(t *testing.T) {
	repo := initTestRepo(t)
	sysRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sysRoot, "etc/kpctl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysRoot, "etc/kpctl/controller.json"), []byte("{}"), 0o640); err != nil {
		t.Fatal(err)
	}
	// 이미 최신 커밋이 설치된 상태로 기록
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = repo
	headBytes, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSpace(string(headBytes))
	if err := updater.SaveState(sysRoot, &updater.State{
		RepoDir: repo, Channel: "release", Branch: "main", Commit: head, Version: "v1.0.0", Roles: []string{"controller"},
	}); err != nil {
		t.Fatal(err)
	}

	status := &model.StatusResponse{
		Builders: map[string]*model.BuilderInfo{
			"kpctl-d13-builder": {Name: "kpctl-d13-builder", Addr: "10.0.0.165", Environment: "distribution"},
			"kpctl-u24-builder": {Name: "kpctl-u24-builder", Addr: "10.0.0.191", Environment: "isolated"},
		},
	}

	// 1) -check 에서 원격 빌더 목록이 함께 출력됨
	var out, errBuf bytes.Buffer
	hooks := &remoteBuilderUpdateOpts{
		FetchStatusFn: func() (*model.StatusResponse, error) { return status, nil },
	}
	if err := runUpdateCommandWith([]string{"-check", "-repo", repo}, &out, &errBuf, sysRoot, hooks); err != nil {
		t.Fatalf("-check failed: %v", err)
	}
	if !strings.Contains(out.String(), "원격 빌더:  2대") || !strings.Contains(out.String(), "kpctl-d13-builder") {
		t.Fatalf("expected remote builders in -check output:\n%s", out.String())
	}

	// 2) 컨트롤러가 이미 최신이어도 -builders 를 주면 원격 빌더를 업데이트
	out.Reset()
	errBuf.Reset()
	var mu sync.Mutex
	var updated []string
	hooks.UpdateHostFn = func(target remoteBuilderTarget, _ *remote.BuilderBundles, _ bool) (*remote.BuilderUpdateResult, error) {
		mu.Lock()
		updated = append(updated, target.Name+"@"+target.Target)
		mu.Unlock()
		return &remote.BuilderUpdateResult{Hostname: target.Name, Flavor: "debian", Items: []string{"/opt/kpctl/native-builder/kpctl-native-builder.py"}, Restart: "완료"}, nil
	}
	if err := runUpdateCommandWith([]string{"-builders", "-no-hook", "-repo", repo}, &out, &errBuf, sysRoot, hooks); err != nil {
		t.Fatalf("-builders failed: %v\n%s\n%s", err, out.String(), errBuf.String())
	}
	if len(updated) != 2 {
		t.Fatalf("expected 2 remote builder updates, got %v", updated)
	}
	if !strings.Contains(out.String(), "원격 빌더 업데이트 (2대") {
		t.Fatalf("unexpected output:\n%s", out.String())
	}

	// 3) 원격 빌더 중 일부 실패 시 실패 빌더 이름 반환
	out.Reset()
	hooks.UpdateHostFn = func(target remoteBuilderTarget, _ *remote.BuilderBundles, _ bool) (*remote.BuilderUpdateResult, error) {
		if target.Name == "kpctl-d13-builder" {
			return nil, fmt.Errorf("ssh timeout")
		}
		return &remote.BuilderUpdateResult{Hostname: target.Name, Flavor: "ubuntu", Restart: "완료"}, nil
	}
	err = runUpdateCommandWith([]string{"-builders", "-no-hook", "-repo", repo}, &out, &errBuf, sysRoot, hooks)
	if err == nil || !strings.Contains(err.Error(), "kpctl-d13-builder") {
		t.Fatalf("expected failure mentioning kpctl-d13-builder, got %v", err)
	}
}
