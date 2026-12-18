// 이 파일: remote 패키지의 Session.UpdateBuilder (Ubuntu·Debian 네이티브 원격 빌더 업데이트) 회귀 시험.
package remote

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func makeTestBuilderBundles(t *testing.T, arch string) *BuilderBundles {
	t.Helper()
	root := t.TempDir()

	// Ubuntu bundle
	ub := filepath.Join(root, FlavorUbuntu)
	if err := os.MkdirAll(filepath.Join(ub, "kpatch-fixes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ub, "build-environment"), 0o755); err != nil {
		t.Fatal(err)
	}
	ubFiles := map[string]string{
		"kpctl-builder":              "new-ubuntu-builder-bin",
		"kpctl":                      "new-kpctl-bin",
		"setup-builder.sh":           "#!/bin/bash\n",
		"kpctl-kernel-debug.sh":      "#!/bin/bash\n# new debug\n",
		"kpctl-kernel-inputs.py":     "#!/usr/bin/env python3\n# new inputs\n",
		"kpctl-kpatch-fixes.sh":      "#!/bin/bash\n# new fixes\n",
		"kpctl-kpatch-cold-test.py":  "#!/usr/bin/env python3\n# new cold\n",
		"kpctl-build-environment.py": "#!/usr/bin/env python3\n# new env\n",
		"builder.example.json":       "{}\n",
		"builder-flavor":             "ubuntu\n",
		"kpctl-builder.service": `[Unit]
Description=kpctl live patch builder
[Service]
User=kpbuild
Group=kpbuild
# kpbuild 소유
ExecStartPre=+/bin/sh -c '[ "$(stat -c %%U:%%h "$u")" = kpbuild:1 ] && echo ~kpbuild'
ExecStart=/usr/local/bin/kpctl-builder -config /etc/kpctl/builder.json
`,
		"kpatch-fixes/001.patch":                "patch-data\n",
		"build-environment/Containerfile":       "FROM ubuntu:24.04\n",
		"build-environment/install-packages.sh": "#!/bin/bash\n",
		"build-environment/configure-apt.sh":    "#!/bin/bash\n",
		"build-environment/toolchain-pins.sh":   "#!/bin/bash\n",
	}
	for rel, body := range ubFiles {
		p := filepath.Join(ub, rel)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Debian native bundle
	deb := filepath.Join(root, FlavorDebian)
	if err := os.MkdirAll(filepath.Join(deb, "kpatch-fixes"), 0o755); err != nil {
		t.Fatal(err)
	}
	debFiles := map[string]string{
		"debian_history.py":    "# collector fixture\n",
		"debian_candidates.py": "# collector fixture\n",
		"debian_trials.py":     "# collector fixture\n",
		"debian_collector.py":  "# collector fixture\n",

		"kpctl-builder":             "new-debian-verifier-bin",
		"kpctl":                     "new-kpctl-bin",
		"setup-native-builder.sh":   "#!/bin/bash\n",
		"kpctl-native-builder.py":   "#!/usr/bin/env python3\n# new activity log\n",
		"native_inputs.py":          "# new native inputs\n",
		"kpctl-native-work.sh":      "#!/bin/bash\n# new work\n",
		"kpctl-kpatch-fixes.sh":     "#!/bin/bash\n",
		"kpctl-kpatch-cold-test.py": "#!/usr/bin/env python3\n",
		"builder-flavor":            "debian\n",
		"kpctl-native-builder.service": `[Unit]
Description=kpctl Debian native live patch builder
[Service]
Type=oneshot
User=kpbuild
Group=kpbuild
ExecStart=/bin/bash /opt/kpctl/native-builder/kpctl-native-work.sh
`,
		"kpctl-native-builder.timer": "[Unit]\nDescription=timer\n[Timer]\nOnUnitActiveSec=1min\n",
		"kpatch-fixes/001.patch":     "patch-data\n",
	}
	for rel, body := range debFiles {
		p := filepath.Join(deb, rel)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return &BuilderBundles{
		Root: root,
		Arch: arch,
		flavors: map[string]*Bundle{
			FlavorUbuntu: {Dir: ub, Arch: arch},
			FlavorDebian: {Dir: deb, Arch: arch},
		},
	}
}

func hostArch(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("uname", "-m").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func TestUpdateBuilderDebianNativePreservesAccountAndConfig(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash 없음")
	}
	sysRoot := t.TempDir()
	// 기존 Debian 네이티브 빌더 설치 상태와 커스텀 계정·설정·활동 로그 구성
	for rel, body := range map[string]string{
		"etc/kpctl/native-builder/worker.json":             `{"builder":"d13"}`,
		"etc/systemd/system/kpctl-native-builder.service":  "[Service]\nUser=debbuild\nGroup=debgrp\n",
		"opt/kpctl/native-builder/kpctl-native-builder.py": "old-py",
		"var/lib/kpctl-native/work/activity.log":           "keep-me\n",
	} {
		p := filepath.Join(sysRoot, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sshBin, scpBin := fakeTools(t)
	bundles := makeTestBuilderBundles(t, hostArch(t))
	s := &Session{SSH: &SSH{SSHBin: sshBin, SCPBin: scpBin}, Target: "10.0.0.165"}
	res, err := s.UpdateBuilder(bundles, BuilderUpdateOptions{SysRoot: sysRoot, NoRestart: true})
	if err != nil {
		t.Fatalf("UpdateBuilder(debian): %v\n%s", err, s.Log.String())
	}
	if res.Flavor != FlavorDebian {
		t.Fatalf("flavor = %q, want %q", res.Flavor, FlavorDebian)
	}
	gotPy, err := os.ReadFile(filepath.Join(sysRoot, "opt/kpctl/native-builder/kpctl-native-builder.py"))
	if err != nil || !strings.Contains(string(gotPy), "new activity log") {
		t.Fatalf("kpctl-native-builder.py not updated: %q err=%v", string(gotPy), err)
	}
	gotBin, err := os.ReadFile(filepath.Join(sysRoot, "usr/local/bin/kpctl-builder"))
	if err != nil || string(gotBin) != "new-debian-verifier-bin" {
		t.Fatalf("kpctl-builder not updated: %q err=%v", string(gotBin), err)
	}
	gotUnit, err := os.ReadFile(filepath.Join(sysRoot, "etc/systemd/system/kpctl-native-builder.service"))
	if err != nil || !strings.Contains(string(gotUnit), "User=debbuild") || !strings.Contains(string(gotUnit), "Group=debgrp") {
		t.Fatalf("custom User/Group not preserved:\n%s", string(gotUnit))
	}
	// 설정·작업 데이터 보존 확인
	gotWorker, _ := os.ReadFile(filepath.Join(sysRoot, "etc/kpctl/native-builder/worker.json"))
	if string(gotWorker) != `{"builder":"d13"}` {
		t.Fatalf("worker.json modified: %q", string(gotWorker))
	}
	gotAct, _ := os.ReadFile(filepath.Join(sysRoot, "var/lib/kpctl-native/work/activity.log"))
	if string(gotAct) != "keep-me\n" {
		t.Fatalf("activity.log modified: %q", string(gotAct))
	}
}

func TestUpdateBuilderUbuntuSandboxPreservesAccountAndClearsStaleSelfUpdate(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash 없음")
	}
	sysRoot := t.TempDir()
	for rel, body := range map[string]string{
		"etc/kpctl/builder.json":                      `{"series":"noble"}`,
		"etc/systemd/system/kpctl-builder.service":    "[Service]\nUser=ubbuild\nGroup=ubgrp\n",
		"usr/local/libexec/kpctl-build-environment":   "old-env",
		"usr/local/share/kpctl/build-environment/old": "stale",
		"var/lib/kpctl-builder/update/kpctl-builder":  "stale-self-update",
	} {
		p := filepath.Join(sysRoot, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sshBin, scpBin := fakeTools(t)
	bundles := makeTestBuilderBundles(t, hostArch(t))
	s := &Session{SSH: &SSH{SSHBin: sshBin, SCPBin: scpBin}, Target: "10.0.0.191"}
	res, err := s.UpdateBuilder(bundles, BuilderUpdateOptions{SysRoot: sysRoot, NoRestart: true})
	if err != nil {
		t.Fatalf("UpdateBuilder(ubuntu): %v\n%s", err, s.Log.String())
	}
	if res.Flavor != FlavorUbuntu {
		t.Fatalf("flavor = %q, want %q", res.Flavor, FlavorUbuntu)
	}
	gotBin, _ := os.ReadFile(filepath.Join(sysRoot, "usr/local/bin/kpctl-builder"))
	if string(gotBin) != "new-ubuntu-builder-bin" {
		t.Fatalf("kpctl-builder = %q", string(gotBin))
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "var/lib/kpctl-builder/update/kpctl-builder")); !os.IsNotExist(err) {
		t.Fatal("stale self_update binary was not removed")
	}
	gotUnit, _ := os.ReadFile(filepath.Join(sysRoot, "etc/systemd/system/kpctl-builder.service"))
	if !strings.Contains(string(gotUnit), "User=ubbuild") ||
		!strings.Contains(string(gotUnit), "Group=ubgrp") ||
		!strings.Contains(string(gotUnit), "= ubbuild:1 ]") ||
		!strings.Contains(string(gotUnit), "~ubbuild") {
		t.Fatalf("ubuntu unit substitution failed:\n%s", string(gotUnit))
	}
	gotEnv, _ := os.ReadFile(filepath.Join(sysRoot, "usr/local/share/kpctl/build-environment/Containerfile"))
	if string(gotEnv) != "FROM ubuntu:24.04\n" {
		t.Fatalf("sandbox build-environment not refreshed: %q", string(gotEnv))
	}
	if _, err := os.Stat(filepath.Join(sysRoot, "usr/local/share/kpctl/build-environment/old")); !os.IsNotExist(err) {
		t.Fatal("old file in build-environment was not cleaned up")
	}
	gotCfg, _ := os.ReadFile(filepath.Join(sysRoot, "etc/kpctl/builder.json"))
	if string(gotCfg) != `{"series":"noble"}` {
		t.Fatalf("builder.json modified: %q", string(gotCfg))
	}
}

func TestUpdateBuilderValidatesInstalledAccount(t *testing.T) {
	sysRoot := t.TempDir()
	unit := filepath.Join(sysRoot, "etc/systemd/system/kpctl-builder.service")
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	sshBin, scpBin := fakeTools(t)
	s := &Session{SSH: &SSH{SSHBin: sshBin, SCPBin: scpBin}, Target: "test"}
	bundles := makeTestBuilderBundles(t, hostArch(t))
	opts := BuilderUpdateOptions{SysRoot: sysRoot, NoRestart: true}

	if err := os.WriteFile(unit, []byte("[Service]\nUser=builder\nUser=root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateBuilder(bundles, opts); err == nil || !strings.Contains(err.Error(), `사용자 "root"`) {
		t.Fatalf("expected User=root rejection, got %v", err)
	}
	if err := os.WriteFile(unit, []byte("[Service]\nUser=builder\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateBuilder(bundles, opts); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(unit)
	if err != nil || !strings.Contains(string(got), "\nGroup=builder\n") {
		t.Fatalf("missing Group= fallback: %q, %v", got, err)
	}
}

func TestUpdateBuilderRejectsMissingRoleAndArchMismatch(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash 없음")
	}
	sshBin, scpBin := fakeTools(t)

	// 1) 빌더가 설치되지 않은 호스트 거부
	emptyRoot := t.TempDir()
	bundles := makeTestBuilderBundles(t, hostArch(t))
	s := &Session{SSH: &SSH{SSHBin: sshBin, SCPBin: scpBin}, Target: "plain-host"}
	if _, err := s.UpdateBuilder(bundles, BuilderUpdateOptions{SysRoot: emptyRoot, NoRestart: true}); err == nil || !strings.Contains(err.Error(), "설치된 빌드 서버") {
		t.Fatalf("expected missing builder role error, got %v", err)
	}

	// 2) 아키텍처 불일치 거부
	wrongArch := makeTestBuilderBundles(t, "riscv64")
	if _, err := s.UpdateBuilder(wrongArch, BuilderUpdateOptions{SysRoot: emptyRoot, NoRestart: true}); err == nil || !strings.Contains(err.Error(), "아키텍처 불일치") {
		t.Fatalf("expected arch mismatch error, got %v", err)
	}
}
