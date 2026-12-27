// 이 파일: 부팅 중단·격리, 설치본 검증과 전환 역전 실패를 가짜 sysfs로 검증합니다.
package agent

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kpctl/internal/klpcheck/klptest"
	"kpctl/internal/model"
)

func cachedCandidate(t *testing.T, a *Agent) (model.DesiredPatch, string) {
	t.Helper()
	d := model.DesiredPatch{Version: 10, ModuleName: "kpctl_test_v10"}
	data := klptest.Module(klptest.Options{Modinfo: "name=" + d.ModuleName + "\x00livepatch=Y\x00vermagic=" + testKernel + " SMP\x00"})
	d.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	path := a.installedModulePath(d.ModuleName)
	writeTestFile(t, path, string(data))
	a.rememberPatch(d)
	if err := a.saveState(); err != nil {
		t.Fatal(err)
	}
	return d, path
}

func TestInterruptedLoadQuarantinesExactCopyAcrossBoots(t *testing.T) {
	a, _ := newTestAgent(t)
	d, _ := cachedCandidate(t, a)
	if err := a.beginLoad(d); err != nil {
		t.Fatal(err)
	}
	if err := a.ClearQuarantine(d.SHA256); err == nil {
		t.Fatal("cleared active boot marker")
	}
	// insmod 직전 또는 적재 중 전원 손실. 이전 프로세스의 메모리를 쓰지 않습니다.
	writeTestFile(t, a.cfg.BootIDPath, "new-boot")
	next, err := New(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range []func() error{next.LoadCached, func() error { return next.loadVersion(d) }} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "격리") || next.moduleLoaded(d.ModuleName) {
			t.Fatalf("미완료 사본 재적재: %v", err)
		}
	}
	other := d
	other.SHA256 = strings.Repeat("a", 64)
	if err := next.checkLoadAttempt(other); err != nil {
		t.Fatal(err)
	}
	if err := next.ClearQuarantine(other.SHA256); err == nil {
		t.Fatal("다른 해시로 격리 해제")
	}
	if err := next.ClearQuarantine(d.SHA256); err != nil {
		t.Fatal(err)
	}
	if next.moduleLoaded(d.ModuleName) {
		t.Fatal("격리 해제만으로 적재")
	}
	if err := next.LoadCached(); err != nil {
		t.Fatal(err)
	}
}

func TestBootUsesOnlyStableRecordedPatch(t *testing.T) {
	a, _ := newTestAgent(t)
	d, _ := cachedCandidate(t, a)
	writeTestFile(t, a.installedModulePath("kpctl_test_v9"), "stale")
	if err := a.LoadCached(); err != nil {
		t.Fatal(err)
	}
	if a.moduleLoaded("kpctl_test_v9") || !a.waitTransition(d.ModuleName, 0) {
		t.Fatal("구버전이 부팅 시 선택됨")
	}
	now := time.Now()
	for _, at := range []time.Time{now, now.Add(patchObservation - time.Second)} {
		if err := a.observePatch(at); err != nil || len(a.st.LoadAttempts) != 1 {
			t.Fatalf("관찰 완료 전 표식 손실: %v", err)
		}
	}
	setTestPatch(t, a, d.ModuleName, "1", "1")
	if err := a.observePatch(now.Add(patchObservation)); err != nil {
		t.Fatal(err)
	}
	setTestPatch(t, a, d.ModuleName, "1", "0")
	if err := a.observePatch(now.Add(patchObservation)); err != nil || len(a.st.LoadAttempts) != 1 {
		t.Fatal("정체를 안정 시간에 포함")
	}
	if err := a.observePatch(now.Add(2 * patchObservation)); err != nil {
		t.Fatal(err)
	}
	if err := a.loadState(); err != nil || len(a.st.LoadAttempts) != 0 {
		t.Fatal("정상 관찰 후 표식이 남음")
	}
	if err := a.kpatch("unload", d.ModuleName); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, a.cfg.BootIDPath, "normal-reboot")
	if err := a.LoadCached(); err != nil || !a.patchEnabled(d.ModuleName) {
		t.Fatalf("정상 재부팅 후 복구 실패: %v", err)
	}
	if !a.apply(model.DesiredPatch{}) || a.lastErr != "" || len(a.st.BootPatches) != 0 {
		t.Fatalf("롤백 후 기록 유지: %s", a.lastErr)
	}
}

func TestCachedLoadFailsClosed(t *testing.T) {
	for _, kind := range []string{"hash", "ELF", "save", "disabled", "boot-id", "foreign", "signature", "active"} {
		t.Run(kind, func(t *testing.T) {
			a, root := newTestAgent(t)
			d, path := cachedCandidate(t, a)
			switch kind {
			case "hash":
				writeTestFile(t, path, "tampered")
			case "ELF":
				writeTestFile(t, path, "bad")
				d.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("bad")))
				a.rememberPatch(d)
			case "save":
				if err := os.Mkdir(a.statePath()+".tmp", 0700); err != nil {
					t.Fatal(err)
				}
			case "disabled":
				a.cfg.ProcDir = filepath.Join(root, "proc")
				writeTestFile(t, filepath.Join(a.cfg.ProcDir, "cmdline"), "ro kpatch.enable=0 quiet")
			case "boot-id":
				writeTestFile(t, a.cfg.BootIDPath, "")
			case "foreign":
				setTestPatch(t, a, "vendor", "1", "0")
			case "signature":
				a.cfg.SignaturePath = filepath.Join(root, "sig")
				writeTestFile(t, a.cfg.SignaturePath, "new package")
			case "active":
				setTestPatch(t, a, d.ModuleName, "1", "0")
			}
			if err := a.LoadCached(); err == nil || kind != "active" && a.moduleLoaded(d.ModuleName) {
				t.Fatalf("검증 실패를 무시함: %v", err)
			}
		})
	}
}

func TestStallCancelsOnlyOwnForwardTransition(t *testing.T) {
	for _, kind := range []string{"forward", "reverse", "unreadable", "load-error", "completed"} {
		t.Run(kind, func(t *testing.T) {
			a, root := newTestAgent(t)
			old := previousVersion(t, a)
			d, path := testCandidate(t, a)
			dir := filepath.Join(a.cfg.LivepatchSysfs, d.ModuleName)
			setTestPatch(t, a, d.ModuleName, "1", "1")
			writeTestFile(t, filepath.Join(dir, "force"), "untouched")
			switch kind {
			case "reverse":
				setTestPatch(t, a, d.ModuleName, "0", "1")
			case "unreadable":
				setTestPatch(t, a, d.ModuleName, "1", "?")
			case "completed":
				setTestPatch(t, a, d.ModuleName, "1", "0")
			case "load-error":
				setTestPatch(t, a, d.ModuleName, "0", "0")
				bin := filepath.Join(root, "broken-kpatch")
				writeTestFile(t, bin, "#!/bin/sh\necho 1 > "+dir+"/enabled\necho 1 > "+dir+"/transition\nexit 1\n")
				if err := os.Chmod(bin, 0700); err != nil {
					t.Fatal(err)
				}
				a.cfg.KpatchBin = bin
			}
			err := a.activateVersion(d, path, 0)
			if err == nil || a.st.Version != 1 || !a.patchEnabled(old) || readTrim(filepath.Join(dir, "force")) != "untouched" {
				t.Fatalf("기존 보호 훼손: %v", err)
			}
			if a.patchEnabled(d.ModuleName) != (kind == "unreadable" || kind == "completed") {
				t.Fatalf("잘못된 역전: %v", err)
			}
			if _, err := os.Stat(a.installedModulePath(d.ModuleName)); !os.IsNotExist(err) {
				t.Fatal("실패한 후보 설치")
			}
		})
	}
}

func TestActiveModuleCannotAdoptDifferentInstalledDigest(t *testing.T) {
	a, _ := newTestAgent(t)
	d, _ := cachedCandidate(t, a)
	a.st.Version, a.st.ModuleName, a.st.Installed = d.Version, d.ModuleName, []string{d.ModuleName}
	setTestPatch(t, a, d.ModuleName, "1", "0")
	old := d
	old.SHA256 = strings.Repeat("a", 64)
	a.rememberPatch(old)
	if action, _ := a.planPatchAction(d); action != patchLoad {
		t.Fatal("설치 파일 교체만으로 동명 활성 모듈의 SHA를 갱신함")
	}
}

func TestRollbackAfterKernelReturnRetiresUnloadedBootCopy(t *testing.T) {
	a, _ := newTestAgent(t)
	d, path := cachedCandidate(t, a)
	for _, kernel := range []string{"6.8.0-86-generic", testKernel} {
		writeTestFile(t, a.cfg.OSReleasePath, kernel)
		if err := a.refreshIdentity(true); err != nil {
			t.Fatal(err)
		}
	}
	if !a.apply(model.DesiredPatch{}) || a.lastErr != "" {
		t.Fatalf("캐시 롤백 누락: %s", a.lastErr)
	}
	next, err := New(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.LoadCached(); err != nil || next.patchEnabled(d.ModuleName) || len(next.st.BootPatches) != 0 {
		t.Fatalf("롤백한 모듈이 재부팅 후 복원됨: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("설치 사본이 남음")
	}
}

func TestJumpWaitsForFallbackPatchObservation(t *testing.T) {
	a, approval, _, claims := rebootAgentFixture(t)
	d, _ := cachedCandidate(t, a)
	if err := a.LoadCached(); err != nil {
		t.Fatal(err)
	}
	a.maybeReboot(approval)
	if *claims != 0 || a.st.LastRebootID != 0 {
		t.Fatal("관찰 중인 복구 패치를 무시하고 승인 소비")
	}
	now := time.Now()
	for _, at := range []time.Time{now, now.Add(patchObservation)} {
		if err := a.observePatch(at); err != nil {
			t.Fatal(err)
		}
	}
	a.maybeReboot(approval)
	if *claims != 1 || !a.patchEnabled(d.ModuleName) {
		t.Fatalf("안정화 후 승인 미처리: %s", a.st.RebootError)
	}
}
