// 이 파일: agent 패키지의 TestApprovedRebootSelectsPinnedKernelOnlyOnce, TestExpiredChangedOrBusyKernelNeverReboots, TestFailedRebootHookClearsOnlyItsGRUBSelection 회귀 시험.
package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/fsutil"
	"kpctl/internal/model"
)

func rebootAgentFixture(t *testing.T) (*Agent, *model.RebootApproval, string, *int) {
	t.Helper()
	a, root := newTestAgent(t)
	a.cfg.BootDir = filepath.Join(root, "boot")
	a.cfg.BootTargetPath = filepath.Join(a.cfg.StateDir, "boot-target.json")
	a.cfg.BootIDPath = filepath.Join(root, "boot-id")
	a.cfg.ProcDir = filepath.Join(root, "proc")
	a.cfg.KernelPrepareLock = filepath.Join(root, "prepare.lock")
	a.cfg.GrubConfig = filepath.Join(a.cfg.BootDir, "grub.cfg")
	a.cfg.GrubEnv = filepath.Join(root, "grubenv")
	a.cfg.GrubRebootBin = filepath.Join(root, "grub-reboot")
	a.cfg.GrubSetDefaultBin = filepath.Join(root, "grub-set-default")
	a.cfg.GrubEditenvBin = filepath.Join(root, "grub-editenv")
	a.cfg.RebootHook = filepath.Join(root, "reboot-hook")
	a.cfg.TaintedPath = filepath.Join(root, "proc/tainted")
	writeTestFile(t, a.cfg.TaintedPath, "32768")
	writeTestFile(t, a.cfg.BootIDPath, "boot-before")
	target := model.BootTarget{Kernel: "6.8.0-86-generic", PackageVersion: "6.8.0-86.86", Entry: "gnulinux-advanced-abc>gnulinux-6.8.0-86-generic-advanced-abc"}
	target.FallbackEntry = "gnulinux-advanced-abc>gnulinux-6.8.0-85-generic-advanced-abc"
	for path, value := range map[string]string{filepath.Join(a.cfg.BootDir, "vmlinuz-"+target.Kernel): "new-image", filepath.Join(a.cfg.BootDir, "initrd.img-"+target.Kernel): "new-initrd", filepath.Join(a.cfg.BootDir, "config-"+target.Kernel): "config", a.cfg.GrubConfig: `set default="${saved_entry}" ${next_entry} 'gnulinux-advanced-abc' 'gnulinux-6.8.0-86-generic-advanced-abc'`} {
		writeTestFile(t, path, value)
	}
	target.ImageSHA256, _ = fsutil.SHA256File(filepath.Join(a.cfg.BootDir, "vmlinuz-"+target.Kernel))
	target.InitrdSHA256, _ = fsutil.SHA256File(filepath.Join(a.cfg.BootDir, "initrd.img-"+target.Kernel))
	target.ConfigSHA256, _ = fsutil.SHA256File(filepath.Join(a.cfg.BootDir, "config-"+target.Kernel))
	target.GrubSHA256, _ = fsutil.SHA256File(a.cfg.GrubConfig)
	target.ID = model.BootTargetID(target)
	data, _ := json.Marshal(target)
	writeTestFile(t, a.cfg.BootTargetPath, string(data))
	writeTestFile(t, a.cfg.GrubEnv, "")
	writeTestFile(t, a.cfg.GrubRebootBin, "#!/bin/sh\nprintf '%s' \"$2\" > '"+a.cfg.GrubEnv+"'\n")
	writeTestFile(t, filepath.Join(root, "saved"), target.FallbackEntry)
	writeTestFile(t, a.cfg.GrubSetDefaultBin, "#!/bin/sh\nprintf '%s' \"$2\" > '"+filepath.Join(root, "saved")+"'\n")
	_ = os.Chmod(a.cfg.GrubSetDefaultBin, 0700)
	writeTestFile(t, a.cfg.GrubEditenvBin, "#!/bin/sh\nif [ \"$2\" = list ]; then printf 'saved_entry='; cat '"+filepath.Join(root, "saved")+"'; printf '\\nnext_entry='; cat \"$1\"; else : > \"$1\"; fi\n")
	writeTestFile(t, a.cfg.RebootHook, "#!/bin/sh\nprintf '%s' \"$KPCTL_TARGET_KERNEL\" >> '"+filepath.Join(root, "rebooted")+"'\n")
	_ = os.Chmod(a.cfg.GrubRebootBin, 0700)
	_ = os.Chmod(a.cfg.GrubEditenvBin, 0700)
	claims := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/reboot/claim" {
			t.Error(r.URL.Path)
		}
		claims++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"result":"claimed"}`))
	}))
	t.Cleanup(srv.Close)
	a.c, _ = client.New(srv.URL, "agent-token", "")
	return a, &model.RebootApproval{ID: 7, FromBootID: "boot-before", FromKernel: testKernel, Target: target, ExpiresAt: time.Now().Add(time.Minute)}, root, &claims
}

func TestApprovedRebootSelectsPinnedKernelOnlyOnce(t *testing.T) {
	a, approval, root, claims := rebootAgentFixture(t)
	a.maybeReboot(nil)
	if *claims != 0 {
		t.Fatal("unapproved claim")
	}
	a.maybeReboot(approval)
	a.maybeReboot(approval)
	data, err := os.ReadFile(filepath.Join(root, "rebooted"))
	if err != nil || string(data) != approval.Target.Kernel || *claims != 1 {
		t.Fatalf("claims=%d marker=%q err=%v error=%s", *claims, data, err, a.st.RebootError)
	}
	if next, err := a.grubEnv(); err != nil || next != approval.Target.Entry {
		t.Fatal(next, err)
	}
}

func TestExpiredChangedOrBusyKernelNeverReboots(t *testing.T) {
	for _, kind := range []string{"expired", "other boot", "changed image", "guest", "foreign GRUB", "controller cancelled"} {
		t.Run(kind, func(t *testing.T) {
			a, approval, root, claims := rebootAgentFixture(t)
			switch kind {
			case "expired":
				approval.ExpiresAt = time.Now().Add(-time.Second)
			case "other boot":
				writeTestFile(t, a.cfg.BootIDPath, "other")
			case "changed image":
				writeTestFile(t, filepath.Join(a.cfg.BootDir, "vmlinuz-"+approval.Target.Kernel), "changed")
			case "guest":
				writeTestFile(t, filepath.Join(a.cfg.ProcDir, "123", "cmdline"), "/usr/bin/qemu-system-x86_64\x00-name\x00guest")
			case "foreign GRUB":
				writeTestFile(t, a.cfg.GrubEnv, "another-entry")
			case "controller cancelled":
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "cancelled", http.StatusConflict) }))
				defer srv.Close()
				a.c, _ = client.New(srv.URL, "agent-token", "")
			}
			a.maybeReboot(approval)
			if _, err := os.Stat(filepath.Join(root, "rebooted")); !os.IsNotExist(err) {
				t.Fatal("unexpected reboot hook")
			}
			if *claims != 0 || a.st.RebootError == "" {
				t.Fatalf("claims=%d error=%s", *claims, a.st.RebootError)
			}
		})
	}
}

func TestFailedRebootHookClearsOnlyItsGRUBSelection(t *testing.T) {
	a, approval, _, _ := rebootAgentFixture(t)
	writeTestFile(t, a.cfg.RebootHook, "exit 1\n")
	a.maybeReboot(approval)
	if next, _ := a.grubEnv(); next != "" || !strings.Contains(a.st.RebootError, "훅 실패") {
		t.Fatal(next, a.st.RebootError)
	}
}

func TestExpiredBootChoiceIsClearedAfterAgentRestartWithoutController(t *testing.T) {
	a, approval, _, _ := rebootAgentFixture(t)
	a.maybeReboot(approval)
	a.st.PendingReboot.ExpiresAt = time.Now().Add(-time.Second)
	if err := a.saveState(); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = restarted.expireBootChoice(); err != nil {
		t.Fatal(err)
	}
	if next, _ := restarted.grubEnv(); next != "" || restarted.st.PendingReboot != nil {
		t.Fatal("expired next-entry survived restart", next)
	}
	if saved, _ := restarted.grubField("saved_entry"); saved != approval.Target.FallbackEntry {
		t.Fatal("fallback changed without a real boot", saved)
	}
}

func TestNewDefaultRequiresConfirmedRealBoot(t *testing.T) {
	a, approval, root, _ := rebootAgentFixture(t)
	a.maybeReboot(approval)
	if err := a.reconcileBootChoice(model.ReportResponse{Reboot: approval}); err != nil {
		t.Fatal(err)
	}
	if saved, _ := a.grubField("saved_entry"); saved != approval.Target.FallbackEntry {
		t.Fatal("changed default before boot", saved)
	}
	writeTestFile(t, a.cfg.BootIDPath, "boot-after")
	writeTestFile(t, a.cfg.OSReleasePath, approval.Target.Kernel)
	a.cfg.SignaturePath = filepath.Join(root, "signature")
	writeTestFile(t, a.cfg.SignaturePath, "Ubuntu 6.8.0-86.86-generic 6.8.12")
	if err := a.reconcileBootChoice(model.ReportResponse{}); err != nil {
		t.Fatal(err)
	}
	if saved, _ := a.grubField("saved_entry"); saved != approval.Target.FallbackEntry {
		t.Fatal("changed default without controller confirmation", saved)
	}
	if a.st.BootConfirmedID != 0 {
		t.Fatal("reported GRUB confirmation before committing the new default")
	}
	if err := a.reconcileBootChoice(observedBoot(a, approval)); err != nil {
		t.Fatal(err)
	}
	if saved, _ := a.grubField("saved_entry"); saved != approval.Target.Entry || a.st.PendingReboot != nil {
		t.Fatal("new default not committed", saved)
	}
	restarted, err := New(a.cfg)
	if err != nil || restarted.st.BootConfirmedID != approval.ID {
		t.Fatalf("boot confirmation was not persisted: %v", err)
	}
}

func TestBootConfirmationReportRequiresDiskFinalization(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "confirmed", true: "GRUB failure"}[failed], func(t *testing.T) {
			a, approval, root, _ := rebootAgentFixture(t)
			a.st.PendingReboot = approval
			writeTestFile(t, a.cfg.BootIDPath, "boot-after")
			writeTestFile(t, a.cfg.OSReleasePath, approval.Target.Kernel)
			a.cfg.SignaturePath = filepath.Join(root, "signature")
			writeTestFile(t, a.cfg.SignaturePath, "Ubuntu 6.8.0-86.86-generic 6.8.12")
			if target, _ := a.bootTarget(); target != nil {
				t.Fatal("fixture must reproduce nil target before disk finalization")
			}
			var reported int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req model.ReportRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
				}
				reported = req.Status.BootConfirmedID
				_ = json.NewEncoder(w).Encode(model.ReportResponse{})
			}))
			defer srv.Close()
			a.c, _ = client.New(srv.URL, "agent-token", "")
			if _, err := a.report(); err != nil || reported != 0 {
				t.Fatalf("new boot report prematurely confirmed the disk: %d, %v", reported, err)
			}
			if failed {
				writeTestFile(t, a.cfg.GrubSetDefaultBin, "#!/bin/sh\nexit 1\n")
			}
			err := a.reconcileBootChoice(observedBoot(a, approval))
			if (err != nil) != failed {
				t.Fatalf("finalization error = %v, want failure %v", err, failed)
			}
			want := approval.ID
			if failed {
				want = 0
			}
			if _, err := a.report(); err != nil || reported != want {
				t.Fatalf("disk finalization report = %d, want %d: %v", reported, want, err)
			}
		})
	}
}

func TestKernelChangePreservesOldABIRecoveryFiles(t *testing.T) {
	a, _, root, _ := rebootAgentFixture(t)
	old := filepath.Join(a.cfg.KpatchInstallDir, testKernel, "kpctl_old.ko")
	writeTestFile(t, old, "old-ABI-recovery-module")
	a.st.Kernel = testKernel
	a.st.Version = 2
	a.st.ModuleName = "kpctl_old"
	a.st.Installed = []string{"kpctl_old"}
	a.st.LastRebootID = 7
	if err := a.saveState(); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, a.cfg.OSReleasePath, "6.8.0-86-generic")
	next, err := New(a.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if next.st.Version != 0 || len(next.st.Installed) != 0 || next.st.LastRebootID != 7 {
		t.Fatalf("stale or lost reboot state %+v", next.st)
	}
	if data, err := os.ReadFile(old); err != nil || string(data) != "old-ABI-recovery-module" {
		t.Fatalf("recovery files removed: %s %v (%s)", data, err, root)
	}
}

// observedBoot는 앞선 정상 보고로 관찰 시간이 지난 시점을 재현합니다.
func observedBoot(a *Agent, approval *model.RebootApproval) model.ReportResponse {
	a.bootHealthKey = fmt.Sprintf("%d/%s/", approval.ID, a.bootID())
	a.bootHealthySince = time.Now().Add(-2 * time.Minute)
	return model.ReportResponse{RebootResult: &model.RebootResult{ID: approval.ID, Status: "booted", BootID: a.bootID(), FromBootID: approval.FromBootID, TargetID: approval.Target.ID}}
}

func TestUnhealthyBootKeepsFallbackAndRequiresFreshObservation(t *testing.T) {
	for _, kind := range []string{"first report", "boot ID", "other boot", "other target", "agent error", "oops", "unknown taint", "transition", "missing sysfs", "missing patch", "blocked"} {
		t.Run(kind, func(t *testing.T) {
			a, approval, root, _ := rebootAgentFixture(t)
			a.st.PendingReboot = approval
			writeTestFile(t, a.cfg.BootIDPath, "boot-after")
			writeTestFile(t, a.cfg.OSReleasePath, approval.Target.Kernel)
			a.cfg.SignaturePath = filepath.Join(root, "signature")
			writeTestFile(t, a.cfg.SignaturePath, "Ubuntu 6.8.0-86.86-generic 6.8.12")
			resp := observedBoot(a, approval)
			switch kind {
			case "first report":
				a.bootHealthKey = ""
			case "boot ID":
				writeTestFile(t, a.cfg.BootIDPath, "")
			case "other boot":
				resp.RebootResult.BootID = "replayed"
			case "other target":
				resp.RebootResult.TargetID = "replayed"
			case "agent error":
				a.lastErr = "patch error"
			case "oops":
				writeTestFile(t, a.cfg.TaintedPath, "128")
			case "unknown taint":
				writeTestFile(t, a.cfg.TaintedPath, "?")
			case "transition":
				setTestPatch(t, a, "kpctl_test_v1", "1", "1")
			case "missing sysfs":
				a.cfg.LivepatchSysfs = filepath.Join(root, "missing")
			case "missing patch":
				resp.Desired = model.DesiredPatch{ModuleName: "kpctl_test_v1", Version: 1, SHA256: strings.Repeat("f", 64)}
			case "blocked":
				resp.Desired.Blocked = true
			}
			err := a.reconcileBootChoice(resp)
			if (err == nil) != (kind == "first report") || a.st.BootConfirmedID != 0 || a.st.PendingReboot == nil {
				t.Fatalf("기본값을 보류하지 않음: %v", err)
			}
			if saved, _ := a.grubField("saved_entry"); saved != approval.Target.FallbackEntry {
				t.Fatal("이전 커널 기본값 손실")
			}
			if kind == "oops" {
				writeTestFile(t, a.cfg.TaintedPath, "0")
				if err := a.reconcileBootChoice(resp); err != nil || a.st.BootConfirmedID != 0 {
					t.Fatal("실패 직후 관찰 시간을 건너뜀")
				}
			}
		})
	}
}

func TestChangedBootClearsStaleChoiceBeforeNetwork(t *testing.T) {
	for _, own := range []bool{true, false} {
		a, approval, _, _ := rebootAgentFixture(t)
		a.maybeReboot(approval)
		writeTestFile(t, a.cfg.BootIDPath, "boot-after")
		want := ""
		if !own {
			want = "operator-choice"
			writeTestFile(t, a.cfg.GrubEnv, want)
		}
		if err := a.expireBootChoice(); err != nil {
			t.Fatal(err)
		}
		if err := a.loadState(); err != nil {
			t.Fatal(err)
		}
		if next, _ := a.grubEnv(); next != want || a.st.PendingReboot == nil || a.st.BootChoiceArmed {
			t.Fatalf("pending confirmation or next_entry lost: %q", next)
		}
	}
}

func TestBootCommitRestoresFallbackOnStateWriteFailure(t *testing.T) {
	a, approval, _, _ := rebootAgentFixture(t)
	a.st.PendingReboot = approval
	writeTestFile(t, a.cfg.GrubSetDefaultBin, readTrim(a.cfg.GrubSetDefaultBin)+"\nmkdir -p '"+a.statePath()+".tmp'\n")
	if err := a.commitBootDefault(approval); err == nil {
		t.Fatal("GRUB 변경 직후 저장 오류 누락")
	}
	if got, _ := a.grubField("saved_entry"); got != approval.Target.FallbackEntry || a.st.BootConfirmedID != 0 {
		t.Fatal("저장 실패 후 기본값 미복구", got)
	}
	if _, err := os.Stat(a.cfg.BootTargetPath); err != nil {
		t.Fatal("확정 전 준비 기록 삭제", err)
	}
}

func TestInterruptedBootCommitRecovery(t *testing.T) {
	for _, confirmed := range []bool{false, true} {
		a, approval, root, _ := rebootAgentFixture(t)
		a.st.PendingReboot, a.st.BootFinalizing = approval, true
		want := approval.Target.FallbackEntry
		if confirmed {
			a.st.BootConfirmedID, want = approval.ID, approval.Target.Entry
		}
		if err := a.saveState(); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(root, "saved"), approval.Target.Entry)
		restarted, err := New(a.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := restarted.grubField("saved_entry"); got != want || restarted.st.BootFinalizing || (restarted.st.PendingReboot == nil) != confirmed {
			t.Fatal("중단된 변경을 잘못 복구함", got, want)
		}
		if _, err := os.Stat(a.cfg.BootTargetPath); os.IsNotExist(err) != confirmed {
			t.Fatal("확정 여부와 다른 준비 기록 정리", err)
		}
	}
}
