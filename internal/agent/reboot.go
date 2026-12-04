// 이 파일: 관리자의 재부팅 승인을 확인하고 커널·패키지 잠금을 유지한 채 재부팅을 실행합니다.
package agent

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kpctl/internal/model"
)

// localVMCount는 짧게 잘린 프로세스 이름으로 VM을 놓치지 않도록 실행 파일과 argv를 확인하고, 검사할 수 없으면 nil을 돌려줍니다.
func (a *Agent) localVMCount() *int {
	entries, err := os.ReadDir(a.cfg.ProcDir)
	if err != nil {
		return nil
	}
	count := 0
	guest := func(name string) bool {
		name = strings.TrimSuffix(filepath.Base(name), " (deleted)")
		return strings.HasPrefix(name, "qemu-system-") || name == "qemu-kvm" || name == "kvm" || name == "firecracker" || name == "cloud-hypervisor" || name == "crosvm" || name == "bhyve" || name == "lxc-start" || name == "conmon" || strings.HasPrefix(name, "containerd-shim")
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		root := filepath.Join(a.cfg.ProcDir, entry.Name())
		args, err := os.ReadFile(filepath.Join(root, "cmdline"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil
		}
		exe, err := os.Readlink(filepath.Join(root, "exe"))
		if err != nil && !os.IsNotExist(err) {
			return nil
		}
		first := strings.SplitN(string(args), "\x00", 2)[0]
		if guest(first) || guest(exe) {
			count++
		}
	}
	return &count
}

// maybeReboot는 승인을 먼저 기록하고 패키지·커널 준비 잠금을 잡은 상태에서 재부팅 조건을 확인합니다.
func (a *Agent) maybeReboot(approval *model.RebootApproval) {
	if approval == nil || approval.ID <= a.st.LastRebootID {
		return
	}
	if a.prepareDone != nil {
		log.Print("커널 준비 작업이 끝난 뒤 재부팅 승인을 확인합니다")
		return
	}
	if a.st.BootChoiceArmed {
		log.Print("이전 부팅 선택 정리를 먼저 확인해야 합니다")
		return
	}
	a.st.LastRebootID = approval.ID
	a.st.RebootError = ""
	cp := *approval
	a.st.PendingReboot = &cp
	if err := a.saveState(); err != nil {
		log.Printf("상태 저장 실패로 재부팅을 실행하지 않습니다: %v", err)
		return
	}
	if !time.Now().Before(approval.ExpiresAt) || approval.FromBootID == "" || a.bootID() != approval.FromBootID || a.kernelRelease() != approval.FromKernel {
		a.recordRebootError(fmt.Errorf("만료됐거나 현재 부팅과 다른 재부팅 승인"))
		return
	}
	if a.lastErr != "" {
		a.recordRebootError(fmt.Errorf("에이전트 오류가 있어 재부팅하지 않습니다: %s", a.lastErr))
		return
	}
	locks := []*os.File{}
	defer func() {
		for _, f := range locks {
			f.Close()
		}
	}()
	stage, err := os.OpenFile(a.cfg.KernelPrepareLock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		a.recordRebootError(err)
		return
	}
	locks = append(locks, stage)
	if err = syscall.Flock(int(stage.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		a.recordRebootError(fmt.Errorf("디스크 커널 준비 작업이 진행 중입니다"))
		return
	}
	for _, path := range a.cfg.PackageLocks {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			a.recordRebootError(err)
			return
		}
		locks = append(locks, f)
		lock := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0}
		if err = syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &lock); err != nil {
			a.recordRebootError(fmt.Errorf("패키지 관리자 잠금을 획득할 수 없습니다 (%s): %w", path, err))
			return
		}
	}
	a.rebootApprovedTarget(approval)
}

// recordRebootError는 재부팅을 중단한 이유를 다음 호스트 보고까지 보관합니다.
func (a *Agent) recordRebootError(err error) {
	a.st.RebootError = err.Error()
	_ = a.saveState()
	log.Printf("재부팅 실행 거부: %v", err)
}

// rebootApprovedTarget은 부팅 직전까지 승인 대상이 유효한지 확인하며 GRUB과 재부팅 훅을 실행합니다.
func (a *Agent) rebootApprovedTarget(approval *model.RebootApproval) {
	target, problem := a.bootTarget()
	if target == nil || *target != approval.Target {
		a.recordRebootError(fmt.Errorf("승인한 디스크 커널과 다릅니다: %s", problem))
		return
	}
	if count := a.localVMCount(); count == nil || *count != 0 {
		a.recordRebootError(fmt.Errorf("로컬 VM·컨테이너가 없음을 확인하지 못했습니다"))
		return
	}
	if next, err := a.grubEnv(); err != nil || next != "" {
		a.recordRebootError(fmt.Errorf("다른 GRUB 다음 부팅 요청이 있거나 확인 실패: %v", err))
		return
	}
	// No legacy ID-only requests are executed. Claim again immediately before
	// changing GRUB, so cancellation, expiry and drain changes are authoritative.
	if err := a.c.Do("POST", "/api/agent/reboot/claim", model.RebootClaim{ID: approval.ID, BootID: a.bootID(), TargetID: target.ID}, nil); err != nil {
		a.recordRebootError(fmt.Errorf("관리자 재부팅 승인 재확인 실패: %w", err))
		return
	}
	a.st.BootChoiceArmed = true
	if err := a.saveState(); err != nil {
		a.recordRebootError(err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	out, err := exec.CommandContext(ctx, a.cfg.GrubRebootBin, "--boot-directory="+a.cfg.BootDir, target.Entry).CombinedOutput()
	cancel()
	cleanup := func() {
		if next, e := a.grubEnv(); e == nil && next == target.Entry {
			_ = exec.Command(a.cfg.GrubEditenvBin, a.cfg.GrubEnv, "unset", "next_entry").Run()
		}
	}
	if err != nil {
		cleanup()
		a.recordRebootError(fmt.Errorf("승인 커널 부팅 선택 실패: %w: %s", err, strings.TrimSpace(string(out))))
		return
	}
	if next, e := a.grubEnv(); e != nil || next != target.Entry {
		cleanup()
		a.recordRebootError(fmt.Errorf("승인 커널의 GRUB 다음 부팅 선택을 확인하지 못했습니다"))
		return
	}
	// Check again after the controller round trip. A changed target never boots.
	if latest, _ := a.bootTarget(); latest == nil || *latest != *target || !time.Now().Before(approval.ExpiresAt) {
		cleanup()
		a.recordRebootError(fmt.Errorf("승인 이후 디스크 커널이 바뀌었거나 승인이 만료됐습니다"))
		return
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", a.cfg.RebootHook)
	cmd.Env = append(os.Environ(), "KPCTL_REBOOT_ID="+strconv.Itoa(approval.ID), "KPCTL_REBOOT_APPROVED=1", "KPCTL_TARGET_KERNEL="+target.Kernel, "KPCTL_TARGET_ID="+target.ID)
	if out, err := cmd.CombinedOutput(); err != nil {
		cleanup()
		a.recordRebootError(fmt.Errorf("재부팅 훅 실패: %w: %s", err, strings.TrimSpace(string(out))))
	}
}
