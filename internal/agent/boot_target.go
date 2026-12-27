// 이 파일: 디스크의 부팅 대상과 GRUB 선택을 검증하고 재부팅 이후 승인 기록을 정리합니다.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"kpctl/internal/fsutil"
	"kpctl/internal/model"
)

func (a *Agent) bootID() string {
	data, _ := os.ReadFile(a.cfg.BootIDPath)
	return strings.TrimSpace(string(data))
}

// bootTarget는 저장한 부팅 대상과 디스크 파일의 일치 여부를 확인하고 사용할 수 없는 이유를 돌려줍니다.
func (a *Agent) bootTarget() (*model.BootTarget, string) {
	info, err := os.Lstat(a.cfg.BootTargetPath)
	if err != nil {
		return nil, "다음 커널 준비 필요 (kpctl-prepare-kernel)"
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 8192 {
		return nil, "커널 준비 기록의 권한·형식 오류"
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) {
		return nil, "커널 준비 기록 소유자 오류"
	}
	data, err := os.ReadFile(a.cfg.BootTargetPath)
	if err != nil {
		return nil, err.Error()
	}
	var target model.BootTarget
	if err = json.Unmarshal(data, &target); err != nil {
		return nil, "커널 준비 기록 해석 실패"
	}
	target.ID = model.BootTargetID(target)
	if !model.ValidBootTarget(a.kernelRelease(), &target) || model.IsHWESignature(a.kernelSignature()) {
		return nil, "동일 계열의 더 새로운 커널과 유효한 부팅 기록이 필요합니다"
	}
	if (a.distribution != nil) != (target.Track != "") {
		return nil, "배포판 트랙이 다릅니다"
	}
	if err := a.verifyBootFiles(target); err != nil {
		return nil, err.Error()
	}
	if target.Track != "" {
		k, _ := model.DistributionTrack(target.Track)
		if err := a.targetImageCheck.verifyFile(&k, filepath.Join(a.cfg.BootDir, "vmlinuz-"+target.Kernel)); err != nil {
			return nil, err.Error()
		}
	}
	grub, err := os.ReadFile(a.cfg.GrubConfig)
	if err != nil {
		return nil, err.Error()
	}
	parts := strings.Split(target.Entry, ">")
	if len(parts) != 2 || !strings.Contains(string(grub), "'"+parts[0]+"'") || !strings.Contains(string(grub), "'"+parts[1]+"'") {
		return nil, "검증한 GRUB 부팅 항목을 찾을 수 없습니다"
	}
	if !strings.Contains(string(grub), `set default="${saved_entry}"`) {
		return nil, "GRUB 기본 부팅 항목 설정이 다릅니다"
	}
	if saved, err := a.grubField("saved_entry"); err != nil || saved != target.FallbackEntry {
		return nil, "현재 커널의 기본 부팅 항목이 고정되지 않았습니다"
	}
	return &target, ""
}

func (a *Agent) verifyBootFiles(t model.BootTarget) error {
	boot := a.cfg.BootDir
	initrd := "initrd.img-" + t.Kernel
	files := map[string]string{filepath.Join(boot, "vmlinuz-"+t.Kernel): t.ImageSHA256, filepath.Join(boot, "config-"+t.Kernel): t.ConfigSHA256, a.cfg.GrubConfig: t.GrubSHA256}
	files[filepath.Join(boot, initrd)] = t.InitrdSHA256
	for path, want := range files {
		if sum, err := fsutil.SHA256File(path); err != nil || sum != want {
			return fmt.Errorf("준비된 커널·initrd·GRUB 파일 변경: %s", filepath.Base(path))
		}
	}
	return nil
}

// clearBootChoice는 에이전트가 예약한 일회성 부팅 항목을 해제한 뒤 로컬 상태를 정리합니다.
func (a *Agent) clearBootChoice() error {
	p := a.st.PendingReboot
	if p == nil {
		return nil
	}
	if a.st.BootChoiceArmed {
		next, err := a.grubEnv()
		if err != nil {
			return err
		}
		if next == p.Target.Entry {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := exec.CommandContext(ctx, a.cfg.GrubEditenvBin, a.cfg.GrubEnv, "unset", "next_entry").Run(); err != nil {
				return err
			}
			if next, err := a.grubEnv(); err != nil || next == p.Target.Entry {
				return fmt.Errorf("만료된 다음 부팅 항목 정리를 확인하지 못했습니다: %v", err)
			}
		}
	}
	a.st.BootChoiceArmed = false
	return nil
}

// expireBootChoice는 통신 장애가 있어도 만료된 GRUB 선택이 남지 않도록 네트워크 요청 전에 정리합니다.
func (a *Agent) expireBootChoice() error {
	p := a.st.PendingReboot
	if p == nil {
		return nil
	}
	boot := a.bootID()
	// 부팅이 바뀌었으면 컨트롤러 연결·건강 확인 전에도 잔여 next_entry를 지웁니다.
	changed := boot != "" && boot != p.FromBootID
	if (changed && a.st.BootChoiceArmed) || (!changed && !time.Now().Before(p.ExpiresAt)) {
		if err := a.clearBootChoice(); err != nil {
			return err
		}
		if boot != "" && boot == p.FromBootID {
			a.st.PendingReboot = nil
		}
		return a.saveState()
	}
	return nil
}

// reconcileBootChoice는 컨트롤러 응답과 현재 부팅을 대조해 일회성 GRUB 선택의 확정 또는 취소를 처리합니다.
func (a *Agent) reconcileBootChoice(resp model.ReportResponse) error {
	p := a.st.PendingReboot
	if p == nil {
		return nil
	}
	result := resp.RebootResult
	boot := a.bootID()
	if boot == "" {
		return fmt.Errorf("부팅 ID 미확인으로 기본값 변경을 보류합니다")
	}
	if boot != p.FromBootID {
		if result == nil || result.ID != p.ID {
			a.bootHealthKey = ""
			return nil
		}
		if result.Status == "booted" && p.Target.MatchesBoot(model.HostStatus{Kernel: a.kernelRelease(), KernelSignature: a.kernelSignature(), Distribution: a.distribution, IdentityError: a.identityError}) {
			if result.BootID != boot || result.FromBootID != p.FromBootID || result.TargetID != p.Target.ID {
				return fmt.Errorf("컨트롤러가 확인한 부팅 ID 또는 승인 대상이 다릅니다")
			}
			if err := a.checkBootHealth(resp.Desired); err != nil {
				a.bootHealthKey = ""
				return err
			}
			key := fmt.Sprintf("%d/%s/%s", p.ID, boot, resp.Desired.SHA256)
			if a.bootHealthKey != key {
				a.bootHealthKey, a.bootHealthySince = key, time.Now()
				return nil
			}
			if time.Since(a.bootHealthySince) < time.Minute {
				return nil
			}
			stage, err := a.lockBootTarget()
			if err != nil {
				return err
			}
			defer stage.Close()
			if err := a.verifyBootFiles(p.Target); err != nil {
				return err
			}
			if err := a.clearBootChoice(); err != nil {
				return err
			}
			if saved, err := a.grubField("saved_entry"); err != nil || (saved != p.Target.FallbackEntry && saved != p.Target.Entry) {
				return fmt.Errorf("GRUB 기본 항목이 승인 후 바뀌었습니다")
			}
			return a.commitBootDefault(p)
		} else if err := a.clearBootChoice(); err != nil {
			return err
		}
		a.st.PendingReboot = nil
		if err := a.saveState(); err != nil {
			a.st.PendingReboot = p
			a.st.BootConfirmedID = 0
			return err
		}
		return nil
	}
	active := resp.Reboot != nil && resp.Reboot.ID == p.ID && time.Now().Before(resp.Reboot.ExpiresAt)
	if !active {
		if err := a.clearBootChoice(); err != nil {
			return err
		}
		a.st.PendingReboot = nil
		return a.saveState()
	}
	return nil
}

// retireBootTarget는 부팅 확인 동안 KernelPrepareLock을 유지하며 실제로 부팅한 대상과 일치하는 기록만 정리합니다.
func (a *Agent) retireBootTarget(confirmed model.BootTarget) error {
	info, err := os.Lstat(a.cfg.BootTargetPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 8192 {
		return nil
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil
	}
	data, err := os.ReadFile(a.cfg.BootTargetPath)
	if err != nil {
		return err
	}
	var recorded model.BootTarget
	if json.Unmarshal(data, &recorded) != nil {
		return nil
	}
	recorded.ID = model.BootTargetID(recorded)
	if recorded != confirmed {
		return nil
	}
	if err := os.Remove(a.cfg.BootTargetPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	dir, err := os.Open(filepath.Dir(a.cfg.BootTargetPath))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (a *Agent) grubEnv() (string, error) { return a.grubField("next_entry") }
func (a *Agent) grubField(field string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, a.cfg.GrubEditenvBin, a.cfg.GrubEnv, "list").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("GRUB 환경 확인 실패: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, field+"=") {
			return strings.TrimPrefix(line, field+"="), nil
		}
	}
	return "", nil
}

// checkBootHealth는 첫 보고만으로 새 커널을 고정하지 않도록 로컬 상태와 목표를 대조합니다.
func (a *Agent) checkBootHealth(d model.DesiredPatch) error {
	if a.lastErr != "" || a.st.RebootError != "" || a.identityError != "" || !a.st.FailedAt.IsZero() {
		return fmt.Errorf("새 부팅에서 에이전트 오류가 남아 있습니다")
	}
	// 커널의 MCE, bad page, Oops/BUG, soft lockup. 라이브패치 자체의 taint는 허용합니다.
	taint, err := strconv.ParseUint(readTrim(a.cfg.TaintedPath), 10, 64)
	if err != nil || taint&(1<<4|1<<5|1<<7|1<<14) != 0 {
		return fmt.Errorf("새 커널 taint 상태가 위험하거나 읽을 수 없습니다")
	}
	if _, err := os.Stat(a.cfg.LivepatchSysfs); err != nil {
		return fmt.Errorf("새 커널의 라이브패치 상태 확인 실패: %w", err)
	}
	if err := a.checkCanLoad(""); err != nil {
		return err
	}
	if d.Blocked && (a.distribution == nil || d.Version != 0 || d.Track != a.distribution.Track()) {
		return fmt.Errorf("새 커널의 목표 패치가 배포 제외 상태입니다")
	}
	if d.Version != 0 {
		if !a.acceptsDesired(d) || !model.ValidModuleName(d.ModuleName) || d.SHA256 == "" {
			return fmt.Errorf("새 커널의 목표 모듈 식별 실패")
		}
		if action, _ := a.planPatchAction(d); action != patchUpToDate {
			return fmt.Errorf("새 커널의 목표 라이브패치 적용이 끝나지 않았습니다")
		}
		if _, pending := a.st.LoadAttempts[d.SHA256]; pending {
			return fmt.Errorf("새 커널의 목표 라이브패치 안정성 확인 중")
		}
	}
	return nil
}
