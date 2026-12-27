// 이 파일: GRUB 기본값 변경과 상태 저장 사이의 중단을 복구합니다.
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"kpctl/internal/model"
)

func (a *Agent) lockBootTarget() (*os.File, error) {
	stage, err := os.OpenFile(a.cfg.KernelPrepareLock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(stage.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		stage.Close()
		return nil, fmt.Errorf("디스크 커널 준비 중에는 기본 부팅 확정을 보류합니다: %w", err)
	}
	return stage, nil
}

func (a *Agent) setBootDefault(entry string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, a.cfg.GrubSetDefaultBin, "--boot-directory="+a.cfg.BootDir, entry).Run(); err != nil {
		return fmt.Errorf("GRUB 기본값 변경 실패: %w", err)
	}
	if saved, err := a.grubField("saved_entry"); err != nil || saved != entry {
		return fmt.Errorf("GRUB 기본값 변경 확인 실패")
	}
	return nil
}

// commitBootDefault는 준비 잠금 안에서 의도, 변경 결과, 정리 완료를 순서대로 저장합니다.
func (a *Agent) commitBootDefault(p *model.RebootApproval) error {
	a.st.BootFinalizing = true
	a.st.BootConfirmedID = 0
	if err := a.saveState(); err != nil {
		a.st.BootFinalizing = false
		return err
	}
	if err := a.setBootDefault(p.Target.Entry); err != nil {
		return errors.Join(err, a.resolveBootCommit())
	}
	a.st.BootConfirmedID = p.ID
	if err := a.saveState(); err != nil {
		a.st.BootConfirmedID = 0
		return errors.Join(err, a.resolveBootCommit())
	}
	return a.resolveBootCommit()
}

// recoverBootCommit는 컨트롤러나 모듈 적재보다 먼저 재시작 시점의 중단을 처리합니다.
func (a *Agent) recoverBootCommit() error {
	if !a.st.BootFinalizing {
		return nil
	}
	stage, err := a.lockBootTarget()
	if err != nil {
		return err
	}
	defer stage.Close()
	return a.resolveBootCommit()
}

// resolveBootCommit는 기본값 변경 결과가 영속화된 경우에만 준비 기록을 지웁니다.
// 변경 직후 중단된 경우에는 이전 기본값을 복구하고 정상 관찰부터 다시 시작합니다.
func (a *Agent) resolveBootCommit() error {
	p := a.st.PendingReboot
	if p == nil || p.ID <= 0 || p.Target.Entry == "" || p.Target.FallbackEntry == "" {
		return fmt.Errorf("기본 부팅 확정 중 승인 기록이 없습니다")
	}
	saved, err := a.grubField("saved_entry")
	if err != nil || (saved != p.Target.Entry && saved != p.Target.FallbackEntry) {
		return fmt.Errorf("중단된 GRUB 기본값 변경을 확인하지 못했습니다")
	}
	if a.st.BootConfirmedID == p.ID && saved == p.Target.Entry {
		if err := a.retireBootTarget(p.Target); err != nil {
			return err
		}
		a.st.PendingReboot = nil
	} else {
		if saved == p.Target.Entry {
			if err := a.setBootDefault(p.Target.FallbackEntry); err != nil {
				return fmt.Errorf("이전 커널 복구 실패: %w", err)
			}
		}
		a.bootHealthKey = ""
		a.st.BootConfirmedID = 0
	}
	a.st.BootFinalizing = false
	if err := a.saveState(); err != nil {
		a.st.PendingReboot = p
		a.st.BootFinalizing = true
		return err
	}
	return nil
}
