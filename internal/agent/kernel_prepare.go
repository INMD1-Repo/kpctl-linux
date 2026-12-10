// 이 파일: 커널 준비 요청의 재시도 여부를 판단하고 준비 작업의 실행과 결과를 관리합니다.
package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"kpctl/internal/model"
)

const (
	kernelPrepareLogBytes = 4096
	kernelPrepareRetry    = 6 * time.Hour
	kernelPrepareTimeout  = 45 * time.Minute
	kernelPrepareGrace    = 30 * time.Second
	kernelPrepareBin      = "/usr/local/sbin/kpctl-prepare-kernel"
)

type kernelPrepareResult struct {
	err error
}

// maybePrepareKernel은 요청과 기존 부팅 상태를 대조해 커널 준비를 시작합니다. 준비 작업의 결과는 보고 주기에서 반영합니다.
func (a *Agent) maybePrepareKernel(resp model.ReportResponse) bool {
	if !resp.PrepareKernel || resp.Reboot != nil || resp.RebootID != 0 || a.prepareBusy() {
		return false
	}
	kernel := a.kernelRelease()
	if !a.supportsPrepareTarget(kernel, resp) || !a.bootTargetSlotReady(resp.PrepareKernelTargetID) {
		return false
	}
	now := time.Now()
	var request time.Time
	if resp.PrepareKernelRequest != nil {
		request = *resp.PrepareKernelRequest
	}
	if a.prepareInBackoff(kernel, now, request) {
		return false
	}
	parent := a.prepareCtx
	if parent == nil {
		parent = context.Background()
	}
	if parent.Err() != nil {
		return false
	}
	before := a.st.KernelPrepare
	a.st.KernelPrepare = &model.KernelPrepareStatus{Kernel: kernel, State: "preparing", AttemptedAt: now, Request: request}
	if filepath.Clean(a.cfg.BootTargetPath) != filepath.Join(a.cfg.StateDir, "boot-target.json") {
		a.st.KernelPrepare.State = "failed"
		a.st.KernelPrepare.Error = "자동 커널 준비에는 boot_target_path가 state_dir/boot-target.json이어야 합니다"
		a.st.KernelPrepare.NextAttemptAt = now.Add(kernelPrepareRetry)
	}
	if err := a.saveState(); err != nil {
		a.st.KernelPrepare = before
		log.Printf("커널 준비 상태 저장 실패로 실행하지 않습니다: %v", err)
		return false
	}
	if a.st.KernelPrepare.State == "failed" {
		log.Print(a.st.KernelPrepare.Error)
		return true
	}
	a.startKernelPrepare(parent, resp)
	log.Print("공식 커널 자동 준비 시작 (재부팅은 관리자 승인 필요)")
	return true
}

func (a *Agent) prepareBusy() bool {
	return a.st.PendingReboot != nil || a.st.BootChoiceArmed || a.prepareDone != nil
}

func (a *Agent) supportsPrepareTarget(kernel string, resp model.ReportResponse) bool {
	proof := resp.PrepareDistribution
	if a.distribution == nil {
		return proof == nil && model.LTSForKernel(kernel) != nil && !model.IsHWESignature(a.kernelSignature())
	}
	if proof == nil || !proof.Valid(proof.Track) || a.identityError != "" || resp.PrepareKernelTargetID != "" {
		return false
	}
	target, _ := model.DistributionTrack(proof.Track)
	return model.NewerNativeABI(kernel, target.ABI)
}

// 기존 기록은 관리자가 검증된 ID를 지정했고 다음 부팅 선택이 없을 때만 교체합니다.
func (a *Agent) bootTargetSlotReady(id string) bool {
	info, err := os.Lstat(a.cfg.BootTargetPath)
	if id == "" {
		// Corrupt records and dangling symlinks also require review.
		return os.IsNotExist(err)
	}
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	target, _ := a.bootTarget()
	if target == nil || target.ID != id {
		return false
	}
	next, err := a.grubEnv()
	return err == nil && next == ""
}

func (a *Agent) prepareInBackoff(kernel string, now, request time.Time) bool {
	p := a.st.KernelPrepare
	if p == nil || p.Kernel != kernel || !now.Before(p.NextAttemptAt) {
		return false
	}
	// 새 관리자 요청은 두 시계의 차이와 무관하게 재시도 대기를 건너뜁니다.
	return request.IsZero() || request.Equal(p.Request)
}

// startKernelPrepare는 준비 작업을 백그라운드에서 실행하고 완료 결과를 보고 주기로 전달합니다.
func (a *Agent) startKernelPrepare(parent context.Context, resp model.ReportResponse) {
	proof := resp.PrepareDistribution
	ctx, cancel := context.WithTimeout(parent, kernelPrepareTimeout)
	done := make(chan kernelPrepareResult, 1)
	a.prepareDone, a.prepareCancel = done, cancel
	run := a.prepareRun
	if run == nil {
		replaceID := resp.PrepareKernelTargetID
		run = func(ctx context.Context, stateDir string) error {
			args := []string{"--state-dir", stateDir}
			if proof != nil {
				args = append(args, "--native-track", proof.Track, "--package-sha256", proof.PackageSHA256)
			}
			if replaceID != "" {
				args = append(args, "--replace-target-id", replaceID)
			}
			return runKernelPrepareCommand(ctx, kernelPrepareGrace, kernelPrepareBin, args...)
		}
	}
	stateDir := a.cfg.StateDir
	go func() {
		err := run(ctx, stateDir)
		cancel()
		done <- kernelPrepareResult{err: err}
	}()
}

func (a *Agent) finishKernelPrepare(result kernelPrepareResult) {
	a.prepareCancel()
	a.prepareDone, a.prepareCancel = nil, nil
	p := a.st.KernelPrepare
	err := result.err
	if err == nil {
		if target, problem := a.bootTarget(); target == nil {
			err = fmt.Errorf("준비한 커널 검증 실패: %s", problem)
		}
	}
	if err != nil {
		a.failKernelPrepare(err)
		log.Printf("공식 커널 준비 실패: %s", p.Error)
	} else {
		p.State, p.Error, p.NextAttemptAt = "prepared", "", time.Time{}
		log.Print("공식 커널 준비 완료 (재부팅은 관리자 승인 필요)")
	}
	if err := a.saveState(); err != nil {
		log.Printf("커널 준비 결과 저장 실패: %v", err)
	}
}

func (a *Agent) failKernelPrepare(err error) {
	p := a.st.KernelPrepare
	p.State, p.Error = "failed", err.Error()
	p.NextAttemptAt = time.Now().Add(kernelPrepareRetry)
	if _, recordErr := os.Lstat(a.cfg.BootTargetPath); !os.IsNotExist(recordErr) {
		if target, problem := a.bootTarget(); target == nil {
			p.Error += "; 준비 기록·파일 검토 필요 (자동 갱신 중지): " + problem
			p.NextAttemptAt = time.Time{}
		}
	}
}

func (a *Agent) pollKernelPrepare() {
	if a.prepareDone == nil {
		return
	}
	select {
	case result := <-a.prepareDone:
		a.finishKernelPrepare(result)
	default:
	}
}

func (a *Agent) stopKernelPrepare() {
	if a.prepareDone != nil {
		a.prepareCancel()
		a.finishKernelPrepare(<-a.prepareDone)
	}
}

// Keep only the end of apt output so long package logs cannot grow agent RAM.
type prepareOutput struct{ tail []byte }

// Write는 긴 패키지 로그가 메모리에 쌓이지 않도록 최근 출력만 보관합니다.
func (b *prepareOutput) Write(data []byte) (int, error) {
	n := len(data)
	if len(data) >= kernelPrepareLogBytes {
		b.tail = append(b.tail[:0], data[len(data)-kernelPrepareLogBytes:]...)
	} else {
		b.tail = append(b.tail, data...)
		if len(b.tail) > kernelPrepareLogBytes {
			copy(b.tail, b.tail[len(b.tail)-kernelPrepareLogBytes:])
			b.tail = b.tail[:kernelPrepareLogBytes]
		}
	}
	return n, nil
}

// runKernelPrepareCommand는 취소 시 자식 apt·dpkg와 출력 파이프가 남지 않도록 명령 그룹에 종료 신호와 정리 시간을 줍니다.
func runKernelPrepareCommand(ctx context.Context, grace time.Duration, bin string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 5 * time.Second
	out := &prepareOutput{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("커널 준비 도우미 %s 가 없습니다. 에이전트를 다시 설치하세요 (kpctl install <호스트>): %w", bin, err)
		}
		return err
	}
	defer syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		timer := time.NewTimer(grace)
		select {
		case <-done:
			// Wait the remaining grace only if a descendant survived TERM.
			if syscall.Kill(-cmd.Process.Pid, 0) == nil {
				<-timer.C
			}
		case <-timer.C:
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
		timer.Stop()
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		err = ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("공식 커널 준비: %w: %s", err, strings.TrimSpace(string(out.tail)))
	}
	return nil
}
