// 이 파일: 호스트 상태를 복구하고 주기별 등록·보고·패치 적용과 재부팅을 조정합니다.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"kpctl/internal/client"
	"kpctl/internal/model"
)

// Agent는 호스트의 등록 정보와 로컬 패치 상태를 관리하고 컨트롤러의 요청을 조정합니다.
type Agent struct {
	bootHealthySince time.Time
	bootHealthKey    string
	bootWarning      string
	observingSHA     string
	observingSince   time.Time
	virtOnce         sync.Once
	virt             string
	imageCheck       KernelImageCheck
	targetImageCheck KernelImageCheck
	identityError    string
	distribution     *model.DistributionKernel
	cfg              *Config
	c                *client.Client
	st               *localState
	lastErr          string // 다음 보고에 실어 보낼 오류
	securityWarning  string // 인증서 수집 오류는 패치 적용 오류와 분리
	prepareDone      <-chan kernelPrepareResult
	prepareCancel    context.CancelFunc
	prepareCtx       context.Context
	prepareRun       func(context.Context, string) error // 테스트에서는 시스템 설치 명령을 대신함
}

// New는 저장한 토큰을 복구하고 실행 커널을 확인한 뒤 에이전트를 준비합니다.
func New(cfg *Config) (*Agent, error) {
	c, err := client.New(cfg.ControllerURL, "", cfg.CAFile)
	if err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, c: c}
	if err := a.loadState(); err != nil {
		return nil, fmt.Errorf("상태 파일 읽기 실패: %w", err)
	}
	if err := a.recoverBootCommit(); err != nil {
		return nil, err
	}
	c.SetToken(a.st.HostToken)
	if err := a.refreshIdentity(true); err != nil {
		return nil, err
	}
	return a, nil
}

// refreshIdentity는 실행 커널과 디스크 이미지를 확인하고 커널이 바뀌면 이전 패치 상태를 정리합니다.
func (a *Agent) refreshIdentity(startup bool) error {
	cfg := a.cfg
	current := a.kernelRelease()
	var err error
	a.distribution, err = IdentifyKernel(current, filepath.Join(cfg.SysfsRoot, "kernel/notes"), cfg.DistroReleasePath, filepath.Join(cfg.ProcDir, "sys/kernel/version"))
	if err == nil && a.distribution != nil {
		err = a.imageCheck.Verify(a.distribution, cfg.BootDir)
	}

	a.identityError = ""
	if err != nil {
		a.identityError = fmt.Sprintf("실행 커널 %s 식별 실패: %v", current, err)
		return nil
	}
	if a.distribution.BuildBlock() != "" {
		return nil
	}
	if a.distribution != nil {
		current = a.distribution.Track()
	}
	if current != "" && a.st.Kernel != current {
		if a.st.Kernel != "" {
			a.st.Version = 0
			a.st.ModuleName = ""
			a.st.Installed = nil
			a.st.FailedVersion = 0
			a.st.FailedAt = time.Time{}
		}
		a.st.KernelPrepare = nil
		a.st.Kernel = current
		if err := a.saveState(); err != nil {
			return err
		}
	}
	if p := a.st.KernelPrepare; startup && p != nil && p.State == "preparing" {
		if target, _ := a.bootTarget(); target != nil {
			p.State, p.Error, p.NextAttemptAt = "prepared", "", time.Time{}
		} else {
			a.failKernelPrepare(fmt.Errorf("에이전트 재시작으로 커널 준비 완료를 확인하지 못했습니다"))
		}
		if err := a.saveState(); err != nil {
			return err
		}
	}
	if startup && !a.st.FailedAt.IsZero() {
		a.lastErr = "이전 라이브패치 적용 실패: 재시도 대기 중"
	}
	return nil
}

// Run은 즉시 한 번 보고한 뒤 설정된 주기마다 상태를 맞추고 종료 시 커널 준비 작업을 정리합니다.
func (a *Agent) Run(ctx context.Context) {
	a.prepareCtx = ctx
	defer a.stopKernelPrepare()
	log.Printf("에이전트 시작: %s → %s", a.cfg.Hostname, a.cfg.ControllerURL)
	for {
		a.Cycle()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(a.cfg.IntervalSeconds) * time.Second):
		}
	}
}

// Cycle 은 한 주기의 일입니다: 등록 확인 → 보고 → 적용 → (바뀌었으면 다시 보고) → 재부팅 확인
func (a *Agent) Cycle() {
	if err := a.cycle(true); err != nil {
		log.Print(err)
	}
}

// RunOnce는 설치 확인용으로 한 주기를 실행하며 프로세스보다 오래 걸릴 커널 준비 작업은 시작하지 않습니다.
func (a *Agent) RunOnce() error {
	return a.cycle(false)
}

// cycle는 호스트 상태를 보고한 뒤 응답에 따라 서명·패치·부팅 상태를 조정합니다.
func (a *Agent) cycle(allowPrepare bool) (cycleErr error) {
	defer func() {
		if cycleErr != nil {
			a.bootHealthKey = ""
		}
	}()
	if err := a.recoverBootCommit(); err != nil {
		return err
	}
	if err := a.refreshIdentity(false); err != nil {
		return err
	}
	blocked := a.identityError != "" || a.distribution.BuildBlock() != ""
	if !blocked {
		if err := a.observePatch(time.Now()); err != nil {
			return fmt.Errorf("적재 확인 기록 저장 실패: %w", err)
		}
		a.pollKernelPrepare()
	} else if a.prepareCancel != nil {
		a.prepareCancel()
	}
	if !blocked || a.st.PendingReboot != nil {
		if err := a.expireBootChoice(); err != nil {
			a.bootWarning = err.Error()
			return err
		}
	}
	if err := a.ensureRegistered(); err != nil {
		return fmt.Errorf("등록 실패: %w", err)
	}
	resp, err := a.report()
	if err != nil {
		var httpErr *client.HTTPError
		if errors.As(err, &httpErr) && httpErr.Status == http.StatusUnauthorized {
			// 컨트롤러에서 호스트가 삭제됨 → 다음 주기에 다시 등록
			log.Printf("호스트 토큰이 거부되어 다음 주기에 다시 등록합니다")
			a.st.HostID, a.st.HostToken = "", ""
			a.c.SetToken("")
			_ = a.saveState()
		}
		return fmt.Errorf("보고 실패: %w", err)
	}

	// 공개 인증서를 먼저 확인해 현재 MOK 등록 상태로 목표를 다시 받습니다.
	// 등록 예약을 처리한 주기에는 재부팅 승인 실행 경로로 들어가지 않습니다.
	if blocked {
		if a.st.PendingReboot != nil && a.bootID() != a.st.PendingReboot.FromBootID {
			return a.reconcileBootChoice(resp)
		}
		return nil
	}
	importRequested := resp.MOKImport != nil
	if a.reconcileSigning(resp) {
		resp, err = a.report()
		if err != nil {
			return fmt.Errorf("서명 상태 보고 실패: %w", err)
		}
	}
	if !importRequested && resp.MOKImport != nil {
		importRequested = true
		a.reconcileSigning(resp)
		if _, err := a.report(); err != nil {
			return fmt.Errorf("MOK 등록 예약 결과 보고 실패: %w", err)
		}
	}
	if importRequested {
		a.bootHealthKey = ""
		return nil
	}

	// 새 커널의 목표를 먼저 적용합니다. 기본 부팅 확정 전에 실패·정체를 확인해야 합니다.
	changed := a.apply(resp.Desired)
	a.bootWarning = ""
	if err := a.reconcileBootChoice(resp); err != nil {
		a.bootWarning = err.Error()
		return err
	}
	if allowPrepare && a.maybePrepareKernel(resp) {
		changed = true
	}
	if changed {
		if _, err = a.report(); err != nil {
			err = fmt.Errorf("적용 후 보고 실패: %w", err)
		}
	}
	a.maybeReboot(resp.Reboot)
	return err
}
