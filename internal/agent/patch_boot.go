// 이 파일: 부팅 때 승인된 사본 하나만 복구하고 미완료 적재의 반복을 막습니다.
package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"kpctl/internal/fsutil"
	"kpctl/internal/klpcheck"
	"kpctl/internal/model"
)

type bootPatch struct {
	Name      string `json:"name"`
	Version   int    `json:"version"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature,omitempty"`
}

type loadAttempt struct {
	BootID string `json:"boot_id"`
	Name   string `json:"name"`
	Kernel string `json:"kernel"`
}

const patchObservation = 2 * time.Minute

// 같은 부팅의 연속 정상 관찰 후에만 시도 표식을 지웁니다.
// 다른 boot_id의 미완료 표식은 전원 장애도 포함하므로 원인 확인 전까지 보존합니다.
func (a *Agent) observePatch(now time.Time) error {
	p := a.st.BootPatches[a.st.Kernel]
	attempt, ok := a.st.LoadAttempts[p.SHA256]
	if !ok || attempt.BootID == "" || attempt.BootID != a.bootID() || attempt.Kernel != a.st.Kernel ||
		attempt.Name != p.Name || !a.waitTransition(p.Name, 0) {
		a.observingSHA = ""
		return nil
	}
	if a.observingSHA != p.SHA256 {
		a.observingSHA, a.observingSince = p.SHA256, now
		return nil
	}
	if now.Sub(a.observingSince) < patchObservation {
		return nil
	}
	delete(a.st.LoadAttempts, p.SHA256)
	if err := a.saveState(); err != nil {
		a.st.LoadAttempts[p.SHA256] = attempt
		return err
	}
	a.observingSHA = ""
	return nil
}

func (a *Agent) checkLoadAttempt(d model.DesiredPatch) error {
	if slices.Contains(strings.Fields(readTrim(filepath.Join(a.cfg.ProcDir, "cmdline"))), "kpatch.enable=0") {
		return fmt.Errorf("kpatch.enable=0 부팅에서는 라이브패치를 올리지 않습니다")
	}
	id := a.bootID()
	if id == "" {
		return fmt.Errorf("부팅 ID를 확인할 수 없어 라이브패치 적재를 보류합니다")
	}
	if prev, ok := a.st.LoadAttempts[d.SHA256]; ok && (prev.BootID != id || prev.Name != d.ModuleName || prev.Kernel != a.st.Kernel) {
		return fmt.Errorf("이전 부팅에서 적재 확인이 끝나지 않아 %s 격리 (SHA256 %s)", d.ModuleName, d.SHA256)
	}
	return nil
}

// beginLoad는 패닉으로 프로세스가 돌아오지 않는 경우에도 다음 부팅에서 읽을 기록을 먼저 남깁니다.
func (a *Agent) beginLoad(d model.DesiredPatch) error {
	if err := a.checkLoadAttempt(d); err != nil {
		return err
	}
	if a.st.LoadAttempts == nil {
		a.st.LoadAttempts = make(map[string]loadAttempt)
	}
	a.st.LoadAttempts[d.SHA256] = loadAttempt{BootID: a.bootID(), Kernel: a.st.Kernel, Name: d.ModuleName}
	a.observingSHA = ""
	return a.saveState()
}

// rememberPatch는 ABI별 마지막 정상 설치본을 보존합니다. 다른 부팅의 격리를 해제하지 않습니다.
func (a *Agent) rememberPatch(d model.DesiredPatch) {
	if a.st.BootPatches == nil {
		a.st.BootPatches = make(map[string]bootPatch)
	}
	if d.Version == 0 {
		delete(a.st.BootPatches, a.st.Kernel)
	} else {
		a.st.BootPatches[a.st.Kernel] = bootPatch{d.ModuleName, d.Version, d.SHA256, a.kernelSignature()}
	}
	id := a.bootID()
	for sum, attempt := range a.st.LoadAttempts {
		if sum != d.SHA256 && id != "" && attempt.BootID == id && attempt.Kernel == a.st.Kernel && !a.moduleLoaded(attempt.Name) {
			delete(a.st.LoadAttempts, sum)
		}
	}
}

// LoadCached는 네트워크 없이 실행합니다. 디렉터리 순서나 파일 이름으로 최신 버전을 추측하지 않습니다.
func (a *Agent) LoadCached() error {
	if a.identityError != "" || a.distribution.BuildBlock() != "" || model.IsHWESignature(a.kernelSignature()) {
		return fmt.Errorf("실행 커널을 확인할 수 없어 부팅용 모듈 적재를 거부합니다")
	}
	p, ok := a.st.BootPatches[a.st.Kernel]
	if !ok {
		if a.st.Version != 0 {
			return fmt.Errorf("검증된 부팅용 해시가 없습니다. 컨트롤러와 재동기화하세요")
		}
		return nil
	}
	d := model.DesiredPatch{Track: a.st.Kernel, ModuleName: p.Name, Version: p.Version, SHA256: p.SHA256}
	if p.Version == 0 || p.Signature != a.kernelSignature() || !a.acceptsDesired(d) ||
		!model.ValidModuleName(p.Name) || !strings.HasPrefix(p.Name, a.cfg.ModulePrefix) {
		return fmt.Errorf("부팅용 모듈과 실행 커널이 일치하지 않습니다")
	}
	path := a.installedModulePath(p.Name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("부팅용 모듈 파일 형식 또는 권한 오류: %s", path)
	}
	if sum, err := fsutil.SHA256File(path); err != nil || sum != p.SHA256 {
		return fmt.Errorf("부팅용 모듈 해시 불일치: %s", p.Name)
	}
	if err := klpcheck.CheckTarget(path, a.kernelRelease(), p.Name); err != nil {
		return fmt.Errorf("부팅용 모듈 ELF 오류: %w", err)
	}
	if err := a.loadAndWait(d, path, 2*time.Minute); err != nil {
		return err
	}
	a.st.Version, a.st.ModuleName = p.Version, p.Name
	a.st.Installed = appendUnique(a.st.Installed, p.Name)
	return a.saveState()
}

// ClearQuarantine는 운영자가 원인을 검토한 SHA 한 건만 해제합니다. 모듈을 올리지 않습니다.
func (a *Agent) ClearQuarantine(sum string) error {
	prev, ok := a.st.LoadAttempts[sum]
	if id := a.bootID(); !ok || id == "" || prev.BootID == id {
		return fmt.Errorf("이전 부팅의 격리 기록이 없습니다")
	}
	delete(a.st.LoadAttempts, sum)
	return a.saveState()
}
