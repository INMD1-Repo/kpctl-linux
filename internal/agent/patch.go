// 이 파일: 목표 패치 버전을 적용하고 다른 버전으로 남은 모듈과 설치본을 정리합니다.
package agent

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"kpctl/internal/fsutil"
	"kpctl/internal/klpcheck"
	"kpctl/internal/model"
)

// 같은 버전 적용이 실패했을 때 다시 시도할 때까지 기다리는 시간
const retryAfterFailure = 10 * time.Minute

// apply 는 컨트롤러가 원하는 버전에 맞춥니다. 무언가 바꿨으면 true.
func (a *Agent) apply(d model.DesiredPatch) bool {
	if !a.acceptsDesired(d) {
		return false
	}
	action, loaded := a.planPatchAction(d)
	if action == patchUpToDate {
		if _, exists := a.st.BootPatches[a.st.Kernel]; d.Version != 0 && !exists {
			// 구 에이전트에서 갱신한 호스트도 목표와 설치 해시가 같은 사본만 기록합니다.
			a.rememberPatch(d)
			a.recordApplyResult(d.Version, nil)
			return true
		}
		if a.st.FailedAt.IsZero() {
			return false
		}
		// 전환이 뒤늦게 끝났으면 이전 실패를 지우고 새 상태를 보고합니다.
		a.recordApplyResult(d.Version, nil)
		return true
	}
	if (action == patchLoad || action == patchRemoveAll) && a.inFailureBackoff(d.Version) {
		return false
	}
	err := a.performApply(action, d, loaded)
	a.recordApplyResult(d.Version, err)
	return true
}

func (a *Agent) acceptsDesired(d model.DesiredPatch) bool {
	// 제외는 보호 유지 요청입니다. v0 롤백처럼 기존 모듈을 내리지 않습니다.
	if a.identityError != "" || a.distribution.BuildBlock() != "" || d.Blocked {
		return false
	}
	if a.distribution == nil {
		return d.Track == "" || d.Track == a.kernelRelease()
	}
	if d.Track != a.distribution.Track() {
		return false
	}
	return d.Version == 0 || d.ModuleName == model.NativeModuleName(d.Track, d.Version)
}

type patchAction int

const (
	patchUpToDate patchAction = iota
	patchLoad
	patchRemoveAll
	patchCleanupOld
)

// 기존 모듈 정리가 필요하면 검사에 사용한 목록을 그대로 넘깁니다.
// 새 모듈을 올릴 때는 전환이 끝난 뒤 activateVersion에서만 목록을 읽습니다.
func (a *Agent) planPatchAction(d model.DesiredPatch) (patchAction, []string) {
	if d.Version == 0 {
		loaded := a.ourLoadedModules()
		if _, cached := a.st.BootPatches[a.st.Kernel]; !cached && a.st.Version == 0 && len(loaded) == 0 && len(a.st.Installed) == 0 {
			return patchUpToDate, nil
		}
		return patchRemoveAll, loaded
	}
	if !model.ValidModuleName(d.ModuleName) || !strings.HasPrefix(d.ModuleName, a.cfg.ModulePrefix) ||
		a.st.Version != d.Version || a.st.ModuleName != d.ModuleName || !a.waitTransition(d.ModuleName, 0) {
		return patchLoad, nil
	}
	// 설치 파일만 바뀐 동명 모듈을 새 서명 사본으로 인정하지 않습니다.
	if _, exists := a.st.BootPatches[a.st.Kernel]; exists && !a.knownActive(d) {
		return patchLoad, nil
	}
	sum, err := fsutil.SHA256File(a.installedModulePath(d.ModuleName))
	if err != nil || sum != d.SHA256 {
		return patchLoad, nil
	}
	loaded := a.ourLoadedModules()
	if len(a.st.Installed) != 1 || a.st.Installed[0] != d.ModuleName {
		return patchCleanupOld, loaded
	}
	for _, name := range loaded {
		if name != d.ModuleName {
			return patchCleanupOld, loaded
		}
	}
	return patchUpToDate, nil
}

func (a *Agent) inFailureBackoff(version int) bool {
	return !a.st.FailedAt.IsZero() && version == a.st.FailedVersion && time.Since(a.st.FailedAt) < retryAfterFailure
}

func (a *Agent) performApply(action patchAction, d model.DesiredPatch, loaded []string) error {
	switch action {
	case patchCleanupOld:
		a.st.Installed = appendUnique(a.st.Installed, d.ModuleName)
		return a.removeOurModules(d.ModuleName, loaded)
	case patchRemoveAll:
		log.Printf("컨트롤러 지시: 패치 모두 내림")
		// 이전 ABI 복귀 후 캐시 적재를 건너뛴 경우에도 해당 설치본을 제거합니다.
		if p, cached := a.st.BootPatches[a.st.Kernel]; cached {
			if !model.ValidModuleName(p.Name) || !strings.HasPrefix(p.Name, a.cfg.ModulePrefix) {
				return fmt.Errorf("부팅용 설치본 이름 오류: %q", p.Name)
			}
			a.st.Installed = appendUnique(a.st.Installed, p.Name)
		}
		if err := a.removeOurModules("", loaded); err != nil {
			return err
		}
		a.st.Version, a.st.ModuleName = 0, ""
		a.rememberPatch(d)
		return nil
	case patchLoad:
		log.Printf("컨트롤러 지시: v%d (%s) 적용", d.Version, d.ModuleName)
		return a.loadVersion(d)
	default:
		return fmt.Errorf("알 수 없는 패치 작업: %d", action)
	}
}

func (a *Agent) recordApplyResult(version int, err error) {
	if err != nil {
		log.Printf("적용 실패: %v", err)
		a.lastErr = err.Error()
		a.st.FailedVersion, a.st.FailedAt = version, time.Now()
	} else {
		a.lastErr = ""
		a.st.FailedVersion, a.st.FailedAt = 0, time.Time{}
	}
	if serr := a.saveState(); serr != nil {
		a.lastErr = fmt.Sprintf("패치 상태 저장 실패: %v", serr)
		a.st.FailedVersion, a.st.FailedAt = version, time.Now()
		log.Print(a.lastErr)
	}
}

// loadVersion 은 모듈을 받아 검증하고 적용·설치한 뒤, 이전 버전 모듈을 정리합니다.
func (a *Agent) loadVersion(d model.DesiredPatch) error {
	if !strings.HasPrefix(d.ModuleName, a.cfg.ModulePrefix) {
		return fmt.Errorf("모듈 이름 %q 가 접두사 %q 로 시작하지 않습니다", d.ModuleName, a.cfg.ModulePrefix)
	}
	if !model.ValidModuleName(d.ModuleName) {
		return fmt.Errorf("잘못된 모듈 이름: %q", d.ModuleName)
	}
	if err := a.checkCanLoad(d.ModuleName); err != nil {
		return err
	}

	if err := a.checkLoadAttempt(d); err != nil {
		return err
	}
	// 1) 다운로드 + 해시 검증
	dir := filepath.Join(a.cfg.StateDir, "modules")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, d.ModuleName+".ko")
	part := path + ".part"
	defer os.Remove(part)
	if err := a.c.Download(d.URL, part); err != nil {
		return err
	}
	sum, err := fsutil.SHA256File(part)
	if err != nil {
		return err
	}
	if sum != d.SHA256 {
		os.Remove(part)
		return fmt.Errorf("모듈 해시 불일치: 받은 %s, 기대 %s", sum[:12], shortHash(d.SHA256))
	}
	if err := klpcheck.CheckTarget(part, a.kernelRelease(), d.ModuleName); err != nil {
		return fmt.Errorf("라이브패치 모듈 ELF 검사 실패: %w", err)
	}
	if a.patchEnabled(d.ModuleName) && a.waitTransition(d.ModuleName, 0) && !a.knownActive(d) {
		return fmt.Errorf("이미 활성인 %s의 적재 이력과 목표 해시가 다릅니다", d.ModuleName)
	}
	if err := os.Rename(part, path); err != nil {
		return err
	}

	return a.activateVersion(d, path, 2*time.Minute)
}

// knownActive는 동명 모듈이 이미 활성일 때 이번 부팅에 적재한 사본인지 확인합니다.
func (a *Agent) knownActive(d model.DesiredPatch) bool {
	prev, ok := a.st.LoadAttempts[d.SHA256]
	if ok && prev.BootID == a.bootID() && prev.Name == d.ModuleName && prev.Kernel == a.st.Kernel {
		return true
	}
	p := a.st.BootPatches[a.st.Kernel]
	return p.Name == d.ModuleName && p.SHA256 == d.SHA256 && p.Version == d.Version && a.st.ModuleName == d.ModuleName && a.st.Version == d.Version
}

// loadAndWait는 명령 종료와 무관하게 우리 후보의 최종 커널 상태를 확인합니다.
func (a *Agent) loadAndWait(d model.DesiredPatch, path string, timeout time.Duration) error {
	if err := a.checkLoadAttempt(d); err != nil {
		return err
	}
	if err := a.checkCanLoad(d.ModuleName); err != nil {
		return err
	}
	loadedHere := !a.patchEnabled(d.ModuleName)
	if loadedHere {
		if err := a.beginLoad(d); err != nil {
			return fmt.Errorf("적재 시도 기록 실패: %w", err)
		}
		if err := a.kpatch("load", path); err != nil {
			return errors.Join(err, a.cancelStalled(d.ModuleName, timeout))
		}
	}
	if !a.waitTransition(d.ModuleName, timeout) {
		err := fmt.Errorf("%s 라이브패치 전환 완료를 확인하지 못했습니다 (대기 %s)", d.ModuleName, timeout)
		return errors.Join(err, a.cancelStalled(d.ModuleName, timeout))
	}
	if !loadedHere && !a.knownActive(d) {
		return fmt.Errorf("이미 활성인 %s의 적재 이력과 목표 해시가 다릅니다", d.ModuleName)
	}
	return nil
}

// activateVersion 은 전환 완료를 확인한 모듈만 부팅용으로 설치하고 성공을 기록합니다.
func (a *Agent) activateVersion(d model.DesiredPatch, path string, timeout time.Duration) error {
	if err := a.loadAndWait(d, path, timeout); err != nil {
		return err
	}

	// 실패한 후보를 다음 부팅 때 자동으로 올리지 않도록, 검증이 끝난 뒤 설치합니다.
	if a.distribution != nil {
		a.st.Installed = appendUnique(a.st.Installed, d.ModuleName)
	} else if err := a.installVersion(d, path); err != nil {
		return err
	}

	// 파일·디렉터리가 디스크에 반영되기 전에는 이전 부팅용 사본을 버리지 않습니다.
	installed := a.installedModulePath(d.ModuleName)
	for _, name := range []string{installed, filepath.Dir(installed), filepath.Dir(filepath.Dir(installed))} {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return fmt.Errorf("설치본 동기화 실패: %w", err)
		}
	}
	a.st.Version, a.st.ModuleName = d.Version, d.ModuleName
	a.rememberPatch(d)
	if err := a.saveState(); err != nil {
		return fmt.Errorf("부팅용 모듈 기록 실패: %w", err)
	}

	// 이전 설치본이 남으면 부팅 시 예전 버전이 다시 올라갈 수 있으므로 정리 실패도 보고합니다.
	if err := a.removeOurModules(d.ModuleName, a.ourLoadedModules()); err != nil {
		return fmt.Errorf("v%d 전환 뒤 이전 모듈 정리 실패: %w", d.Version, err)
	}
	log.Printf("v%d 적용 완료", d.Version)
	return nil
}

// installVersion 은 설치 직후 중단된 작업도 파일 해시로 확인하여 이어갑니다.
func (a *Agent) installVersion(d model.DesiredPatch, path string) error {
	sum, err := fsutil.SHA256File(a.installedModulePath(d.ModuleName))
	switch {
	case os.IsNotExist(err):
		if err := a.kpatch("install", path); err != nil {
			return err
		}
		if installed, err := fsutil.SHA256File(a.installedModulePath(d.ModuleName)); err != nil || installed != d.SHA256 {
			return fmt.Errorf("부팅용 설치본 해시 확인 실패: %s", d.ModuleName)
		}
	case err != nil:
		return fmt.Errorf("설치된 모듈 확인 실패: %w", err)
	case sum != d.SHA256:
		return fmt.Errorf("설치된 모듈 %s 의 해시가 기대값과 다릅니다 (설치본 %s, 기대 %s). 컨트롤러 버전 기록과 설치본을 확인하세요", d.ModuleName, shortHash(sum), shortHash(d.SHA256))
	}
	a.st.Installed = appendUnique(a.st.Installed, d.ModuleName)
	return nil
}

func (a *Agent) installedModulePath(name string) string {
	if a.distribution != nil {
		return filepath.Join(a.cfg.StateDir, "modules", name+".ko")
	}
	return filepath.Join(a.cfg.KpatchInstallDir, a.kernelRelease(), name+".ko")
}

// removeOurModules 는 keep 을 제외한 우리 모듈을 모두 내리고 설치본도 지웁니다.
// keep 이 "" 이면 전부 지웁니다. 접두사가 다른 모듈은 절대 건드리지 않습니다.
func (a *Agent) removeOurModules(keep string, loaded []string) error {
	var errs []string
	failedUnload := map[string]bool{}
	for _, name := range loaded {
		if name == keep {
			continue
		}
		if err := a.kpatch("unload", name); err != nil {
			if _, statErr := os.Stat(filepath.Join(a.cfg.LivepatchSysfs, name)); !os.IsNotExist(statErr) {
				errs = append(errs, fmt.Sprintf("%s 활성·전환 상태를 배제할 수 없어 제거 중지: %v", name, err))
				failedUnload[name] = true
				continue
			}
			// 교체되어 livepatch 목록에서 빠진 모듈은 kpatch unload 가 실패할 수 있음 → rmmod 로 한 번 더
			if out, rerr := exec.Command("rmmod", name).CombinedOutput(); rerr != nil && a.moduleLoaded(name) {
				errs = append(errs, fmt.Sprintf("%s 내리기 실패: %v / rmmod: %s", name, err, strings.TrimSpace(string(out))))
				failedUnload[name] = true
				continue
			}
		}
		if _, err := os.Stat(filepath.Join(a.cfg.LivepatchSysfs, name)); !os.IsNotExist(err) || a.moduleLoaded(name) {
			errs = append(errs, fmt.Sprintf("%s 모듈 제거 미확인", name))
			failedUnload[name] = true
		}
	}
	var stillInstalled []string
	for _, name := range a.st.Installed {
		if name == keep || failedUnload[name] {
			stillInstalled = append(stillInstalled, name)
			continue
		}
		// uninstall 직후 상태 저장 전에 중단됐어도 이미 지운 파일은 다시 지우지 않습니다.
		_, err := os.Stat(a.installedModulePath(name))
		if err == nil {
			if a.distribution != nil {
				err = os.Remove(a.installedModulePath(name))
			} else {
				err = a.kpatch("uninstall", name)
				if err == nil {
					if _, statErr := os.Lstat(a.installedModulePath(name)); !os.IsNotExist(statErr) {
						err = fmt.Errorf("%s 설치본 제거 미확인", name)
					}
				}
			}
		}
		if err != nil && !os.IsNotExist(err) {
			errs = append(errs, err.Error())
			stillInstalled = append(stillInstalled, name)
			continue
		}
		os.Remove(filepath.Join(a.cfg.StateDir, "modules", name+".ko"))
	}
	a.st.Installed = stillInstalled
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func shortHash(h string) string {
	const displayHashLength = 12
	if len(h) > displayHashLength {
		return h[:displayHashLength]
	}
	return h
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
