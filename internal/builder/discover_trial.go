// 이 파일: 커밋 단독 및 선행 패치 조합의 시험 빌드를 수행하고 실패 로그를 보존합니다.
package builder

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"kpctl/internal/buildlog"
	"kpctl/internal/model"
)

const maxTrialAttempts = 2

var errPatchDependency = errors.New("패치 적용 문맥 불일치, 선행 수정 검증 필요")

// trialBuild 는 커밋 하나만으로 kpatch-build 를 해 봅니다.
// reason은 호환을 위해 빈 값으로 둡니다. 모든 실패는 검토 대상으로 반환합니다.
func (b *Builder) trialBuild(k KernelConfig, sha, content string) (reason string, envErr error) {
	return b.trialBuildPatches(k, sha, content, nil)
}

// trialBuildPatches 는 적용 문맥이 맞지 않을 때만 기존 활성 패치와 검증된 앞선 수정을
// 함께 시험합니다. 누적 시험의 실패는 상호작용일 수도 있으므로 새 커밋의 "불가"로 확정하지 않습니다.
func (b *Builder) trialBuildPatches(k KernelConfig, sha, content string, prerequisites []model.DiscoveredPatch, prerelease ...bool) (reason string, envErr error) {
	name := "trial-" + sha[:shortCommitLength]
	if len(prerelease) > 0 && prerelease[0] {
		name = "prerelease-" + name
	}
	if len(prerequisites) > 0 {
		name += "-with-prerequisites"
	}
	dir := filepath.Join(b.cfg.WorkDir, name)
	_ = os.RemoveAll(dir)
	keepLogs := false
	defer func() {
		if !keepLogs {
			os.RemoveAll(dir)
		}
	}()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("%w: %v", errBuildEnv, err)
	}
	// 묶음을 커밋 단위로 풀고, 기존 패치와 겹치는 선행 커밋은 한 번만 남겨 이력 순서로 적용합니다 (patch_units.go).
	var labels, contents []string
	for _, p := range prerequisites {
		labels = append(labels, "prerequisite")
		contents = append(contents, p.Content)
	}
	labels = append(labels, "trial")
	contents = append(contents, content)
	files, werr := writePatchUnits(dir, flattenPatches(k.GitDir, labels, contents))
	if werr != nil {
		return "", fmt.Errorf("%w: %v", errBuildEnv, werr)
	}
	var out buildOutput
	var err error
	var retryLog string
	for attempt := 0; attempt < maxTrialAttempts; attempt++ {
		out, err = b.runBuild(k, "kpctl_trial", filepath.Join(dir, "out"), files)
		if err == nil || failureKind(err, out.Log) != model.FailureEnvironment || attempt == maxTrialAttempts-1 {
			break
		}
		retryLog = err.Error() + "\n" + out.Log
		log.Printf("[%s] 환경 오류 → 같은 입력으로 시험 1회 재시도: %s", k.Kernel, firstLineOf(err.Error()))
		if cleanErr := os.RemoveAll(filepath.Join(dir, "out")); cleanErr != nil {
			err = fmt.Errorf("%w: 재시도 작업 공간 정리 실패: %v", errBuildEnv, cleanErr)
			break
		}
	}
	if errors.Is(err, errBuildDeferred) {
		return "", err
	}
	if err != nil {
		kind := failureKind(err, out.Log)
		if (kind == model.FailureUnknown || kind == model.FailureUnsupported) && patchApplyFailure(out.Log) {
			err = fmt.Errorf("%w: %v", errPatchDependency, err)
			kind = model.FailureUnsupported
		}
		keepLogs = true
		path := filepath.Join(dir, "build.log")
		full := err.Error() + "\n" + out.Log
		if retryLog != "" {
			full = "첫 환경 오류 시도:\n" + retryLog + "\n재시도:\n" + full
		}
		detail := buildlog.Summary(out.Log)
		if detail == "" || kind == model.FailureEnvironment || kind == model.FailureArtifact {
			detail = firstLineOf(err.Error())
		}
		if logErr := os.WriteFile(path, []byte(full), 0o640); logErr != nil {
			return "", &buildFailure{kind, fmt.Errorf("%w; 로그 저장 실패: %v", err, logErr)}
		}
		return "", &buildFailure{kind, fmt.Errorf("%s (로그 %s): %w\n%s", detail, path, err, lastLines(out.Log, 30))}
	}
	return "", nil
}

func patchApplyFailure(log string) bool {
	for _, line := range strings.Split(strings.ToLower(log), "\n") {
		line = strings.TrimSpace(line)
		diagnostic := strings.HasPrefix(line, "error:") || strings.Contains(line, ": error:")
		if diagnostic && (strings.Contains(line, "patch does not apply") || strings.Contains(line, "failed to apply")) || strings.HasSuffix(line, ": patch does not apply") {
			return true
		}
		if strings.HasPrefix(line, "hunk #") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[2] == "failed" {
				return true
			}
		}
	}
	return false
}
