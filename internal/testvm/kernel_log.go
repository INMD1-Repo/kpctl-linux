// 이 파일: 시험 중 추가된 커널 로그에서 허용한 메시지와 실패 징후를 판별합니다.
package testvm

import (
	"fmt"
	"regexp"
	"strings"
)

// 오류 표식은 단어 경계로 찾습니다. 대소문자 무시 때문에 "debug:" 같은 일반 줄이
// "BUG:"로 잘못 걸려 시험이 헛되이 실패하지 않게 하고, BUG()의 "kernel BUG at"도 실패로 봅니다.
var kernelLogFailure = regexp.MustCompile(`(?i)\bOops:|Kernel panic|\bBUG:|kernel BUG at|\bWARNING:|Call Trace|livepatch:.*failed`)

// allowedKernelLog는 일반 livepatch(K) taint와 시험한 모듈에 한한 서명(E) taint를 허용합니다.
func allowedKernelLog(mode, line string, modules []string) bool {
	if kernelLogFailure.MatchString(line) {
		return false
	}
	if !strings.Contains(strings.ToLower(line), "module verification failed") {
		return true
	}
	if mode == "sb_on" {
		return false
	}
	text := strings.TrimSpace(line)
	if strings.HasPrefix(text, "[") {
		if _, rest, ok := strings.Cut(text, "]"); ok {
			text = strings.TrimSpace(rest)
		}
	}
	for _, module := range modules {
		if module != "" && strings.HasPrefix(text, module+":") {
			return true
		}
	}
	return false
}

func checkKernelLog(mode, before, after string, modules []string) error {
	// prefix가 사라지면 ring buffer 회전/로그 삭제로 증거가 유실된 것이므로 통과시키지 않습니다.
	if !strings.HasPrefix(after, before) {
		return fmt.Errorf("kernel log baseline changed or rotated; 새 로그의 연속성을 확인할 수 없습니다")
	}
	for _, line := range strings.Split(strings.TrimPrefix(after, before), "\n") {
		if !allowedKernelLog(mode, line, modules) {
			return fmt.Errorf("kernel panic/oops or disallowed new kernel log: %s", line)
		}
	}
	return nil
}
