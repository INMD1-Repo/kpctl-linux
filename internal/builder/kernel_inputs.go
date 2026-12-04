// 이 파일: 디버그 심볼을 설치하고 커널과 빌더의 컴파일러를 식별합니다.
package builder

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// debugRetry 는 디버그 심볼 자동 설치에 실패한 커널을 다시 시도하기까지 기다리는 시간입니다.
const debugRetry = 6 * time.Hour

// installDebug 는 디버그 심볼·이미지·헤더를 설치합니다 (sudo kpctl-kernel-debug <커널> <버전>).
// 실패하면 6시간 동안은 다시 시도하지 않고 같은 오류를 돌려줍니다.
func (b *Builder) installDebug(kernel, version string) error {
	if !*b.cfg.AutoDebugSymbols {
		return fmt.Errorf("auto_debug_symbols 가 꺼져 있음")
	}
	if _, err := os.Stat(b.cfg.DebugHelper); err != nil {
		return fmt.Errorf("도우미 %s 가 없음 (docs/operations/builder-migration.md의 도우미·sudo 규칙 설치 절차 확인)", b.cfg.DebugHelper)
	}
	if f, ok := b.debugFailed[kernel]; ok && time.Since(f.at) < debugRetry {
		return f.err
	}
	log.Printf("[%s] 디버그 심볼 자동 설치 시작 (패키지 버전 %s)", kernel, dash(version))
	b.setStep("디버그 심볼·헤더 준비: " + kernel)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	args := []string{"-n", b.cfg.DebugHelper}
	if b.cfg.ControllerKernelInputs {
		if version == "" {
			return fmt.Errorf("컨트롤러 입력 전달에는 호스트가 보고한 정확한 패키지 버전이 필요합니다")
		}
		args = append(args, "--controller")
	}
	args = append(args, kernel)
	if version != "" {
		args = append(args, version)
	}
	out, err := b.commandOutput(exec.CommandContext(ctx, "sudo", args...))
	if err != nil {
		err = fmt.Errorf("%v: %s", err, strings.TrimSpace(lastLines(string(out), 2)))
		if b.debugFailed == nil {
			b.debugFailed = map[string]debugFailure{}
		}
		b.debugFailed[kernel] = debugFailure{at: time.Now(), err: err}
		log.Printf("[%s] 디버그 심볼 자동 설치 실패 (6시간 뒤 다시): %v", kernel, err)
		return err
	}
	delete(b.debugFailed, kernel)
	log.Printf("[%s] 디버그 심볼 자동 설치 완료", kernel)
	return nil
}

type debugFailure struct {
	at  time.Time
	err error
}

// gccVersions 는 커널을 빌드한 gcc 와 이 서버 gcc 를 "gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0" 꼴로 돌려줍니다.
// 확인할 수 없으면 "" (막지 않음).
func gccVersions(kernel string) (kernelGCC, mine string) {
	kernelGCC = kernelCompiler(kernel, "")
	if out, err := exec.Command("gcc", "--version").Output(); err == nil {
		mine = gccRe.FindString(string(out))
	}
	return kernelGCC, mine
}

// gccID 는 실행 파일 이름(gcc, gcc-13, x86_64-linux-gnu-gcc-13)을 뺀 "(배포판 패키지 버전) gcc 버전" 입니다.
// 커널 compile.h 에는 "gcc-13 (...)", gcc --version 에는 "gcc (...)" 처럼 이름만 달리 찍히기 때문입니다.
// 예: "gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0" → "(Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"
func gccID(s string) string {
	if i := strings.Index(s, "("); i >= 0 {
		return s[i:]
	}
	return s
}

var gccRe = regexp.MustCompile(`gcc[^\n"]*?\) [0-9]+\.[0-9]+\.[0-9]+`)
