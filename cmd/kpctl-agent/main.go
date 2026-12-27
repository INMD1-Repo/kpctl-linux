// 이 파일: 호스트 에이전트의 설정을 읽고 실행합니다.
//
//	kpctl-agent -config /etc/kpctl/agent.json         계속 실행 (systemd 서비스)
//	kpctl-agent -config /etc/kpctl/agent.json -once   한 주기만 실행하고 종료 (설치 확인용)
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"kpctl/internal/agent"
)

func main() {
	configPath := flag.String("config", "/etc/kpctl/agent.json", "설정 파일 경로")
	once := flag.Bool("once", false, "한 주기만 실행하고 종료")
	loadCached := flag.Bool("load-cached", false, "부팅 시 기록된 모듈 하나를 로컬에서 검증 후 적용하고 종료")
	clear := flag.String("clear-quarantine", "", "검토한 이전 부팅의 모듈 SHA256 격리만 해제")
	identify := flag.Bool("identify", false, "print running kernel track and exit")
	flag.Parse()
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "clear-quarantine" && *clear == "" {
			log.Fatal("해제할 SHA256이 비어 있습니다")
		}
	})
	modes := 0
	for _, enabled := range []bool{*identify, *once, *loadCached, *clear != ""} {
		if enabled {
			modes++
		}
	}
	if modes > 1 || flag.NArg() != 0 {
		log.Fatal("실행 모드는 한 개만 선택하세요")
	}
	if *identify {
		b, err := os.ReadFile("/proc/sys/kernel/osrelease")
		if err != nil {
			log.Fatal(err)
		}
		abi := strings.TrimSpace(string(b))
		k, err := agent.IdentifyKernel(abi, "/sys/kernel/notes", "/etc/os-release", "/proc/sys/kernel/version")
		if reason := k.BuildBlock(); reason != "" {
			fmt.Fprintln(os.Stderr, reason)
		}
		if err != nil {
			log.Fatal(err)
		}
		if k == nil {
			fmt.Println(abi)
		} else {
			var check agent.KernelImageCheck
			if err := check.Verify(k, "/boot"); err != nil {
				log.Fatal(err)
			}
			fmt.Println(k.Track())
		}
		return
	}

	cfg, err := agent.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("설정 오류: %v", err)
	}
	// 부팅 서비스·상주 프로세스·수동 해제가 같은 상태를 동시에 덮어쓰지 않게 합니다.
	dir, err := os.Open(cfg.StateDir)
	if err != nil {
		log.Fatal(err)
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Fatalf("에이전트 상태 잠금 실패: %v", err)
	}
	a, err := agent.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if *loadCached {
		if err := a.LoadCached(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *clear != "" {
		if err := a.ClearQuarantine(*clear); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *once {
		if err := a.RunOnce(); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a.Run(ctx)
}
