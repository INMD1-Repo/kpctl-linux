// 이 파일: 빌드 서버의 설정과 실행 모드를 선택합니다.
//
//	kpctl-builder -config /etc/kpctl/builder.json          계속 실행 (systemd 서비스)
//	kpctl-builder -config ... -once                         자동 수집 1회 + 대기 작업 모두 빌드 후 종료
//	kpctl-builder -config ... -discover-only               자동 수집만 1회
//	kpctl-builder -plan-range GIT 기준태그 배포태그         모의 수집 (컨트롤러·시험 빌드 없음, 저장소 무변경)
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"kpctl/internal/builder"
)

func main() {
	configPath := flag.String("config", "/etc/kpctl/builder.json", "설정 파일 경로")
	once := flag.Bool("once", false, "자동 수집 1회 + 대기 작업 모두 빌드하고 종료")
	discoverOnly := flag.Bool("discover-only", false, "자동 수집만 1회 하고 종료")
	buildRequest := flag.String("build-request", "", "격리 컨테이너 내부의 로컬 빌드 요청")
	checkConfig := flag.Bool("check-config", false, "설정·CA 읽기 검사 후 종료 (컨트롤러에 접속하지 않음)")
	debianRange := flag.Bool("debian-range", false, "검증된 Debian Git 구간의 JSON 후보 계획 (stdin/stdout)")
	planRange := flag.Bool("plan-range", false, "모의 수집: GIT_DIR BASE_TAG LATEST_TAG 의 수집 방식과 CVE 후보 판정만 출력 (컨트롤러 접속·시험 빌드 없음)")
	verify := flag.Bool("verify-distribution-module", false, "검증 전용: TRACK VERSION MODULE CONFIG SYMVERS REFERENCE_MODULE")
	flag.Parse()
	if *debianRange {
		if err := builder.PlanDebianRange(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *planRange {
		if flag.NArg() != 3 {
			log.Fatal("expected GIT_DIR BASE_TAG LATEST_TAG")
		}
		out, err := builder.PlanRange(flag.Arg(0), flag.Arg(1), flag.Arg(2), nil)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(out)
		return
	}
	if *verify {
		if flag.NArg() != 6 {
			log.Fatal("expected TRACK VERSION MODULE CONFIG SYMVERS REFERENCE_MODULE")
		}
		version, err := strconv.Atoi(flag.Arg(1))
		if err != nil {
			log.Fatal(err)
		}
		msg, err := builder.VerifyDistributionModule(flag.Arg(0), version, flag.Arg(2), flag.Arg(3), flag.Arg(4), flag.Arg(5))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(msg)
		return
	}
	if *buildRequest != "" {
		if err := builder.RunBuildRequest(*buildRequest); err != nil {
			log.Fatal(err)
		}
		return
	}

	cfg, err := builder.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("설정 오류: %v", err)
	}
	b, err := builder.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if *checkConfig {
		log.Print("빌더 설정·CA 검사 통과")
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopReporting := b.StartReporting(ctx)
	defer stopReporting()

	switch {
	case *discoverOnly:
		b.DiscoverAll()
		b.DiscoverPrereleases()
	case *once:
		b.DiscoverAll()
		b.DiscoverPrereleases()
		for b.BuildNext() {
		}
	default:
		b.Run(ctx)
		if b.RestartForUpdate {
			stopReporting()
			os.Exit(builder.ExitRestartForUpdate) // systemd 가 다시 시작하며 새 실행 파일 설치
		}
	}
}
