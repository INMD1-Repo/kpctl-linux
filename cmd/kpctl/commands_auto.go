// 이 파일: 자동 배포 설정을 조회하고 변경합니다.
package main

import (
	"fmt"

	"kpctl/internal/client"
	"kpctl/internal/model"
)

const autoUsage = `사용법:
  kpctl auto                  자동 배포 현황
  kpctl auto pause            전체 일시 중지
  kpctl auto resume           전체 재개
  kpctl auto hold <커널>       커널 하나 멈춤
  kpctl auto clear <커널>      멈춘 커널 재개 (롤백, 호스트 오류 뒤 원인을 확인했을 때)`

func cmdAuto(c *client.Client, args []string) error {
	action := ""
	if len(args) > 0 {
		action = args[0]
	}
	switch {
	case action == "" && len(args) == 0:
		st, err := getStatus(c)
		if err != nil {
			return err
		}
		printAuto(st)
		return nil
	case (action == "pause" || action == "resume") && len(args) == 1:
		if err := c.Do("POST", "/api/auto", model.AutoPauseRequest{Paused: action == "pause"}, nil); err != nil {
			return err
		}
		fmt.Println("자동 배포:", map[string]string{"pause": "일시 중지", "resume": "재개"}[action])
		return nil
	case (action == "hold" || action == "clear") && len(args) == 2:
		if err := c.Do("POST", "/api/kernels/"+args[1]+"/auto", model.AutoHoldRequest{Hold: action == "hold"}, nil); err != nil {
			return err
		}
		fmt.Printf("%s: 자동 배포 %s\n", args[1], map[string]string{"hold": "멈춤", "clear": "재개"}[action])
		return nil
	}
	return fmt.Errorf("%s", autoUsage)
}

func printAuto(st *model.StatusResponse) {
	a := st.Auto
	switch {
	case a == nil || !a.Enabled:
		fmt.Println("자동 배포: 꺼짐 (controller.json 의 auto_rollout.enabled)")
		return
	case a.Paused:
		fmt.Printf("자동 배포: 일시 중지 (%s)\n", a.PausedBy)
	case a.ApproveOnly:
		fmt.Printf("자동 배포: 켜짐, 첫 번째 링까지만\n")
	default:
		fmt.Printf("자동 배포: 켜짐, 링 사이 관찰 %d분\n", a.SoakMinutes)
	}
	for _, t := range st.Tracks {
		for _, n := range a.Notes[t.Kernel] {
			fmt.Printf("  %s: %s\n", t.Kernel, n)
		}
	}
}
