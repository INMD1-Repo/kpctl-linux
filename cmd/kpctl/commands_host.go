// 이 파일: 등록 호스트의 정책과 커널 준비, 재부팅 승인을 관리합니다.
package main

import (
	"flag"
	"fmt"

	"kpctl/internal/client"
	"kpctl/internal/model"
)

const hostUsage = `사용법:
  kpctl host set <호스트> [-ring N] [-policy drain|never]
  kpctl host cordon <호스트>      신규 VM 배치 차단 (드레인 시작)
  kpctl host uncordon <호스트>    배치 차단 해제
  kpctl host prepare-kernel <호스트> [-cancel]   커널 점프 1단계: 다음 공식 커널 디스크 설치 요청 (재부팅 안 함)
  kpctl host reboot <호스트> -kernel <새-커널>  준비된 커널로 5분 내 1회 재부팅 승인
  kpctl host cancel-reboot <호스트>             실행 전 승인 취소
  kpctl host delete <호스트>      등록 삭제
<호스트> 자리에는 호스트 ID(h-...) 또는 호스트 이름을 쓸 수 있습니다.`

// 호스트 이름이나 ID를 먼저 확인한 뒤 요청한 관리 작업을 수행합니다.
func cmdHost(c *client.Client, args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("%s", hostUsage)
	}
	action, target, rest := args[0], args[1], args[2:]
	host, err := resolveHost(c, target)
	if err != nil {
		return err
	}

	id, name := host.ID, host.Hostname
	switch action {
	case "set":
		return setHostPolicy(c, host, rest)
	case "cordon", "uncordon":
		on := action == "cordon"
		if err := c.Do("POST", "/api/hosts/"+id+"/cordon", model.CordonRequest{On: on}, nil); err != nil {
			return err
		}
		if on {
			fmt.Printf("%s: 신규 VM 배치를 막았습니다. VM 이 모두 빠지면 kpctl hosts 에 'VM 0' 으로 보입니다.\n", name)
		} else {
			fmt.Printf("%s: 배치 차단을 풀었습니다.\n", name)
		}

	case "reboot":
		return approveHostReboot(c, host, rest)
	case "prepare-kernel":
		return prepareHostKernel(c, host, rest)
	case "cancel-reboot":
		if err := c.Do("POST", "/api/hosts/"+id+"/reboot", model.RebootRequest{Cancel: true}, nil); err != nil {
			return err
		}
		fmt.Printf("%s 재부팅 승인을 취소했습니다.\n", name)

	case "delete":
		if err := c.Do("DELETE", "/api/hosts/"+id, nil, nil); err != nil {
			return err
		}
		fmt.Printf("%s 등록을 삭제했습니다\n", name)

	default:
		return fmt.Errorf("%s", hostUsage)
	}
	return nil
}

// 링 또는 재부팅 정책으로 지정한 항목만 변경합니다.
func setHostPolicy(c *client.Client, host *model.Host, args []string) error {
	fs := flag.NewFlagSet("host set", flag.ContinueOnError)
	ring := fs.Int("ring", -1, "링")
	policy := fs.String("policy", "", "재부팅 정책 drain|never")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var req model.HostUpdateRequest
	if *ring >= 0 {
		req.Ring = ring
	}
	if *policy != "" {
		req.RebootPolicy = policy
	}
	if req.Ring == nil && req.RebootPolicy == nil {
		return fmt.Errorf("-ring 또는 -policy 중 하나는 있어야 합니다")
	}
	if err := c.Do("POST", "/api/hosts/"+host.ID, req, nil); err != nil {
		return err
	}
	fmt.Printf("%s 설정 변경 완료\n", host.Hostname)
	return nil
}

// 컨트롤러가 검증한 커널 준비 기록으로 재부팅을 승인합니다.
func approveHostReboot(c *client.Client, host *model.Host, args []string) error {
	fs := flag.NewFlagSet("host reboot", flag.ContinueOnError)
	kernel := fs.String("kernel", "", "승인할 새 커널 (필수)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kernel == "" {
		return fmt.Errorf("-kernel 에 승인할 새 커널을 지정하세요 (준비: kpctl host prepare-kernel <호스트>)")
	}
	var targetID string
	if t := host.Status.BootTarget; t != nil && t.Kernel == *kernel {
		targetID = t.ID
	}
	if targetID == "" {
		return fmt.Errorf("%s 에 %s 커널의 검증된 준비 기록이 없습니다", host.Hostname, *kernel)
	}
	var resp struct {
		RebootID int `json:"reboot_id"`
	}
	if err := c.Do("POST", "/api/hosts/"+host.ID+"/reboot", model.RebootRequest{TargetID: targetID}, &resp); err != nil {
		return err
	}
	fmt.Printf("%s → %s 재부팅 승인 (요청 #%d, 유효시간 5분, 1회).\n", host.Hostname, *kernel, resp.RebootID)
	return nil
}

// 다음 공식 커널 준비를 요청하거나 기존 요청을 취소합니다.
func prepareHostKernel(c *client.Client, host *model.Host, args []string) error {
	fs := flag.NewFlagSet("host prepare-kernel", flag.ContinueOnError)
	cancel := fs.Bool("cancel", false, "요청 취소")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var resp struct {
		Message string `json:"message"`
	}
	req := model.PrepareKernelBody{Kernel: host.Status.Kernel, Cancel: *cancel}
	if host.Status.Distribution != nil && !*cancel {
		req.FromTrack, req.TargetTrack = host.TrackKey, host.NativeJumpTrack
		if req.TargetTrack == "" {
			return fmt.Errorf("%s 호스트의 같은 릴리스에 준비된 더 새로운 기준 커널이 없습니다", host.Hostname)
		}
	}
	if err := c.Do("POST", "/api/hosts/"+host.ID+"/prepare-kernel", req, &resp); err != nil {
		return err
	}
	fmt.Println(resp.Message)
	return nil
}

// resolveHost 는 호스트 ID 또는 이름으로 호스트를 찾습니다.
func resolveHost(c *client.Client, target string) (*model.Host, error) {
	st, err := getStatus(c)
	if err != nil {
		return nil, err
	}
	for _, h := range st.Hosts {
		if h.ID == target || h.Hostname == target {
			return h, nil
		}
	}
	return nil, fmt.Errorf("호스트 %q 를 찾지 못했습니다 (kpctl hosts 로 확인)", target)
}
