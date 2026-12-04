// 이 파일: 패치 조회와 승인, 빌드 요청 및 배포 단계를 처리합니다.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"kpctl/internal/client"
	"kpctl/internal/model"
)

func cmdLog(c *client.Client, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("사용법: kpctl log <작업번호>")
	}
	var text string
	if err := c.Do("GET", "/api/jobs/"+args[0]+"/log", nil, &text); err != nil {
		return err
	}
	fmt.Print(text)
	return nil
}

func cmdApprove(c *client.Client, args []string) error {
	var positional []string
	prerelease := false
	for _, arg := range args {
		if arg == "--prerelease" || arg == "-prerelease" {
			prerelease = true
		} else {
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 || strings.HasPrefix(positional[0], "-") {
		return fmt.Errorf("사용법: kpctl approve <작업번호> [--prerelease]")
	}
	var resp struct {
		Kernel  string `json:"kernel"`
		Version int    `json:"version"`
		Ring    int    `json:"ring"`
	}
	if err := c.Do("POST", "/api/jobs/"+positional[0]+"/approve", model.ApproveRequest{Prerelease: prerelease}, &resp); err != nil {
		return err
	}
	fmt.Printf("승인 완료: %s %s → 링 %d 배포 시작\n", resp.Kernel, model.VersionLabel(resp.Version), resp.Ring)
	fmt.Println("에이전트가 다음 보고 주기에 적용합니다. kpctl hosts 로 확인하세요.")
	return nil
}

func cmdSubmit(c *client.Client, args []string) error {
	fs := flag.NewFlagSet("submit", flag.ContinueOnError)
	kernel := fs.String("kernel", "", "대상 커널 (uname -r)")
	urgent := fs.Bool("urgent", false, "긴급: 대기 중인 다른 빌드보다 먼저")
	cves := fs.String("cve", "", "CVE 번호 (쉼표로 여러 개)")
	title := fs.String("title", "", "설명")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kernel == "" || fs.NArg() != 1 {
		return fmt.Errorf("사용법: kpctl submit -kernel K [-urgent] [-cve CVE-..] [-title ..] <파일.patch>")
	}
	content, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	req := model.SubmitPatchRequest{Title: *title, Content: string(content), Urgent: *urgent}
	if *cves != "" {
		req.CVEs = strings.Split(*cves, ",")
	}
	var resp model.SubmitPatchResponse
	if err := c.Do("POST", "/api/kernels/"+*kernel+"/patches", req, &resp); err != nil {
		return err
	}
	fmt.Printf("제출 완료: 패치 %s → 빌드 작업 %d (v%d)\n", resp.PatchID, resp.JobID, resp.Version)
	fmt.Printf("빌드가 끝나면 kpctl approve %d\n", resp.JobID)
	return nil
}

func cmdBuild(c *client.Client, args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	kernel := fs.String("kernel", "", "대상 커널")
	urgent := fs.Bool("urgent", false, "긴급")
	prerelease := fs.Bool("prerelease", false, "출시 전 후보와 정식 활성 패치의 누적본을 별도 빌드")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kernel == "" {
		return fmt.Errorf("사용법: kpctl build -kernel K [-urgent] [--prerelease]")
	}
	var job model.Job
	if err := c.Do("POST", "/api/kernels/"+*kernel+"/build", model.BuildRequest{Urgent: *urgent, Prerelease: *prerelease}, &job); err != nil {
		return err
	}
	fmt.Printf("빌드 작업 %d (%s) 생성, 패치 %d개\n", job.ID, model.VersionLabel(job.Version), len(job.PatchIDs))
	return nil
}

func cmdPatches(c *client.Client, args []string) error {
	fs := flag.NewFlagSet("patches", flag.ContinueOnError)
	kernel := fs.String("kernel", "", "대상 커널")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kernel == "" {
		return fmt.Errorf("사용법: kpctl patches -kernel K")
	}
	var patches []model.Patch
	if err := c.Do("GET", "/api/kernels/"+*kernel+"/patches", nil, &patches); err != nil {
		return err
	}
	tw := newTable()
	fmt.Fprintln(tw, "ID\t상태\t출처\tCVE\t제목\t비고")
	for _, p := range patches {
		src := p.Source
		if p.FixedRelease != nil {
			src += " " + p.FixedRelease.Version
		}
		if p.Prerelease {
			src += " (출시 전)"
		}
		if p.CandidateID != "" {
			src += " " + p.CandidateID + " " + strings.Join(p.Paths, ",")
			if p.ParentCandidate != "" {
				src += " 선행 " + p.ParentCandidate
			}
			if p.FixedRelease != nil {
				src += " " + p.FixedRelease.Signer
			}
		} else if p.Commit != "" {
			src += " " + p.Commit[:min(12, len(p.Commit))]
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.ID, p.State, src, strings.Join(p.CVEs, ","), cut(p.Title, 50), p.Reason)
	}
	return tw.Flush()
}

func cmdPatch(c *client.Client, args []string) error {
	if len(args) != 2 || (args[0] != "enable" && args[0] != "disable") {
		return fmt.Errorf("사용법: kpctl patch enable|disable <패치ID>")
	}
	state := model.PatchActive
	if args[0] == "disable" {
		state = model.PatchDisabled
	}
	if err := c.Do("POST", "/api/patches/"+args[1]+"/state", model.PatchStateRequest{State: state}, nil); err != nil {
		return err
	}
	fmt.Printf("패치 %s → %s. 반영하려면 kpctl build -kernel <커널>\n", args[1], state)
	return nil
}

// ── 배포 ──

func cmdPromote(c *client.Client, args []string) error {
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	kernel := fs.String("kernel", "", "대상 커널")
	ring := fs.Int("ring", -1, "배포할 링")
	force := fs.Bool("force", false, "건강 검사를 무시하고 진행")
	prerelease := fs.Bool("prerelease", false, "명시 승인된 출시 전 누적본의 수동 승급")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kernel == "" || *ring < 0 {
		return fmt.Errorf("사용법: kpctl promote -kernel K -ring N [-force]")
	}
	var resp struct {
		Version       int                  `json:"version"`
		ExcludedCount int                  `json:"excluded_count"`
		ExcludedHosts []model.ExcludedHost `json:"excluded_hosts"`
	}
	if err := c.Do("POST", "/api/kernels/"+*kernel+"/promote", model.PromoteRequest{Ring: *ring, Force: *force, Prerelease: *prerelease}, &resp); err != nil {
		return err
	}
	fmt.Printf("링 %d 에 %s 배포 시작\n", *ring, model.VersionLabel(resp.Version))
	if resp.ExcludedCount > 0 || len(resp.ExcludedHosts) > 0 {
		fmt.Printf("배포 제외: %d대\n", max(resp.ExcludedCount, len(resp.ExcludedHosts)))
		for _, host := range resp.ExcludedHosts {
			fmt.Printf("  %s (%s): %s\n", host.Hostname, host.ID, host.Reason)
		}
	}
	return nil
}

func cmdRollback(c *client.Client, args []string) error {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	kernel := fs.String("kernel", "", "대상 커널")
	version := fs.Int("version", -1, "되돌릴 버전 (0 = 패치 전부 내림)")
	prerelease := fs.Bool("prerelease", false, "출시 전 전용 번호로 롤백 (예: --prerelease -version 2)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kernel == "" || *version < 0 {
		return fmt.Errorf("사용법: kpctl rollback -kernel K -version N [--prerelease]")
	}
	if *prerelease && *version == 0 {
		return fmt.Errorf("출시 전 롤백 번호는 1 이상이어야 합니다")
	}
	target := *version
	if *prerelease {
		target = -target
	}
	if err := c.Do("POST", "/api/kernels/"+*kernel+"/rollback", model.RollbackRequest{Version: target, Prerelease: *prerelease}, nil); err != nil {
		return err
	}
	if *version == 0 {
		fmt.Println("모든 링: 패치를 전부 내리도록 지시했습니다")
	} else {
		fmt.Printf("모든 링: %s 로 되돌리도록 지시했습니다\n", model.VersionLabel(target))
	}
	return nil
}
