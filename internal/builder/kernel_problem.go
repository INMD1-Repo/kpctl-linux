// 이 파일: 커널별 준비 문제와 복구를 컨트롤러에 보고합니다.
package builder

import (
	"log"

	"kpctl/internal/model"
)

// reportProblem 은 이 커널을 수집할 수 없는 이유를 알립니다 ("" = 해결됨). 같은 내용은 다시 보내지 않습니다.
func (b *Builder) reportProblem(kernel, problem string) {
	b.reportProblemKind(kernel, problem, "", problem == "")
}

// kind 를 지정한 해제는 그 종류의 문제만 지웁니다. 다른 빌드 오류를 덮어 지우지 않습니다.
func (b *Builder) reportProblemKind(kernel, problem, kind string, recovered bool) bool {
	if b.c == nil {
		return false
	} // 컨트롤러 없는 오프라인 검증 경로
	if b.lastProblem == nil {
		b.lastProblem = map[string]string{}
	}
	if b.lastProblemKind == nil {
		b.lastProblemKind = map[string]string{}
	}
	if old, ok := b.lastProblem[kernel]; ok && old == problem && b.lastProblemKind[kernel] == kind {
		return true
	}
	req := model.UpstreamReport{Problem: &problem, ProblemKind: kind, Recovered: recovered}
	if err := b.sendUpstreamReport(kernel, req); err != nil {
		log.Printf("[%s] 수집 문제 보고 실패: %v", kernel, err)
		return false
	}
	_, known := b.lastProblemKind[kernel]
	if problem != "" || kind == "" || b.lastProblemKind[kernel] == kind || !known {
		b.lastProblem[kernel], b.lastProblemKind[kernel] = problem, kind
	}
	return true
}

// 커널 상태 보고가 모두 같은 컨트롤러 경로와 본문 형식을 사용하도록 합니다.
func (b *Builder) sendUpstreamReport(kernel string, report model.UpstreamReport) error {
	return b.c.Do("POST", "/api/builder/kernels/"+kernel+"/upstream", report, nil)
}
