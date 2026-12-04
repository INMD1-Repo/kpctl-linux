// 이 파일: 정식 버전 번호와 분리한 출시 전 번호 표시와 링의 실제 목표 조회.
package model

import (
	"fmt"
	"time"
)

// TargetVersion은 명시 승인한 출시 전 목표를 정식 목표 위에 적용합니다.
// 음수 식별자는 구 에이전트도 0과 구분하여 하나의 누적 모듈로 적용할 수 있습니다.
func (t *Track) TargetVersion(ring int) int {
	if t == nil {
		return 0
	}
	if v := t.PrereleaseRingVersions[ring]; v != 0 {
		return v
	}
	return t.RingVersions[ring]
}

// TargetSetAt은 해당 링의 실제 배포 목표가 설정된 시각을 반환합니다.
func (t *Track) TargetSetAt(ring int) time.Time {
	if t.PrereleaseRingVersions[ring] != 0 {
		return t.PrereleaseRingSetAt[ring]
	}
	return t.RingSetAt[ring]
}

// HasPrerelease는 출시 전 버전이 배정된 링이 있는지 확인합니다.
func (t *Track) HasPrerelease() bool {
	for _, version := range t.PrereleaseRingVersions {
		if version != 0 {
			return true
		}
	}
	return false
}

// VersionLabel은 음수로 구분하는 출시 전 버전을 운영자에게 표시할 이름으로 바꿉니다.
func VersionLabel(version int) string {
	if version < 0 {
		return fmt.Sprintf("출시 전 pre%d", -version)
	}
	return fmt.Sprintf("v%d", version)
}
