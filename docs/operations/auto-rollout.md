# 자동 승인과 링 승급

<a id="auto-rollout"></a>

`auto_rollout.enabled` 기본값은 `false`입니다. 활성화하면 60초 주기로 일반 관리자 승인·승급과 동일한 경로를 실행합니다(기본 관찰 시간 1440분, `approve_only=true`는 첫 링 승인까지만 자동).

웹에서 바꾼 값은 `data_dir/settings.json`에 저장되어 설정 파일보다 우선하며, `kpctl auto pause`는 전역 일시 중지로 별도 유지됩니다.

<a id="gates"></a>

## 진행·보류 조건

| 구분 | 조건 |
| --- | --- |
| 첫 링 자동 승인 | 새 Ubuntu 자동 수집 패치가 있는 `built` 작업, 서명 성공, 설정된 VM 시험 통과 |
| 다음 링 자동 승급 | 이전 링 목표 적용·최근 보고·오류 없음·활성 모듈·전환 완료·관찰 시간 충족 |
| 수동 승인 필요 | 수동 제출 패치 포함, 새 패치 없는 재빌드, 출시 전 작업 |
| 자동 보류 | 커널 hold, 수집·시험 검토 문제, 대상 호스트 오류, 서명·VM 실패, 롤백 후 |

- 서명 사유로 제외된 호스트는 링 건강 검사를 막지 않으며 기존 모듈을 유지합니다.
- 자동 배포는 롤백을 실행하지 않으며, 롤백된 커널은 자동 보류됩니다.

<a id="control"></a>

## 제어 명령

```sh
sudo kpctl auto
sudo kpctl auto hold 6.8.0-85-generic
sudo kpctl auto clear 6.8.0-85-generic
sudo kpctl auto pause
sudo kpctl auto resume
```

- `clear`/`resume`는 원인 해결 후 실행합니다(VM·서명·전환 검사는 유지). 자동 배포가 꺼져도 인증서 만료·삭제 키 경고 감사는 계속 실행됩니다.

<a id="prerelease"></a>

## 출시 전 채널

출시 전 누적본은 링 overlay(음수 버전)에 배치되며, 출시 전 배포 중인 트랙은 정식 자동 승인·승급이 멈춥니다. 정식 복귀 시 일반 승인·승급·롤백으로 overlay 해제를 확인하세요.

근거: [auto.go](../../internal/controller/auto.go), [auto_loop.go](../../internal/controller/auto_loop.go), [rollout_eligibility.go](../../internal/controller/rollout_eligibility.go), [rollout.go](../../internal/controller/rollout.go), [prerelease.go](../../internal/controller/prerelease.go), [settings.go](../../internal/controller/settings.go).
