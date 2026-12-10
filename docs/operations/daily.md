# 일상 점검

<a id="daily"></a>

```sh
sudo kpctl status
sudo kpctl jobs
sudo kpctl hosts
sudo kpctl auto
sudo kpctl signing list
```

적용 완료는 목표 버전 일치뿐 아니라 최근 보고, 오류 없음, `enabled=1`, `transition=0`을 함께 확인합니다.

<a id="symptoms"></a>

## 상태별 조치

| 증상 | 확인·조치 |
| --- | --- |
| 작업 `pending` / `building` 지연 | 빌더 연결·로그·자원 한도 확인 (시간 초과 시 자동 재대기열) |
| 작업 `built` | `kpctl log <번호>`·패치·VM 증거 확인 후 승인 |
| VM 시험 실패 | `data_dir/testlogs/` 확인. 정리 실패 고정 VM은 수동 복구 후 재시험 |
| 호스트 오류·전환 중 | 에이전트 로그·`/sys/kernel/livepatch/` 확인 (강제 언로드 금지) |
| `blocked_mok_missing` / `blocked_artifact` | [MOK 등록](secure-boot.md#mok-enrollment) 완료 또는 새 누적본·재승인 |
| 서명 상태 `unknown` | 보안 파일·`mokutil` 접근 복구 (`unknown`은 서명 불필요가 아님) |
| 수집 검토·자동 보류 | 실패 커밋·입력 로그 확인 후 원인 해결·보류 해제 |
| 빌더 지원 범위 밖 | [새 GA 커널 준비·승인](reboot-approval.md#prepare) 진행 |

```sh
sudo kpctl log 12
sudo journalctl -u kpctl-controller --since today   # 컨트롤러
sudo journalctl -u kpctl-builder --since today      # 빌더
sudo journalctl -u kpctl-agent --since today        # 대상 호스트
```

- 주요 로그 경로: 컨트롤러 `/var/lib/kpctl/{logs,testlogs,audit.log}`, 빌더 `work_dir/{job-*,trial-*,prerelease-trial-*}/build.log`.

<a id="incident"></a>

## 장애 대응

- 자동 진행 중지: `kpctl auto hold <커널>` 또는 `kpctl auto pause` (기존 목표를 롤백하지 않음).
- 롤백은 [별도 명령](commands.md#patch-rollout)을 사용합니다(`-version 0`은 모든 kpctl 패치 제거).
- 타 공급자 라이브패치(Canonical 등)가 활성이면 atomic replace가 거부됩니다(재부팅으로 정리).
- 복구 백업은 state와 artifacts를 함께 보존하는 [일관된 백업](upgrade.md#backup)을 사용합니다.

근거: [rollout.go](../../internal/controller/rollout.go), [kpatch.go](../../internal/agent/kpatch.go), [auto.go](../../internal/controller/auto.go).
