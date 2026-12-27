# ADR 01 · 누적 라이브패치와 커널 점프의 승인 경계

기준은 `Dev@ae36f8c`다. 아래 감사표와 토론의 줄 번호는 수정 전 커밋을 가리킨다. 예를 들어 `git show ae36f8c:internal/agent/patch.go | nl -ba`로 확인할 수 있다. 구현 후 위치는 [코드 지도](../development/code-map.md)에서 심볼로 찾는다. Claude Code가 B(점프)와 C(런타임)를 따로 읽고 Codex CLI가 A(빌드)를 독립 검토했다. 두 도구로 반례와 재반론을 교환했다. Antigravity는 사용하지 않았다.

개발 VM은 Ubuntu 26.04, `7.0.0-48-generic`, virtio NIC 2개다. 물리 PF는 확인하지 못했다. Ubuntu 24.04 GA 6.8과 26.04 GA 7.0을 모두 검토했다. PF는 PCI 물리 기능을 뜻한다. GPU, 10G Ethernet, 100G·400G InfiniBand는 운영자 제공 시나리오다. 대역폭만으로 이동 가능 여부를 정하지 않는다.

## 현행 감사

| 쟁점 | 판정 | 확인한 동작과 경계 |
|---|---|---|
| 1. 제작과 배포 | 부분 구현 | 빌더의 `runBuild`와 `verifyWithInputs`가 도구 실행, 이름, ABI, CRC를 담당한다(`internal/builder/klp.go:54-100`, `internal/builder/module.go:36-89`, `internal/builder/worker.go:334-385`). `saveArtifact`는 배포판 트랙에만 CheckTarget을 적용하고 Ubuntu 에이전트는 CheckFile만 쓴다(`internal/controller/handlers_builder_results.go:124-155`, `internal/agent/patch.go:145-176`). 서명 원본·CMS 검증은 이미 해결됨(`internal/controller/module_signature.go:22-69`), 서명 자체는 정책 선택이다(`internal/controller/signing_trials.go:73-82`, `internal/controller/rollout_eligibility.go:43-63`). |
| 2. 점프·복귀·격리 | 부분 구현 | fallback을 고정하고 승인·잠금·claim 후 일회 선택한다(`deploy/kpctl-prepare-kernel.py:191-211`, `internal/agent/reboot.go:55-112,123-179`). `reconcileReboot`는 새 boot ID와 일치하는 실행·대상만으로 성공을 기록하고 `reconcileBootChoice`는 파일 검증 후 기본값을 바꾼다(`internal/controller/reboot.go:189-213`, `internal/agent/boot_target.go:132-173`). 자동 점프 직렬화는 이미 있다(`internal/controller/kernel_jump.go:62-114`). 부팅 정지 시 강제 리셋 주체, 게스트 기동의 성공 의존성, 문제 사본 격리는 미해결이다(`deploy/kpatch/kpatch.service:3-13`, `deploy/kpatch/kpatch:567-571`). |
| 3. 전환과 프로브 | 부분 구현 | `checkCanLoad`가 외부 공급자와 다른 전환을 막는다(`internal/agent/kpatch.go:71-104`). 동봉 스크립트는 정체 시 비활성화한다(`deploy/kpatch/kpatch:340-346,380-384,390-435`). 중단 뒤 같은 이름의 1/1 전환은 에이전트가 대기 후 오류만 기록한다(`internal/agent/patch.go:180-192`). 0/1 역전 중 재활성화와 제거 실패 무시도 점검해야 한다(`deploy/kpatch/kpatch:336-341,445-449`). fexit/fmod_ret, kprobe/kretprobe의 함수별 교집합 검사는 없다. [추정] 특정 IBT 커널에서의 패닉 여부는 이 코드로 판정할 수 없다. |
| 4. 빌드 충실도 | 부분 구현 | `rela_equal`과 부모 포함 조건, 메타데이터와 명령어 변화의 회귀 시험은 이미 해결됨(`deploy/kpatch-fixes/0001-cold-relocation-parent.patch:28-102`, `deploy/kpctl-kpatch-cold-test.py:15-80`). `Verify`는 SHN 크기·RELA 대상·ftrace를 보고 `objectNames`는 객체 포인터를 읽는다(`internal/klpcheck/check.go:75-97,124-205`, `internal/klpcheck/objects.go:11-82`). 원본 대비 누락된 cold/isra/constprop, __bug_table·__jump_table의 내용, kallsyms 동명 순번은 증명하지 못한다. |
| 5. PF 드레인과 승급 | 부분 구현 | 숫자 조회에 1분, 승인과 claim에 재조회, 훅에 30초 제한이 있다(`internal/controller/drain.go:33-65`, `internal/controller/reboot.go:31-84,107,161`, `internal/agent/reboot.go:129-176`, `configs/reboot-hook.example.sh:15-31`). VM 0은 RDMA 작업 종료나 HA 인계 증거가 아니다. `promoteProblems`는 전원 제외 시 검증 0대를 허용한다(`internal/controller/rollout.go:101-141`). VM 게이트도 선택적이고 물리 PF·Secure Boot 필수 조건이 없다(`internal/controller/handlers_admin_approval.go:129-146`). |
| 6. 보류와 노출 | 부분 구현 | `AutoHoldAt`과 해소 사유를 기록하되 자동 해제하지 않는다(`internal/controller/auto_hold.go:40-64,68-102,121-156`). 만료 경보·최대 이탈 SLA는 없다. `coveragePage`는 우선순위 정렬과 표시 필터다(`internal/controller/coverage.go:103-136`). CNA 색인과 수집 범위는 호스트별 config·모듈·게스트 도달성 판정이 아니다(`internal/builder/cve_feed.go:53-62,187-224`, `internal/builder/discover.go:158-229`). |
| 7. CVE 한 건의 전체 증거 | 미해결 | `testModule`은 바이트와 펌웨어 모드별 결과를 검증한다(`internal/controller/testvm.go:102-162`). 로드와 복원 사이 smoke는 생략 가능하다(`internal/testvm/guest_scripts.go:107-126`). 정상 VM 시험과 CVE 수정 효과, 재부팅·실패 주입 증거를 구분한다(`docs/development/testing.md:12-24`). |

### 도구와 코드 소유권

- 6.8·7.0 모두 명시 설정 우선이다. 자동 선택은 버전 비교 없이 config의 `CONFIG_KLP_BUILD=y`를 읽고 실패하면 kpatch로 간다(`internal/builder/klp.go:38-50`). 6.8 kpatch 입력은 `internal/builder/kpatch.go:47-104`, 7.0 klp-build와 도구 트리는 `internal/builder/klp.go:114-176`, `internal/builder/klptools.go:24-61,93-149`에서 결정한다. 39.39 도구와 제목으로 찾는 수정, decode_file 예외가 있으므로 실제 트리 SHA를 기록한다. libxxhash-dev 설치(`deploy/build-environment/install-packages.sh:21`, `deploy/setup-builder.sh:179`)와 gcc·ld·make 탐지(`deploy/kpctl-build-environment.py:497-508`)만으로 HAVE_XXHASH 활성 여부를 보증할 수 없다. [추정] 도구 변경 시 objtool KLP 서브명령과 링크를 이미지 안에서 확인해야 한다.
- 빌더가 누적 diff, 선행 변경, 고정 SHA의 두 수동 보정과 격리 입력을 소유한다(`internal/builder/cumulative.go:19-75`, `internal/builder/prereq.go:44-95,214-255`, `internal/builder/adaptations.go:23-59`, `deploy/kpctl-build-environment.py:1661-1684,2247-2260`, `deploy/kpctl-native-builder.py:944-975,1023-1057`). 실행 트랙이 기본 수집 키다(`internal/controller/state.go:158-181`). 디스크 준비(`internal/agent/kernel_prepare.go:33-53`)와 별도 출시 전 수집(`internal/builder/prerelease.go:32-65`)을 점프 전 새 패치 제작 의무로 바꾸지 않는다. 위 경로에 AI가 shadow·콜백을 생성해 자동 삽입하는 작업은 없다.
- 컨트롤러는 키별 원본·교체 증거와 MOK 요청을 소유한다(`internal/controller/signing_rotation.go:75-139`, `internal/controller/signing_mok.go:30-97`). 에이전트는 펌웨어·키 상태와 실행 이미지 식별을 담당한다(`internal/agent/security.go:45-66`, `internal/agent/signing.go:37-54`, `internal/agent/kernel_image.go:26-59`). 양쪽에서 공용 klpcheck를 재사용한다. 컴파일러, Git과 ELF 파서 구현을 승인 핸들러에 복제하지 않는다. 기존 설명은 `docs/overview/architecture.md:5-16`, `docs/overview/rules.md:9-14`, `docs/operations/secure-boot.md:7-35`, `docs/operations/reboot-approval.md:21-39`, `docs/reference/limitations.md:14-22`에 있다.

## 두 차례 반론과 결정

1. 1차에서 Claude B는 GRUB fallback을 보완할 `panic=30`을, C는 서명 무결성을 근거로 서명 경계가 해결됐다는 판단을 제안했다. Codex는 기본값 확정 뒤의 반복 패닉과 무응답 정지에는 타이머가 해법이 되지 않고, 정상 서명도 잘못된 대상을 인증할 수 있다고 반박했다(`internal/agent/boot_target.go:142-168`, `internal/controller/signing_trials.go:60-82`). C의 PF 해석도 물리 기능으로 정정했다. 기존 전환 취소가 있어도 죽은 자식 프로세스는 재시작된 에이전트의 1/1 대기를 풀 수 없다(`internal/agent/patch.go:185-191`).
2. 2차에서 Claude는 서명과 대상 검증 분리를 수용하되 버전 증가 때문에 동명 충돌은 예외 상황이라고 지적했다(`internal/controller/jobs.go:65-71`). Codex는 빌더가 돌려준 이름으로 저장한다는 반례를 유지했다(`internal/controller/handlers_builder_results.go:98-109`). 업로드 재사용을 막고 실행 중 메모리 동일성 증명은 보류한다. Claude는 전원 제외 시 승급 차단도 후속으로 제안했다. 제외된 링을 건너뛰면 다음 링이 첫 실험 대상이 되므로 Codex의 최소 차단안을 채택했다. 같은 링의 최초 승인과 명시적 관리자 예외는 유지한다(`internal/controller/auto.go:139,198`, `internal/controller/handlers_admin_rollout.go:80-89`).
3. 두 모델은 전체 시스템에 panic 설정을 주입하지 않고 건강 확인 전까지 이전 기본값을 유지하는 데 동의했다. 격리는 정전 오탐과 패닉 재발 사이의 선택이다. Claude의 추가 한 번 재시도 제안 대신, 다른 부팅에서 미완료 표식을 발견하면 바로 그 SHA를 격리한다(`internal/agent/state.go:51-80`, `deploy/kpatch/kpatch.service:10`). 자동 전원 재인가와 네트워크·스토리지의 업무 건강성은 별도 검증이 필요하다.

## 우선순위와 수용 기준

| 순위 | 작업과 실패 주입 |
|---|---|
| P0-1 | 아티팩트 검증을 Ubuntu까지 통일한다. 오표기 ABI·이름, 동명 충돌, 깨진 sympos를 서명·적재 전에 거부한다. |
| P0-2 | 전환을 재확인한다. 같은 후보 1/1만 enabled=0으로 취소하며 역전 중인 0/1, 읽기 오류, 취소 실패 시 설치·정리·force를 금지한다. |
| P0-3 | 로드 전에 시도를 영속화한다. 재부팅 시 미완료 SHA를 격리하고, 검증된 기록 한 건만 다시 올린다. 부팅 서비스와 정규 에이전트가 같은 기준을 쓴다. |
| P0-4 | 잘못된 부팅, 호스트 오류·전환 중, 목표 패치 미적용 시 GRUB 승격을 막는다. 이전 기본값과 cordon을 유지한다. |
| P0-5 | 장치별 웹 정책과 실제 VFIO·RDMA 증거로 자동 점프를 제한한다. 승인 후 장치 변경과 게스트 재등장을 검사한다. 적격 0대의 기본 링 승급을 차단한다. |
| P1 | 물리 카나리, CVE 회귀 증거, 심볼 순서·특수 테이블·클론 대응, 실행본 확인, probe 교집합, 보류 SLA와 호스트별 노출을 강화한다. |
| P2 | 점프 전 무조건적인 새 ABI 선제 빌드, 자동 AI shadow·콜백 삽입, 전역 panic 정책, kexec 경로 추가는 보류한다. 사용 중인 수동 보정과 분리된 출시 전 경로는 유지한다. |

### P1의 운영 계약

- 물리 카나리는 운영자 지정 자산 ID, 실제 물리 여부, 해당 PCI 조합과 Secure Boot on, 서명 키와 배포 SHA, 실행 ABI, boot ID를 묶는다. 목표 적용 후 첫 정상 보고부터 관찰하며 전환·오류·연락 누락·장치나 SHA 변경 시 관찰 시간을 초기화한다. 자동·수동 승급과 즉시 배포를 모두 검사하고 우회는 승인 사유와 이중 확인을 별도 기록한다. 현재의 일반 링 검사(`internal/controller/rollout.go:101-141`)만으로는 이 조건을 입증하지 못한다.
- 호스트 브리지의 virtio-net만 이동 후보로 보고, 기존 스케줄러에서 목적지 인수와 출발지 0대를 확인한다. PF 직접 할당은 작업 종료·HA 인계로 비운다. VF도 벤더·펌웨어·목적지·failover 시험 전에는 이동 가능으로 판정하지 않는다. RDMA의 QP·메모리 등록은 Ethernet 트래픽 우회로 인수됐다고 간주하지 않는다. 스케줄러가 배치 차단, 예약·작업·장치 반환, 목적지 인수를 모두 확인한 때만 0을 반환하고 시간 초과나 취소는 실패로 돌린다. 현행 숫자 계약은 `internal/controller/drain.go:31-66`과 `internal/controller/reboot.go:55-84`에 있다.
- `AutoHoldAt`을 기준으로 운영자가 정한 최대 이탈 기한, 담당자와 예외 종료일을 기록한다. 초과 시 알림과 점프 검토를 만들고 자동 해제는 하지 않는다. 해제에는 원인·참조·시각 일치를 요구한다(`internal/controller/auto_hold.go:46-56`). 노출은 대상 config, 내장 여부, 로드 이력, 게스트 도달성과 High 이상을 조합해 우선순위만 바꾼다. 미로드와 미확인은 수정 완료로 세지 않는다(`internal/controller/coverage.go:103-136`).

## 구현 결과와 구현자 외부의 재검토

이 절부터 줄 번호는 이 ADR을 추가한 변경을 가리킨다. 운영 순서와 해제 명령은 [재부팅 승인](../operations/reboot-approval.md)에 있다. 구현에 참여하지 않은 Codex CLI가 전체 diff와 시험 로그를 검토했다. 첫 검토에서 지적한 높은 위험 7건을 아래 P0 범위에서 수정했다.

| 항목 | 실패 조건과 적용한 방어 | 회귀 시험 |
|---|---|---|
| P0-1 · H6 | 업로드 시 트랙 내 동명 재사용을 거부한다. Ubuntu와 배포판 모두 요청 이름, vermagic, livepatch 속성과 로더의 모듈명을 대조한다. 비무작위화 x86-64의 구조체 이름 위치를 확인하지 못하면 거부한다. SHN_LIVEPATCH의 순번 문법도 검사한다. `internal/controller/handlers_builder_results.go:103-115,134-165`, `internal/klpcheck/check.go:42-100,137-153`, `internal/agent/patch.go:156-192` | `internal/controller/builder_monitor_test.go:159`, `internal/klpcheck/check_test.go:18,135` |
| P0-2 | 명령 오류와 시간 초과 시 후보의 정방향 전환을 재확인하고 취소한다. 이미 역전 중이면 새 적재를 막는다. 쓰기와 확인 사이의 경쟁을 sysfs만으로 없앨 수 없으므로 이전 보호의 실제 상태를 별도 확인한다. `internal/agent/kpatch.go:76-151`, `internal/agent/patch.go:213-237`, `deploy/kpatch/kpatch:335-350` | `internal/agent/patch_boot_test.go:148` |
| P0-3 · H1, H2 | Ubuntu 패키지 작업 전부터 일괄 적재를 차단한다. 설치 완료 시 실제 서비스 명령을 확인한다. 제거 시 토큰과 분리해 미확인 SHA를 보존하고 서비스 차단을 유지한다. 재검토에서 발견한 제거 거부 후 복구 중단을 막기 위해 중지 전과 상태 잠금 후에 승인 상태를 검사하고, 두 번째 거부 시 원래 실행하던 데몬을 재시작한다. 명시적으로 설치 도구를 거치지 않은 관리자 명령은 통제하지 않는다. `deploy/install-agent.sh:66-101,247-263`, `deploy/uninstall-agent.sh:17-77,98-112`, `deploy/kpatch/kpatch:570-580` | `deploy/install_agent_guard_test.py:61-133`, `deploy/uninstall_agent_guard_test.py:32-96` |
| P0-3 · H3, H4 | 부팅 전후 동일한 SHA를 검사한다. 이전 ABI 복귀 시 적재하지 못한 사본도 v0에서 제거한다. 정상 패치를 격리하지 않도록 이전 커널의 관찰 완료 전에는 점프 승인을 소비하지 않는다. `internal/agent/patch_boot.go:34-145`, `internal/agent/patch.go:76-129`, `internal/agent/reboot.go:55-67` | `internal/agent/patch_boot_test.go:31,70,112,200,224` |
| P0-4 · H5 | 변경된 부팅에서 남은 일회 선택을 정리하고 같은 승인·부팅·목표의 정상 관찰을 요구한다. GRUB 변경 전 의도를 저장하고 확정 저장 후에만 준비 기록을 지운다. 중단 시 실제 기본값과 기록을 대조한다. `internal/controller/reboot.go:193-218`, `internal/agent/boot_target.go:118-203,262-292`, `internal/agent/boot_commit.go:41-107` | `internal/agent/reboot_test.go:261,312,334,349`, `internal/controller/reboot_test.go:161` |
| P0-5 · H7 | 장치별 용도를 원자적으로 교체한다. VFIO와 보조 장치 아래의 RoCE도 자동 승인에서 제외한다. PCI 목록을 승인에 묶고 claim과 훅 직전에 재검사한다. 이전 링에서 전원 제외 시 승급을 막는다. `web/src/pages/hosts/DeviceRoles.jsx:36-95`, `internal/controller/handlers_admin_hosts.go:49-69`, `internal/model/pci.go:71-83`, `internal/agent/pci.go:15-144`, `internal/controller/kernel_jump.go:62-115`, `internal/controller/reboot.go:153-182`, `internal/agent/reboot.go:131-197`, `internal/controller/rollout.go:101-146` | `internal/agent/pci_test.go:61,154`, `internal/controller/device_policy_test.go:13,65,104`, `internal/controller/signing_test.go:179-201`, `internal/controller/kernel_jump_test.go:515` |

추가 한계는 다음과 같다. 정상 상태 확인은 로컬 샘플 기반이다. 적재 후 2분을 넘긴 지연 장애, 같은 변경을 새로 서명한 다른 SHA, 메모리에서 같은 이름을 다시 로드한 경우를 지목하지 못한다. 교체된 PCI 카드가 같은 주소를 재사용하면 역할을 운영자가 다시 확인해야 한다. `Before=`는 서비스 간 순서만 정한다. 부팅 사본 검증이 실패한 서버의 게스트 수용 금지는 스케줄러가 책임진다. 근거는 `internal/agent/patch_boot.go:30-69`, `internal/agent/patch.go:201-211`, `internal/model/pci.go:71-83`, `deploy/install-agent.sh:70-82`에 있다.

<a id="canary"></a>

## 실물 카나리와 실패 주입 절차

[CVE-2026-43198의 Ubuntu 판정](https://ubuntu.com/security/CVE-2026-43198)에 따르면 Ubuntu 24.04의 linux 패키지는 6.8.0-137.137에서 수정됐고 26.04 GA는 영향받지 않는다. 저장소의 검토된 보정이 있는 **amd64 Ubuntu-6.8.0-136.136** 시험 이미지만 사용한다. 운영 호스트를 시험용으로 다운그레이드하지 않는다. [커널 전환 규약](https://docs.kernel.org/livepatch/livepatch.html)과 [ELF 재배치 형식](https://docs.kernel.org/livepatch/module-elf-format.html)을 기준으로 각 단계의 증거를 보관한다.

1. **격리와 기준선**. 외부 콘솔과 이전 커널 복구 경로를 확인하고 테스트 호스트를 cordon한다. 빌드 기준 커밋 `9e2939f04a28bd00cfbd4a1643fc99e75667a8b7`과 수정 `25e02a1564bb0cd0cb9fc926e9ddde4ece8ce800`을 고정한다. 커널 서명, config, 빌드 도구, 모듈, PCI 연결, 부팅 ID, Secure Boot, taint와 이전 정상 누적본 SHA를 기록한다(`internal/builder/adaptations.go:23-34`, `deploy/kpctl-cve-check.py:28-55`).
2. **빌드·서명·시험 VM**. 별도 트랙에서 단독 시험과 누적 빌드를 진행한다. 새 헬퍼의 초기화가 연결 공개 전에 실행되는지 소스와 빌드 결과를 대조한다(`internal/builder/adaptations/cve-2026-43198-6.8.0-136.patch:9-20,50-72`). 키별 서명과 원본 SHA를 보존한다. 필수 VM 모드에서 미등록 키 거부, 정상 키 적재·교체·복원과 정상적인 연결을 확인한다(`internal/controller/signing_trials.go:44-92`, `internal/testvm/guest_scripts.go:107-126`).
3. **물리 호스트**. Secure Boot가 켜진 시험 호스트 한 대에 승인한 누적본만 적용한다. 아래 변수는 승인 작업의 모듈명(`.ko` 제외)과 해당 키로 서명한 사본의 SHA256이다. 설치 파일에서 기대 해시를 역산하지 않는다.

```sh
sudo python3 -B deploy/kpctl-cve-check.py --module "$MODULE" --sha256 "$SIGNED_SHA256"
```

4. **효과 판정**. 종료 코드 0은 지정 SHA, 함수 두 개, 전후 1/0, Secure Boot 및 IPv4-mapped IPv6 루프백만 통과했다는 뜻이다. 1은 검사 실패, 3은 대상 외, 4는 증거 부족이다(`deploy/kpctl-cve-check.py:56-124`). 별도 격리 VM에서 승인된 비파괴 회귀 시험을 수정 전·공식 수정본·패치본·복원본에 같은 설정으로 적용한다. 수정 전과 복원본에서 초기화 순서 오류가 관찰되고 나머지 두 경우에서 해소돼야 효과 통과다. 해당 시험이 없거나 기준선에서 차이가 검출되지 않으면 `UNVERIFIED`를 유지하고 승급을 보류한다.
5. **복원과 정체**. 이전 누적본으로 되돌리고 보호 상태, 전환 종료, 새 설치본 제거, 로그를 대조한다. 정체는 합성 sysfs에서만 주입한다. 1/1에만 취소를 시도하고 0/1과 읽기 실패에서 재활성화·강제 제거가 없어야 한다(`internal/agent/patch_boot_test.go:148-185`).
6. **동일 커널 재부팅**. 다시 승인 후 2분 이상 정상 관찰을 마치고 계획된 재부팅을 수행한다. `journalctl -b`에서 kpatch와 libvirt의 순서, 같은 SHA, 새 부팅 ID, 1/0을 확인한다. 폐기 가능한 VM에서는 관찰 중 중단을 주입해 캐시와 온라인 양쪽의 재적재 거부, 별개 SHA 허용, 검토 후 수동 해제를 확인한다(`internal/agent/patch_boot_test.go:31-112`).
7. **점프 실패**. 폐기 가능한 VM에서 새 항목을 한 번 선택하고 정상 보고 전에 VM을 중단한다. 외부 감시 장치의 리셋으로 이전 커널과 보호 사본이 복귀하는지 확인한다. 별도 시도에서 잘못된 ID·taint·저장 오류를 각각 주입한다. 기본값과 cordon이 유지되고 다음 자동 승인이 멈춰야 한다. 정상 시도에서는 새 기본값, 확인 ID, 다음 호스트 한 대만 승인되는지 확인한다(`internal/agent/reboot_test.go:261-374`, `internal/controller/kernel_jump_test.go:247-377`).

가짜 장치와 임시 파일로 반복할 수 있는 부분은 저장소 루트에서 실행한다.

```sh
go test -count=1 ./internal/agent ./internal/controller ./internal/klpcheck -run 'Boot|Jump|PCI|RollbackAfter|Stall|Cached|UbuntuUpload|CheckTarget|TestVerify'
python3 -B -m unittest discover -s deploy -p '*_test.py'
./test/e2e.sh
```

실제 PF·MOK·BMC와 취약점 효과는 위 자동 시험의 통과 범위에 포함되지 않는다. 현재 웹에서 설정 가능한 범위는 [장치별 드레인 정책](../operations/reboot-approval.md#device-roles)까지다.
