// 커널 트랙의 다음 링 승급, 자동 배포 중지·재개 및 롤백 버튼을 표시합니다.
import { kernelPath } from "../../api.js";
import { PromoteDialog, RollbackDialog } from "../../dialogs.jsx";
import { trackTarget } from "../../selectors.js";
import { Button, ConfirmButton, MutationButton, useDialog } from "../../ui.jsx";

function nextPromotion(track, rings) {
  for (let index = 1; index < rings.length; index++) {
    const version = trackTarget(track, rings[index - 1]);
    const current = trackTarget(track, rings[index]);
    // 출시 전 버전은 음수이므로 크기 대신 같은 목표인지 비교합니다.
    if (version < 0 ? version !== current : current < 0 || version > current) {
      return { ring: rings[index], version };
    }
  }
  return null;
}

function AutoHoldButton({ track, resolutionLabel }) {
  const path = kernelPath(track.kernel) + "/auto";
  if (!track.auto_hold) return (
    <MutationButton path={path} body={{ hold: true }} message="이 커널의 자동 배포를 멈췄습니다.">
      자동 멈춤
    </MutationButton>
  );
  const reason = track.auto_hold_resolved
    ? `${resolutionLabel}: ${track.auto_hold_resolved}\n(멈췄던 이유: ${track.auto_hold})`
    : `멈춘 이유: ${track.auto_hold}`;
  return (
    <ConfirmButton kind="primary" trigger="자동 재개" title="자동 배포 재개" label="재개"
      onConfirm={api => api("POST", path, { hold: false })}
      message="이 커널의 자동 배포를 재개했습니다.">
      {reason}{"\n\n"}원인을 확인했다면 재개합니다. 활성 패치는 다음
      빌드에 다시 포함됩니다.
    </ConfirmButton>
  );
}

export default function TrackActions({ status, track, resolutionLabel }) {
  const { open } = useDialog();
  const promotion = nextPromotion(track, status.rings);
  return (
    <div className="actions">
      {promotion && (
        <Button kind="primary" onClick={() => open(<PromoteDialog kernel={track.kernel} {...promotion} />)}>
          링 {promotion.ring} 승급
        </Button>
      )}
      {status.auto?.enabled && <AutoHoldButton track={track} resolutionLabel={resolutionLabel} />}
      <Button kind="danger" onClick={() => open(<RollbackDialog track={track} />)}>롤백</Button>
    </div>
  );
}
