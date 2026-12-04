// 전체 자동 배포 상태를 보여 주고 일시 중지와 재개를 요청합니다.
import { useApp } from "../../store.jsx";
import { Button, ConfirmButton, MutationButton } from "../../ui.jsx";

export default function AutoBanner({ navigate }) {
  const { status } = useApp();
  const auto = status.auto;
  if (!auto?.enabled)
    return (
      <div className="auto off">
        <strong>자동 배포 꺼짐</strong>
        <span className="muted">승인과 승급을 사람이 직접 합니다.</span>
        <Button onClick={() => navigate("settings")}>설정에서 켜기</Button>
      </div>
    );
  if (auto.paused)
    return (
      <div className="auto paused">
        <strong>자동 배포 일시 중지</strong>
        <span>
          {auto.paused_by}가 멈췄습니다. 재개 전까지 자동으로 배포되지 않습니다.
        </span>
        <MutationButton
          path="/api/auto"
          body={{ paused: false }}
          message="자동 배포를 재개했습니다."
          kind="primary"
        >
          재개
        </MutationButton>
      </div>
    );
  return (
    <div className="auto on">
      <strong>자동 배포 켜짐</strong>
      <span className="muted">
        {auto.approve_only
          ? "새 빌드를 첫 번째 링까지 자동 배포합니다. 다음 링은 직접 승급합니다."
          : `새 빌드를 자동 승인하고, 링마다 ${auto.soak_minutes}분 관찰 뒤 다음 링으로 넘깁니다.`}
      </span>
      <ConfirmButton
        trigger="전체 일시 중지"
        title="자동 배포 일시 중지"
        label="일시 중지"
        onConfirm={(api) => api("POST", "/api/auto", { paused: true })}
        message="자동 배포를 멈췄습니다."
      >
        모든 커널의 자동 승인과 승급을 멈춥니다. 이미 배포된 패치는 그대로
        유지됩니다.
      </ConfirmButton>
    </div>
  );
}
