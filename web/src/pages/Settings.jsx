// 운영 설정을 불러와 서명 키, 자동 배포, 링별 관찰 시간과 감시 설정을 구성합니다.
import { useState } from "react";
import { useResource } from "../store.jsx";
import { Button, Resource } from "../ui.jsx";
import SigningKeys from "./settings/SigningKeys.jsx";
import { CheckboxSetting, MinutesSetting, RingSettings } from "./settings/SettingsFields.jsx";
import { SETTINGS_PATH, useSettingsForm } from "./settings/useSettingsForm.js";

function SettingsForm({ initial, reset }) {
  const form = useSettingsForm(initial);
  return (
    <form className="settings-form" onSubmit={form.save}>
      <SigningKeys signing={form.snapshot.signing} />
      <section>
        <h2>자동 배포</h2>
        <div className="settings">
          <CheckboxSetting form={form} name="auto_enabled" label="자동 배포"
            help="새 빌드를 자동 승인하고 링 순서대로 넘깁니다. 끄면 사람이 승인·승급합니다." />
          <CheckboxSetting form={form} name="auto_approve_only" label="첫 번째 링까지만 자동"
            help="카나리 링까지만 자동으로 배포하고 다음 링은 사람이 승급합니다." />
          <MinutesSetting form={form} name="auto_soak_minutes" label="자동 승급 전 관찰"
            help="이전 링에서 관찰할 최소 시간입니다. 1440분 = 24시간." />
        </div>
      </section>
      <RingSettings form={form} />
      <section>
        <h2>감시</h2>
        <div className="settings">
          <MinutesSetting form={form} name="host_stale_minutes" label="연락 끊김 기준"
            help="보고가 이 시간 넘게 없으면 연락 끊김으로 표시하고 승급을 막습니다." />
          <MinutesSetting form={form} name="job_timeout_minutes" label="빌드 제한 시간"
            help="작업의 상태 보고가 이 시간 넘게 없으면 다음 빌더 조회 때 대기열로 돌립니다." />
        </div>
      </section>
      {form.error && (
        <p role="alert" className="error">
          {form.error}
        </p>
      )}
      <div className="set-foot">
        <p className="hint">
          저장하면 재시작 없이 적용되고 감사 로그에 남습니다. 운영 설정은
          controller.json보다 우선합니다. 자동 라이브패치 설정은 재부팅을
          승인하지 않습니다.
        </p>
        <Button disabled={form.busy} onClick={reset}>
          되돌리기
        </Button>
        <button className="btn primary" type="submit" disabled={form.busy}>
          {form.busy ? "저장 중…" : "저장"}
        </button>
      </div>
    </form>
  );
}
export default function Settings() {
  const [reload, setReload] = useState(0);
  const resource = useResource(SETTINGS_PATH, reload);
  return (
    <Resource resource={resource}>
      {(data) => (
        <SettingsForm
          initial={data}
          reset={() => setReload((value) => value + 1)}
        />
      )}
    </Resource>
  );
}
