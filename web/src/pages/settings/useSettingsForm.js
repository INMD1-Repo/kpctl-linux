// 설정 초안과 서버 스냅샷을 관리하고 시간 입력을 검증해 저장합니다.
import { useEffect, useState } from "react";
import { useMutation } from "../../ui.jsx";

export const SETTINGS_PATH = "/api/settings";
export const MIN_MINUTES = {
  auto_soak_minutes: 0,
  min_soak_minutes: 0,
  host_stale_minutes: 1,
  job_timeout_minutes: 10,
};

function copySettings(value) {
  return { ...value, min_soak_minutes: { ...value.min_soak_minutes } };
}

function minutes(value, name, min) {
  const number = Number(value);
  if (String(value).trim() === "" || !Number.isSafeInteger(number) || number < min) {
    throw new Error(`${name}: ${min} 이상의 정수를 넣으세요.`);
  }
  return number;
}

function settingsBody(draft, rings) {
  return {
    auto_enabled: draft.auto_enabled,
    auto_approve_only: draft.auto_approve_only,
    auto_soak_minutes: minutes(draft.auto_soak_minutes, "자동 관찰 시간", MIN_MINUTES.auto_soak_minutes),
    host_stale_minutes: minutes(draft.host_stale_minutes, "연락 끊김 기준", MIN_MINUTES.host_stale_minutes),
    job_timeout_minutes: minutes(draft.job_timeout_minutes, "빌드 제한 시간", MIN_MINUTES.job_timeout_minutes),
    min_soak_minutes: Object.fromEntries(rings.slice(1).map(ring => [
      ring,
      minutes(draft.min_soak_minutes[ring] ?? 0, `링 ${ring} 관찰 시간`, MIN_MINUTES.min_soak_minutes),
    ])),
  };
}

export function useSettingsForm(initial) {
  const [snapshot, setSnapshot] = useState(initial);
  const [draft, setDraft] = useState(() => copySettings(initial.current));
  const action = useMutation({ close: false });

  function load(settings) {
    setSnapshot(settings);
    setDraft(copySettings(settings.current));
  }

  useEffect(() => { load(initial); }, [initial]);

  function update(field, value) {
    setDraft(previous => ({ ...previous, [field]: value }));
  }

  function updateRing(ring, value) {
    setDraft(previous => ({
      ...previous,
      min_soak_minutes: { ...previous.min_soak_minutes, [ring]: value },
    }));
  }

  function save(event) {
    event.preventDefault();
    void action.execute(async api => {
      const result = await api("POST", SETTINGS_PATH, settingsBody(draft, snapshot.rings));
      load(result);
      return result;
    }, "설정을 저장했습니다.");
  }
  return { snapshot, draft, update, updateRing, save, busy: action.busy, error: action.error };
}
