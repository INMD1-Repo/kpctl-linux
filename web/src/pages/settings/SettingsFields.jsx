// 설정 폼에서 반복되는 체크박스와 분 단위 숫자 입력을 표시합니다.
import { Field } from "../../ui.jsx";
import { MIN_MINUTES } from "./useSettingsForm.js";

export function CheckboxSetting({ form, name, label, help }) {
  return (
    <Field label={label} help={help}>
      {id => <input id={id} type="checkbox" checked={form.draft[name]} disabled={form.busy}
        onChange={event => form.update(name, event.target.checked)} />}
    </Field>
  );
}

function MinutesField({ label, help, min, value, onChange, busy, fileValue, describeHelp }) {
  return (
    <Field label={label} help={help}>
      {id => (
        <span className="num-field">
          <input id={id} aria-describedby={describeHelp ? id + "-help" : undefined} type="number"
            min={min} step="1" required disabled={busy} value={value}
            onChange={event => onChange(event.target.value)} />
          <span className="muted">분</span>
          {fileValue !== undefined && <span className="muted small-note">설정 파일 값: {fileValue}</span>}
        </span>
      )}
    </Field>
  );
}

export function MinutesSetting({ form, name, label, help }) {
  const { current, file } = form.snapshot;
  const overridden = String(current[name]) !== String(file[name]);
  return (
    <MinutesField label={label} help={help} min={MIN_MINUTES[name]} describeHelp
      busy={form.busy} value={form.draft[name]} onChange={value => form.update(name, value)}
      fileValue={overridden ? String(file[name]) : undefined} />
  );
}

export function RingSettings({ form }) {
  const { draft, snapshot, updateRing, busy } = form;
  return (
    <section>
      <h2>링</h2>
      <div className="settings">
        {snapshot.rings.slice(1).map((ring, index) => (
          <MinutesField key={ring} label={`링 ${ring} 승급 전 최소 관찰`}
            help={`링 ${snapshot.rings[index]}에 배포한 뒤 기다릴 시간입니다. 수동 승급에도 적용되며 0은 제한 없음입니다.`}
            min={MIN_MINUTES.min_soak_minutes} busy={busy} value={draft.min_soak_minutes[ring] ?? 0}
            onChange={value => updateRing(ring, value)} fileValue={snapshot.file.min_soak_minutes?.[ring] || 0} />
        ))}
        {snapshot.rings.length < 2 && <p className="muted">링이 하나뿐입니다.</p>}
      </div>
    </section>
  );
}
