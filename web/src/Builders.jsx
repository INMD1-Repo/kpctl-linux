// 빌드 서버 목록과 서버별 실시간 로그 대화상자를 제공합니다.
import { useState } from 'react';
import { useApp, usePolling, useResource } from './store.jsx';
import { Button, DialogFrame, LiveLog, Resource, useDialog } from './ui.jsx';
import BuilderStatus from "./builders/BuilderStatus.jsx";
import { LOG_REFRESH_MS, LogControls } from "./ui/TextDialog.jsx";

export function BuilderLogDialog({ name }) {
  const [following, setFollowing] = useState(true);
  const { status } = useApp();
  const { revision, reload } = usePolling(LOG_REFRESH_MS, following);
  const resource = useResource('/api/builders/' + encodeURIComponent(name), revision);
  return <DialogFrame title={`${name} 상태·실시간 로그`}>
    <LogControls following={following} onToggle={() => setFollowing(value => !value)} onReload={reload} />
    <Resource resource={resource}>{data => <>
      <BuilderStatus builder={data.builder} now={data.now || status.now} />
      <p className="hint">수집·환경 준비·시험·누적 빌드의 최근 실행 로그입니다. 완료된 작업의 전체 결과 로그는 빌드 작업에서 확인할 수 있습니다.</p>
      {data.builder.log_truncated && <p className="hint">로그가 길어 최근 256 KiB를 표시합니다.</p>}
      <LiveLog text={data.log} following={following} />
    </>}</Resource>
  </DialogFrame>;
}

export default function Builders() {
  const { status } = useApp();
  const { open } = useDialog();
  const builders = Object.values(status.builders || {}).sort((a, b) => a.name.localeCompare(b.name));
  if (!builders.length) return null;
  return <section className="builders">
    <h2>빌드 서버 상태·로그</h2>
    <div className="builder-grid">{builders.map(builder => <article className="builder-card" key={builder.name}>
      <header><h3>{builder.name}</h3><Button onClick={() => open(<BuilderLogDialog name={builder.name} />)}>실시간 상태·로그</Button></header>
      <BuilderStatus builder={builder} now={status.now} />
    </article>)}</div>
  </section>;
}
