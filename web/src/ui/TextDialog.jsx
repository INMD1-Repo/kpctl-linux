// 로그와 diff를 대화상자에 표시하고 실시간 로그의 갱신 및 스크롤을 제어합니다.
import { useLayoutEffect, useRef, useState } from "react";
import { usePolling, useResource } from "../store.jsx";
import { Button, Resource } from "./controls.jsx";
import { DialogFrame } from "./DialogProvider.jsx";
import { Diff } from "./PatchDetails.jsx";

export const LOG_REFRESH_MS = 5000;

export function LogControls({ following, onToggle, onReload }) {
  return (
    <div className="actions log-controls">
      <span className="muted">{following ? "5초마다 갱신 · 최신 로그 따라가기" : "자동 갱신 일시 중지"}</span>
      <Button onClick={onToggle}>{following ? "자동 갱신 중지" : "자동 갱신 재개"}</Button>
      <Button onClick={onReload}>새로고침</Button>
    </div>
  );
}

export function LiveLog({ text, following = true }) {
  const ref = useRef(null);
  useLayoutEffect(() => {
    if (following && ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [text, following]);
  return <pre ref={ref} className="log live-log">{text || '아직 전송된 로그가 없습니다.'}</pre>;
}

function LogContent({ data, diff, live, following }) {
  if (diff) return <Diff text={data} />;
  if (live) return <LiveLog text={String(data)} following={following} />;
  return <pre className="log">{String(data)}</pre>;
}

export function TextDialog({ title, path, diff = false, live = false }) {
  const [following, setFollowing] = useState(live);
  const { revision, reload } = usePolling(LOG_REFRESH_MS, following);
  const resource = useResource(path, revision);
  return (
    <DialogFrame title={title}>
      {live && <LogControls following={following} onToggle={() => setFollowing(value => !value)} onReload={reload} />}
      <Resource resource={resource}>
        {data => <LogContent data={data} diff={diff} live={live} following={following} />}
      </Resource>
    </DialogFrame>
  );
}
