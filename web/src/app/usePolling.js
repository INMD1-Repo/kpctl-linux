// 화면이 보일 때 조회 주기를 진행하고 수동 갱신 함수를 제공합니다.
import { useCallback, useEffect, useState } from "react";

const DEFAULT_POLL_INTERVAL_MS = 5000;

export function usePolling(milliseconds = DEFAULT_POLL_INTERVAL_MS, enabled = true) {
  const [revision, setRevision] = useState(0);
  const reload = useCallback(() => setRevision(value => value + 1), []);
  useEffect(() => {
    if (!enabled) return;
    const tick = () => {
      if (document.visibilityState !== "hidden") reload();
    };
    const timer = setInterval(tick, milliseconds);
    document.addEventListener('visibilitychange', tick);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [milliseconds, enabled, reload]);
  return { revision, reload };
}
