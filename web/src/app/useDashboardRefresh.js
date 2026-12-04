// 사용자가 화면을 보고 있고 입력이나 대화상자 작업이 없을 때 현황을 갱신합니다.
import { useEffect } from "react";

const REFRESH_INTERVAL_MS = 10_000;
const INPUT_ELEMENTS = ["INPUT", "SELECT", "TEXTAREA"];

export function useDashboardRefresh(refresh, isOpen, tab) {
  useEffect(() => {
    function refreshIfIdle() {
      if (isOpen || tab === "settings" || document.visibilityState === "hidden") return;
      if (INPUT_ELEMENTS.includes(document.activeElement?.tagName)) return;
      void refresh();
    }
    const timer = setInterval(refreshIfIdle, REFRESH_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [refresh, isOpen, tab]);
}
