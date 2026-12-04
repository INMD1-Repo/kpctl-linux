// 선택한 호스트·상태·검색어와 페이지 위치로 CVE 조회 요청을 구성합니다.
import { useMemo, useState } from "react";
import { useResource } from "../../store.jsx";

export const DEFAULT_COVERAGE_STATE = "actionable";

export function useCoverageFilters(hosts, revision) {
  const [selection, setSelection] = useState({
    host: "",
    state: DEFAULT_COVERAGE_STATE,
    q: "",
    offset: 0,
  });
  const [query, setQuery] = useState("");
  const host = hosts.some((h) => h.id === selection.host)
    ? selection.host
    : hosts[0]?.id;
  const resource = useResource(
    host
      ? "/api/coverage?" + new URLSearchParams({ ...selection, host })
      : null,
    revision,
  );
  const hostItems = useMemo(
    () => hosts.map((h) => ({ value: h.id, label: h.hostname })),
    [hosts],
  );
  const update = (values) =>
    setSelection((previous) => ({ ...previous, ...values, offset: 0 }));
  const changeOffset = offset => setSelection(previous => ({ ...previous, offset }));
  return { host, state: selection.state, hostItems, query, setQuery, update, changeOffset, resource };
}
