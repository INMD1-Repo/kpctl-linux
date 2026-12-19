// 선택한 호스트·상태·검색어와 페이지 위치·크기로 CVE 조회 요청을 구성합니다.
import { useMemo, useState } from "react";
import { DEFAULT_PAGE_SIZE } from "@/components/data-table";
import { useResource } from "../../store.jsx";
import { COVERAGE_STATE, DEBIAN_COVERAGE_STATE } from "../../selectors.js";

export const DEFAULT_COVERAGE_STATE = "actionable";

export function useCoverageFilters(hosts, revision) {
  const [selection, setSelection] = useState({
    host: "",
    state: DEFAULT_COVERAGE_STATE,
    q: "",
    offset: 0,
    limit: DEFAULT_PAGE_SIZE,
  });
  const [query, setQuery] = useState("");
  const selected = hosts.find((h) => h.id === selection.host) || hosts[0];
  const host = selected?.id;
  const isDebian = selected?.status.distribution?.distro === "debian";
  const states = isDebian ? DEBIAN_COVERAGE_STATE : COVERAGE_STATE;
  const state = selection.state === "all" || states[selection.state] ? selection.state : DEFAULT_COVERAGE_STATE;
  const resource = useResource(
    host
      ? "/api/coverage?" + new URLSearchParams({ ...selection, host, state })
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
  const changeLimit = limit => update({ limit });
  return { host, isDebian, states, state, limit: selection.limit, hostItems, query, setQuery, update, changeOffset, changeLimit, resource };
}
