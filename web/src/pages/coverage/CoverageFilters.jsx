// 비교할 호스트와 CVE 상태, 검색어를 입력하는 폼을 표시합니다.
import { SearchIcon } from "lucide-react";
import { COVERAGE_STATE } from "../../selectors.js";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { DEFAULT_COVERAGE_STATE } from "./useCoverageFilters.js";

const STATE_ITEMS = [
  { value: DEFAULT_COVERAGE_STATE, label: "적용·조치 확인 대상" },
  { value: "all", label: "모든 기록" },
  ...Object.entries(COVERAGE_STATE).map(([value, [label]]) => ({
    value,
    label,
  })),
];

function FilterSelect({ items, value, onChange, label, className }) {
  return (
    <Select items={items} value={value} onValueChange={onChange}>
      <SelectTrigger aria-label={label} className={className}><SelectValue /></SelectTrigger>
      <SelectContent>
        {items.map(item => <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>)}
      </SelectContent>
    </Select>
  );
}

export default function CoverageFilters({ filters }) {
  const { hostItems, host, state, update, query, setQuery } = filters;
  function submit(event) {
    event.preventDefault();
    update({ q: query.trim() });
  }
  return (
    <form className="mb-4 flex flex-wrap items-center gap-2" onSubmit={submit}>
      <FilterSelect items={hostItems} value={host} onChange={value => update({ host: value })}
        label="대조할 호스트" className="w-full bg-card sm:w-auto sm:min-w-40" />
      <FilterSelect items={STATE_ITEMS} value={state} onChange={value => update({ state: value })}
        label="CVE 상태" className="w-full bg-card sm:w-auto sm:min-w-48" />
      <div className="relative min-w-0 flex-1 sm:flex-none">
        <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
        <Input
          type="search"
          aria-label="CVE 검색"
          placeholder="CVE-2026-…"
          className="w-full bg-card pl-8 sm:w-56"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
      </div>
      <Button type="submit" variant="outline">
        검색
      </Button>
    </form>
  );
}
