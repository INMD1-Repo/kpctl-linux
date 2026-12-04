// 패치 상세를 펼칠 때 변경 내역을 가져와 추가·삭제된 줄을 구분해 표시합니다.
import { useState } from "react";
import { useResource } from "../store.jsx";
import { Resource } from "./controls.jsx";

function diffClass(line) {
  if (line.startsWith("+") && !line.startsWith("+++")) return "diff-add";
  if (line.startsWith("-") && !line.startsWith("---")) return "diff-del";
  return "";
}

export function Diff({ text }) {
  return (
    <pre>
      {String(text)
        .split("\n")
        .map((line, i) => (
          <span
            key={i}
            className={diffClass(line)}
          >
            {line}
            {"\n"}
          </span>
        ))}
    </pre>
  );
}

export function PatchDetails({ patch }) {
  const [expanded, setExpanded] = useState(false);
  const resource = useResource(
    expanded ? "/api/patches/" + encodeURIComponent(patch.id) + "/diff" : null,
  );
  return (
    <details onToggle={(event) => setExpanded(event.currentTarget.open)}>
      <summary>
        <span className="mono">{patch.id}</span> {(patch.cves || []).join(", ")}{" "}
        {patch.title}
      </summary>
      {expanded && (
        <Resource resource={resource}>
          {(data) => <Diff text={data} />}
        </Resource>
      )}
    </details>
  );
}
