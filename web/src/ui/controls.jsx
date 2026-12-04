// 버튼, 배지, 표, 폼 필드와 조회 중·오류 상태를 표시하는 공통 요소를 제공합니다.
import { useId, useLayoutEffect, useRef } from "react";

export function Button({ children, kind = "", className = "", ...props }) {
  return (
    <button
      type="button"
      className={`btn small ${kind} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}
export function Badge({ value }) {
  return (
    <span className={"badge " + (value?.[1] || "")}>{value?.[0] || "-"}</span>
  );
}
export function Table({ headers, children }) {
  const ref = useRef(null);
  // 모바일 카드 보기에서 각 칸 위에 열 이름을 보여 주려고 data-label 을 붙입니다.
  useLayoutEffect(() => {
    ref.current?.querySelectorAll(":scope > tbody > tr").forEach((tr) =>
      [...tr.children].forEach((td, i) =>
        td.setAttribute("data-label", headers[i] ?? ""),
      ),
    );
  });
  return (
    <div className="table-wrap rtable">
      <table ref={ref}>
        <thead>
          <tr>
            {headers.map((text) => (
              <th scope="col" key={text || "actions"}>
                {text}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}
export function Empty({ children }) {
  return <p className="empty">{children}</p>;
}

export function Resource({ resource, children }) {
  if (resource.loading)
    return (
      <p role="status" className="muted">
        불러오는 중…
      </p>
    );
  if (resource.error)
    return (
      <p className="error" role="alert">
        {resource.error}
      </p>
    );
  return children(resource.data);
}

export function Field({ label, help, children }) {
  const id = useId();
  return (
    <div className="set-row">
      <div className="set-label">
        <label htmlFor={id}>{label}</label>
        <p className="hint" id={id + "-help"}>
          {help}
        </p>
      </div>
      <div className="set-control">{children(id)}</div>
    </div>
  );
}
