// 링별 목표 버전과 호스트 상태를 배포 순서대로 표시합니다.
import { hostState, trackTarget, ver } from "../../selectors.js";
import { Badge } from "../../ui.jsx";

function ringHealth(status, hosts) {
  if (!hosts.length) return null;
  const tones = hosts.map(host => hostState(status, host)[1]);
  const healthy = tones.filter(tone => tone === "ok").length;
  let tone = "warn";
  if (tones.includes("bad")) tone = "bad";
  else if (healthy === hosts.length) tone = "ok";
  return [`${healthy}/${hosts.length} 정상`, tone];
}

function RingStep({ ring, first, version, health }) {
  return (
    <div className="ring-step">
      {!first && <span className="arrow" aria-hidden="true">→</span>}
      <div className={"stop" + (version ? " current" : "")}>
        <div className="">링 {ring}{first && " (카나리)"}</div>
        <div className={"ver" + (!version ? " none" : "")}>{ver(version)}</div>
        <div className="health">
          {health ? <Badge value={health} /> : <span className="muted">호스트 없음</span>}
        </div>
      </div>
    </div>
  );
}

export default function RingPath({ status, track, hosts }) {
  return (
    <div className="path">
      {status.rings.map((ring, index) => (
        <RingStep key={ring} ring={ring} first={index === 0} version={trackTarget(track, ring)}
          health={ringHealth(status, hosts.filter(host => host.ring === ring))} />
      ))}
    </div>
  );
}
