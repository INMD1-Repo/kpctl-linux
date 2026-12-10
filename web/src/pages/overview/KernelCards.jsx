// 사용 중인 커널과 이전 커널을 구분해 링 배포 현황과 중지 사유를 표시합니다.
import CollectionProblem from "../../CollectionProblem.jsx";
import { cmpVer, hostTrack, isHWE } from "../../selectors.js";
import { useApp } from "../../store.jsx";
import { Badge, Empty } from "../../ui.jsx";
import RingPath from "./RingPath.jsx";
import TrackActions from "./TrackActions.jsx";

const HOLD_NOTE_PREFIX = "자동 배포 멈춤";

function TrackNotes({ track, notes, resolutionLabel }) {
  if (track.auto_hold && track.auto_hold_resolved) {
    const otherNotes = notes.filter(note => !note.startsWith(HOLD_NOTE_PREFIX));
    return (
      <ul className="notes">
        <li className="resolved">
          {resolutionLabel} ({track.auto_hold_resolved}) · 확인 후 자동 재개를 누르세요
        </li>
        {otherNotes.map((note, index) => <li key={index}>{note}</li>)}
      </ul>
    );
  }
  if (notes.length) return (
    <ul className="notes">
      {notes.map((note, index) => (
        <li key={index} className={note.startsWith(HOLD_NOTE_PREFIX) ? "stopped" : ""}>{note}</li>
      ))}
    </ul>
  );
  if (!track.auto_hold) return null;
  return <ul className="notes"><li className="stopped">멈춘 이유: {track.auto_hold}</li></ul>;
}

function KernelCard({ track, hosts }) {
  const { status } = useApp();
  const upstream = status.upstream?.[track.kernel];
  const excluded = upstream?.problem_resolution === "admin_exclusion";
  const resolutionLabel = excluded ? "관리자 결정" : "원인 해결됨";
  const resolvedBadge = [excluded ? "관리자 제외 · 재개 대기" : "원인 해결 · 재개 대기", "warn"];
  return (
    <article className="kernel">
      <header>
        <h3>{track.kernel}</h3>
        {track.auto_hold && <Badge value={track.auto_hold_resolved ? resolvedBadge : ["자동 배포 멈춤", "bad"]} />}
        <TrackActions status={status} track={track} resolutionLabel={resolutionLabel} />
      </header>
      <RingPath status={status} track={track} hosts={hosts} />
      <TrackNotes track={track} notes={status.auto?.notes?.[track.kernel] || []} resolutionLabel={resolutionLabel} />
      <CollectionProblem kernel={track.kernel} upstream={upstream} />
    </article>
  );
}

export default function KernelCards() {
  const { status } = useApp();
  const hostsByTrack = new Map();
  for (const host of status.hosts) {
    if (isHWE(host)) continue;
    const key = hostTrack(host);
    if (!hostsByTrack.has(key)) hostsByTrack.set(key, []);
    hostsByTrack.get(key).push(host);
  }
  const sorted = [...status.tracks].sort((a, b) => cmpVer(b.kernel, a.kernel));
  const current = sorted.filter((t) => hostsByTrack.has(t.kernel));
  const old = sorted.filter((t) => !hostsByTrack.has(t.kernel));
  return (
    <>
      {current.length ? (
        current.map((track) => <KernelCard key={track.kernel} track={track} hosts={hostsByTrack.get(track.kernel)} />)
      ) : (
        <Empty>지금 이 커널을 쓰는 호스트가 없습니다.</Empty>
      )}
      {old.length > 0 && (
        <details className="old-kernels">
          <summary>
            이전 커널 {old.length}개 (사용 중인 호스트 없음)
          </summary>
          {old.map((track) => (
            <KernelCard key={track.kernel} track={track} hosts={[]} />
          ))}
        </details>
      )}
    </>
  );
}
