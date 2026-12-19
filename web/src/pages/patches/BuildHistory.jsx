// 커널의 시험 빌드(후보 하나씩)와 누적 빌드 작업을 시간순 한 표로 보여 줍니다.
// 배포판(Debian) 트랙은 시험이 실패한 후보가 패치로 남지 않으므로, 무엇을 빌드했는지 여기서 확인합니다.
import { TablePager, useClientPagination } from "@/components/data-table";
import { ago, JOB_STATUS, shortCommit, ver } from "../../selectors.js";
import { Badge, Button, Empty, Table, TextDialog, useDialog } from "../../ui.jsx";

import { TrialEvidence } from "./CommitDetails.jsx";

const STAGE = { single: "단독 시험", cumulative: "누적 시험", filter: "사전 검사", summary: "수집 요약" };
const TRIAL_RESULT = { summary: ["집계", ""], review: ["검토 대기", "warn"], skipped: ["건너뜀", ""], passed: ["시험 통과", "ok"], failed: ["시험 실패", "bad"] };
const HEADERS = ["시각", "종류", "대상", "결과", "내용"];
export const BUILD_HISTORY_LIMIT = 50;

function duration(seconds) {
  if (!(seconds > 0)) return "";
  if (seconds < 60) return `${Math.round(seconds)}초`;
  if (seconds < 3600) return `${Math.round(seconds / 60)}분`;
  return `${(seconds / 3600).toFixed(1)}시간`;
}

// 시험 기록과 작업을 같은 모양의 행으로 바꿔 최신 것부터 정렬합니다.
export function buildHistoryRows(kernel, trials, jobs) {
  const rows = (Array.isArray(trials) ? trials : []).map((trial, index) => ({ key: "t" + index + trial.at, at: trial.at, trial }));
  for (const job of jobs || []) {
    if (job.kernel === kernel) rows.push({ key: "j" + job.id, at: job.created_at, job });
  }
  return rows.sort((a, b) => new Date(b.at) - new Date(a.at)).slice(0, BUILD_HISTORY_LIMIT);
}

function TrialRow({ trial, now }) {
  const meta = [trial.builder, duration(trial.seconds)].filter(Boolean).join(" · ");
  const firstLine = (trial.error || "").split("\n")[0];
  return (
    <tr>
      <td>{ago(trial.at, now)}</td>
      <td>{STAGE[trial.stage] || "시험 빌드"}</td>
      <td>
        <div className="title">{trial.title}</div>
        {trial.candidate_id && <div className="mono muted small-note" style={{ overflowWrap: "anywhere" }}>
          {shortCommit(trial.candidate_id.split("/")[0])}/{(trial.candidate_id.split("/")[1] || "").slice(0, 12)}
        </div>}
      </td>
      <td><Badge value={TRIAL_RESULT[trial.result] || [trial.result, ""]} /></td>
      <td className="wrap">
        <TrialEvidence trial={trial} />
        {trial.result === "passed" && (trial.job_id ? `패치 등록 → 작업 ${trial.job_id}` :
          trial.comparison || trial.channel === "trial" ? "시험 완료 · 등록 안 함" : trial.fix ? "시험 완료" : "패치 등록")}
        {trial.error && (trial.error.includes("\n")
          ? <details><summary className="error">{firstLine}</summary><pre className="log">{trial.error}</pre></details>
          : <div className="error">{trial.error}</div>)}
        {meta && <div className="muted small-note">{meta}</div>}
      </td>
    </tr>
  );
}

function JobRow({ job, now }) {
  const { open } = useDialog();
  const patches = (job.patch_ids || []).length;
  return (
    <tr>
      <td>{ago(job.created_at, now)}</td>
      <td>누적 빌드</td>
      <td>
        <span className="mono">작업 {job.id} · {ver(job.version)}</span>
        <div className="muted small-note">패치 {patches}건 (새 {(job.new_patch_ids || []).length}건){job.builder && ` · ${job.builder}`}</div>
      </td>
      <td>
        <Badge value={JOB_STATUS[job.status] || [job.status, ""]} />
        {job.prerelease && <Badge value={["출시 전", "warn"]} />}
      </td>
      <td className="wrap">
        {job.error && <div className="error">{job.error}</div>}
        {["running", "built", "failed", "released"].includes(job.status) && (
          <Button onClick={() => open(<TextDialog title={`작업 ${job.id} 빌드 로그`} path={`/api/jobs/${job.id}/log`} live={job.status === "running"} />)}>
            {job.status === "running" ? "실시간 로그" : "로그"}
          </Button>
        )}
      </td>
    </tr>
  );
}

export default function BuildHistory({ kernel, trials, jobs, now }) {
  const { rows, pagination } = useClientPagination(buildHistoryRows(kernel, trials, jobs));
  return (
    <section>
      <h2>빌드 기록</h2>
      <p className="hint">빌드 서버가 후보를 하나씩 시험 빌드한 결과와 누적 빌드 작업입니다. 시험에 실패한 후보는 패치 목록에 남지 않으므로 여기서 확인하세요. 최근 {BUILD_HISTORY_LIMIT}건까지 표시합니다.</p>
      {rows.length ? (
        <div className="grid gap-3">
          <Table headers={HEADERS}>
            {rows.map((row) => row.trial
              ? <TrialRow key={row.key} trial={row.trial} now={now} />
              : <JobRow key={row.key} job={row.job} now={now} />)}
          </Table>
          <TablePager {...pagination} shown={rows.length} />
        </div>
      ) : <Empty>이 커널의 빌드 기록이 없습니다.</Empty>}
    </section>
  );
}
