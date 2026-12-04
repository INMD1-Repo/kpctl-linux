// 관리자가 확인할 인증서, 빌드 승인, 호스트 오류와 최근 빌드 실패를 모아 표시합니다.
import MOKDialog from "../../MOKDialog.jsx";
import { ReviewDialog } from "../../dialogs.jsx";
import { ago, hostState, ver } from "../../selectors.js";
import { useApp } from "../../store.jsx";
import { Badge, Button, Empty, TextDialog, useDialog } from "../../ui.jsx";

const MAX_FAILED_JOBS = 3;

function needsMOK(host) {
  return host.status.firmware === "uefi" &&
    (host.status.mok_pending || host.rollout_eligibility?.status === "blocked_mok_missing");
}

export default function PendingTasks({ navigate }) {
  const { status } = useApp();
  const { open } = useDialog();
  const pending = status.jobs.filter((j) => j.status === "built");
  const mokHosts = status.hosts.filter(needsMOK);
  const badHosts = status.hosts.filter(h => hostState(status, h)[1] === "bad");
  const failures = status.jobs
    .filter((j) => j.status === "failed" && j.error)
    .slice(0, MAX_FAILED_JOBS);
  const taskCount = pending.length + mokHosts.length + badHosts.length + failures.length;
  return (
    <section>
      <h2>처리할 일</h2>
      {taskCount > 0 ? (
        <ul className="todo">
          {mokHosts.map(host => (
            <li key={"mok-" + host.id}>
              <Badge value={["MOK 등록", "warn"]} />
              <span className="grow">{host.hostname} · {host.status.mok_pending ? "펌웨어 콘솔 승인 대기" : "배포 서명 키 등록 필요"}</span>
              <Button onClick={() => open(<MOKDialog hostID={host.id} />)}>MOK 등록 관리</Button>
            </li>
          ))}
          {pending.map((job) => (
            <li key={"job-" + job.id}>
              <Badge value={["승인대기", "warn"]} />
              <span className="grow">
                작업 {job.id}{" "}
                <span className="mono">
                  {job.kernel} {ver(job.version)}
                </span>{" "}
                — 새 패치 {(job.new_patch_ids || []).length}건
              </span>
              <Button
                kind="primary"
                onClick={() => open(<ReviewDialog job={job} />)}
              >
                검토
              </Button>
            </li>
          ))}
          {badHosts.map((host) => (
            <li key={host.id}>
              <Badge value={hostState(status, host)} />
              <span className="grow">
                {host.hostname} —{" "}
                {host.status.error ||
                  "마지막 보고 " + ago(host.last_seen, status.now)}
              </span>
              <Button onClick={() => navigate("hosts")}>호스트 보기</Button>
            </li>
          ))}
          {failures.map((job) => (
            <li key={"failed-" + job.id}>
              <Badge value={["빌드 실패", "bad"]} />
              <span className="grow">
                작업 {job.id} {job.kernel} — {job.error}
              </span>
              <Button
                onClick={() =>
                  open(
                    <TextDialog
                      title={`작업 ${job.id} 빌드 로그`}
                      path={`/api/jobs/${job.id}/log`}
                    />,
                  )
                }
              >
                로그
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <Empty>지금 처리할 일이 없습니다.</Empty>
      )}
    </section>
  );
}
