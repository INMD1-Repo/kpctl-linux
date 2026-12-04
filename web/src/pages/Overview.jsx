// 자동 배포 상태, 처리할 일, 커널별 배포와 빌드 서버 현황을 한 화면에 모읍니다.
import Builders from "../Builders.jsx";
import { useApp } from "../store.jsx";
import { Empty, ValidationBanner } from "../ui.jsx";
import AutoBanner from "./overview/AutoBanner.jsx";
import KernelCards from "./overview/KernelCards.jsx";
import PendingTasks from "./overview/PendingTasks.jsx";

export default function Overview({ navigate }) {
  const { status } = useApp();
  return (
    <>
      <AutoBanner navigate={navigate} />
      <ValidationBanner validation={status.validation} />
      <PendingTasks navigate={navigate} />
      <section>
        <h2>커널별 배포</h2>
        {status.tracks.length ? (
          <KernelCards />
        ) : (
          <Empty>
            아직 배포 기록이 없습니다. 호스트가 등록되면 빌더가 그 커널의 패치를
            수집합니다.
          </Empty>
        )}
      </section>
      <Builders />
    </>
  );
}
