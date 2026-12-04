// 사이드바 탐색과 현재 선택한 관리자 페이지를 표시합니다.
import { useState } from "react";
import { useApp } from "../store.jsx";
import { Button, useDialog } from "../ui.jsx";
import Overview from "../pages/Overview.jsx";
import Jobs from "../pages/Jobs.jsx";
import Hosts from "../pages/Hosts.jsx";
import Patches from "../pages/Patches.jsx";
import Coverage from "../pages/Coverage.jsx";
import Settings from "../pages/Settings.jsx";
import Audit from "../pages/Audit.jsx";
import { DevelopmentBanner } from "../Development.jsx";
import {
  SidebarProvider,
  SidebarTrigger,
} from "@/components/ui/sidebar";
import { AppSidebar } from "@/components/app-sidebar";
import { Brand } from "@/components/brand";
import { useDashboardRefresh } from "./useDashboardRefresh.js";

export default function Dashboard() {
  const { status, error, refresh, logout } = useApp();
  const { isOpen } = useDialog();
  const [tab, setTab] = useState("overview");
  useDashboardRefresh(refresh, isOpen, tab);
  const pages = {
    overview: <Overview navigate={setTab} />,
    jobs: <Jobs />,
    hosts: <Hosts />,
    patches: <Patches />,
    coverage: <Coverage />,
    settings: <Settings />,
    audit: <Audit />,
  };
  const pending = status.jobs.filter((j) => j.status === "built").length;
  return (
    <SidebarProvider className="max-md:flex-col">
      <AppSidebar
        tab={tab}
        onNavigate={setTab}
        pending={pending}
        who={status.who}
        now={status.now}
        onLogout={() => logout()}
      />
      {/* 휴대폰(768px 미만)에서는 내용 위에 붙는 상단 막대가 되어 스크롤해도 메뉴를 열 수 있습니다 */}
      <div className="p-3 max-md:sticky max-md:top-0 max-md:z-20 max-md:flex max-md:items-center max-md:gap-2 max-md:border-b max-md:bg-background max-md:px-4 max-md:py-2">
        <SidebarTrigger className="max-md:size-10" />
        <span className="md:hidden">
          <Brand />
        </span>
      </div>

      <main>
        {import.meta.env.DEV && import.meta.env.MODE === "mock" && (
          <DevelopmentBanner />
        )}
        {error && (
          <div className="danger-note" role="alert">
            연결 오류: {error} <Button onClick={refresh}>다시 확인</Button>
          </div>
        )}
        {pages[tab]}
      </main>
    </SidebarProvider>
  );
}
