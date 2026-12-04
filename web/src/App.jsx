// 로그인 상태에 따라 로그인 폼과 대시보드를 연결하고 앱 알림을 표시합니다.
import { AppProvider, useApp } from "./store.jsx";
import { Button, DialogProvider, Empty } from "./ui.jsx";
import Dashboard from "./app/Dashboard.jsx";
import Login from "./app/Login.jsx";

function Session() {
  const { token, status, error, notice, refresh, logout } = useApp();
  if (!token) return <Login />;
  return (
    <DialogProvider>
      {status ? (
        <Dashboard />
      ) : (
        <main>
          <Empty>관리자 현황을 불러오는 중…</Empty>
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <div className="actions">
            <Button onClick={refresh}>다시 확인</Button>
            <Button onClick={() => logout()}>로그아웃</Button>
          </div>
        </main>
      )}
      {notice && (
        <div
          role={notice.bad ? "alert" : "status"}
          className={"toast" + (notice.bad ? " bad" : "")}
        >
          {notice.message}
        </div>
      )}
    </DialogProvider>
  );
}
export default function App() {
  return <AppProvider><Session /></AppProvider>;
}
