// 관리자 토큰 입력과 로그인 결과를 표시합니다.
import { useState } from "react";
import { Brand } from "@/components/brand";
import { useApp } from "../store.jsx";

export default function Login() {
  const { login, loginError, pendingLogin } = useApp();
  const [candidate, setCandidate] = useState("");
  return (
    <section className="login">
      <form
        className="login-box"
        onSubmit={(event) => {
          event.preventDefault();
          void login(candidate);
        }}
      >
        <h1 className="login-brand">
          <Brand size="lg" />
        </h1>
        <p className="login-sub">관리자 로그인</p>
        <label htmlFor="token">관리자 토큰</label>
        <input
          id="token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          required
          autoFocus
          value={candidate}
          disabled={pendingLogin}
          onChange={(event) => setCandidate(event.target.value)}
        />
        <p className="hint">
          관리자에게 발급받은 토큰으로 로그인합니다. 이 탭을 닫으면 저장된
          토큰이 지워집니다.
        </p>
        <button className="btn primary" type="submit" disabled={pendingLogin}>
          {pendingLogin ? "확인 중…" : "로그인"}
        </button>
        {loginError && (
          <p className="error" role="alert">
            {loginError}
          </p>
        )}
      </form>
    </section>
  );
}
