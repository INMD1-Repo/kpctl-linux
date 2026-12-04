// 관리자 세션, 인증된 API 호출, 전체 현황 갱신과 알림을 관리합니다.
import { useCallback, useEffect, useRef, useState } from "react";
import { normalizeStatus, request, storage, TOKEN_KEY } from "./api.js";
import { AppContext } from "./app/AppContext.js";

export { useApp } from "./app/AppContext.js";
export { usePolling } from "./app/usePolling.js";
export { useResource } from "./app/useResource.js";

const STATUS_PATH = "/api/status";
const NOTICE_MS = 4000;
const ERROR_NOTICE_MS = 12000;

export function AppProvider({ children }) {
  const [token, setToken] = useState(() => storage(s => s.getItem(TOKEN_KEY)) || '');
  const tokenRef = useRef(token);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState('');
  const [loginError, setLoginError] = useState('');
  const [pendingLogin, setPendingLogin] = useState(false);
  const [notice, setNotice] = useState(null);
  const [revision, setRevision] = useState(0);
  const activeRefresh = useRef(null);
  const cancelRefresh = useCallback(() => {
    activeRefresh.current?.abort();
    activeRefresh.current = null;
  }, []);

  const logout = useCallback((message = "") => {
    tokenRef.current = "";
    cancelRefresh();
    setToken("");
    setStatus(null);
    setNotice(null);
    setError("");
    setLoginError(message);
    storage(s => s.removeItem(TOKEN_KEY));
  }, [cancelRefresh]);

  const api = useCallback(async (method, path, body, signal) => {
    const identity = tokenRef.current;
    try {
      return await request(identity, method, path, body, signal);
    } catch (error) {
      if (error.status === 401 && tokenRef.current === identity) {
        logout("인증이 만료됐습니다. 다시 로그인하세요.");
      }
      throw error;
    }
  }, [logout]);

  const refresh = useCallback(async () => {
    const identity = tokenRef.current;
    if (!identity || activeRefresh.current) return;
    const controller = new AbortController();
    activeRefresh.current = controller;
    try {
      const data = await request(identity, "GET", STATUS_PATH, undefined, controller.signal);
      if (controller.signal.aborted || identity !== tokenRef.current) return;
      setStatus(normalizeStatus(data));
      setError("");
      setRevision(value => value + 1);
    } catch (error) {
      if (controller.signal.aborted || error.name === "AbortError") return;
      if (error.status === 401) logout("토큰이 맞지 않거나 인증이 만료됐습니다.");
      else setError(error.message);
    } finally {
      if (activeRefresh.current === controller) activeRefresh.current = null;
    }
  }, [logout]);

  const login = useCallback(async candidate => {
    candidate = candidate.trim();
    if (!candidate) return;
    setPendingLogin(true);
    setLoginError("");
    try {
      const data = await request(candidate, "GET", STATUS_PATH);
      cancelRefresh();
      tokenRef.current = candidate;
      setToken(candidate);
      setStatus(normalizeStatus(data));
      setError("");
      storage(s => s.setItem(TOKEN_KEY, candidate));
    } catch (error) {
      logout(error.status === 401 ? "토큰이 맞지 않습니다." : error.message);
    } finally {
      setPendingLogin(false);
    }
  }, [cancelRefresh, logout]);

  useEffect(() => {
    if (token) void refresh();
    return cancelRefresh;
  }, [token, refresh, cancelRefresh]);

  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(null), notice.bad ? ERROR_NOTICE_MS : NOTICE_MS);
    return () => clearTimeout(timer);
  }, [notice]);

  const notify = useCallback((message, bad = false) => setNotice({ message, bad }), []);
  const value = { token, status, error, loginError, pendingLogin, login, logout, api, refresh, notify, notice, revision };
  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}
