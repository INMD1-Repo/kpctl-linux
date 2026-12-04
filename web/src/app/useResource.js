// 선택한 API 경로의 데이터를 조회하고 선택이나 세션이 바뀌면 이전 응답을 무시합니다.
import { useEffect, useRef, useState } from "react";
import { useApp } from "./AppContext.js";

export function useResource(path, revision = 0) {
  const { api, token } = useApp();
  const [result, setResult] = useState({ path: null, data: null, error: "", loading: true });
  const activeRequest = useRef(null);

  // 경로·세션 변경과 언마운트만 요청을 취소합니다. 주기적인 갱신은 느린 요청을 기다립니다.
  useEffect(() => {
    return () => {
      activeRequest.current?.abort();
      activeRequest.current = null;
    };
  }, [path, token, api]);

  useEffect(() => {
    if (!path) {
      setResult({ path, data: null, error: "", loading: false });
      return;
    }
    if (activeRequest.current) return;
    const controller = new AbortController();
    activeRequest.current = controller;
    setResult(previous => {
      if (previous.path === path && previous.data !== null) return { ...previous, error: "" };
      return { path, data: null, error: "", loading: true };
    });

    async function read() {
      try {
        const data = await api("GET", path, undefined, controller.signal);
        if (!controller.signal.aborted) setResult({ path, data, error: "", loading: false });
      } catch (error) {
        if (!controller.signal.aborted && error.name !== "AbortError") {
          setResult({ path, data: null, error: error.message, loading: false });
        }
      } finally {
        if (activeRequest.current === controller) activeRequest.current = null;
      }
    }
    void read();
  }, [path, revision, token, api]);

  if (result.path === path) return result;
  return { data: null, error: "", loading: Boolean(path) };
}
