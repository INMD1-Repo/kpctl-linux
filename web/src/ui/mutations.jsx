// 변경 요청의 중복 실행을 막고 사용자 확인, 결과 알림과 화면 갱신을 처리합니다.
import { useRef, useState } from "react";
import { useApp } from "../store.jsx";
import { Button } from "./controls.jsx";
import { DialogFrame, useDialog } from "./DialogProvider.jsx";

export function useMutation({ close = true } = {}) {
  const { api, refresh, notify } = useApp();
  const dialog = useDialog();
  const inFlight = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const execute = async (operation, message, onError) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    setError("");
    if (close) dialog.setBlocked(true);
    try {
      const result = await operation(api);
      if (message || result?.message) notify(message || result.message);
      if (close) dialog.close();
      await refresh();
      return result;
    } catch (err) {
      if (err.status !== 401) {
        setError(err.message);
        if (!close) notify(err.message, true);
        onError?.(err);
      }
    } finally {
      inFlight.current = false;
      setBusy(false);
      if (close) dialog.setBlocked(false);
    }
  };
  return { execute, busy, error };
}
export function Confirm({
  title,
  children,
  label = "확인",
  onConfirm,
  message,
  danger = false,
  disabled = false,
}) {
  const action = useMutation();
  return (
    <DialogFrame
      title={title}
      busy={action.busy}
      actions={
        <Button
          kind={danger ? "danger-solid" : "primary"}
          disabled={disabled || action.busy}
          onClick={() => action.execute(onConfirm, message)}
        >
          {action.busy ? "처리 중…" : label}
        </Button>
      }
    >
      <div className={danger ? "danger-note" : "confirm-message"}>
        {children}
      </div>
      {action.error && (
        <p role="alert" className="error">
          {action.error}
        </p>
      )}
    </DialogFrame>
  );
}
export function ConfirmButton({ trigger, kind, children, ...confirmation }) {
  const { open } = useDialog();
  return (
    <Button kind={kind} onClick={() => open(<Confirm {...confirmation}>{children}</Confirm>)}>
      {trigger}
    </Button>
  );
}

export function MutationButton({
  method = "POST",
  path,
  body,
  message,
  children,
  ...props
}) {
  const action = useMutation({ close: false });
  return (
    <Button
      {...props}
      disabled={props.disabled || action.busy}
      onClick={() => action.execute((api) => api(method, path, body), message)}
    >
      {action.busy ? "처리 중…" : children}
    </Button>
  );
}
