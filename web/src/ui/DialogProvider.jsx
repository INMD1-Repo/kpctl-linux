// 대화상자의 열기·닫기, 처리 중 취소 방지와 공통 레이아웃을 관리합니다.
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { Button } from "./controls.jsx";

const DialogContext = createContext(null);
export const useDialog = () => useContext(DialogContext);
export function DialogProvider({ children }) {
  const [content, setContent] = useState(null);
  const [blocked, setBlocked] = useState(false);
  const ref = useRef(null);
  const open = useCallback((element) => {
    setBlocked(false);
    setContent(element);
  }, []);
  const close = useCallback(() => setContent(null), []);
  useEffect(() => {
    if (content && ref.current && !ref.current.open) ref.current.showModal();
    if (!content && ref.current?.open) ref.current.close();
  }, [content]);
  return (
    <DialogContext.Provider
      value={{ open, close, setBlocked, isOpen: Boolean(content) }}
    >
      {children}
      <dialog
        ref={ref}
        aria-labelledby="dialog-title"
        onCancel={(event) => {
          event.preventDefault();
          if (!blocked) close();
        }}
        onClose={() => {
          if (!ref.current?.open) close();
        }}
      >
        {content}
      </dialog>
    </DialogContext.Provider>
  );
}
export function DialogFrame({ title, children, actions, busy = false }) {
  const { close } = useDialog();
  return (
    <div className="dlg">
      <h2 id="dialog-title">{title}</h2>
      <div className="body">{children}</div>
      <div className="foot">
        <Button onClick={close} disabled={busy}>
          닫기
        </Button>
        {actions}
      </div>
    </div>
  );
}
