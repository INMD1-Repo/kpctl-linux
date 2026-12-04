// 페이지와 데이터 조회 훅이 같은 관리자 세션 상태에 접근하도록 컨텍스트를 제공합니다.
import { createContext, useContext } from "react";

export const AppContext = createContext(null);
export const useApp = () => useContext(AppContext);
