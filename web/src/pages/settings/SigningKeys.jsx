// 서명 모드, 공개 키의 만료와 등록 현황 및 경고를 표시합니다.
import { localTime } from "../../selectors.js";
import { Badge, Table } from "../../ui.jsx";

function SigningKeyRow({ signingKey }) {
  return (
    <tr>
      <td className="mono">{signingKey.id}</td>
      <td>{signingKey.active ? <Badge value={["활성", "ok"]} /> : "이전 키"}</td>
      <td>{signingKey.expires_at ? localTime(signingKey.expires_at) : "미확인"}</td>
      <td>{signingKey.enrolled_hosts ?? 0}대</td>
      <td className={signingKey.warning ? "security-warning" : "muted"}>{signingKey.warning || "-"}</td>
    </tr>
  );
}

export default function SigningKeys({ signing }) {
  if (!signing) return <section><h2>서명 키</h2><p className="muted">컨트롤러가 서명 키 정보를 보고하지 않았습니다.</p></section>;
  return (
    <section>
      <h2>서명 키</h2>
      <p className="hint">서명 모드 <strong>{signing.mode || "미확인"}</strong> · 호스트 화면의 ‘MOK 등록 관리’에서 등록을 예약하고 펌웨어 콘솔을 열 수 있습니다.</p>
      {signing.keys?.length ? (
        <Table headers={["키 ID", "활성", "인증서 만료", "등록 호스트", "경고"]}>
          {signing.keys.map(key => <SigningKeyRow key={key.id} signingKey={key} />)}
        </Table>
      ) : <p className="muted">설정된 공개 서명 키가 없습니다.</p>}
      {(signing.warnings || []).map((warning, index) => <p className="warning" key={index}>{warning}</p>)}
    </section>
  );
}
