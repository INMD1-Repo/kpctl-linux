# 관리자 웹 개발

[개발 안내](README.md) · [운영 화면](../operations/web.md)

React/Vite 소스는 `web/src/`, 가상 API·데이터는 `web/dev/`, Go 내장 번들은 `internal/controller/web/`([web.go](../../internal/controller/web.go))에 있습니다([web/package.json](../../web/package.json)).

```bash
make dev-web    # 가상 데이터 개발 서버 (/ui/)
make web        # 운영 번들 빌드 → internal/controller/web/ 갱신
make test-web   # 단위 시험 + 소스·내장 번들 일치 검사
```

| 파일 | 역할 |
|---|---|
| [store.jsx](../../web/src/store.jsx) · [selectors.js](../../web/src/selectors.js) | 인증·상태 갱신, 목표·보안 표시 |
| [Hosts.jsx](../../web/src/pages/Hosts.jsx) · [Jobs.jsx](../../web/src/pages/Jobs.jsx) · [Patches.jsx](../../web/src/pages/Patches.jsx) | 호스트·보안·MOK, 작업·VM 증거, 패치 |
| [Settings.jsx](../../web/src/pages/Settings.jsx) · [ui.jsx](../../web/src/ui.jsx) · [dialogs.jsx](../../web/src/dialogs.jsx) | 공개 서명 키·설정, 공통 표·다이얼로그 |
| [web/dev/store.js](../../web/dev/store.js) · [data.js](../../web/dev/data.js) | 개발용 가상 API·데이터 |

- 실제 권한·서명·출시 전 동의 검사는 Go 컨트롤러가 담당하며 Settings는 개인키·서명 명령을 다루지 않습니다.
- 실제 API 개발은 [vite.config.js](../../web/vite.config.js) 프록시를 사용하고, 운영 번들에 개발 표식이 섞이면 [check-build.mjs](../../web/scripts/check-build.mjs)가 차단합니다.
