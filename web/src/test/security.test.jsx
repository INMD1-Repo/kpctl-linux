import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import App from '../App.jsx';
import { TOKEN_KEY } from '../api.js';
import { response, settingsFixture, signingFixture, statusFixture, vmTestFixture } from './fixtures.js';

function mountSecurity({ status = statusFixture(), settings = settingsFixture(), route } = {}) {
  sessionStorage.setItem(TOKEN_KEY, 'security-admin');
  const calls = [];
  vi.stubGlobal('fetch', vi.fn(async (path, options = {}) => {
    const call = { path: String(path), method: options.method, body: options.body ? JSON.parse(options.body) : undefined };
    calls.push(call);
    const custom = route?.(call);
    if (custom !== undefined) return custom;
    if (call.path === '/api/status') return response(status);
    if (call.path === '/api/signing') return response(settings.signing);
    if (call.path === '/api/settings') return response(settings);
    if (call.path.endsWith('/patches')) return response([{ id: 'p1', state: 'active', source: 'ubuntu', title: '보안 수정', cves: ['CVE-2099-1234'] }]);
    return response({ message: '완료' });
  }));
  render(<App />);
  return { calls, mutations: () => calls.filter(call => call.method !== 'GET') };
}

async function showPage(name) {
  const navigation = await screen.findByRole('navigation', { name: '화면' });
  fireEvent.click(within(navigation).getByRole('button', { name, exact: true }));
}

async function openMOK(hostname) {
  const row = screen.getByText(hostname).closest('tr');
  fireEvent.click(within(row).getByRole('button', { name: 'MOK 등록 관리' }));
  return within(await screen.findByRole('dialog'));
}

function mokHost(hostname, requestStatus) {
  const host = statusFixture().hosts[0];
  host.id = 'id-' + hostname;
  host.hostname = hostname;
  host.status.enrolled_certs = { 'prod-2026': 'not_enrolled' };
  host.status.mok_pending = Boolean(requestStatus);
  host.status.mok_list_empty = !requestStatus;
  host.rollout_eligibility = { status: 'blocked_mok_missing', key_id: 'prod-2026' };
  if (requestStatus) {
    host.mok_request = { id: 'request-' + hostname, key_id: 'prod-2026', status: requestStatus };
    host.status.mok_import = { ...host.mok_request, password_set: requestStatus === 'pending' };
  }
  return host;
}

describe('보안·서명과 VM 증거 화면', () => {
  it('선택한 미등록 호스트와 키에만 관리자의 MOK 예약 승인을 보낸다', async () => {
    const a = mokHost('node-a'), b = mokHost('node-b');
    const app = mountSecurity({ status: statusFixture({ hosts: [a, b] }), route: call => {
      if (call.path.endsWith('/rollout-cert')) {
        b.mok_request = { id: 'new-request', key_id: 'prod-2026', status: 'awaiting_agent' };
        return response({ scheduled_hosts: 1 });
      }
    } });
    await showPage('호스트');
    const panel = await openMOK(b.hostname);
    const approve = await panel.findByRole('button', { name: 'MOK 등록 예약 승인' });
    expect(panel.getByText('prod-2026')).toBeTruthy();
    expect(panel.getByText(signingFixture().keys[0].cert_sha256)).toBeTruthy();
    expect(panel.getByText(signingFixture().keys[0].cert_sha1)).toBeTruthy();
    expect(app.mutations()).toHaveLength(0);
    fireEvent.click(approve);
    await panel.findByText('에이전트 예약 결과 대기');
    expect(panel.queryByRole('button', { name: 'MOK 등록 예약 승인' })).toBeNull();
    expect(app.mutations()).toMatchObject([{ method: 'POST', path: '/api/signing/prod-2026/hosts/id-node-b/rollout-cert' }]);
    expect(app.calls.some(call => call.path.endsWith('/mok-password'))).toBe(false);
  });

  it('호스트의 콘솔 비밀번호는 명시한 조회에서만 보여주고 닫거나 호스트를 바꾸면 지운다', async () => {
    const a = mokHost('node-a', 'pending'), b = mokHost('node-b', 'pending');
    const secret = 'MOK-PANEL-FIXTURE';
    const app = mountSecurity({ status: statusFixture({ hosts: [a, b] }), route: call => {
      if (call.path.endsWith('/mok-password')) return response({
        request_id: a.mok_request.id, key_id: a.mok_request.key_id, status: 'pending', password: secret,
      });
    } });
    await showPage('호스트');
    const panel = await openMOK(a.hostname);
    const reveal = await panel.findByRole('button', { name: '콘솔 비밀번호 보기' });
    expect(panel.queryByRole('button', { name: 'MOK 등록 예약 승인' })).toBeNull();
    const reads = () => app.calls.filter(call => call.path.endsWith('/mok-password'));
    expect(reads()).toHaveLength(0);
    fireEvent.click(reveal);
    expect(await panel.findByText(secret)).toBeTruthy();
    expect(reads()).toMatchObject([{ method: 'GET', path: '/api/hosts/id-node-a/mok-password' }]);
    expect(sessionStorage.length).toBe(1);
    expect(sessionStorage.getItem(TOKEN_KEY)).toBe('security-admin');
    expect(localStorage.length).toBe(0);
    fireEvent.click(panel.getByRole('button', { name: '닫기' }));
    const next = await openMOK(b.hostname);
    await next.findByRole('button', { name: '콘솔 비밀번호 보기' });
    expect(document.body.textContent).not.toContain(secret);
    expect(reads()).toHaveLength(1);
    expect(app.mutations()).toHaveLength(0);
  });

  it.each([
    { request_id: 'replacement-request', key_id: 'prod-2026' },
    { request_id: 'request-changed-request', key_id: 'other-key' },
  ])('다른 예약이나 키의 비밀번호 응답을 차단한다 ($request_id, $key_id)', async identity => {
    const host = mokHost('changed-request', 'pending');
    const secret = 'PREVIOUS-REQUEST-FIXTURE';
    const app = mountSecurity({ status: statusFixture({ hosts: [host] }), route: call => {
      if (call.path.endsWith('/mok-password')) return response({
        ...identity, status: 'pending', password: secret,
      });
    } });
    await showPage('호스트');
    const panel = await openMOK(host.hostname);
    fireEvent.click(await panel.findByRole('button', { name: '콘솔 비밀번호 보기' }));
    await waitFor(() => expect(app.calls.some(call => call.path.endsWith('/mok-password'))).toBe(true));
    await panel.findByRole('alert');
    expect(document.body.textContent).not.toContain(secret);
    expect(app.mutations()).toHaveLength(0);
  });

  it('선택한 호스트의 HTTPS 펌웨어 웹 콘솔 주소를 저장하고 해당 콘솔로 연결한다', async () => {
    const host = mokHost('console-node', 'pending');
    const url = 'https://vm-console.example.test:8006/?console=kvm&vmid=123';
    const status = statusFixture({ hosts: [host] });
    const app = mountSecurity({ status, route: call => {
      if (call.method === 'POST' && call.path === '/api/hosts/id-console-node') {
        host.console_url = call.body.console_url;
        return response({ message: '저장했습니다' });
      }
    } });
    await showPage('호스트');
    const panel = await openMOK(host.hostname);
    fireEvent.click(await panel.findByRole('button', { name: '웹 콘솔 주소 설정' }));
    fireEvent.change(panel.getByLabelText('웹 콘솔 주소'), { target: { value: url } });
    fireEvent.click(panel.getByRole('button', { name: '주소 저장' }));
    const link = await panel.findByRole('link', { name: '펌웨어 웹 콘솔 열기' });
    expect(link.getAttribute('href')).toBe(url);
    expect(link.target).toBe('_blank');
    expect(link.relList.contains('noreferrer')).toBe(true);
    expect(app.mutations()).toMatchObject([{ method: 'POST', path: '/api/hosts/id-console-node', body: { console_url: url } }]);
    expect(app.calls.some(call => call.path.endsWith('/mok-password') || call.path === url)).toBe(false);
  });

  it.each([undefined, 'pending_existing'])('외부 예약에서는 비밀번호 조회와 신규 승인을 제공하지 않는다 (%s)', async requestStatus => {
    const host = mokHost('existing', requestStatus);
    host.status.mok_pending = true;
    host.status.mok_list_empty = false;
    const app = mountSecurity({ status: statusFixture({ hosts: [host] }) });
    await showPage('호스트');
    const panel = await openMOK(host.hostname);
    await panel.findByText('기존 예약의 콘솔 승인 대기');
    expect(panel.queryByRole('button', { name: '콘솔 비밀번호 보기' })).toBeNull();
    expect(panel.queryByRole('button', { name: 'MOK 등록 예약 승인' })?.disabled ?? true).toBe(true);
    expect(app.calls.some(call => call.path.endsWith('/mok-password'))).toBe(false);
    expect(app.mutations()).toHaveLength(0);
  });

  it('HTTPS가 아닌 콘솔 주소는 웹 콘솔 링크로 열지 않는다', async () => {
    const host = mokHost('old-console', 'pending');
    host.console_url = 'http://old-console.example.test/';
    mountSecurity({ status: statusFixture({ hosts: [host] }) });
    await showPage('호스트');
    const panel = await openMOK(host.hostname);
    await panel.findByRole('button', { name: '웹 콘솔 주소 설정' });
    expect(panel.queryByRole('link', { name: '펌웨어 웹 콘솔 열기' })).toBeNull();
  });

  it('이미 등록된 키의 호스트에는 비밀번호와 재예약을 표시하지 않는다', async () => {
    const host = mokHost('enrolled-node', 'pending');
    host.status.enrolled_certs['prod-2026'] = 'enrolled';
    host.status.mok_pending = false;
    host.rollout_eligibility = { status: 'eligible', key_id: 'prod-2026' };
    const app = mountSecurity({ status: statusFixture({ hosts: [host] }) });
    await showPage('호스트');
    const panel = await openMOK(host.hostname);
    await panel.findByText('인증서 등록 완료');
    expect(panel.queryByRole('button', { name: '콘솔 비밀번호 보기' })).toBeNull();
    expect(panel.queryByRole('button', { name: 'MOK 등록 예약 승인' })).toBeNull();
    expect(app.calls.some(call => call.path.endsWith('/mok-password'))).toBe(false);
    expect(app.mutations()).toHaveLength(0);
  });

  it('개요의 펌웨어 승인 대기 항목에서 지정한 호스트의 등록 관리를 연다', async () => {
    const a = mokHost('queue-a', 'pending'), b = mokHost('queue-b', 'pending');
    const app = mountSecurity({ status: statusFixture({ hosts: [a, b] }) });
    const section = (await screen.findByRole('heading', { name: '처리할 일' })).closest('section');
    const entry = within(section).getByText('queue-b · 펌웨어 콘솔 승인 대기').closest('li');
    fireEvent.click(within(entry).getByRole('button', { name: 'MOK 등록 관리' }));
    const panel = within(await screen.findByRole('dialog'));
    expect(panel.getByRole('heading', { name: 'queue-b · MOK 등록 관리' })).toBeTruthy();
    await panel.findByRole('button', { name: '콘솔 비밀번호 보기' });
    expect(app.calls.some(call => call.path.endsWith('/mok-password'))).toBe(false);
    expect(app.mutations()).toHaveLength(0);
  });

  it('트랙과 작업이 없는 Debian 13을 조사 전용으로 표시한다', async () => {
    const status = statusFixture();
    status.tracks = []; status.jobs = [];
    const host = status.hosts[0];
    host.status.distribution = { distro: 'debian', release: '13' };
    host.status.kernel = '6.12.118+deb13-amd64';
    host.status.version = 0;
    host.rollout_eligibility = { status: 'blocked_unsupported', reason: 'IBT · trixie-security 업데이트 후 계획된 재부팅' };
    mountSecurity({ status });
    await showPage('호스트');
    const row = (await screen.findByText(host.hostname)).closest('tr');
    expect(row.textContent).toContain('배포 제외');
    expect(row.textContent).toContain('trixie-security');
  });

  it('키별 등록 상태·MOK 대기·제외 사유와 보안 경고를 호스트별로 표시한다', async () => {
    const status = statusFixture();
    const old = structuredClone(status.hosts[0]);
    old.id = 'old-host'; old.hostname = 'old-key-only';
    old.status.enrolled_certs = { 'prod-2026': 'not_enrolled', 'prod-2025': 'enrolled' };
    old.rollout_eligibility = { status: 'eligible', key_id: 'prod-2025' };
    const blocked = structuredClone(status.hosts[0]);
    blocked.id = 'blocked'; blocked.hostname = 'console-pending';
    blocked.status.enrolled_certs = { 'prod-2026': 'not_enrolled', 'prod-2025': 'not_enrolled' };
    blocked.status.mok_pending = true;
    blocked.status.security_warning = '<img src=x onerror=alert(1)> 상태 확인 필요';
    blocked.rollout_eligibility = { status: 'blocked_mok_missing', reason: '다음 계획된 재부팅 때 콘솔에서 MOK 승인 필요' };
    status.hosts.push(old, blocked);
    const app = mountSecurity({ status });
    await showPage('호스트');
    expect(screen.getByText(/배포 제외 1대/)).toBeTruthy();
    const row = screen.getByText('console-pending').closest('tr');
    expect(within(row).getByText('서명 필요')).toBeTruthy();
    for (const name of ['Firmware', 'uefi', 'Secure Boot', 'on', 'Lockdown', 'integrity', 'sig_enforce', 'off']) expect(within(row).getByText(name)).toBeTruthy();
    expect(within(row).getAllByText('미등록')).toHaveLength(2);
    expect(within(row).getByText(/MOK 등록 예약됨/)).toBeTruthy();
    expect(within(row).getByText(/배포 제외: 다음 계획된 재부팅 때 콘솔에서 MOK 승인 필요/)).toBeTruthy();
    expect(within(row).getByText(/<img src=x onerror=alert\(1\)>/)).toBeTruthy();
    expect(document.querySelector('img[src="x"], [onerror]')).toBeNull();
    const oldRow = screen.getByText('old-key-only').closest('tr');
    expect(within(oldRow).getByText('등록됨')).toBeTruthy();
    expect(within(oldRow).getByText(/배포 서명 키:/).textContent).toContain('prod-2025');
    expect(app.mutations()).toHaveLength(0);
  });

  it('보안 필드가 없는 이전 보고는 서명 필요와 등록 상태 미확인으로 표시한다', async () => {
    const status = statusFixture();
    for (const field of ['firmware', 'secure_boot', 'lockdown', 'sig_enforce', 'signature_required', 'security_warning', 'enrolled_certs']) delete status.hosts[0].status[field];
    delete status.hosts[0].rollout_eligibility;
    mountSecurity({ status });
    await showPage('호스트');
    const row = screen.getByText('canary').closest('tr');
    expect(within(row).getByText('서명 필요')).toBeTruthy();
    expect(within(row).getByText('인증서 등록 상태 미확인')).toBeTruthy();
    expect(within(row).getByText(/secure_boot, lockdown, sig_enforce 상태 미확인/)).toBeTruthy();
    expect(within(row).queryByText('서명 불필요')).toBeNull();
  });

  it('작업·패치·승인 검토에 모드·키·산출물 해시와 실패·생략 단계를 보여준다', async () => {
    const status = statusFixture();
    const result = vmTestFixture({ status: 'failed', sha256: 'a'.repeat(64), modes: ['sb_on', 'bios'], error: '이미지 설정 오류', steps: [
      { name: 'boot', status: 'failed', mode: 'sb_on', key_id: 'prod-2026', detail: 'Secure Boot 서명 강제가 꺼져 있습니다' },
      { name: 'smoke', status: 'skipped', mode: 'bios', key_id: 'prod-2025', detail: 'smoke_cmd 미설정' },
    ] });
    status.jobs[0].status = 'built';
    status.jobs[0].vm_test = result;
    status.jobs[0].signing_artifacts['prod-2026'].sha256 = result.sha256;
    status.jobs[0].signing_artifacts['prod-2026'].vm_test = result;
    mountSecurity({ status });
    await showPage('빌드 작업');
    const row = screen.getByRole('button', { name: '검토·승인' }).closest('tr');
    fireEvent.click(within(row).getByText('작업 2 VM 시험'));
    expect(within(row).getByText('부팅·서명 강제 확인')).toBeTruthy();
    expect(within(row).getByText('Smoke 명령')).toBeTruthy();
    expect(within(row).getByText('생략')).toBeTruthy();
    expect(within(row).getByText('sb_on · 키 prod-2026')).toBeTruthy();
    expect(within(row).getByText('bios · 키 prod-2025')).toBeTruthy();
    expect(within(row).getByText(/시험 산출물 SHA256:/).textContent).toContain(result.sha256);
    expect(within(row).getByText(/키 prod-2026 \(활성\)/).textContent).toContain(result.sha256);
    fireEvent.click(within(row).getByRole('button', { name: '검토·승인' }));
    expect(within(screen.getByRole('dialog')).getByText('이미지 설정 오류')).toBeTruthy();
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: '닫기' }));
    await showPage('패치');
    const patch = await screen.findByText('보안 수정');
    expect(within(patch.closest('tr')).getByText('작업 2 VM 시험')).toBeTruthy();
    expect(within(patch.closest('tr')).getByText('Secure Boot 서명 강제가 꺼져 있습니다')).toBeTruthy();
  });

  it('Settings는 공개 키·만료 경고만 표시하고 추가 비밀 필드는 렌더링하지 않는다', async () => {
    const signing = signingFixture({ keys: [{ id: 'prod-expiring', active: true, expires_at: '2026-12-01T00:00:00Z', enrolled_hosts: 4, warning: '인증서 만료가 30일 이내입니다', cert: '/etc/kpctl/keys/secret.der', sign_command: ['secret-private-command'], private_key: 'PRIVATE KEY CONTENT' }], warnings: ['old-node: 옛 키를 제거하면 배포 제외됩니다'] });
    const app = mountSecurity({ settings: settingsFixture({ signing }) });
    await showPage('설정');
    expect(await screen.findByText('prod-expiring')).toBeTruthy();
    expect(screen.getByText('4대')).toBeTruthy();
    expect(screen.getByText('인증서 만료가 30일 이내입니다')).toBeTruthy();
    expect(screen.getByText(/old-node: 옛 키를 제거하면 배포 제외됩니다/)).toBeTruthy();
    for (const secret of ['/etc/kpctl/keys', 'secret-private-command', 'PRIVATE KEY CONTENT']) expect(document.body.textContent).not.toContain(secret);
    expect(app.mutations()).toHaveLength(0);
  });

  it('서명 키 필드가 없는 이전 Settings 응답도 폼과 미확인 안내를 유지한다', async () => {
    mountSecurity({ settings: settingsFixture({ signing: undefined }) });
    await showPage('설정');
    expect(await screen.findByText('컨트롤러가 서명 키 정보를 보고하지 않았습니다.')).toBeTruthy();
    expect(screen.getByRole('button', { name: '저장', exact: true })).toBeTruthy();
  });

  it('웹 승급 결과의 제외 대수와 호스트별 사유를 성공 안내에 보존한다', async () => {
    const app = mountSecurity({ route: call => call.path.endsWith('/promote') ? response({ version: 2, excluded_count: 1, excluded_hosts: [{ id: 'h-mok', hostname: 'mok-node', reason: 'MOK 등록 필요' }] }) : undefined });
    await screen.findByRole('navigation', { name: '화면' });
    fireEvent.click(screen.getByRole('button', { name: '링 2 승급' }));
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: '승급', exact: true }));
    await waitFor(() => expect(screen.getByText(/배포 제외 1대 — mok-node: MOK 등록 필요/)).toBeTruthy());
    expect(app.mutations()).toHaveLength(1);
  });
});
