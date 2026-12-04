// 이 파일: 컨트롤러의 이름과 주소를 원격 호스트의 hosts 파일에 고정합니다.
package remote

// PinHostsFunc 는 "IP 이름 # kpctl" 줄을 /etc/hosts 에 고정하는 셸 함수 kpctl_pin_host 입니다.
// cloud-init(manage_etc_hosts)이 부팅마다 /etc/hosts 를 템플릿으로 다시 쓰는 시스템에서는
// 그 템플릿(/etc/cloud/templates/hosts.*.tmpl)에도 같은 줄을 넣어 재부팅 뒤에도 남깁니다.
// 같은 이름의 예전 kpctl 줄은 바꿉니다. uninstall-agent.sh 가 두 곳의 "# kpctl" 줄을 지웁니다.
// 원격 설치(hostsEntryScript)와 DHCP 부트스트랩 스크립트가 함께 씁니다.
const PinHostsFunc = `
kpctl_pin_host() {
  local ip=$1 name=$2 f
  for f in "${KPCTL_ROOT:-}/etc/hosts" "${KPCTL_ROOT:-}"/etc/cloud/templates/hosts.*.tmpl; do
    [ -f "$f" ] || continue
    grep -v "[[:space:]]$name[[:space:]]*# kpctl\$" "$f" > "$f.kpctl-new" || true
    echo "$ip $name # kpctl" >> "$f.kpctl-new"
    cat "$f.kpctl-new" > "$f"   # 덮어쓰기(mv 아님): 권한·소유자·SELinux 라벨 유지
    rm -f "$f.kpctl-new"
  done
}
`

// hostsEntryScript 는 $1 = "IP 이름" 을 kpctl_pin_host 로 고정하고 실제로 찾아지는지 확인합니다.
const hostsEntryScript = "set -e\n" + PinHostsFunc + `
kpctl_pin_host "${1%% *}" "${1#* }"
getent ahosts "${1#* }" >/dev/null || { echo "!! /etc/hosts 에 넣었지만 ${1#* } 을 찾지 못합니다 (nsswitch.conf 확인)"; exit 1; }
`

// pinControllerHost는 사전 점검에서 주소를 검증한 컨트롤러만 hosts 파일에 추가합니다.
func (s *Session) pinControllerHost(controllerURL string) error {
	entry := s.Facts.HostsEntry(controllerURL)
	if entry == "" {
		return nil
	}
	s.step("컨트롤러 이름 등록 (/etc/hosts: " + entry + ")")
	_, err := s.run(s.sudo()+"bash -s -- "+shq(entry), hostsEntryScript)
	return err
}
