// 이 파일: 등록 이름과 주소로 원격 업데이트 대상을 정하고 로컬 빌더 중복을 제외합니다.
package main

import (
	"net"
	"sort"
	"strings"

	"kpctl/internal/model"
	"kpctl/internal/updater"
)

const automaticBuilderKind = "자동 감지"

type remoteBuilderTarget struct {
	Name   string // 컨트롤러 등록 이름 (직접 지정한 호스트면 대상과 같음)
	Target string // SSH 접속 대상 (IP, 호스트명, 또는 user@host)
	Kind   string // 표시용 종류 ("Ubuntu", "Debian 네이티브", "자동 감지")
	Busy   bool   // 컨트롤러 기준 현재 작업 진행 중 여부
}

func isBuilderBusy(b *model.BuilderInfo) bool {
	if b == nil || b.Activity == nil {
		return false
	}
	switch b.Activity.Phase {
	case "building", "trial", "discovering":
		return true
	default:
		return false
	}
}

func builderKindLabel(b *model.BuilderInfo) string {
	if b == nil {
		return automaticBuilderKind
	}
	if b.Environment == "distribution" {
		return "Debian 네이티브"
	}
	for _, k := range b.Kernels {
		if strings.HasPrefix(k, "native__") {
			return "Debian 네이티브"
		}
	}
	if b.Environment == "isolated" || b.Environment == "host" || b.Series != "" {
		return "Ubuntu"
	}
	return automaticBuilderKind
}

func isLoopbackAddr(addr string) bool {
	host := addr
	if _, h, ok := strings.Cut(host, "@"); ok {
		host = h
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.IsLoopback()
	}
	return strings.EqualFold(host, "localhost")
}

func hasUpdaterRole(roles []updater.Role, target updater.Role) bool {
	for _, r := range roles {
		if r == target {
			return true
		}
	}
	return false
}

// parseBuilderHostSpec 는 쉼표로 구분된 -builder-hosts 목록을 정리합니다.
func parseBuilderHostSpec(spec string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return out
}

// resolveRemoteBuilderTargets 는 컨트롤러 상태와 -builder-hosts 지정값으로 원격 빌더 대상을 고릅니다.
func resolveRemoteBuilderTargets(status *model.StatusResponse, hostSpec string, localRoles []updater.Role) (targets []remoteBuilderTarget, skippedLocal []string) {
	localHasBuilder := hasUpdaterRole(localRoles, updater.RoleBuilder) || hasUpdaterRole(localRoles, updater.RoleNativeBuilder)
	byName, byAddr := indexRegisteredBuilders(status)
	explicit := parseBuilderHostSpec(hostSpec)
	if len(explicit) > 0 {
		for _, entry := range explicit {
			targets = append(targets, explicitBuilderTarget(entry, byName, byAddr))
		}
		return targets, nil
	}
	if status == nil || len(status.Builders) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(status.Builders))
	for name := range status.Builders {
		names = append(names, name)
	}
	sort.Strings(names)
	seenTarget := map[string]bool{}
	for _, name := range names {
		builder := status.Builders[name]
		if builder == nil {
			continue
		}
		display := builder.Name
		if display == "" {
			display = name
		}
		addr := strings.TrimSpace(builder.Addr)
		if addr == "" {
			addr = display
		}
		if localHasBuilder && isLoopbackAddr(addr) {
			skippedLocal = append(skippedLocal, display)
			continue
		}
		if seenTarget[addr] {
			continue
		}
		seenTarget[addr] = true
		targets = append(targets, registeredBuilderTarget(display, addr, builder))
	}
	return targets, skippedLocal
}

// 명시한 호스트를 이름이나 주소로 조회할 수 있게 등록 정보를 색인합니다.
func indexRegisteredBuilders(st *model.StatusResponse) (map[string]*model.BuilderInfo, map[string]*model.BuilderInfo) {
	byName := map[string]*model.BuilderInfo{}
	byAddr := map[string]*model.BuilderInfo{}
	if st == nil {
		return byName, byAddr
	}
	for name, builder := range st.Builders {
		if builder == nil {
			continue
		}
		displayName := builder.Name
		if displayName == "" {
			displayName = name
		}
		byName[displayName] = builder
		if builder.Addr != "" {
			byAddr[builder.Addr] = builder
		}
	}
	return byName, byAddr
}

// 명시된 대상은 등록 이름, 등록 주소 순으로 해석하고 없으면 SSH 주소로 씁니다.
func explicitBuilderTarget(entry string, byName, byAddr map[string]*model.BuilderInfo) remoteBuilderTarget {
	if builder := byName[entry]; builder != nil {
		addr := builder.Addr
		if addr == "" {
			addr = entry
		}
		return registeredBuilderTarget(entry, addr, builder)
	}
	if builder := byAddr[entry]; builder != nil {
		name := builder.Name
		if name == "" {
			name = entry
		}
		return registeredBuilderTarget(name, entry, builder)
	}
	return remoteBuilderTarget{
		Name:   entry,
		Target: entry,
		Kind:   automaticBuilderKind,
	}
}

// 등록된 빌더의 표시 이름과 실제 SSH 주소에 종류와 작업 상태를 붙입니다.
func registeredBuilderTarget(name, address string, builder *model.BuilderInfo) remoteBuilderTarget {
	return remoteBuilderTarget{
		Name: name, Target: address,
		Kind: builderKindLabel(builder), Busy: isBuilderBusy(builder),
	}
}
