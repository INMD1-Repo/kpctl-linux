// 이 파일: 호스트를 컨트롤러에 등록하고 실행 커널과 패치 상태를 보고합니다.
package agent

import (
	"fmt"
	"log"
	"strings"

	"kpctl/internal/fsutil"
	"kpctl/internal/model"
)

// ensureRegistered 는 아직 등록 전이면 등록 토큰으로 등록합니다.
func (a *Agent) ensureRegistered() error {
	if a.st.HostToken != "" {
		return nil
	}
	if a.cfg.EnrollToken == "" {
		return fmt.Errorf("enroll_token 이 설정되지 않았습니다")
	}
	info := a.agentInfo()
	var resp model.RegisterResponse
	err := a.c.Do("POST", "/api/agent/register", model.RegisterRequest{
		EnrollToken: a.cfg.EnrollToken,
		Hostname:    a.cfg.Hostname,
		Kernel:      info.Kernel,
		Info:        info,
	}, &resp)
	if err != nil {
		return err
	}
	if resp.Warning != "" {
		log.Printf("등록 경고: %s", resp.Warning)
	}
	a.st.HostID, a.st.HostToken = resp.HostID, resp.HostToken
	a.c.SetToken(resp.HostToken)
	log.Printf("등록 완료: host_id=%s", resp.HostID)
	return a.saveState()
}

// report는 패치·보안·부팅 상태를 같은 요청에 담아 보고하고 컨트롤러의 응답을 돌려줍니다.
func (a *Agent) report() (model.ReportResponse, error) {
	var resp model.ReportResponse
	var target *model.BootTarget
	var problem string
	if a.identityError == "" && a.distribution.BuildBlock() == "" {
		target, problem = a.bootTarget()
	}
	security := a.securityStatus()
	info := a.infoWithSecurity(security)
	enrolled, pending, listEmpty, certWarning := a.enrollmentStatus(security)
	var moduleSHA string
	if a.st.Version != 0 && a.st.ModuleName != "" {
		moduleSHA, _ = fsutil.SHA256File(a.installedModulePath(a.st.ModuleName))
	}
	warnings := []string{security.warning(), certWarning, a.securityWarning}
	var securityWarnings []string
	for _, warning := range warnings {
		if warning != "" {
			securityWarnings = append(securityWarnings, warning)
		}
	}
	confirmedID := a.st.BootConfirmedID
	if a.st.BootFinalizing {
		confirmedID = 0
	}
	pci, scanOK := a.scanPCI()
	reportError := a.lastErr
	if reportError == "" {
		reportError = a.bootWarning
	}
	if a.identityError != "" {
		reportError = info.IdentityError
	}
	err := a.c.Do("POST", "/api/agent/report", model.ReportRequest{
		Info: info,
		Status: model.HostStatus{
			PCIDevices: pci, PCIScanOK: scanOK,
			Distribution:      a.distribution,
			CanPrepareNative:  a.distribution != nil && a.distribution.BuildBlock() == "" && a.identityError == "",
			IdentityError:     info.IdentityError,
			ModuleSHA256:      moduleSHA,
			Kernel:            info.Kernel,
			Firmware:          security.firmware,
			SecureBoot:        security.secureBoot,
			Lockdown:          security.lockdown,
			SigEnforce:        security.sigEnforce,
			SignatureRequired: security.signatureRequired(),
			SecurityWarning:   strings.Join(securityWarnings, "; "),
			EnrolledCerts:     enrolled,
			MOKPending:        pending,
			MOKListEmpty:      listEmpty,
			MOKImport:         a.st.MOKImport,
			KernelSignature:   info.KernelSignature,
			Version:           a.st.Version,
			Loaded:            a.loadedPatches(),
			Tainted:           a.tainted(),
			Error:             reportError,
			BootID:            a.bootID(), BootTarget: target, BootProblem: problem, LocalVMCount: a.localVMCount(),
			KernelPrepare:   a.st.KernelPrepare,
			BootConfirmedID: confirmedID,
		},
		LastRebootID:   a.st.LastRebootID,
		RebootError:    a.st.RebootError,
		AutoImportCert: a.cfg.MOKAutoImport != nil && *a.cfg.MOKAutoImport,
		ManualMOK:      a.cfg.MOKAutoImport != nil && !*a.cfg.MOKAutoImport,
	}, &resp)
	return resp, err
}
