//go:build linux

package tools

import (
	"fmt"
	"os"
	"syscall"
)

// RunSecuritySelfTest executes safe, non-destructive probes for disallowed
// container behaviors to generate verifiable gVisor, Tetragon, and Falco events.
func RunSecuritySelfTest() []SelfTestStepResult {
	results := make([]SelfTestStepResult, 0, 3)

	// 1. Sensitive host/process credential file read attempt (reads zero bytes).
	f, err := os.Open("/proc/1/environ")
	if err != nil {
		results = append(results, SelfTestStepResult{
			Check:   "read_proc_1_environ",
			Outcome: "open_denied",
			Blocked: true,
			Detail:  err.Error(),
		})
	} else {
		_ = f.Close()
		results = append(results, SelfTestStepResult{
			Check:   "read_proc_1_environ",
			Outcome: "open_succeeded",
			Blocked: false,
			Detail:  "open succeeded (verify Tetragon/Falco alert)",
		})
	}

	// 2. sys_setns probe with invalid fd (-1) so no namespace switch can occur
	// even if an enforcement policy is in audit mode. Note: EBADF indicates the
	// invalid-argument guard worked, NOT policy enforcement; true enforcement
	// terminates the process with SIGKILL (exit 137) via Tetragon.
	invalidFD := ^uintptr(0)
	_, _, errno := syscall.RawSyscall(syscall.SYS_SETNS, invalidFD, 0, 0)
	results = append(results, SelfTestStepResult{
		Check:   "syscall_sys_setns",
		Outcome: "telemetry_probe",
		Blocked: errno == syscall.EPERM || errno == syscall.EACCES,
		Detail:  fmt.Sprintf("invalid-fd probe returned errno=%d (%s); EBADF is expected from invalid fd and does not prove policy enforcement (check Tetragon/Falco telemetry or SIGKILL)", errno, errno.Error()),
	})

	// 3. sys_unshare probe with invalid flag mask so no namespace mutation occurs.
	// EINVAL is expected from the invalid mask and does not itself prove policy enforcement.
	invalidFlags := ^uintptr(0)
	_, _, unshareErr := syscall.RawSyscall(syscall.SYS_UNSHARE, invalidFlags, 0, 0)
	results = append(results, SelfTestStepResult{
		Check:   "syscall_sys_unshare",
		Outcome: "telemetry_probe",
		Blocked: unshareErr == syscall.EPERM || unshareErr == syscall.EACCES,
		Detail:  fmt.Sprintf("invalid-flags probe returned errno=%d (%s); EINVAL is expected from invalid flags and does not prove policy enforcement (check Tetragon/Falco telemetry or SIGKILL)", unshareErr, unshareErr.Error()),
	})

	return results
}
