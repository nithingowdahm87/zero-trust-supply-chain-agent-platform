//go:build !linux

package tools

// RunSecuritySelfTest reports that Linux syscall probes are unsupported on non-Linux hosts.
func RunSecuritySelfTest() []SelfTestStepResult {
	return []SelfTestStepResult{
		{
			Check:   "linux_syscall_probes",
			Outcome: "unsupported_platform",
			Blocked: false,
			Detail:  "skipped: security self-test syscall probes run on Linux only",
		},
	}
}
