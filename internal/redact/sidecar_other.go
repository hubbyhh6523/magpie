//go:build !windows

package redact

import "os/exec"

// hideServeWindow is Windows-only; elsewhere a child opens no window.
func hideServeWindow(cmd *exec.Cmd) {}
