package redact

import (
	"os/exec"
	"syscall"
)

// hideServeWindow keeps redact-serve from opening a console window:
// the desktop app is a GUI program with no console, so Windows gives
// a console child a new one, window and all. internal/proc does this
// for the commands magpie runs, but redact cannot import it (proc
// reaches settings, which reaches redact).
func hideServeWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}
