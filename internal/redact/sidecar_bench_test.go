package redact

import "testing"

// BenchmarkSidecarMaskJSON1MB is masking a ~1 MB chat body through the
// sidecar (REDACT_SIDECAR=on): the IPC encoding of the body in and out
// is part of what it measures, so a frame change shows here.
func BenchmarkSidecarMaskJSON1MB(b *testing.B) {
	if sidecarModeOf() != sidecarOn {
		b.Skip("REDACT_SIDECAR=on only")
	}
	Forget()
	body := chatSession(240, 4)
	o := Options{Secrets: true, Personal: true, Route: "openai"}
	MaskJSON(body, o)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		MaskJSON(body, o)
	}
}

func BenchmarkSidecarRestoreJSON1MB(b *testing.B) {
	if sidecarModeOf() != sidecarOn {
		b.Skip("on only")
	}
	Forget()
	body := chatSession(240, 4)
	b.Logf("body %d bytes", len(body))
	RestoreJSON(body)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		RestoreJSON(body)
	}
}
