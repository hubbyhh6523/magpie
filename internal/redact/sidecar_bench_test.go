package redact

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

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

// BenchmarkWriterEvent is one streamed event with several texts put
// back through the Writer, as a tool call's arguments delta arrives.
func BenchmarkWriterEvent(b *testing.B) {
	Forget()
	out, _ := Mask("key sk-proj-abcdefghijklmnopqrstuvwx and mail wei.zhang@example.com in /home/mrwl/api", Options{Secrets: true, Personal: true})
	_ = out
	ev := writerBenchEvent()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "text/event-stream")
		rw := NewWriter(rec)
		rw.Write(ev)
		rw.Finish()
	}
}

func writerBenchEvent() []byte {
	texts := map[string]any{}
	for i := 0; i < 8; i++ {
		texts[fmt.Sprintf("field%d", i)] = strings.Repeat("the webhook handler retries the order ", 4) +
			"{{API_KEY_abcdefgh}} and {{EMAIL_abcdefgh}} done"
	}
	data, _ := json.Marshal(map[string]any{
		"type": "content_block_delta", "index": 0,
		"delta": map[string]any{"type": "text_delta", "text": strings.Repeat("step output line ", 20)},
		"extra": texts,
	})
	return []byte("event: content_block_delta\ndata: " + string(data) + "\n\n")
}
