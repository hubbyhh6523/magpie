//go:build !(darwin && arm64) && !(darwin && amd64) && !(linux && amd64) && !(linux && arm64) && !(windows && amd64) && !(windows && arm64)

package redact

// serveEmbedded stays empty where no redact-serve build covers the platform
// (Android/Termux and the rest): the sidecar is then found by
// REDACT_SERVE_PATH or next to the executable.
var serveEmbedded []byte
