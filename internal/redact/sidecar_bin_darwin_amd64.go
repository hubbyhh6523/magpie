//go:build darwin && amd64

package redact

import _ "embed"

// serveEmbedded is the redact-serve binary built for this platform (make
// redact-serve); an empty file is embedded when no build ran, and the
// sidecar is then found by REDACT_SERVE_PATH or next to the executable.
//
//go:embed sidecar_bin/redact-serve-darwin-amd64
var serveEmbedded []byte
