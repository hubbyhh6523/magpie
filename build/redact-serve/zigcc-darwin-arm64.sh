#!/bin/sh
# zig cc as the macOS cross linker of cargo (make redact-serve): zig's own
# macOS SDK stands in for one from Xcode, so darwin builds on any machine.
if ! command -v zig >/dev/null 2>&1; then
    echo "zigcc-darwin-arm64: zig is not on PATH (install zig >= 0.12, e.g. from ziglang.org/download)" >&2
    exit 127
fi
exec zig cc -target aarch64-apple-darwin "$@"
