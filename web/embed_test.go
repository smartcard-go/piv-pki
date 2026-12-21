package web

import (
	"strings"
	"testing"
)

func TestScriptCSPHashes(t *testing.T) {
	hashes := ScriptCSPHashes()
	if len(hashes) == 0 {
		t.Fatal("expected at least one inline script CSP hash from build/index.html")
	}
	for _, h := range hashes {
		if !strings.HasPrefix(h, "'sha256-") || !strings.HasSuffix(h, "'") {
			t.Fatalf("unexpected CSP hash format: %q", h)
		}
	}
}
