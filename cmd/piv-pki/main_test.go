package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"piv-pki", "--version"}, &out, &out); code != 0 {
		t.Fatalf("--version exits %d: %s", code, out.String())
	}
	if !strings.HasPrefix(out.String(), "piv-pki version ") {
		t.Errorf("--version writes %q", out.String())
	}
}

func TestHelp(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"piv-pki"}, &out, &out); code != 0 {
		t.Fatalf("exits %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "issue the credentials of PIV cards") {
		t.Errorf("help says %q", out.String())
	}
}
