package main

import (
	"net/url"
	"strings"
	"testing"
)

// Every patt copy must be named the same way as the rest of the repo's output:
// "@DeltaKroneckerGithub | <variant>", with no source comment leaking in.
func TestPattNamesMatchRepoStyle(t *testing.T) {
	line := "vless://11111111-1111-1111-1111-111111111111@host.example.com:443?type=ws&security=tls&sni=host.example.com&path=%2Fws#some-source-label"

	want := []string{
		"@DeltaKroneckerGithub | F&F",
		"@DeltaKroneckerGithub | Sni-Spoofing",
		"@DeltaKroneckerGithub | IPv6",
	}
	for idx, expected := range want {
		links := toPattVariants(line, "vless", idx)
		if len(links) != 1 {
			t.Fatalf("variant %d produced %d links, want 1", idx, len(links))
		}
		frag := links[0]
		if hashIdx := strings.Index(frag, "#"); hashIdx != -1 {
			frag = frag[hashIdx+1:]
		}
		got, err := url.PathUnescape(frag)
		if err != nil {
			t.Fatalf("variant %d: fragment %q is not valid percent-encoding: %v", idx, frag, err)
		}
		if got != expected {
			t.Fatalf("variant %d named %q, want %q", idx, got, expected)
		}
	}
}

// The source comment must not survive into the published name.
func TestPattNameDropsSourceComment(t *testing.T) {
	line := "trojan://pw@host.example.com:443?type=ws&security=tls#@SomeOtherChannel"
	links := toPattVariants(line, "trojan", 0)
	if len(links) != 1 {
		t.Fatalf("expected one link, got %d", len(links))
	}
	if strings.Contains(links[0], "SomeOtherChannel") {
		t.Fatalf("source comment leaked into the name: %s", links[0])
	}
}