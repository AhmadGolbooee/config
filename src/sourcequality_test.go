package main

import (
	"strings"
	"testing"
)

// Two sources serving the same node under different names and query order must
// resolve to the same identity, and a node that only one source served must
// only credit that source.
func TestSourceIndexAttribution(t *testing.T) {
	// detectProto reads the configured protocol list; a bare test process has
	// none, and every line would be dropped as unrecognised.
	cfg.Protocols = []string{"vless", "trojan", "ss", "vmess"}

	shared1 := "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?type=ws&security=tls&sni=a.example.com&path=%2Fws#name-one"
	shared2 := "vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=tls&sni=a.example.com&type=ws&path=/ws#@DeltaKroneckerGithub"
	only1 := "trojan://pw@b.example.com:8443?type=ws&security=tls&sni=b.example.com&path=%2Fx#solo"
	dup1 := "trojan://pw@b.example.com:8443?type=ws&security=tls&sni=b.example.com&path=%2Fx#dup-copy"

	idx := newSourceIndex()
	idx.add("https://src-a", []string{shared1, only1, dup1})
	idx.add("https://src-b", []string{shared2})

	if got := idx.sources["https://src-a"].total; got != 2 {
		t.Fatalf("src-a total = %d, want 2 (the duplicate spelling must collapse)", got)
	}
	if got := idx.sources["https://src-b"].total; got != 1 {
		t.Fatalf("src-b total = %d, want 1", got)
	}

	// The validator kept one copy of the shared node and the trojan node.
	results := []configResult{
		{line: shared1, proto: "vless"},
		{line: only1, proto: "trojan"},
	}
	idx.attribute(results, []string{shared1, only1})
	idx.exclusive()

	a, b := idx.sources["https://src-a"], idx.sources["https://src-b"]
	if a.secure != 2 || b.secure != 1 {
		t.Fatalf("secure a=%d b=%d, want 2 and 1 (shared config credits both sources)", a.secure, b.secure)
	}
	if a.hitGap != 1 {
		t.Fatalf("src-a exclusive = %d, want 1 (the trojan node nothing else served)", a.hitGap)
	}
	if b.hitGap != 0 {
		t.Fatalf("src-b exclusive = %d, want 0", b.hitGap)
	}
	if r := a.successRate(); r != 100 {
		t.Fatalf("src-a rate = %.1f, want 100", r)
	}
}

// The identity must ignore the display name and query order, or the report
// would silently under-count every config whose name differs between sources.
func TestCoreIdentityIgnoresNameAndOrder(t *testing.T) {
	a := "vless://u@h.example.com:443?type=ws&security=tls&path=%2F#one"
	b := "vless://u@h.example.com:443?security=tls&path=%2F&type=ws#two"
	if coreIdentity(a, "vless") != coreIdentity(b, "vless") {
		t.Fatalf("identities differ:\n %s\n %s", coreIdentity(a, "vless"), coreIdentity(b, "vless"))
	}
	if !strings.Contains(coreIdentity(a, "vless"), "h.example.com:443") {
		t.Fatalf("identity %q does not carry host:port", coreIdentity(a, "vless"))
	}
}