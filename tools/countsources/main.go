// Counts configs by protocol per source, decoding base64 bodies the same way
// smartDecode does, so a b64-only source is not reported as empty.
package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

var client = &http.Client{Timeout: 30 * time.Second}
var protoRe = regexp.MustCompile(`(?m)(vless|trojan|vmess|ss|ssr|hy2|hysteria2|tuic)://`)

func fetch(url string) (string, error) {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; counter/2.0)")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	return string(b), err
}

func decodeBody(body string) string {
	compact := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, body)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := enc.DecodeString(strings.TrimRight(compact, "=")); err == nil && strings.Contains(string(decoded), "://") {
			return string(decoded)
		}
	}
	return body
}

// countLines counts config lines by scheme in decoded, deduplicated text.
func countLines(text string) map[string]int {
	seen := map[string]bool{}
	out := map[string]int{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		m := protoRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		scheme := m[1]
		switch scheme {
		case "hysteria2":
			scheme = "hy2"
		}
		out[scheme]++
	}
	return out
}

func main() {
	raw, _ := os.ReadFile("data/sub.txt")
	var urls []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			urls = append(urls, line)
		}
	}

	type result struct {
		url    string
		counts map[string]int
		err    error
	}
	results := make([]result, len(urls))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, u := range urls {
		wg.Add(1)
		go func(i int, u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			body, err := fetch(u)
			if err != nil {
				results[i] = result{url: u, err: err}
				return
			}
			results[i] = result{url: u, counts: countLines(decodeBody(body))}
		}(i, u)
	}
	wg.Wait()

	totals := map[string]int{}
	fmt.Printf("%-8s %-8s %-8s %-8s %s\n", "TROJAN", "VLESS", "VMESS", "SS", "source")
	for _, r := range results {
		if r.err != nil {
			fmt.Printf("%-8s %-8s %-8s %-8s %s  (%v)\n", "-", "-", "-", "-", r.url, r.err)
			continue
		}
		fmt.Printf("%-8d %-8d %-8d %-8d %s\n", r.counts["trojan"], r.counts["vless"], r.counts["vmess"], r.counts["ss"], r.url)
		for k, v := range r.counts {
			totals[k] += v
		}
	}
	fmt.Println()
	for _, p := range []string{"trojan", "vless", "vmess", "ss", "ssr", "hy2", "tuic"} {
		if totals[p] > 0 {
			fmt.Printf("TOTAL %-8s %d\n", p, totals[p])
		}
	}
}