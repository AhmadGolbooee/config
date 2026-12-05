// Returns the FIRST 200 characters of each HTTP response, so the failure mode
// (Clash YAML, HTML, base64) is visible rather than hidden behind a count.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	client := &http.Client{Timeout: 25 * time.Second}
	raw, _ := os.ReadFile("data/sub.txt")
	for _, line := range strings.Split(string(raw), "\n") {
		url := strings.TrimSpace(line)
		if url == "" || strings.HasPrefix(url, "#") {
			continue
		}
		if !strings.Contains(url, "raw.githubusercontent.com") {
			continue // only the ones that returned 200 and zero
		}
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; probe/1.0)")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("FAIL  %s\n      %v\n\n", url, err)
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
		resp.Body.Close()
		head := strings.ReplaceAll(string(b), "\n", " ")
		if len(head) > 200 {
			head = head[:200]
		}
		fmt.Printf("%d  %s\n     %s\n\n", resp.StatusCode, url, head)
	}
}
