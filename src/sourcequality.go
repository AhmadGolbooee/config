package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ── Source (sub link) quality report ─────────────────────────────────────────
//
// Answers "how good is each input subscription?" at the end of a run: for every
// source that was fetched, how many of its distinct configs this run validated,
// and what percentage that is of the source.
//
// The attribution has to survive the pipeline, which renames, reorders and
// merges everything as it goes:
//
//   - Healthy configs are matched back by coreIdentity (proto+host+port+
//     credentials) — the same identity dedup() uses. The validator works on the
//     very line dedup kept, so a healthy config resolves to exactly one such
//     line, whichever raw spelling it arrived as. The "| name" suffix, query
//     order and url-encoding are all ignored, as they should be.
//   - A source's total is the number of distinct identities it contributed,
//     counted before validation. Two sources whose line was collapsed into one
//     by dedup still both get credit if that config passes, so one source's
//     failure to parse does not contaminate the other's score.
//   - A config found in several sources counts for each of them.

// maxListedSources caps the "top 100" list. The report itself keeps every
// fetched source so the percentages are against the full picture.
const maxListedSources = 100

// sourceTally is one subscription's contribution to this run.
type sourceTally struct {
	url    string
	total  int // distinct configs this source served
	secure int // of those, ones this run's validator confirmed
	live   int // of those, ones that passed at least TCP ping
	hitGap int // configs this source served that nothing else did
}

func (t sourceTally) successRate() float64 {
	if t.total == 0 {
		return 0
	}
	return 100 * float64(t.secure) / float64(t.total)
}

// sourceIndex records, for every distinct config identity, which sources
// served it. Built while fetching, so it is independent of the raw spelling
// and of the order sources were visited in.
type sourceIndex struct {
	sources map[string]*sourceTally // by URL
	owners  map[string][]string     // coreIdentity → URLs, each once
}

func newSourceIndex() *sourceIndex {
	return &sourceIndex{
		sources: make(map[string]*sourceTally),
		owners:  make(map[string][]string),
	}
}

// add records that url served lines. The same identity served twice by one
// source counts once: a source that lists a config three times should not be
// rewarded for volume, which is what "number of configs in the source" means.
func (idx *sourceIndex) add(url string, lines []string) {
	tally, ok := idx.sources[url]
	if !ok {
		tally = &sourceTally{url: url}
		idx.sources[url] = tally
	}
	seenHere := make(map[string]bool)
	for _, line := range lines {
		proto := detectProto(strings.TrimSpace(line))
		if proto == "" {
			continue
		}
		id := coreIdentity(strings.TrimSpace(line), proto)
		if id == "" || seenHere[id] {
			continue
		}
		seenHere[id] = true
		tally.total++
		idx.owners[id] = append(idx.owners[id], url)
	}
}

// attribute credits each identity exactly once per source that served it. When
// several spellings of one config arrived, only the copy the validator tested
// is in the results; its identity is looked up and all its sources credited.
func (idx *sourceIndex) attribute(results []configResult, tcpPassLines []string) {
	live := make(map[string]bool)
	for _, line := range tcpPassLines {
		proto := detectProto(line)
		if proto == "" {
			continue
		}
		live[coreIdentity(line, proto)] = true
	}

	credited := make(map[string]bool) // url|identity, so a duplicate result cannot double-count
	for _, r := range results {
		id := coreIdentity(r.line, r.proto)
		for _, url := range idx.owners[id] {
			key := url + "\x00" + id
			if credited[key] {
				continue
			}
			credited[key] = true
			idx.sources[url].secure++
		}
	}
	credited = make(map[string]bool)
	for _, line := range tcpPassLines {
		proto := detectProto(line)
		if proto == "" {
			continue
		}
		id := coreIdentity(line, proto)
		for _, url := range idx.owners[id] {
			key := url + "\x00" + id
			if credited[key] {
				continue
			}
			credited[key] = true
			idx.sources[url].live++
		}
	}
}

// exclusive counts configs only this source served. A source with a high
// exclusive count is feeding configurations no one else has.
func (idx *sourceIndex) exclusive() {
	for _, urls := range idx.owners {
		if len(urls) != 1 {
			continue
		}
		if t, ok := idx.sources[urls[0]]; ok {
			t.hitGap++
		}
	}
}

// ranked returns every source, best first: highest success rate, then most
// healthy configs, then the shorter URL, so ties are stable across runs.
func (idx *sourceIndex) ranked() []sourceTally {
	out := make([]sourceTally, 0, len(idx.sources))
	for _, t := range idx.sources {
		if t.total > 0 {
			out = append(out, *t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := out[i].successRate(), out[j].successRate()
		if ri != rj {
			return ri > rj
		}
		if out[i].secure != out[j].secure {
			return out[i].secure > out[j].secure
		}
		return out[i].url < out[j].url
	})
	return out
}

// ── Report ───────────────────────────────────────────────────────────────────

func writeSourceQuality(idx *sourceIndex, failedURLs []string) {
	if idx == nil {
		return
	}
	idx.exclusive()
	ranked := idx.ranked()

	reportPath := filepath.Join("config", "source_quality.txt")
	if err := writeSourceReport(reportPath, ranked, failedURLs); err != nil {
		fmt.Printf(" Cannot write %s: %v\n", reportPath, err)
	}

	fmt.Println()
	fmt.Printf(" Source quality — %d sources served configs, %d failed to fetch\n",
		len(ranked), len(failedURLs))
	fmt.Printf(" Top sources by success rate (full list: %s)\n", reportPath)
	fmt.Printf("   %4s  %8s  %6s  %6s  %8s  %s\n",
		"rank", "healthy", "rate", "live", "exclusive", "source")
	shown := len(ranked)
	if shown > maxListedSources {
		shown = maxListedSources
	}
	for i := 0; i < shown; i++ {
		s := ranked[i]
		fmt.Printf("   %4d  %3d/%-4d  %5.1f%%  %6d  %8d  %s\n",
			i+1, s.secure, s.total, s.successRate(), s.live, s.hitGap, s.url)
	}
	if len(ranked) > shown {
		fmt.Printf("   ... %d more sources in the report\n", len(ranked)-shown)
	}
}

func writeSourceReport(path string, ranked []sourceTally, failedURLs []string) error {
	var b strings.Builder

	b.WriteString("# Source quality report\n")
	b.WriteString("# healthy  — configs from this source this run validated (fully, not just TCP)\n")
	b.WriteString("# total    — distinct configs this source served\n")
	b.WriteString("# rate     — healthy / total\n")
	b.WriteString("# live     — passed at least the TCP ping (the validator's cheaper check)\n")
	b.WriteString("# exclusive— configs served only by this source, so dropping it would lose them\n")
	b.WriteString("#\n")
	b.WriteString("# A config served by several sources is matched by identity (proto, host, port,\n")
	b.WriteString("# credentials), so names, query order and encoding do not affect the result.\n")
	b.WriteString("#\n")
	fmt.Fprintf(&b, "# %d sources, %d failed to fetch\n", len(ranked), len(failedURLs))

	if len(ranked) > 0 {
		shown := len(ranked)
		if shown > maxListedSources {
			shown = maxListedSources
		}
		fmt.Fprintf(&b, "\n# ── Top %d ──\n", shown)
		b.WriteString("# healthy  rate    live  exclusive  source\n")
		for i := 0; i < shown; i++ {
			s := ranked[i]
			fmt.Fprintf(&b, "%4d/%-5d %6.2f%% %5d %9d  %s\n",
				s.secure, s.total, s.successRate(), s.live, s.hitGap, s.url)
		}
		if len(ranked) > shown {
			fmt.Fprintf(&b, "\n# ── Remaining %d ──\n", len(ranked)-shown)
			for i := shown; i < len(ranked); i++ {
				s := ranked[i]
				fmt.Fprintf(&b, "%4d/%-5d %6.2f%% %5d %9d  %s\n",
					s.secure, s.total, s.successRate(), s.live, s.hitGap, s.url)
			}
		}
	}

	if len(failedURLs) > 0 {
		b.WriteString("\n# ── Failed to fetch ──\n")
		for _, u := range failedURLs {
			fmt.Fprintf(&b, "%s\n", u)
		}
	}

	return os.WriteFile(path, []byte(b.String()), 0644)
}