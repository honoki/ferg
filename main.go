package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	fuzzKeyword    = "FUZZ"
	pendingBodyLen = 8
	// Multiplier applied to measured RTT to derive adaptive timeout.
	// RTT*3 gives comfortable headroom while staying far below a fixed 5s.
	rttMultiplier = 3
	// Minimum adaptive timeout — guards against unusually fast RTTs producing
	// a window too tight for a slow gadget response.
	minAdaptiveTimeout = 300 * time.Millisecond
)

type Result struct {
	Word       string
	URL        string
	StatusCode int
	Size       int
}

func main() {
	targetURL := flag.String("u", "", "Target URL with FUZZ keyword (e.g. https://example.com/FUZZ)")
	wordlist := flag.String("w", "", "Path to wordlist file")
	timeout := flag.Duration("timeout", 0, "Fixed timeout for early-response window (default: auto-measured from RTT)")
	threads := flag.Int("t", 40, "Number of concurrent threads")
	mc := flag.String("mc", "", "Match HTTP status codes (comma-separated, e.g. 200,301). Default: all non-timeout responses")
	fc := flag.String("fc", "", "Filter HTTP status codes (comma-separated, e.g. 404,400)")
	expect100 := flag.Bool("expect100", false, "Add Expect: 100-continue header (detects servers that respond early to this header)")
	flag.Parse()

	if *targetURL == "" || *wordlist == "" {
		fmt.Fprintln(os.Stderr, "Usage: ferg -u https://example.com/FUZZ -w wordlist.txt")
		flag.PrintDefaults()
		os.Exit(1)
	}

	if !strings.Contains(*targetURL, fuzzKeyword) {
		fmt.Fprintf(os.Stderr, "Error: URL must contain the %s keyword\n", fuzzKeyword)
		os.Exit(1)
	}

	matchCodes := parseCodeList(*mc)
	filterCodes := parseCodeList(*fc)

	words, err := readWordlist(*wordlist)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading wordlist: %v\n", err)
		os.Exit(1)
	}

	// Determine timeout: use fixed value if provided, otherwise measure RTT.
	effectiveTimeout := *timeout
	if effectiveTimeout == 0 {
		u, _ := url.Parse(strings.ReplaceAll(*targetURL, fuzzKeyword, "ferg-probe"))
		rtt, err := measureRTT(u)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: RTT probe failed (%v), falling back to 3s timeout\n", err)
			effectiveTimeout = 3 * time.Second
		} else {
			effectiveTimeout = rtt * rttMultiplier
			if effectiveTimeout < minAdaptiveTimeout {
				effectiveTimeout = minAdaptiveTimeout
			}
			fmt.Printf(" :: RTT probe         : %v  →  timeout set to %v\n", rtt.Round(time.Millisecond), effectiveTimeout.Round(time.Millisecond))
		}
	}

	printBanner(*targetURL, *wordlist, len(words), effectiveTimeout, *threads, *expect100)

	results := make(chan *Result)
	sem := make(chan struct{}, *threads)
	var wg sync.WaitGroup
	total := len(words)

	var done atomic.Int64
	start := time.Now()

	// Progress bar — updates in-place on stderr every 100ms.
	stopProgress := make(chan struct{})
	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				printProgress(done.Load(), int64(total), start, false)
			case <-stopProgress:
				return
			}
		}
	}()

	go func() {
		for _, word := range words {
			word := word
			sem <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				defer done.Add(1)
				result := checkEarlyResponse(*targetURL, word, effectiveTimeout, *expect100)
				if result != nil {
					results <- result
				}
			}()
		}
		wg.Wait()
		close(results)
	}()

	matched := 0
	for r := range results {
		if shouldInclude(r.StatusCode, matchCodes, filterCodes) {
			// Clear the progress line before printing a match so it doesn't interleave.
			fmt.Fprintf(os.Stderr, "\r\033[K")
			fmt.Printf("%-60s [Status: %d, Size: %d]\n", r.URL, r.StatusCode, r.Size)
			matched++
		}
	}

	close(stopProgress)
	printProgress(int64(total), int64(total), start, true)
	fmt.Printf("\n:: Matches: %d ::\n", matched)
}

func printProgress(done, total int64, start time.Time, final bool) {
	elapsed := time.Since(start)
	rps := float64(done) / elapsed.Seconds()
	if elapsed.Seconds() < 0.01 {
		rps = 0
	}
	h := int(elapsed.Hours())
	m := int(elapsed.Minutes()) % 60
	s := int(elapsed.Seconds()) % 60

	line := fmt.Sprintf(":: Progress: [%d/%d] :: %.0f req/sec :: Duration: [%d:%02d:%02d] ::",
		done, total, rps, h, m, s)

	if final {
		fmt.Fprintf(os.Stderr, "\r\033[K%s\n", line)
	} else {
		fmt.Fprintf(os.Stderr, "\r\033[K%s", line)
	}
}

// measureRTT times the TCP+TLS handshake to the target host.
func measureRTT(u *url.URL) (time.Duration, error) {
	addr, useTLS := hostAddr(u)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	start := time.Now()
	conn, err := dial(dialer, addr, useTLS, u.Hostname())
	if err != nil {
		return 0, err
	}
	conn.Close()
	return time.Since(start), nil
}

func printBanner(targetURL, wordlist string, wordCount int, timeout time.Duration, threads int, expect100 bool) {
	fmt.Println("________________________________________________")
	fmt.Println()
	expectStr := "no"
	if expect100 {
		expectStr = "yes"
	}
	fmt.Printf(" :: Method           : POST (no body sent — pending body detection)\n")
	fmt.Printf(" :: Expect: 100-cont : %s\n", expectStr)
	fmt.Printf(" :: URL              : %s\n", targetURL)
	fmt.Printf(" :: Wordlist         : %s (%d words)\n", wordlist, wordCount)
	fmt.Printf(" :: Timeout          : %v\n", timeout)
	fmt.Printf(" :: Threads          : %d\n", threads)
	fmt.Println()
	fmt.Println("________________________________________________")
	fmt.Println()
}

func readWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var words []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			words = append(words, line)
		}
	}
	return words, scanner.Err()
}

func checkEarlyResponse(targetURL, word string, timeout time.Duration, expect100 bool) *Result {
	rawURL := strings.ReplaceAll(targetURL, fuzzKeyword, word)

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	addr, useTLS := hostAddr(u)
	// Connect timeout is generous — it must cover TCP + TLS handshake.
	// The tight window only starts after the request headers are sent.
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := dial(dialer, addr, useTLS, u.Hostname())
	if err != nil {
		return nil
	}
	defer conn.Close()

	// Send HTTP POST with a declared body length but never send the body.
	// A well-behaved server will wait for the body — an early-response gadget
	// will reply immediately.
	//
	// We also include "Expect: 100-continue": a compliant server will send
	// "100 Continue" within one RTT (letting us close the connection fast),
	// while a gadget skips straight to its real response.
	expectHeader := ""
	if expect100 {
		expectHeader = "Expect: 100-continue\r\n"
	}
	req := fmt.Sprintf(
		"POST %s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Content-Type: application/x-www-form-urlencoded\r\n"+
			"Content-Length: %d\r\n"+
			"%s"+
			"Connection: close\r\n"+
			"\r\n",
		path, u.Host, pendingBodyLen, expectHeader,
	)

	if _, err = conn.Write([]byte(req)); err != nil {
		return nil
	}

	// Early-response detection window starts only after headers are sent.
	conn.SetReadDeadline(time.Now().Add(timeout))

	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		// Timeout — server is waiting for body (normal behaviour)
		return nil
	}

	statusCode := parseStatusLine(statusLine)

	// 100 Continue means the server is waiting for the body — not a gadget.
	if statusCode == 100 {
		return nil
	}

	// Any other response arrived before we sent the body → early-response gadget.
	size := 0
	for {
		line, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(line) == "" {
			break
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "content-length:") {
			val := strings.TrimSpace(line[len("content-length:"):])
			size, _ = strconv.Atoi(val)
		}
	}

	return &Result{
		Word:       word,
		URL:        rawURL,
		StatusCode: statusCode,
		Size:       size,
	}
}

func hostAddr(u *url.URL) (addr string, useTLS bool) {
	addr = u.Host
	switch u.Scheme {
	case "https":
		useTLS = true
		if !strings.Contains(addr, ":") {
			addr += ":443"
		}
	default:
		if !strings.Contains(addr, ":") {
			addr += ":80"
		}
	}
	return
}

func dial(dialer *net.Dialer, addr string, useTLS bool, serverName string) (net.Conn, error) {
	if useTLS {
		return tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         serverName,
		})
	}
	return dialer.Dial("tcp", addr)
}

func parseStatusLine(line string) int {
	parts := strings.SplitN(strings.TrimSpace(line), " ", 3)
	if len(parts) < 2 {
		return 0
	}
	code, _ := strconv.Atoi(parts[1])
	return code
}

func parseCodeList(s string) map[int]bool {
	if s == "" {
		return nil
	}
	codes := make(map[int]bool)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if n, err := strconv.Atoi(part); err == nil {
			codes[n] = true
		}
	}
	return codes
}

func shouldInclude(code int, matchCodes, filterCodes map[int]bool) bool {
	if filterCodes != nil && filterCodes[code] {
		return false
	}
	if matchCodes != nil {
		return matchCodes[code]
	}
	return true
}
