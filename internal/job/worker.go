package job

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

var dnsResolvers = []string{
	"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53", "208.67.222.222:53",
}

func pipeFrom(lines []string) io.Reader {
	r, w := io.Pipe()
	go func() {
		defer w.Close()
		for _, l := range lines {
			if strings.TrimSpace(l) != "" {
				w.Write([]byte(l + "\n"))
			}
		}
	}()
	return r
}

func (j *Job) streamLines(cmd *exec.Cmd, tool, domain string, raw chan<- Event, httpQueue chan<- SubdomainInfo) error {
	// Helper function to safely send events
	sendEvent := func(event Event) {
		defer func() {
			if r := recover(); r != nil {
				// Channel was closed, ignore the panic
			}
		}()
		select {
		case raw <- event:
		default:
			// Channel is full or closed, skip this event
		}
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}

	if err := cmd.Start(); err != nil {
		return err
	}

	// Read stderr for debugging
	go func() {
		stderrScanner := bufio.NewScanner(stderr)
		for stderrScanner.Scan() {
			errorLine := strings.TrimSpace(stderrScanner.Text())
			if errorLine != "" {
				sendEvent(Event{
					Type:    "error",
					Tool:    tool,
					Domain:  domain,
					Message: fmt.Sprintf("stderr: %s", errorLine),
				})
			}
		}
	}()

	scanner := bufio.NewScanner(stdout)
	lineCount := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		// Basic validation for subdomain format
		if strings.Contains(line, " ") || !strings.Contains(line, ".") {
			continue // Skip lines that don't look like domains
		}

		lineCount++
		sendEvent(Event{
			Type:      "subdomain",
			Tool:      tool,
			Domain:    domain,
			Subdomain: line,
		})
	}

	// Send debug info about results
	sendEvent(Event{
		Type:    "status",
		Tool:    tool,
		Domain:  domain,
		Message: fmt.Sprintf("processed %d lines", lineCount),
	})

	return cmd.Wait()
}

func (j *Job) checkHTTPStatus(domain, subdomain string, raw chan<- Event) {
	// Helper function to safely send events
	sendEvent := func(event Event) {
		defer func() {
			if r := recover(); r != nil {
				// Channel was closed, ignore the panic
			}
		}()
		select {
		case raw <- event:
		default:
			// Channel is full or closed, skip this event
		}
	}

	// Emit loading status first
	sendEvent(Event{
		Type:      "statuscode",
		Domain:    domain,
		Subdomain: subdomain,
		Code:      -1, // Loading indicator
	})

	// Create client with timeout and reasonable settings
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	// Try HTTPS first, then HTTP
	urls := []string{
		"https://" + subdomain,
		"http://" + subdomain,
	}

	var lastErr error
	for _, url := range urls {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}

		// Set reasonable headers
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; SubdomainScanner/1.0)")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

		resp, err := client.Do(req)
		cancel()

		if err != nil {
			lastErr = err
			continue
		}

		sendEvent(Event{
			Type:      "statuscode",
			Domain:    domain,
			Subdomain: subdomain,
			Code:      resp.StatusCode,
		})

		resp.Body.Close()
		return
	}

	// All attempts failed
	errorMsg := "Connection failed"
	if lastErr != nil {
		errorMsg = lastErr.Error()
		// Simplify common error messages
		if strings.Contains(errorMsg, "timeout") {
			errorMsg = "Timeout"
		} else if strings.Contains(errorMsg, "connection refused") {
			errorMsg = "Connection refused"
		} else if strings.Contains(errorMsg, "no such host") {
			errorMsg = "Host not found"
		}
	}

	sendEvent(Event{
		Type:      "statuscode",
		Domain:    domain,
		Subdomain: subdomain,
		Code:      0, // Error indicator
		Error:     errorMsg,
	})
}

func (j *Job) runTool(tool, domain string, raw chan<- Event, httpQueue chan<- SubdomainInfo, sem chan struct{}) {
	// Helper function to safely send events
	sendEvent := func(event Event) {
		defer func() {
			if r := recover(); r != nil {
				// Channel was closed, ignore the panic
			}
		}()
		select {
		case raw <- event:
		default:
			// Channel is full or closed, skip this event
		}
	}

	sendEvent(Event{Type: "status", Tool: tool, Domain: domain, Message: "starting"})

	sem <- struct{}{}
	defer func() { <-sem }()

	var err error
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute) // Longer timeout
	defer cancel()

	switch tool {
	case "subfinder":
		// Check if subfinder is available
		if _, err := exec.LookPath("subfinder"); err != nil {
			sendEvent(Event{Type: "error", Tool: tool, Domain: domain, Message: "subfinder not found in PATH"})
			return
		}

		// Use more comprehensive subfinder options
		cmd := exec.CommandContext(ctx, "subfinder", "-d", domain, "-silent", "-all", "-recursive")
		err = j.streamLines(cmd, tool, domain, raw, httpQueue)

	case "httpx":
		// httpx should be used to check if subdomains are alive, not for discovery
		// Skip httpx for now as it's not a discovery tool
		sendEvent(Event{Type: "status", Tool: tool, Domain: domain, Message: "skipping httpx (not a discovery tool)"})
		return

	case "dnsx":
		// dnsx is not a subdomain discovery tool, it's for DNS resolution
		// We'll use it differently - for DNS bruteforcing with a wordlist
		if _, err := exec.LookPath("dnsx"); err != nil {
			sendEvent(Event{Type: "error", Tool: tool, Domain: domain, Message: "dnsx not found in PATH"})
			return
		}

		// Create a basic wordlist for DNS bruteforcing
		commonSubs := []string{
			"www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", "smtp", "secure", "vpn", "m", "shop", "ftp", "api", "dev", "staging", "test", "portal", "host", "admin", "beta", "demo", "app", "mobile", "support", "help", "docs", "cdn", "static", "img", "images", "assets", "media", "video", "photos", "news", "forum", "chat", "live", "web", "store", "email", "mx", "pop", "imap", "login", "signin", "signup", "register", "dashboard", "panel", "control", "cp", "admin", "administrator", "root", "user", "users", "account", "accounts", "profile", "profiles", "member", "members", "client", "clients", "customer", "customers", "guest", "guests",
		}

		cmd := exec.CommandContext(ctx, "dnsx", "-silent", "-d", domain, "-w", "-")
		cmd.Stdin = pipeFrom(commonSubs)
		err = j.streamLines(cmd, tool, domain, raw, httpQueue)

	case "assetfinder":
		if _, err := exec.LookPath("assetfinder"); err != nil {
			sendEvent(Event{Type: "error", Tool: tool, Domain: domain, Message: "assetfinder not found in PATH"})
			return
		}
		cmd := exec.CommandContext(ctx, "assetfinder", "--subs-only", domain)
		err = j.streamLines(cmd, tool, domain, raw, httpQueue)

	case "amass":
		if _, err := exec.LookPath("amass"); err != nil {
			sendEvent(Event{Type: "error", Tool: tool, Domain: domain, Message: "amass not found in PATH"})
			return
		}
		cmd := exec.CommandContext(ctx, "amass", "enum", "-passive", "-d", domain, "-silent")
		err = j.streamLines(cmd, tool, domain, raw, httpQueue)

	case "findomain":
		if _, err := exec.LookPath("findomain"); err != nil {
			sendEvent(Event{Type: "error", Tool: tool, Domain: domain, Message: "findomain not found in PATH"})
			return
		}
		cmd := exec.CommandContext(ctx, "findomain", "-t", domain, "-q")
		err = j.streamLines(cmd, tool, domain, raw, httpQueue)

	case "chaos":
		if _, err := exec.LookPath("chaos"); err != nil {
			sendEvent(Event{Type: "error", Tool: tool, Domain: domain, Message: "chaos not found in PATH"})
			return
		}
		cmd := exec.CommandContext(ctx, "chaos", "-d", domain, "-silent")
		err = j.streamLines(cmd, tool, domain, raw, httpQueue)

	case "sublist3r":
		// Check if Python and sublist3r module are available
		if err := exec.Command("python3", "-c", "import sublist3r").Run(); err != nil {
			sendEvent(Event{Type: "error", Tool: tool, Domain: domain, Message: "sublist3r Python module not found"})
			return
		}
		cmd := exec.CommandContext(ctx, "python3", "-m", "sublist3r", "-d", domain, "-v")
		err = j.streamLines(cmd, tool, domain, raw, httpQueue)

	case "crtsh":
		// Certificate Transparency logs query (custom implementation)
		sendEvent(Event{Type: "status", Tool: tool, Domain: domain, Message: "querying certificate transparency logs"})
		err = j.queryCrtSh(domain, raw, httpQueue)

	default:
		err = fmt.Errorf("unknown tool: %s", tool)
	}

	j.handleToolCompletion(tool, domain, err, raw)
}

func (j *Job) queryCrtSh(domain string, raw chan<- Event, httpQueue chan<- SubdomainInfo) error {
	// Helper function to safely send events
	sendEvent := func(event Event) {
		defer func() {
			if r := recover(); r != nil {
				// Channel was closed, ignore the panic
			}
		}()
		select {
		case raw <- event:
		default:
			// Channel is full or closed, skip this event
		}
	}

	// Query crt.sh for certificate transparency logs
	escapedDomain := url.QueryEscape("%." + domain)
	crtURL := fmt.Sprintf("https://crt.sh/?q=%s&output=json", escapedDomain)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(crtURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("crt.sh returned status %d", resp.StatusCode)
	}

	var certs []struct {
		NameValue string `json:"name_value"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&certs); err != nil {
		return err
	}

	seen := make(map[string]bool)
	count := 0

	for _, cert := range certs {
		// Parse multiple domains from name_value field
		domains := strings.Split(cert.NameValue, "\n")
		for _, subdomain := range domains {
			subdomain = strings.TrimSpace(subdomain)
			subdomain = strings.TrimPrefix(subdomain, "*.")

			// Basic validation
			if subdomain == "" || !strings.Contains(subdomain, ".") || strings.Contains(subdomain, " ") {
				continue
			}

			// Check if it belongs to our target domain
			if !j.subdomainBelongsToDomain(subdomain, domain) {
				continue
			}

			if !seen[subdomain] {
				seen[subdomain] = true
				count++
				sendEvent(Event{
					Type:      "subdomain",
					Tool:      "crtsh",
					Domain:    domain,
					Subdomain: subdomain,
				})
			}
		}
	}

	sendEvent(Event{
		Type:    "status",
		Tool:    "crtsh",
		Domain:  domain,
		Message: fmt.Sprintf("processed %d certificates, found %d unique subdomains", len(certs), count),
	})

	return nil
}

// Add the error handling back
func (j *Job) handleToolCompletion(tool, domain string, err error, raw chan<- Event) {
	sendEvent := func(event Event) {
		defer func() {
			if r := recover(); r != nil {
				// Channel was closed, ignore the panic
			}
		}()
		select {
		case raw <- event:
		default:
			// Channel is full or closed, skip this event
		}
	}

	if err != nil {
		sendEvent(Event{Type: "error", Tool: tool, Domain: domain, Message: err.Error()})
	} else {
		sendEvent(Event{Type: "status", Tool: tool, Domain: domain, Message: "finished"})
	}
}
