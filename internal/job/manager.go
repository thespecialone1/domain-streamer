package job

import (
	"github.com/thespecialone1/domain-streamer/internal/cache"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// Only match pure IPv4 addresses, not IP-based hostnames
var nakedIPv4 = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)
var nakedIPv6 = regexp.MustCompile(`^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$`)

type ScanRequest struct {
	Domains     []string `json:"domains"`
	Tools       []string `json:"tools"`
	MaxWorkers  int      `json:"maxWorkers"`  // For discovery tools
	HTTPWorkers int      `json:"httpWorkers"` // For HTTP status checks
}

type Event struct {
	Type       string  `json:"type"` // "subdomain","status","error","progress","statuscode","complete"
	Tool       string  `json:"tool,omitempty"`
	Domain     string  `json:"domain,omitempty"`
	Subdomain  string  `json:"subdomain,omitempty"`
	Message    string  `json:"message,omitempty"`   // status or error text
	Completed  int     `json:"completed,omitempty"` // for "progress"
	Total      int     `json:"total,omitempty"`     // for "progress"
	ETASeconds float64 `json:"eta,omitempty"`       // for "progress"
	Code       int     `json:"code,omitempty"`      // for "statuscode"
	Error      string  `json:"error,omitempty"`     // for HTTP errors
	Timestamp  int64   `json:"timestamp"`
}

type Progress struct {
	Completed  int32
	Total      int32
	ETASeconds float64
	StartTime  time.Time
}

type Job struct {
	ID         string
	Events     chan Event
	Done       chan struct{}
	progress   Progress
	cache      *cache.Cache
	mu         sync.RWMutex
	subdomains map[string]bool // Track unique subdomains for caching
}

var (
	mu   sync.RWMutex
	jobs = map[string]*Job{}
)

func New(req ScanRequest, cache *cache.Cache) string {
	id := uuid.NewString()
	j := &Job{
		ID:         id,
		Events:     make(chan Event, 2000), // Larger buffer for cached + live results
		Done:       make(chan struct{}),
		cache:      cache,
		subdomains: make(map[string]bool),
		progress: Progress{
			Total:     int32(len(req.Domains) * len(req.Tools)),
			StartTime: time.Now(),
		},
	}

	mu.Lock()
	jobs[id] = j
	mu.Unlock()

	go j.runAll(req)

	// Clean up job after 2 hours (longer for complex scans)
	go func() {
		time.Sleep(2 * time.Hour)
		mu.Lock()
		delete(jobs, id)
		mu.Unlock()
	}()

	return id
}

func Get(id string) *Job {
	mu.RLock()
	defer mu.RUnlock()
	return jobs[id]
}

func (j *Job) GetProgress() Progress {
	j.mu.RLock()
	defer j.mu.RUnlock()

	completed := atomic.LoadInt32(&j.progress.Completed)
	total := atomic.LoadInt32(&j.progress.Total)

	var eta float64
	if completed > 0 && completed < total {
		elapsed := time.Since(j.progress.StartTime).Seconds()
		eta = elapsed / float64(completed) * float64(total-completed)
	}

	return Progress{
		Completed:  completed,
		Total:      total,
		ETASeconds: eta,
		StartTime:  j.progress.StartTime,
	}
}

func (j *Job) runAll(req ScanRequest) {
	defer func() {
		// Save results to cache (merge cached + new results)
		var allSubdomains []string
		j.mu.RLock()
		for subdomain := range j.subdomains {
			allSubdomains = append(allSubdomains, subdomain)
		}
		j.mu.RUnlock()

		if len(allSubdomains) > 0 {
			j.cache.Save(j.ID, req.Domains, allSubdomains)
		}

		// Send final completion event
		select {
		case j.Events <- Event{
			Type:      "complete",
			Message:   "Scan completed",
			Timestamp: time.Now().Unix(),
		}:
		default:
		}

		close(j.Events)
		close(j.Done)
	}()

	// Send initial status
	select {
	case j.Events <- Event{
		Type:      "status",
		Message:   "Starting hybrid scan (cache + live)",
		Timestamp: time.Now().Unix(),
	}:
	default:
	}

	// Load and send cached results immediately
	cachedSubdomains := make(map[string]bool)
	if cachedResults, found, err := j.cache.Load(req.Domains); err == nil && found {
		select {
		case j.Events <- Event{
			Type:      "status",
			Message:   fmt.Sprintf("Loading %d cached subdomains", len(cachedResults)),
			Timestamp: time.Now().Unix(),
		}:
		default:
		}

		// Send cached results immediately for instant UI feedback
		for _, subdomain := range cachedResults {
			// Determine which domain this subdomain belongs to using smart matching
			for _, domain := range req.Domains {
				if j.subdomainBelongsToDomain(subdomain, domain) {
					cachedSubdomains[subdomain] = true
					j.mu.Lock()
					j.subdomains[subdomain] = true
					j.mu.Unlock()

					select {
					case j.Events <- Event{
						Type:      "subdomain",
						Tool:      "cache",
						Domain:    domain,
						Subdomain: subdomain,
						Timestamp: time.Now().Unix(),
					}:
					default:
					}
					break
				}
			}
		}

		select {
		case j.Events <- Event{
			Type:      "status",
			Message:   "Cached results loaded, starting live scan",
			Timestamp: time.Now().Unix(),
		}:
		default:
		}
	}

	// Start concurrent live scanning
	var discoveryWg sync.WaitGroup
	var httpWg sync.WaitGroup
	discoveryTasks := make(chan struct{}, req.MaxWorkers)
	raw := make(chan Event, 2000)
	httpQueue := make(chan SubdomainInfo, 2000)

	// Start HTTP status checker pool
	j.startHTTPWorkers(req.HTTPWorkers, httpQueue, raw, &httpWg)

	// Process events with intelligent deduplication
	go j.processEventsWithCache(raw, httpQueue, cachedSubdomains)

	// Queue cached subdomains for HTTP status checking with proper domain association
	go func() {
		for subdomain := range cachedSubdomains {
			for _, domain := range req.Domains {
				if j.subdomainBelongsToDomain(subdomain, domain) {
					select {
					case httpQueue <- SubdomainInfo{Domain: domain, Subdomain: subdomain}:
					default:
						// Queue full, skip this check
					}
					break // Only queue once per subdomain
				}
			}
		}
	}()

	// Launch discovery workers for live scanning
	for _, domain := range req.Domains {
		for _, tool := range req.Tools {
			discoveryWg.Add(1)
			go func(d, t string) {
				defer discoveryWg.Done()
				j.runTool(t, d, raw, httpQueue, discoveryTasks)
			}(domain, tool)
		}
	}

	// Wait for all discovery workers to complete
	discoveryWg.Wait()

	// Give time for final events to be processed
	time.Sleep(1 * time.Second)

	// Close channels in proper order
	close(httpQueue)
	httpWg.Wait()
	close(raw)
}

type SubdomainInfo struct {
	Domain    string
	Subdomain string
}

func (j *Job) processEventsWithCache(raw <-chan Event, httpQueue chan<- SubdomainInfo, cachedSubdomains map[string]bool) {
	// Helper function to safely send events to j.Events
	sendEvent := func(event Event) {
		defer func() {
			if r := recover(); r != nil {
				// Channel was closed, ignore the panic
			}
		}()
		select {
		case j.Events <- event:
		default:
			// Channel is full or closed, skip this event
		}
	}

	// Helper function to safely send to httpQueue
	sendHTTPCheck := func(info SubdomainInfo) {
		defer func() {
			if r := recover(); r != nil {
				// Channel was closed, ignore the panic
			}
		}()
		select {
		case httpQueue <- info:
		default:
			// Queue full or closed, skip this check
		}
	}

	seen := make(map[string]bool)
	newSubdomainsFound := 0

	// Mark cached subdomains as seen
	for subdomain := range cachedSubdomains {
		for _, domain := range []string{} { // Will be filled by actual domains in use
			key := domain + "||" + subdomain
			seen[key] = true
		}
	}

	for ev := range raw {
		ev.Timestamp = time.Now().Unix()

		switch ev.Type {
		case "subdomain":
			// Filter out naked IPs but keep IP-based hostnames
			if j.isNakedIP(ev.Subdomain) {
				continue
			}

			key := ev.Domain + "||" + ev.Subdomain
			if seen[key] {
				continue // Skip duplicates (including cached ones)
			}
			seen[key] = true

			// Check if this is a new subdomain (not in cache)
			isNew := !cachedSubdomains[ev.Subdomain]
			if isNew {
				newSubdomainsFound++
				ev.Message = "new" // Mark as new discovery
			}

			j.mu.Lock()
			j.subdomains[ev.Subdomain] = true
			j.mu.Unlock()

			sendEvent(ev)

			// Queue for HTTP status check (both cached and new)
			sendHTTPCheck(SubdomainInfo{Domain: ev.Domain, Subdomain: ev.Subdomain})

		case "status":
			sendEvent(ev)
			if ev.Message == "finished" {
				atomic.AddInt32(&j.progress.Completed, 1)
				progress := j.GetProgress()

				// Enhanced progress event with new subdomain count
				sendEvent(Event{
					Type:       "progress",
					Completed:  int(progress.Completed),
					Total:      int(progress.Total),
					ETASeconds: progress.ETASeconds,
					Message:    fmt.Sprintf("%d new subdomains found", newSubdomainsFound),
					Timestamp:  time.Now().Unix(),
				})
			}

		case "statuscode", "error":
			sendEvent(ev)
		}
	}

	// Send final statistics
	sendEvent(Event{
		Type:      "status",
		Message:   fmt.Sprintf("Live scan complete. Found %d new subdomains", newSubdomainsFound),
		Timestamp: time.Now().Unix(),
	})
}

func (j *Job) isNakedIP(subdomain string) bool {
	return nakedIPv4.MatchString(subdomain) || nakedIPv6.MatchString(subdomain)
}

func (j *Job) subdomainBelongsToDomain(subdomain, domain string) bool {
	// Direct match
	if subdomain == domain {
		return true
	}

	// Subdomain match (ends with .domain)
	if strings.HasSuffix(subdomain, "."+domain) {
		return true
	}

	// Handle edge cases like internationalized domains
	if strings.Contains(subdomain, domain) {
		// Additional validation to ensure it's actually a subdomain
		parts := strings.Split(subdomain, ".")
		domainParts := strings.Split(domain, ".")

		if len(parts) >= len(domainParts) {
			// Check if the last parts match the domain
			for i := 0; i < len(domainParts); i++ {
				if parts[len(parts)-1-i] != domainParts[len(domainParts)-1-i] {
					return false
				}
			}
			return true
		}
	}

	return false
}

func (j *Job) startHTTPWorkers(numWorkers int, httpQueue <-chan SubdomainInfo, raw chan<- Event, wg *sync.WaitGroup) {
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for info := range httpQueue {
				j.checkHTTPStatus(info.Domain, info.Subdomain, raw)
			}
		}()
	}
}
