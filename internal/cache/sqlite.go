package cache

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type Cache struct {
	db *sql.DB
}

type ScanResult struct {
	ID         string    `json:"id"`
	Domains    []string  `json:"domains"`
	Subdomains []string  `json:"subdomains"`
	Timestamp  time.Time `json:"timestamp"`
	TTL        int64     `json:"ttl"` // Time to live in seconds
}

func New(path string) (*Cache, error) {
	db, err := sql.Open("sqlite3", path+"?cache=shared&mode=rwc")
	if err != nil {
		return nil, err
	}

	// Enable WAL mode for better concurrency
	_, err = db.Exec("PRAGMA journal_mode=WAL")
	if err != nil {
		return nil, err
	}

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS scans(
			id TEXT PRIMARY KEY,
			domain_hash TEXT NOT NULL,
			domains TEXT NOT NULL,
			subdomains TEXT NOT NULL,
			timestamp INTEGER NOT NULL,
			ttl INTEGER DEFAULT 86400,
			UNIQUE(domain_hash)
		);
		CREATE INDEX IF NOT EXISTS idx_domain_hash ON scans(domain_hash);
		CREATE INDEX IF NOT EXISTS idx_timestamp ON scans(timestamp);
	`)
	if err != nil {
		return nil, err
	}

	cache := &Cache{db: db}
	
	// Clean up expired entries on startup
	go cache.cleanupExpired()
	
	return cache, nil
}

func (c *Cache) Close() error {
	return c.db.Close()
}

// generateDomainHash creates a consistent hash for a list of domains
func (c *Cache) generateDomainHash(domains []string) string {
	// Sort domains to ensure consistent hashing regardless of order
	sorted := make([]string, len(domains))
	copy(sorted, domains)
	sort.Strings(sorted)
	
	h := sha256.New()
	h.Write([]byte(strings.Join(sorted, "|")))
	return hex.EncodeToString(h.Sum(nil))[:16] // Use first 16 chars
}

// Save stores a completed scan result
func (c *Cache) Save(id string, domains, subdomains []string) error {
	if len(subdomains) == 0 {
		return nil // Don't cache empty results
	}

	domainHash := c.generateDomainHash(domains)
	domainsJSON, _ := json.Marshal(domains)
	subdomainsJSON, _ := json.Marshal(subdomains)

	_, err := c.db.Exec(`
		INSERT OR REPLACE INTO scans(id, domain_hash, domains, subdomains, timestamp, ttl) 
		VALUES(?, ?, ?, ?, ?, ?)`,
		id,
		domainHash,
		string(domainsJSON),
		string(subdomainsJSON),
		time.Now().Unix(),
		86400, // 24 hours TTL
	)
	return err
}

// Load attempts to retrieve cached results for the given domains
func (c *Cache) Load(domains []string) ([]string, bool, error) {
	domainHash := c.generateDomainHash(domains)
	
	row := c.db.QueryRow(`
		SELECT subdomains, timestamp, ttl 
		FROM scans 
		WHERE domain_hash = ? AND (timestamp + ttl) > ?`,
		domainHash,
		time.Now().Unix(),
	)
	
	var subdomainsJSON string
	var timestamp, ttl int64
	
	err := row.Scan(&subdomainsJSON, &timestamp, &ttl)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, false, nil
		}
		return nil, false, err
	}
	
	var subdomains []string
	if err := json.Unmarshal([]byte(subdomainsJSON), &subdomains); err != nil {
		return nil, false, err
	}
	
	// Filter subdomains to only include those that actually belong to the requested domains
	var filteredSubdomains []string
	for _, subdomain := range subdomains {
		for _, domain := range domains {
			if c.subdomainBelongsToDomain(subdomain, domain) {
				filteredSubdomains = append(filteredSubdomains, subdomain)
				break
			}
		}
	}
	
	return filteredSubdomains, true, nil
}

// subdomainBelongsToDomain checks if a subdomain belongs to a given domain
func (c *Cache) subdomainBelongsToDomain(subdomain, domain string) bool {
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

// SaveWithMerge saves results and merges with existing cache intelligently
func (c *Cache) SaveWithMerge(id string, domains, newSubdomains []string) error {
	if len(newSubdomains) == 0 {
		return nil
	}

	domainHash := c.generateDomainHash(domains)
	
	// Load existing subdomains
	existingSubdomains, found, err := c.Load(domains)
	if err != nil {
		return err
	}
	
	// Merge and deduplicate
	subdomainSet := make(map[string]bool)
	
	// Add existing subdomains
	if found {
		for _, subdomain := range existingSubdomains {
			subdomainSet[subdomain] = true
		}
	}
	
	// Add new subdomains
	for _, subdomain := range newSubdomains {
		subdomainSet[subdomain] = true
	}
	
	// Convert back to slice
	var allSubdomains []string
	for subdomain := range subdomainSet {
		allSubdomains = append(allSubdomains, subdomain)
	}
	
	// Sort for consistency
	sort.Strings(allSubdomains)
	
	domainsJSON, _ := json.Marshal(domains)
	subdomainsJSON, _ := json.Marshal(allSubdomains)

	_, err = c.db.Exec(`
		INSERT OR REPLACE INTO scans(id, domain_hash, domains, subdomains, timestamp, ttl) 
		VALUES(?, ?, ?, ?, ?, ?)`,
		id,
		domainHash,
		string(domainsJSON),
		string(subdomainsJSON),
		time.Now().Unix(),
		86400, // 24 hours TTL
	)
	return err
}

// GetCacheInfo returns information about cached scans
func (c *Cache) GetCacheInfo() ([]ScanResult, error) {
	rows, err := c.db.Query(`
		SELECT id, domains, subdomains, timestamp, ttl 
		FROM scans 
		WHERE (timestamp + ttl) > ? 
		ORDER BY timestamp DESC 
		LIMIT 50`,
		time.Now().Unix(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	
	var results []ScanResult
	for rows.Next() {
		var r ScanResult
		var domainsJSON, subdomainsJSON string
		var timestamp, ttl int64
		
		err := rows.Scan(&r.ID, &domainsJSON, &subdomainsJSON, &timestamp, &ttl)
		if err != nil {
			continue
		}
		
		json.Unmarshal([]byte(domainsJSON), &r.Domains)
		json.Unmarshal([]byte(subdomainsJSON), &r.Subdomains)
		r.Timestamp = time.Unix(timestamp, 0)
		r.TTL = ttl
		
		results = append(results, r)
	}
	
	return results, nil
}

// cleanupExpired removes expired cache entries
func (c *Cache) cleanupExpired() {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	
	for range ticker.C {
		_, err := c.db.Exec("DELETE FROM scans WHERE (timestamp + ttl) <= ?", time.Now().Unix())
		if err != nil {
			// Log error but don't crash
			continue
		}
	}
}

// ClearCache removes all cached entries
func (c *Cache) ClearCache() error {
	_, err := c.db.Exec("DELETE FROM scans")
	return err
}

// GetStats returns cache statistics
func (c *Cache) GetStats() (map[string]interface{}, error) {
	var total, active int
	
	err := c.db.QueryRow("SELECT COUNT(*) FROM scans").Scan(&total)
	if err != nil {
		return nil, err
	}
	
	err = c.db.QueryRow("SELECT COUNT(*) FROM scans WHERE (timestamp + ttl) > ?", time.Now().Unix()).Scan(&active)
	if err != nil {
		return nil, err
	}
	
	return map[string]interface{}{
		"total_entries":  total,
		"active_entries": active,
		"expired_entries": total - active,
	}, nil
}