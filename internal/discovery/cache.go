package discovery

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrEmptyFingerprint = errors.New("network fingerprint cannot be empty")
	ErrInvalidServer    = errors.New("invalid server endpoint")
)

type Cache struct {
	mu     sync.RWMutex
	saveMu sync.Mutex

	Networks map[string][]Server `json:"networks"`
}

// NewCache creates an empty discovery cache.
func NewCache() *Cache {
	return &Cache{
		Networks: make(map[string][]Server),
	}
}

// Load reads the discovery cache from a JSON file.
// If the file does not exist, an empty cache is returned.
func Load(path string) (*Cache, error) {
	cache := NewCache()

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cache, nil
		}

		return nil, err
	}

	var stored struct {
		Networks map[string][]Server `json:"networks"`
	}

	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, err
	}

	if stored.Networks != nil {
		cache.Networks = stored.Networks
	}

	return cache, nil
}

// Get returns cached servers for a network fingerprint.
// The returned servers are copies, so callers cannot modify the cache.
func (c *Cache) Get(fingerprint string) []Server {
	c.mu.RLock()
	defer c.mu.RUnlock()

	servers := c.Networks[fingerprint]

	result := make([]Server, len(servers))
	copy(result, servers)

	for i := range result {
		result[i].IP = append(net.IP(nil), result[i].IP...)
	}

	return result
}

// Upsert inserts or updates a server.
//
// The endpoint identity consists of Host, IP, and Port.
// Source is metadata and is not part of the identity.
func (c *Cache) Upsert(
	fingerprint string,
	server Server,
) error {
	if fingerprint == "" {
		return ErrEmptyFingerprint
	}

	if server.Host == "" ||
		server.Port < 1 ||
		server.Port > 65535 {
		return ErrInvalidServer
	}

	server.Host = normalizeHost(server.Host)
	server.IP = append(net.IP(nil), server.IP...)

	if server.LastSeen.IsZero() {
		server.LastSeen = time.Now()
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.Networks == nil {
		c.Networks = make(map[string][]Server)
	}

	servers := c.Networks[fingerprint]
	key := serverKey(server)

	for i := range servers {
		if serverKey(servers[i]) == key {
			servers[i] = server
			c.Networks[fingerprint] = servers
			return nil
		}
	}

	c.Networks[fingerprint] = append(servers, server)

	return nil
}

// Remove deletes a server from a network cache.
func (c *Cache) Remove(
	fingerprint string,
	server Server,
) {
	c.mu.Lock()
	defer c.mu.Unlock()

	servers := c.Networks[fingerprint]
	key := serverKey(server)

	for i := range servers {
		if serverKey(servers[i]) == key {
			servers = append(servers[:i], servers[i+1:]...)
			break
		}
	}

	if len(servers) == 0 {
		delete(c.Networks, fingerprint)
		return
	}

	c.Networks[fingerprint] = servers
}

// RemoveNetwork removes all cached servers belonging to a network.
func (c *Cache) RemoveNetwork(fingerprint string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	delete(c.Networks, fingerprint)
}

// Save writes the cache using an atomic file replacement.
//
// The temporary file is created in the same directory
// to ensure that rename happens on the same filesystem.
func (c *Cache) Save(path string) error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	c.mu.RLock()

	stored := struct {
		Networks map[string][]Server `json:"networks"`
	}{
		Networks: make(map[string][]Server, len(c.Networks)),
	}

	for fingerprint, servers := range c.Networks {
		copied := make([]Server, len(servers))
		copy(copied, servers)

		for i := range copied {
			copied[i].IP = append(net.IP(nil), copied[i].IP...)
		}

		stored.Networks[fingerprint] = copied
	}

	c.mu.RUnlock()

	// Sort endpoints for deterministic JSON output.
	for fingerprint := range stored.Networks {
		sort.Slice(stored.Networks[fingerprint], func(i, j int) bool {
			return serverKey(stored.Networks[fingerprint][i]) <
				serverKey(stored.Networks[fingerprint][j])
		})
	}

	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)

	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	temp, err := os.CreateTemp(dir, ".discovery-*.tmp")
	if err != nil {
		return err
	}

	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return err
	}

	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}

	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}

	if err := temp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tempPath, path); err != nil {
		return err
	}

	return nil
}

// serverKey creates a stable key for an endpoint.
func serverKey(server Server) string {
	return strings.Join([]string{
		normalizeHost(server.Host),
		normalizeIP(server.IP),
		strconv.Itoa(server.Port),
	}, "|")
}

// normalizeHost removes trailing dots and normalizes hostname casing.
func normalizeHost(host string) string {
	return strings.ToLower(
		strings.TrimSuffix(
			strings.TrimSpace(host),
			".",
		),
	)
}

// normalizeIP returns a canonical IP representation.
func normalizeIP(ip net.IP) string {
	if ip == nil {
		return ""
	}

	return ip.String()
}
