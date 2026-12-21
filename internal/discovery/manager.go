package discovery

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

type Manager struct {
	cache       *Cache
	cachePath   string
	discoverers []Discoverer
}

func NewManager(
	cache *Cache,
	cachePath string,
	discoverers ...Discoverer,
) *Manager {
	return &Manager{
		cache:       cache,
		cachePath:   cachePath,
		discoverers: discoverers,
	}
}

// Cached returns servers previously discovered on the current network.
//
// It does not perform network discovery.
func (m *Manager) Cached() ([]Server, error) {
	if m.cache == nil {
		return nil, errors.New("discovery cache is nil")
	}

	networkID, err := CurrentNetworkID()
	if err != nil {
		return nil, fmt.Errorf("get current network ID: %w", err)
	}

	return m.cache.Get(networkID), nil
}

// Discover runs all registered discoverers concurrently.
//
// Successful results are merged and saved to the cache associated with
// the current network ID.
//
// If one discoverer fails, results from other discoverers are retained.
// The returned error contains all discovery or cache errors.
func (m *Manager) Discover(
	timeout time.Duration,
) ([]Server, error) {
	if m.cache == nil {
		return nil, errors.New("discovery cache is nil")
	}

	if len(m.discoverers) == 0 {
		return nil, errors.New("no discoverers configured")
	}

	networkID, err := CurrentNetworkID()
	if err != nil {
		return nil, fmt.Errorf("get current network ID: %w", err)
	}

	type discoverResult struct {
		servers []Server
		err     error
	}

	results := make(chan discoverResult, len(m.discoverers))

	var workers sync.WaitGroup

	for _, discoverer := range m.discoverers {
		if discoverer == nil {
			continue
		}

		workers.Add(1)

		go func(d Discoverer) {
			defer workers.Done()

			servers, err := d.Discover(timeout)

			results <- discoverResult{
				servers: servers,
				err:     err,
			}
		}(discoverer)
	}

	go func() {
		workers.Wait()
		close(results)
	}()

	var (
		servers []Server
		errs    []error
	)

	for result := range results {
		if result.err != nil {
			errs = append(errs, result.err)
		}

		servers = append(servers, result.servers...)
	}

	servers = mergeServers(servers)

	for i := range servers {
		servers[i].LastSeen = time.Now()

		if err := m.cache.Upsert(networkID, servers[i]); err != nil {
			errs = append(errs, fmt.Errorf(
				"update discovery cache: %w",
				err,
			))
		}
	}

	if len(servers) > 0 && m.cachePath != "" {
		if err := m.cache.Save(m.cachePath); err != nil {
			errs = append(errs, fmt.Errorf(
				"save discovery cache: %w",
				err,
			))
		}
	}

	return servers, errors.Join(errs...)
}

// mergeServers removes duplicate endpoints.
//
// Endpoint identity consists of Host, IP, and Port.
func mergeServers(servers []Server) []Server {
	merged := make(map[string]Server, len(servers))

	for _, server := range servers {
		key := serverKey(server)

		existing, found := merged[key]
		if !found {
			merged[key] = server
			continue
		}

		if existing.Name == "" {
			existing.Name = server.Name
		}

		if existing.Host == "" {
			existing.Host = server.Host
		}

		if existing.IP == nil {
			existing.IP = server.IP
		}

		if existing.Source == "" {
			existing.Source = server.Source
		}

		merged[key] = existing
	}

	result := make([]Server, 0, len(merged))

	for _, server := range merged {
		result = append(result, server)
	}

	sort.Slice(result, func(i, j int) bool {
		return serverKey(result[i]) < serverKey(result[j])
	})

	return result
}
