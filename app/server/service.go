package server

import (
	"errors"
	"time"

	"github.com/tacenva/tacenva-services/internal/discovery"
)

var ErrDiscoveryUnavailable = errors.New("server discovery is unavailable")

type Server = discovery.Server

type Service struct {
	discovery *discovery.Manager
}

func NewService(manager *discovery.Manager) *Service {
	return &Service{
		discovery: manager,
	}
}

// Cached returns servers previously discovered on the current network.
// It does not perform network discovery.
func (s *Service) Cached() ([]Server, error) {
	if s.discovery == nil {
		return nil, ErrDiscoveryUnavailable
	}

	return s.discovery.Cached()
}

// Discover performs network discovery on demand
// and caches the results for the current network.
func (s *Service) Discover(
	timeout time.Duration,
) ([]Server, error) {
	if s.discovery == nil {
		return nil, ErrDiscoveryUnavailable
	}

	return s.discovery.Discover(timeout)
}
