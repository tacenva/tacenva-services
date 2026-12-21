package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

var ErrNetworkIDUnavailable = errors.New("network ID is unavailable")

// CurrentNetworkID returns a stable identifier for the currently active
// network interfaces.
//
// The identifier is calculated from active, non-loopback interfaces and
// their normalized network CIDRs.
//
// Interface names and CIDRs are sorted before hashing so the result does
// not depend on the order returned by the operating system.
//
// Link-local addresses are ignored because they are not useful for
// identifying the connected network.
//
// VPN interfaces are included when they are active.
func CurrentNetworkID() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("list network interfaces: %w", err)
	}

	var networks []string

	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, address := range addresses {
			network, ok := address.(*net.IPNet)
			if !ok || network.IP == nil {
				continue
			}

			ip := network.IP

			if ip.IsLoopback() ||
				ip.IsLinkLocalUnicast() ||
				ip.IsLinkLocalMulticast() {
				continue
			}

			ones, bits := network.Mask.Size()
			if ones < 0 || bits <= 0 {
				continue
			}

			normalizedIP := ip.Mask(network.Mask)
			if normalizedIP == nil {
				continue
			}

			cidr := fmt.Sprintf("%s/%d", normalizedIP.String(), ones)

			networks = append(
				networks,
				iface.Name+":"+cidr,
			)
		}
	}

	if len(networks) == 0 {
		return "", ErrNetworkIDUnavailable
	}

	sort.Strings(networks)

	// Remove duplicate interface/CIDR entries.
	networks = uniqueStrings(networks)

	networkData := strings.Join(networks, "|")
	hash := sha256.Sum256([]byte(networkData))

	return hex.EncodeToString(hash[:]), nil
}

func uniqueStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}

	result := values[:1]

	for _, value := range values[1:] {
		if value == result[len(result)-1] {
			continue
		}

		result = append(result, value)
	}

	return result
}
