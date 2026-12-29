package vpn

import (
	"encoding/json"
	"fmt"

	"github.com/tacenva/tacenva-core/debug"
)

const (
	DiscoveryPort = 49154

	Magic       = "tacenva-daemon-vpn-discovery"
	LegacyMagic = "tacpassd-vpn-discovery"

	Version = 1
)

type Request struct {
	Magic   string `json:"magic"`
	Version int    `json:"version"`
}

type Response struct {
	Magic    string `json:"magic"`
	Version  int    `json:"version"`
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
}

func encodeRequest(magic string) ([]byte, error) {
	return json.Marshal(Request{
		Magic:   magic,
		Version: Version,
	})
}

func decodeResponse(data []byte) (Response, error) {
	var response Response

	if err := json.Unmarshal(data, &response); err != nil {
		return response, err
	}

	debug.LogJSON("data response vpn", response)

	if response.Magic != Magic && response.Magic != LegacyMagic {
		return response, fmt.Errorf("invalid discovery magic")
	}

	if response.Version != Version {
		return response, fmt.Errorf("unsupported discovery version")
	}

	if response.Hostname == "" {
		return response, fmt.Errorf("empty hostname")
	}

	if response.Port < 1 || response.Port > 65535 {
		return response, fmt.Errorf("invalid server port")
	}

	return response, nil
}
