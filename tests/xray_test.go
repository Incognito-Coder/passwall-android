package tests

import (
	"encoding/json"
	"testing"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/protocol"
	"passwall-droid/internal/xray"
)

func TestBuildRuntimeConfigStandalone(t *testing.T) {
	node, err := protocol.ParseShareURI("vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.myserver.org:80?type=ws&security=none&path=%2Fws#PlainWS", "manual")
	if err != nil {
		t.Fatalf("ParseShareURI failed: %v", err)
	}

	st := domain.PanelState{
		ProxyMode:          "rule",
		ActiveNode:         node.ID,
		LocalhostProxy:     true,
		AllowInsecureVless: true,
		DNS: domain.DNSConfig{
			RemoteDNS:           "https://dns.google/dns-query",
			DirectDNS:           "1.1.1.1",
			DirectQueryStrategy: "UseIPv4",
			RemoteQueryStrategy: "UseIPv6",
		},
		Nodes: []domain.NodeProfile{node},
	}

	raw, err := xray.BuildRuntimeConfig([]byte(domain.DefaultBaseConfigJSON), st, true)
	if err != nil {
		t.Fatalf("BuildRuntimeConfig failed: %v", err)
	}

	var cfg map[string]interface{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("invalid runtime JSON: %v", err)
	}

	dnsCfg := cfg["dns"].(map[string]interface{})
	if dnsCfg["queryStrategy"] != "UseIP" {
		t.Errorf("expected combined top-level queryStrategy UseIP, got %v", dnsCfg["queryStrategy"])
	}

	foundBridge := false
	for _, item := range cfg["inbounds"].([]interface{}) {
		inb := item.(map[string]interface{})
		if inb["tag"] == "vless-plain-bridge-0" {
			foundBridge = true
			break
		}
	}
	if !foundBridge {
		t.Errorf("expected vless-plain-bridge-0 inbound when AllowInsecureVless=true")
	}
}
