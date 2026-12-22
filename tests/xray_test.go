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

	// Verify legacy vnext/servers outbounds stored in state or base config are normalized to flat settings.
	legacyState := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "legacy-ss",
		DNS:        st.DNS,
		Nodes: []domain.NodeProfile{
			{
				ID:       "legacy-ss",
				Name:     "LegacySS",
				Protocol: "shadowsocks",
				Address:  "ss.legacy.org",
				Port:     8388,
				Outbound: map[string]interface{}{
					"tag":      "proxy",
					"protocol": "shadowsocks",
					"settings": map[string]interface{}{
						"servers": []interface{}{
							map[string]interface{}{
								"address":  "ss.legacy.org",
								"port":     8388,
								"method":   "aes-256-gcm",
								"password": "secret",
							},
						},
					},
				},
			},
		},
	}
	rawSS, err := xray.BuildRuntimeConfig([]byte(domain.DefaultBaseConfigJSON), legacyState, true)
	if err != nil {
		t.Fatalf("BuildRuntimeConfig legacy-ss failed: %v", err)
	}
	var ssCfg map[string]interface{}
	if err := json.Unmarshal(rawSS, &ssCfg); err != nil {
		t.Fatalf("invalid runtime JSON: %v", err)
	}
	for _, obRaw := range ssCfg["outbounds"].([]interface{}) {
		ob := obRaw.(map[string]interface{})
		if ob["tag"] == "proxy" {
			set := ob["settings"].(map[string]interface{})
			if _, hasServers := set["servers"]; hasServers {
				t.Errorf("expected legacy servers normalized away in runtime config, got: %v", set)
			}
			if set["address"] != "ss.legacy.org" || set["method"] != "aes-256-gcm" || set["password"] != "secret" {
				t.Errorf("unexpected flat ss runtime settings: %v", set)
			}
		}
	}
}
