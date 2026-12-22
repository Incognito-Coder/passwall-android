package tests

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"passwall-droid/internal/domain"
)

func TestDecodeBase64Flexible(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "standard padded",
			input:    base64.StdEncoding.EncodeToString([]byte("hello world")),
			expected: "hello world",
		},
		{
			name:     "unpadded",
			input:    base64.RawStdEncoding.EncodeToString([]byte("testing 12345")),
			expected: "testing 12345",
		},
		{
			name:     "url safe characters with whitespace",
			input:    "  " + base64.RawURLEncoding.EncodeToString([]byte("url-safe+bytes_test")) + "  \n",
			expected: "url-safe+bytes_test",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := domain.DecodeBase64Flexible(tc.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tc.expected {
				t.Errorf("got %q, expected %q", string(got), tc.expected)
			}
		})
	}
}

func TestExtractHost(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"tcp://1.1.1.1", "1.1.1.1"},
		{"tcp://1.1.1.1:53", "1.1.1.1"},
		{"https://dns.google/dns-query", "dns.google"},
		{"https://1.1.1.1:443/dns-query", "1.1.1.1"},
		{"223.5.5.5", "223.5.5.5"},
		{"10.202.10.202:53", "10.202.10.202"},
		{"77.88.8.8", "77.88.8.8"},
		{"  tcp://8.8.8.8  ", "8.8.8.8"},
	}

	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			got := domain.ExtractHost(tc.input)
			if got != tc.expected {
				t.Errorf("ExtractHost(%q) = %q, expected %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestDefaultBaseConfigJSONValid(t *testing.T) {
	var cfg map[string]interface{}
	if err := json.Unmarshal([]byte(domain.DefaultBaseConfigJSON), &cfg); err != nil {
		t.Fatalf("DefaultBaseConfigJSON is not valid JSON: %v", err)
	}

	outbounds, ok := cfg["outbounds"].([]interface{})
	if !ok {
		t.Fatalf("outbounds not found in default config")
	}
	var directOb, proxyOb, blockOb map[string]interface{}
	for _, ob := range outbounds {
		m := ob.(map[string]interface{})
		switch m["tag"] {
		case "direct":
			directOb = m
		case "proxy":
			proxyOb = m
		case "block":
			blockOb = m
		}
	}
	if directOb == nil {
		t.Fatalf("direct outbound not found")
	}
	if settings, ok := directOb["settings"].(map[string]interface{}); ok {
		if _, exists := settings["domainStrategy"]; exists {
			t.Errorf("DefaultBaseConfigJSON has deprecated freedom.domainStrategy in settings")
		}
	}
	if proxyOb == nil {
		t.Fatalf("proxy outbound not found")
	}
	if pSettings, ok := proxyOb["settings"].(map[string]interface{}); !ok {
		t.Fatalf("proxy outbound settings missing")
	} else {
		if _, hasVnext := pSettings["vnext"]; hasVnext {
			t.Errorf("DefaultBaseConfigJSON proxy outbound must use flat settings without vnext")
		}
		if pSettings["address"] == "" || pSettings["id"] == "" || pSettings["encryption"] != "none" {
			t.Errorf("DefaultBaseConfigJSON proxy flat settings missing expected fields: %v", pSettings)
		}
	}
	if blockOb == nil || blockOb["protocol"] != "freedom" {
		t.Errorf("DefaultBaseConfigJSON block outbound should use freedom firewall instead of deprecated blackhole, got: %v", blockOb)
	}
}

func TestIsPrivateOrLocalAddress(t *testing.T) {
	privateCases := []string{
		"127.0.0.1", "10.0.0.5", "172.16.10.1", "192.168.1.100", "169.254.1.1",
		"::1", "fc00::1", "fe80::1",
		"localhost", "mybox.local", "gateway.lan", "vpn.internal", "app.home.arpa", "myhost",
	}
	for _, addr := range privateCases {
		if !domain.IsPrivateOrLocalAddress(addr) {
			t.Errorf("expected %q to be treated as private/local address", addr)
		}
	}

	publicCases := []string{
		"1.2.3.4", "198.51.100.25", "2001:4860:4860::8888",
		"vpn.myserver.org", "cdn.cloudflare-site.net",
	}
	for _, addr := range publicCases {
		if domain.IsPrivateOrLocalAddress(addr) {
			t.Errorf("expected %q to require transport security (public address)", addr)
		}
	}
}

func TestGeoPresetNormalizationAndLookup(t *testing.T) {
	if got := domain.NormalizeGeoPresetID("iran"); got != "chocolate4u" {
		t.Errorf("expected 'iran' alias to normalize to chocolate4u, got %q", got)
	}
	if got := domain.NormalizeGeoPresetID("FDeghy"); got != "fdeghy" {
		t.Errorf("expected 'FDeghy' to normalize to fdeghy, got %q", got)
	}
	if got := domain.NormalizeGeoPresetID("v2fly"); got != "loyalsoldier" {
		t.Errorf("expected 'v2fly' alias to normalize to loyalsoldier, got %q", got)
	}
	if got := domain.NormalizeGeoPresetID("unknown"); got != "" {
		t.Errorf("expected unknown preset to normalize to empty string, got %q", got)
	}

	pFdeghy, ok := domain.LookupGeoPreset("fdeghy")
	if !ok || !strings.Contains(pFdeghy.GeoIPURL, "FDeghy/Iran-v2ray-rules") || !strings.Contains(pFdeghy.GeoSiteURL, "FDeghy/Iran-v2ray-rules") {
		t.Fatalf("unexpected fdeghy preset: %+v (ok=%v)", pFdeghy, ok)
	}
	pChoco, ok := domain.LookupGeoPreset("chocolate4u")
	if !ok || !strings.Contains(pChoco.GeoIPURL, "Chocolate4U/Iran-v2ray-rules") || !strings.Contains(pChoco.GeoSiteURL, "Chocolate4U/Iran-v2ray-rules") {
		t.Fatalf("unexpected chocolate4u preset: %+v (ok=%v)", pChoco, ok)
	}
}
