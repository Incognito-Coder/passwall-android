package tests

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"passwall-droid/internal/app"
	"passwall-droid/internal/domain"
	"passwall-droid/internal/protocol"
	"passwall-droid/internal/sys"
)

func TestPrepareRuntimeConfigRoutingModes(t *testing.T) {
	setupIsolatedTestEnv(t)

	baseContent := `{
		"inbounds": [
			{
				"tag": "tproxy-in",
				"listen": "127.0.0.1",
				"port": 12345,
				"protocol": "dokodemo-door",
				"streamSettings": {"sockopt": {"tproxy": "tproxy"}}
			}
		],
		"outbounds": [
			{"tag": "proxy", "protocol": "vless"},
			{"tag": "direct", "protocol": "freedom"}
		],
		"routing": {"domainStrategy": "IPIfNonMatch", "rules": []}
	}`
	if err := os.WriteFile(app.BaseConfig, []byte(baseContent), 0644); err != nil {
		t.Fatalf("failed to write base config: %v", err)
	}

	testNode := domain.NodeProfile{
		ID:       "node-domain-1",
		Name:     "DomainNode",
		Protocol: "vless",
		Address:  "myproxy.vpnserver.com",
		Port:     443,
		Outbound: map[string]interface{}{"tag": "proxy", "protocol": "vless"},
	}

	t.Run("Rule Mode with Active Domain Node", func(t *testing.T) {
		st := domain.PanelState{
			ProxyMode:  "rule",
			ActiveNode: "node-domain-1",
			DNS: domain.DNSConfig{
				RemoteDNS:     "tcp://1.1.1.1",
				DirectDNS:     "10.202.10.202",
				QueryStrategy: "UseIPv4",
			},
			Nodes: []domain.NodeProfile{testNode},
		}
		if err := app.SaveState(st); err != nil {
			t.Fatalf("SaveState failed: %v", err)
		}
		if err := app.PrepareRuntimeConfig(true); err != nil {
			t.Fatalf("PrepareRuntimeConfig failed: %v", err)
		}

		data, err := os.ReadFile(app.RuntimeConfig)
		if err != nil {
			t.Fatalf("read runtime config failed: %v", err)
		}
		var cfg map[string]interface{}
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("unmarshal runtime config failed: %v", err)
		}

		tproxyIn := cfg["inbounds"].([]interface{})[0].(map[string]interface{})
		if tproxyIn["listen"] != "0.0.0.0" {
			t.Errorf("expected tproxy-in listen 0.0.0.0, got %v", tproxyIn["listen"])
		}

		var directOb map[string]interface{}
		for _, ob := range cfg["outbounds"].([]interface{}) {
			if m := ob.(map[string]interface{}); m["tag"] == "direct" {
				directOb = m
				break
			}
		}
		if directOb == nil {
			t.Fatalf("direct outbound not found")
		}
		sockopt := directOb["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
		if int(sockopt["mark"].(float64)) != domain.BypassMark {
			t.Errorf("expected bypass mark %d, got %v", domain.BypassMark, sockopt["mark"])
		}

		dnsCfg := cfg["dns"].(map[string]interface{})
		if dnsCfg["queryStrategy"] != "UseIPv4" {
			t.Errorf("expected queryStrategy UseIPv4, got %v", dnsCfg["queryStrategy"])
		}
		domains := dnsCfg["servers"].([]interface{})[0].(map[string]interface{})["domains"].([]interface{})
		var foundNodeDomain, foundCategoryIR bool
		for _, d := range domains {
			if d == "myproxy.vpnserver.com" {
				foundNodeDomain = true
			}
			if d == "geosite:category-ir" {
				foundCategoryIR = true
			}
		}
		if !foundNodeDomain || !foundCategoryIR {
			t.Errorf("expected node domain and geosite:category-ir in direct DNS domains: %v", domains)
		}

		rules := cfg["routing"].(map[string]interface{})["rules"].([]interface{})
		var foundDNSOut, foundDirectDNSRule, foundNodeDomainRule, foundCategoryIRRule bool
		for _, r := range rules {
			rm := r.(map[string]interface{})
			if rm["outboundTag"] == "dns-out" {
				foundDNSOut = true
			}
			if ips, ok := rm["ip"].([]interface{}); ok {
				for _, ip := range ips {
					if ip == "10.202.10.202" && rm["outboundTag"] == "direct" && rm["port"] == "53" {
						foundDirectDNSRule = true
					}
				}
			}
			if doms, ok := rm["domain"].([]interface{}); ok {
				for _, dom := range doms {
					if dom == "myproxy.vpnserver.com" && rm["outboundTag"] == "direct" {
						foundNodeDomainRule = true
					}
					if dom == "geosite:category-ir" && rm["outboundTag"] == "direct" {
						foundCategoryIRRule = true
					}
				}
			}
		}
		if !foundDNSOut || !foundDirectDNSRule || !foundNodeDomainRule || !foundCategoryIRRule {
			t.Errorf("missing rule flags: dnsOut=%v directDNS=%v nodeDom=%v irDom=%v", foundDNSOut, foundDirectDNSRule, foundNodeDomainRule, foundCategoryIRRule)
		}
	})

	t.Run("Global Mode Routing", func(t *testing.T) {
		st := domain.PanelState{
			ProxyMode:  "global",
			ActiveNode: "node-domain-1",
			DNS:        domain.DNSConfig{RemoteDNS: "tcp://1.1.1.1", DirectDNS: "223.5.5.5", QueryStrategy: "UseIPv4"},
			Nodes:      []domain.NodeProfile{testNode},
		}
		_ = app.SaveState(st)
		if err := app.PrepareRuntimeConfig(true); err != nil {
			t.Fatalf("PrepareRuntimeConfig failed: %v", err)
		}
		data, _ := os.ReadFile(app.RuntimeConfig)
		var cfg map[string]interface{}
		_ = json.Unmarshal(data, &cfg)

		foundPrivateDirect := false
		for _, r := range cfg["routing"].(map[string]interface{})["rules"].([]interface{}) {
			rm := r.(map[string]interface{})
			if ips, ok := rm["ip"].([]interface{}); ok {
				for _, ip := range ips {
					if ip == "geoip:private" && rm["outboundTag"] == "direct" {
						foundPrivateDirect = true
					}
				}
			}
		}
		if !foundPrivateDirect {
			t.Error("expected geoip:private direct rule in global mode")
		}
	})

	t.Run("Direct Mode Routing", func(t *testing.T) {
		st := domain.PanelState{
			ProxyMode:  "direct",
			ActiveNode: "node-domain-1",
			DNS:        domain.DNSConfig{RemoteDNS: "tcp://1.1.1.1", DirectDNS: "223.5.5.5", QueryStrategy: "UseIPv4"},
			Nodes:      []domain.NodeProfile{testNode},
		}
		_ = app.SaveState(st)
		if err := app.PrepareRuntimeConfig(true); err != nil {
			t.Fatalf("PrepareRuntimeConfig failed: %v", err)
		}
		data, _ := os.ReadFile(app.RuntimeConfig)
		var cfg map[string]interface{}
		_ = json.Unmarshal(data, &cfg)

		rules := cfg["routing"].(map[string]interface{})["rules"].([]interface{})
		if rules[len(rules)-1].(map[string]interface{})["outboundTag"] != "direct" {
			t.Errorf("expected fallthrough outboundTag direct in direct mode")
		}
	})
}

func TestPrepareRuntimeConfigSocksInbound(t *testing.T) {
	setupIsolatedTestEnv(t)

	baseJSON := `{"inbounds":[{"tag":"tproxy-in","listen":"0.0.0.0","port":12345,"protocol":"dokodemo-door"}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	_ = os.WriteFile(app.BaseConfig, []byte(baseJSON), 0644)

	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}
	data, err := os.ReadFile(app.RuntimeConfig)
	if err != nil {
		t.Fatalf("failed to read runtime config: %v", err)
	}
	var generated map[string]interface{}
	if err := json.Unmarshal(data, &generated); err != nil {
		t.Fatalf("invalid runtime json: %v", err)
	}

	hasSocks := false
	for _, item := range generated["inbounds"].([]interface{}) {
		if inb, ok := item.(map[string]interface{}); ok && inb["tag"] == "socks-in" {
			hasSocks = true
			if inb["listen"] != "127.0.0.1" || int(inb["port"].(float64)) != 10808 {
				t.Errorf("socks-in config mismatch: listen=%v port=%v", inb["listen"], inb["port"])
			}
		}
	}
	if !hasSocks {
		t.Errorf("expected socks-in inbound added to generated runtime config")
	}
}

func TestDirectDNSCloudflareUDPWithRemoteDNSTCP(t *testing.T) {
	setupIsolatedTestEnv(t)

	baseJSON := `{"inbounds":[{"tag":"tproxy-in","listen":"0.0.0.0","port":12345,"protocol":"dokodemo-door"}],"outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}`
	_ = os.WriteFile(app.BaseConfig, []byte(baseJSON), 0644)

	st := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "node1",
		DNS:        domain.DNSConfig{RemoteDNS: "tcp://1.1.1.1", DirectDNS: "1.1.1.1", QueryStrategy: "UseIPv4"},
		Nodes: []domain.NodeProfile{
			{ID: "node1", Name: "Node1", Protocol: "vless", Address: "proxy.server.com", Port: 443, Outbound: map[string]interface{}{"tag": "proxy", "protocol": "vless"}},
		},
	}
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}

	data, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(data, &cfg)

	servers := cfg["dns"].(map[string]interface{})["servers"].([]interface{})
	if servers[0].(map[string]interface{})["address"] != "1.1.1.1" || servers[1].(map[string]interface{})["address"] != "tcp://1.1.1.1" {
		t.Errorf("unexpected DNS servers order: %v", servers)
	}

	foundDirectUDP53 := false
	for _, r := range cfg["routing"].(map[string]interface{})["rules"].([]interface{}) {
		rm := r.(map[string]interface{})
		if rm["outboundTag"] == "direct" && rm["port"] == "53" {
			if ips, ok := rm["ip"].([]interface{}); ok && len(ips) == 1 && ips[0] == "1.1.1.1" && rm["network"] == "udp" {
				foundDirectUDP53 = true
			}
		}
	}
	if !foundDirectUDP53 {
		t.Errorf("expected direct UDP/53 rule for 1.1.1.1")
	}
}

func TestProxyOutboundSockoptMark(t *testing.T) {
	setupIsolatedTestEnv(t)

	_ = os.WriteFile(app.BaseConfig, []byte(`{"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[]}}`), 0644)
	st := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "hy-1",
		Nodes: []domain.NodeProfile{
			{
				ID: "hy-1", Name: "HyNode", Protocol: "hysteria2", Address: "198.51.100.10", Port: 443,
				Outbound: map[string]interface{}{"tag": "proxy", "protocol": "hysteria", "streamSettings": map[string]interface{}{"network": "hysteria"}},
			},
		},
	}
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}

	data, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(data, &cfg)

	var proxyOb map[string]interface{}
	for _, ob := range cfg["outbounds"].([]interface{}) {
		if m := ob.(map[string]interface{}); m["tag"] == "proxy" {
			proxyOb = m
			break
		}
	}
	if proxyOb == nil {
		t.Fatalf("expected proxy outbound in generated config")
	}
	sockopt := proxyOb["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
	if int(sockopt["mark"].(float64)) != domain.BypassMark {
		t.Errorf("expected proxy outbound mark %d, got %v", domain.BypassMark, sockopt["mark"])
	}
}

func TestInboundSniffingConfigured(t *testing.T) {
	setupIsolatedTestEnv(t)

	baseJSON := `{"inbounds":[{"tag":"tproxy-in","listen":"0.0.0.0","port":12345,"protocol":"dokodemo-door"}],"outbounds":[{"tag":"proxy","protocol":"vless"},{"tag":"direct","protocol":"freedom"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}`
	_ = os.WriteFile(app.BaseConfig, []byte(baseJSON), 0644)

	st := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "node1",
		Nodes: []domain.NodeProfile{
			{ID: "node1", Name: "Node1", Protocol: "vless", Address: "1.2.3.4", Port: 443, Outbound: map[string]interface{}{"tag": "proxy", "protocol": "vless"}},
		},
	}
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}

	data, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(data, &cfg)

	var tproxyIn, socksIn map[string]interface{}
	for _, inb := range cfg["inbounds"].([]interface{}) {
		m := inb.(map[string]interface{})
		if m["tag"] == "tproxy-in" {
			tproxyIn = m
		}
		if m["tag"] == "socks-in" {
			socksIn = m
		}
	}
	if tproxyIn == nil || socksIn == nil {
		t.Fatalf("expected both tproxy-in and socks-in inbounds")
	}
	sniffT := tproxyIn["sniffing"].(map[string]interface{})
	if sniffT["enabled"] != true || sniffT["routeOnly"] != true {
		t.Errorf("expected sniffing enabled+routeOnly on tproxy-in, got %v", sniffT)
	}
	if sniffS := socksIn["sniffing"].(map[string]interface{}); sniffS["enabled"] != true {
		t.Errorf("expected sniffing enabled on socks-in, got %v", sniffS)
	}
	if s0 := cfg["dns"].(map[string]interface{})["servers"].([]interface{})[0].(map[string]interface{}); s0["skipFallback"] != true {
		t.Errorf("expected skipFallback true on direct DNS server")
	}
	if cfg["routing"].(map[string]interface{})["domainStrategy"] != "IPIfNonMatch" {
		t.Errorf("expected domainStrategy IPIfNonMatch")
	}
}

func TestFreedomDomainStrategyMigration(t *testing.T) {
	setupIsolatedTestEnv(t)

	baseJSON := `{
		"inbounds": [{"tag":"tproxy-in","listen":"0.0.0.0","port":12345,"protocol":"dokodemo-door"}],
		"outbounds": [
			{"tag":"proxy","protocol":"vless"},
			{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}
		],
		"routing": {"domainStrategy":"IPIfNonMatch","rules":[]}
	}`
	_ = os.WriteFile(app.BaseConfig, []byte(baseJSON), 0644)

	st := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "node1",
		Nodes: []domain.NodeProfile{
			{ID: "node1", Name: "Node1", Protocol: "vless", Address: "1.2.3.4", Port: 443, Outbound: map[string]interface{}{"tag": "proxy", "protocol": "vless"}},
		},
	}
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}

	data, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(data, &cfg)

	var directOb map[string]interface{}
	for _, ob := range cfg["outbounds"].([]interface{}) {
		if m := ob.(map[string]interface{}); m["tag"] == "direct" {
			directOb = m
			break
		}
	}
	if settings, ok := directOb["settings"].(map[string]interface{}); ok {
		if _, exists := settings["domainStrategy"]; exists {
			t.Errorf("deprecated freedom.domainStrategy should have been removed from settings")
		}
	}
	if sock := directOb["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{}); sock["domainStrategy"] != "UseIPv4" {
		t.Errorf("expected sockopt.domainStrategy 'UseIPv4', got %v", sock["domainStrategy"])
	}
}

func TestPrepareRuntimeConfigPreservesUserRules(t *testing.T) {
	setupIsolatedTestEnv(t)

	customBase := `{
		"inbounds": [{"tag": "tproxy-in", "listen": "0.0.0.0", "port": 12345, "protocol": "dokodemo-door"}],
		"outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}],
		"routing": {
			"domainStrategy": "IPIfNonMatch",
			"rules": [{"type": "field", "domain": ["customdomain.example.com"], "outboundTag": "proxy"}]
		}
	}`
	_ = os.WriteFile(app.BaseConfig, []byte(customBase), 0644)

	st := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "node1",
		Nodes: []domain.NodeProfile{
			{ID: "node1", Name: "Node1", Protocol: "vless", Address: "1.2.3.4", Port: 443, Outbound: map[string]interface{}{"tag": "proxy", "protocol": "vless"}},
		},
	}
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}

	data, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(data, &cfg)

	foundCustom := false
	for _, r := range cfg["routing"].(map[string]interface{})["rules"].([]interface{}) {
		rMap := r.(map[string]interface{})
		if domains, ok := rMap["domain"].([]interface{}); ok {
			for _, d := range domains {
				if d == "customdomain.example.com" && rMap["outboundTag"] == "proxy" {
					foundCustom = true
				}
			}
		}
	}
	if !foundCustom {
		t.Errorf("custom user domain routing rule was not preserved")
	}
}

func TestGoogleComRoutingAndDNSResolution(t *testing.T) {
	setupIsolatedTestEnv(t)

	st := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "node-google-test",
		DNS:        domain.DNSConfig{RemoteDNS: "tcp://1.1.1.1", DirectDNS: "223.5.5.5", QueryStrategy: "UseIPv4"},
		Nodes: []domain.NodeProfile{
			{
				ID: "node-google-test", Name: "Fast Node", Protocol: "vless", Address: "my-proxy.com", Port: 443,
				Outbound: map[string]interface{}{"tag": "proxy", "protocol": "vless", "settings": map[string]interface{}{}},
			},
		},
	}
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}

	data, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(data, &cfg)

	servers := cfg["dns"].(map[string]interface{})["servers"].([]interface{})
	if len(servers) < 2 {
		t.Fatalf("expected at least 2 dns servers, got %d", len(servers))
	}
	for i, s := range servers {
		if sMap, ok := s.(map[string]interface{}); ok {
			if doms, ok := sMap["domains"].([]interface{}); ok {
				for _, d := range doms {
					if d == "geosite:geolocation-!cn" {
						t.Fatalf("DNS server %d contains fatal tag geosite:geolocation-!cn", i)
					}
				}
			}
		}
	}

	hasDNSIn := false
	for _, inb := range cfg["inbounds"].([]interface{}) {
		if m := inb.(map[string]interface{}); m["tag"] == "dns-in" && m["port"].(float64) == 1053 {
			hasDNSIn = true
		}
	}
	if !hasDNSIn {
		t.Fatalf("dns-in inbound port 1053 not found")
	}

	var hasDNSInRouting, hasDirectDomestic, hasFallbackProxy bool
	for _, r := range cfg["routing"].(map[string]interface{})["rules"].([]interface{}) {
		rm := r.(map[string]interface{})
		if inTags, ok := rm["inboundTag"].([]interface{}); ok {
			for _, tag := range inTags {
				if tag == "dns-in" && rm["outboundTag"] == "dns-out" {
					hasDNSInRouting = true
				}
			}
		}
		if doms, ok := rm["domain"].([]interface{}); ok {
			for _, d := range doms {
				if (d == "domain:ir" || d == "geosite:ir") && rm["outboundTag"] == "direct" {
					hasDirectDomestic = true
				}
			}
		}
		if rm["network"] == "tcp,udp" && rm["outboundTag"] == "proxy" {
			hasFallbackProxy = true
		}
	}
	if !hasDNSInRouting || !hasDirectDomestic || !hasFallbackProxy {
		t.Errorf("missing rule flags: dnsIn=%v directDom=%v fallbackProxy=%v", hasDNSInRouting, hasDirectDomestic, hasFallbackProxy)
	}

	st.Nodes = nil
	st.ActiveNode = ""
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(false); err != nil {
		t.Fatalf("PrepareRuntimeConfig(redirect without nodes) failed: %v", err)
	}
	dataNoNode, _ := os.ReadFile(app.RuntimeConfig)
	var cfgNoNode map[string]interface{}
	_ = json.Unmarshal(dataNoNode, &cfgNoNode)
	rulesNoNode := cfgNoNode["routing"].(map[string]interface{})["rules"].([]interface{})
	if rulesNoNode[len(rulesNoNode)-1].(map[string]interface{})["outboundTag"] != "direct" {
		t.Errorf("expected fallthrough outbound direct when no nodes are imported")
	}
}

func TestPrepareRuntimeConfigGeoRulesCustomization(t *testing.T) {
	setupIsolatedTestEnv(t)

	bFalse, bTrue := false, true
	st := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "node-1",
		Nodes:      []domain.NodeProfile{{ID: "node-1", Name: "Test Node", Protocol: "vless", Address: "vpn.example.com", Port: 443}},
		DNS:        domain.DNSConfig{RemoteDNS: "tcp://1.1.1.1", DirectDNS: "1.1.1.1", QueryStrategy: "UseIPv4"},
		Geo: domain.GeoConfig{
			BypassIran: &bTrue, BypassCN: &bFalse, BlockAds: &bFalse,
			DirectDomains: []string{"custom-direct.org"}, DirectIPs: []string{"10.50.0.0/16"},
			ProxyDomains: []string{"force-proxy.org"}, ProxyIPs: []string{"93.184.216.34"},
			BlockDomains: []string{"custom-blocked.com"}, BlockIPs: []string{"198.51.100.88"},
		},
	}
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}

	raw, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(raw, &cfg)

	directDoms := cfg["dns"].(map[string]interface{})["servers"].([]interface{})[0].(map[string]interface{})["domains"].([]interface{})
	var hasCustomDirectDNS, hasCNDNS bool
	for _, d := range directDoms {
		if d == "custom-direct.org" {
			hasCustomDirectDNS = true
		}
		if d == "geosite:cn" {
			hasCNDNS = true
		}
	}
	if !hasCustomDirectDNS || hasCNDNS {
		t.Errorf("unexpected direct DNS domains: custom=%v cn=%v", hasCustomDirectDNS, hasCNDNS)
	}

	var (
		foundCustomDirectDom, foundCustomDirectIP bool
		foundForceProxyDom, foundForceProxyIP     bool
		foundCustomBlockDom, foundCustomBlockIP   bool
		foundDefaultAds, foundCNRoute             bool
	)
	for _, r := range cfg["routing"].(map[string]interface{})["rules"].([]interface{}) {
		rm := r.(map[string]interface{})
		tag := rm["outboundTag"]
		if doms, ok := rm["domain"].([]interface{}); ok {
			for _, d := range doms {
				switch d {
				case "custom-direct.org":
					if tag == "direct" {
						foundCustomDirectDom = true
					}
				case "force-proxy.org":
					if tag == "proxy" {
						foundForceProxyDom = true
					}
				case "custom-blocked.com":
					if tag == "block" {
						foundCustomBlockDom = true
					}
				case "geosite:category-ads-all":
					foundDefaultAds = true
				case "geosite:cn":
					foundCNRoute = true
				}
			}
		}
		if ips, ok := rm["ip"].([]interface{}); ok {
			for _, ip := range ips {
				if ip == "10.50.0.0/16" && tag == "direct" {
					foundCustomDirectIP = true
				}
				if ip == "93.184.216.34" && tag == "proxy" {
					foundForceProxyIP = true
				}
				if ip == "198.51.100.88" && tag == "block" {
					foundCustomBlockIP = true
				}
			}
		}
	}
	if !foundCustomDirectDom || !foundCustomDirectIP || !foundForceProxyDom || !foundForceProxyIP || !foundCustomBlockDom || !foundCustomBlockIP {
		t.Errorf("missing expected customized rules")
	}
	if foundDefaultAds || foundCNRoute {
		t.Errorf("disabled built-in rules leaked: ads=%v cn=%v", foundDefaultAds, foundCNRoute)
	}
}

func TestVlessSecurityBypassHelpersAndRuntimeBridge(t *testing.T) {
	setupIsolatedTestEnv(t)

	plainNode, err := protocol.ParseShareURI("vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.myserver.org:80?type=ws&security=none&path=%2Fws#PlainVless", "manual")
	if err != nil {
		t.Fatalf("ParseShareURI failed: %v", err)
	}
	st := domain.PanelState{
		ProxyMode:          "rule",
		ActiveNode:         plainNode.ID,
		AllowInsecureVless: false,
		LocalhostProxy:     true,
		Nodes:              []domain.NodeProfile{plainNode},
	}
	_ = app.SaveState(st)

	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}
	rawOff, _ := os.ReadFile(app.RuntimeConfig)
	var cfgOff map[string]interface{}
	_ = json.Unmarshal(rawOff, &cfgOff)
	for _, item := range cfgOff["inbounds"].([]interface{}) {
		inb := item.(map[string]interface{})
		if strings.HasPrefix(inb["tag"].(string), "vless-plain-bridge-") {
			t.Fatalf("did not expect bridge inbound when AllowInsecureVless is false")
		}
	}

	mux := app.BuildWebMux()
	rrSw := httptest.NewRecorder()
	mux.ServeHTTP(rrSw, httptest.NewRequest(http.MethodPost, "/api/vless_insecure", strings.NewReader(`{"allow_insecure_vless":true}`)))
	if rrSw.Code != http.StatusOK {
		t.Fatalf("POST /api/vless_insecure failed: %d %s", rrSw.Code, rrSw.Body.String())
	}

	rrSt := httptest.NewRecorder()
	mux.ServeHTTP(rrSt, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var stResp map[string]interface{}
	_ = json.Unmarshal(rrSt.Body.Bytes(), &stResp)
	if stResp["allow_insecure_vless"] != true || stResp["vless_insecure_needed"] != true {
		t.Errorf("unexpected status flags: allow=%v needed=%v", stResp["allow_insecure_vless"], stResp["vless_insecure_needed"])
	}

	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig with bypass failed: %v", err)
	}
	rawOn, _ := os.ReadFile(app.RuntimeConfig)
	var cfgOn map[string]interface{}
	_ = json.Unmarshal(rawOn, &cfgOn)

	var bridgeInbound map[string]interface{}
	for _, item := range cfgOn["inbounds"].([]interface{}) {
		if inb := item.(map[string]interface{}); inb["tag"] == "vless-plain-bridge-0" {
			bridgeInbound = inb
			break
		}
	}
	if bridgeInbound == nil {
		t.Fatalf("expected vless-plain-bridge-0 inbound in runtime config")
	}
	bSettings := bridgeInbound["settings"].(map[string]interface{})
	if bSettings["address"] != "vpn.myserver.org" || int(bSettings["port"].(float64)) != 80 {
		t.Errorf("unexpected bridge target: %+v", bSettings)
	}
	bridgePort := int(bridgeInbound["port"].(float64))

	var proxyOb map[string]interface{}
	for _, item := range cfgOn["outbounds"].([]interface{}) {
		if ob := item.(map[string]interface{}); ob["tag"] == "proxy" {
			proxyOb = ob
			break
		}
	}
	pSettings := proxyOb["settings"].(map[string]interface{})
	if _, hasVnext := pSettings["vnext"]; hasVnext {
		t.Errorf("expected flat proxy settings without vnext, got: %+v", pSettings)
	}
	if pSettings["address"] != "127.0.0.1" || int(pSettings["port"].(float64)) != bridgePort {
		t.Errorf("expected proxy outbound rewritten to 127.0.0.1:%d, got %+v", bridgePort, pSettings)
	}
	if pWS := proxyOb["streamSettings"].(map[string]interface{})["wsSettings"].(map[string]interface{}); pWS["host"] != "vpn.myserver.org" {
		t.Errorf("expected wsSettings.host preserved as vpn.myserver.org, got %v", pWS["host"])
	}

	if firstRule := cfgOn["routing"].(map[string]interface{})["rules"].([]interface{})[0].(map[string]interface{}); firstRule["outboundTag"] != "direct" {
		t.Errorf("expected first rule to route bridge to direct, got %+v", firstRule)
	}

	stSaved := app.LoadState()
	origSettings := stSaved.Nodes[0].Outbound["settings"].(map[string]interface{})
	if origSettings["address"] != "vpn.myserver.org" {
		t.Errorf("saved node outbound was mutated! got %v", origSettings["address"])
	}

	encNode, err := protocol.ParseShareURI("vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.myserver.org:80?encryption=mlkem768x25519plus.native.1rtt.abc&security=none#EncVless", "manual")
	if err != nil {
		t.Fatalf("ParseShareURI encrypted vless failed: %v", err)
	}
	if _, _, _, needs := protocol.VlessOutboundNeedsSecurityBypass(encNode.Outbound); needs {
		t.Errorf("expected VLESS with mlkem768 encryption not to require security bypass")
	}
	privNode, _ := protocol.ParseShareURI("vless://b831381d-6324-4d53-ad4f-8cda48b30811@192.168.1.50:80?security=none#PrivVless", "manual")
	if _, _, _, needs := protocol.VlessOutboundNeedsSecurityBypass(privNode.Outbound); needs {
		t.Errorf("expected VLESS on private IP 192.168.1.50 not to require security bypass")
	}
}

func TestPasswall2DirectAndRemoteQueryStrategies(t *testing.T) {
	setupIsolatedTestEnv(t)

	testNode := domain.NodeProfile{
		ID: "n1", Name: "Proxy1", Protocol: "vless", Address: "vpn.example.com", Port: 443,
		Outbound: map[string]interface{}{
			"tag":      "proxy",
			"protocol": "vless",
			"settings": map[string]interface{}{
				"vnext": []interface{}{
					map[string]interface{}{"address": "vpn.example.com", "port": 443, "users": []interface{}{map[string]interface{}{"id": "uuid", "encryption": "none"}}},
				},
			},
			"streamSettings": map[string]interface{}{"network": "tcp", "security": "tls"},
		},
	}

	st := domain.PanelState{
		ProxyMode:  "rule",
		ActiveNode: "n1",
		DNS: domain.DNSConfig{
			RemoteDNS:           "https://1.1.1.1/dns-query",
			DirectDNS:           "10.202.10.202",
			DirectQueryStrategy: "UseIPv6",
			RemoteQueryStrategy: "UseIPv4",
		},
		Nodes: []domain.NodeProfile{testNode},
	}
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(true); err != nil {
		t.Fatalf("PrepareRuntimeConfig: %v", err)
	}

	raw, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(raw, &cfg)

	dnsCfg := cfg["dns"].(map[string]interface{})
	if dnsCfg["queryStrategy"] != "UseIP" {
		t.Errorf("mixed direct=UseIPv6 + remote=UseIPv4 must yield top-level queryStrategy UseIP, got %v", dnsCfg["queryStrategy"])
	}
	servers := dnsCfg["servers"].([]interface{})
	if len(servers) != 2 {
		t.Fatalf("expected strictly 2 DNS servers, got %d: %v", len(servers), servers)
	}
	directSrv := servers[0].(map[string]interface{})
	remoteSrv := servers[1].(map[string]interface{})
	if directSrv["queryStrategy"] != "UseIPv6" || directSrv["skipFallback"] != true || directSrv["tag"] != "dns-direct" {
		t.Errorf("unexpected direct server[0]: %v", directSrv)
	}
	if remoteSrv["queryStrategy"] != "UseIPv4" || remoteSrv["finalQuery"] != true || remoteSrv["tag"] != "dns-remote" {
		t.Errorf("unexpected remote server[1]: %v", remoteSrv)
	}

	foundDirect := false
	for _, ob := range cfg["outbounds"].([]interface{}) {
		if m := ob.(map[string]interface{}); m["tag"] == "direct" {
			foundDirect = true
			if sock := m["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{}); sock["domainStrategy"] != "UseIPv6" {
				t.Errorf("expected direct outbound sockopt.domainStrategy UseIPv6, got %v", sock["domainStrategy"])
			}
		}
	}
	if !foundDirect {
		t.Fatal("direct outbound missing")
	}

	st.DNS.DirectQueryStrategy = "UseIPv6"
	st.DNS.RemoteQueryStrategy = "UseIPv6"
	_ = app.SaveState(st)
	_ = app.PrepareRuntimeConfig(true)
	raw, _ = os.ReadFile(app.RuntimeConfig)
	_ = json.Unmarshal(raw, &cfg)
	if cfg["dns"].(map[string]interface{})["queryStrategy"] != "UseIPv6" {
		t.Errorf("expected top-level queryStrategy UseIPv6 when both match")
	}

	_ = os.Remove(app.PersistStateFile)
	_ = os.WriteFile(app.StateFile, []byte(`{"dns":{"remote_dns":"tcp://8.8.8.8","direct_dns":"223.5.5.5","query_strategy":"UseIP"}}`), 0644)
	app.InvalidateStateCache()
	legacyLoaded := app.LoadState()
	if legacyLoaded.DNS.EffectiveDirectQueryStrategy() != "UseIP" || legacyLoaded.DNS.EffectiveRemoteQueryStrategy() != "UseIP" {
		t.Errorf("legacy QueryStrategy did not propagate: %+v", legacyLoaded.DNS)
	}
	if !legacyLoaded.DNS.IsDNSRedirect() {
		t.Errorf("expected DNSRedirect to default true for legacy state")
	}
}

func TestPasswall2DNSRedirectAndRoutingOptions(t *testing.T) {
	setupIsolatedTestEnv(t)

	boolFalse := false
	st := domain.PanelState{
		ProxyMode: "rule",
		DNS:       domain.DNSConfig{DNSRedirect: &boolFalse},
		Geo:       domain.GeoConfig{DomainStrategy: "IPOnDemand", DomainMatcher: "linear"},
	}
	_ = app.SaveState(st)
	_ = app.PrepareRuntimeConfig(true)

	raw, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(raw, &cfg)
	routing := cfg["routing"].(map[string]interface{})
	if routing["domainStrategy"] != "IPOnDemand" || routing["domainMatcher"] != "linear" {
		t.Errorf("expected IPOnDemand/linear, got %v / %v", routing["domainStrategy"], routing["domainMatcher"])
	}

	var hasTproxy53DnsOut, hasDnsInDnsOut bool
	for _, r := range routing["rules"].([]interface{}) {
		rm := r.(map[string]interface{})
		if rm["outboundTag"] == "dns-out" {
			if port, _ := rm["port"].(string); port == "53" {
				hasTproxy53DnsOut = true
			}
			if inb, ok := rm["inboundTag"].([]interface{}); ok && len(inb) == 1 && inb[0] == "dns-in" {
				hasDnsInDnsOut = true
			}
		}
	}
	if hasTproxy53DnsOut || !hasDnsInDnsOut {
		t.Errorf("unexpected DNS redirect rule flags: tproxy53=%v dnsIn=%v", hasTproxy53DnsOut, hasDnsInDnsOut)
	}

	boolTrue := true
	st.DNS.DNSRedirect = &boolTrue
	st.Geo.DomainStrategy = "AsIs"
	st.Geo.DomainMatcher = "hybrid"
	_ = app.SaveState(st)
	_ = app.PrepareRuntimeConfig(true)

	raw, _ = os.ReadFile(app.RuntimeConfig)
	_ = json.Unmarshal(raw, &cfg)
	routing = cfg["routing"].(map[string]interface{})
	if routing["domainStrategy"] != "AsIs" || routing["domainMatcher"] != "hybrid" {
		t.Errorf("expected AsIs/hybrid, got %v / %v", routing["domainStrategy"], routing["domainMatcher"])
	}
	hasTproxy53DnsOut = false
	for _, r := range routing["rules"].([]interface{}) {
		if rm := r.(map[string]interface{}); rm["outboundTag"] == "dns-out" && rm["port"] == "53" {
			hasTproxy53DnsOut = true
		}
	}
	if !hasTproxy53DnsOut {
		t.Errorf("expected port 53 dns-out rule when dns_redirect=true")
	}
}

func TestWireGuardParsingEditorRuntimeAndSub(t *testing.T) {
	setupIsolatedTestEnv(t)

	wgURI := "wireguard://yAnz5TF%2B/fakeSecretKeyWithSlash+Plus%3D@engage.cloudflareclient.com:2408?address=172.16.0.2%2F32,2606:4700:110::2/128&publickey=bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo%3D&presharedkey=cHNrc2VjcmV0a2V5MTIzNDU2Nzg5MDEyMzQ1Njc4OTA%3D&reserved=12,34,56&mtu=1280&keepalive=25&allowedips=0.0.0.0/0,::/0#CF-WARP-Test"
	node, err := protocol.ParseShareURI(wgURI, "manual")
	if err != nil {
		t.Fatalf("ParseShareURI wireguard:// failed: %v", err)
	}
	if node.Protocol != "wireguard" || node.Address != "engage.cloudflareclient.com" || node.Port != 2408 || node.Name != "CF-WARP-Test" {
		t.Fatalf("unexpected WireGuard node metadata: %+v", node)
	}
	settings := node.Outbound["settings"].(map[string]interface{})
	if sk, _ := settings["secretKey"].(string); !strings.Contains(sk, "/") || !strings.Contains(sk, "+") {
		t.Fatalf("expected WireGuard secretKey to preserve '/' and '+', got %q", sk)
	}
	if nkt, ok := settings["noKernelTun"].(bool); !ok || !nkt {
		t.Fatalf("expected default noKernelTun=true on Android, got %#v", settings["noKernelTun"])
	}
	peer0 := settings["peers"].([]interface{})[0].(map[string]interface{})
	if pk, _ := peer0["publicKey"].(string); !strings.Contains(pk, "+") || !strings.Contains(pk, "/") {
		t.Fatalf("expected peer publicKey preserved cleanly, got %q", pk)
	}
	if psk, _ := peer0["preSharedKey"].(string); psk == "" {
		t.Fatalf("expected peer preSharedKey preserved")
	}
	resBytes := protocol.ExtractWireGuardReservedSlice(settings["reserved"])
	if len(resBytes) != 3 || resBytes[0] != 12 || resBytes[1] != 34 || resBytes[2] != 56 {
		t.Fatalf("unexpected reserved bytes: %v", resBytes)
	}

	exported := protocol.BuildShareURI(node)
	if !strings.HasPrefix(exported, "wireguard://") {
		t.Fatalf("expected exported URI to use wireguard://, got %q", exported)
	}
	reimported, err := protocol.ParseShareURI(exported, "manual")
	if err != nil {
		t.Fatalf("reimport of exported wireguard:// URI failed: %v", err)
	}
	reSettings := reimported.Outbound["settings"].(map[string]interface{})
	rePeer0 := reSettings["peers"].([]interface{})[0].(map[string]interface{})
	if reSettings["secretKey"] != settings["secretKey"] || rePeer0["publicKey"] != peer0["publicKey"] || reimported.Name != node.Name {
		t.Fatalf("WireGuard share URI roundtrip mismatch")
	}

	wgV6URI := "wg://privateKeyBase64Value=@[2606:4700:d0::a29f:c001]:2408?address=172.16.0.2/32&publickey=pubKeyValue=&reserved=EjQ4#WARP-v6"
	v6Node, err := protocol.ParseShareURI(wgV6URI, "manual")
	if err != nil || v6Node.Address != "2606:4700:d0::a29f:c001" || v6Node.Port != 2408 {
		t.Fatalf("ParseShareURI wg:// IPv6 failed: %v %+v", err, v6Node)
	}
	if _, err := protocol.ParseWireGuardReserved("0c2238"); err != nil {
		t.Fatalf("expected hex reserved bytes to parse, got %v", err)
	}

	wgINI := "# WG tunnel profile\n[Interface]\nPrivateKey = cHJpdmF0ZUtleUZyb21JbmkxMjM0NTY3ODkwMTIzNA==\nAddress = 10.66.66.2/32, fd42:42:42::2/128\nMTU = 1380\n\n[Peer]\nPublicKey = cHVibGljS2V5RnJvbUluaTEyMzQ1Njc4OTAxMjM0NQ==\nPresharedKey = cHNrRnJvbUluaTEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = wg.example.org:51820\nPersistentKeepalive = 20\nReserved = 10,20,30\n"
	iniNode, err := protocol.ParseWireGuardINI(wgINI, "manual")
	if err != nil || iniNode.Address != "wg.example.org" || iniNode.Port != 51820 || iniNode.Name != "wg-wg.example.org:51820" {
		t.Fatalf("unexpected INI WireGuard node: %v %+v", err, iniNode)
	}

	mux := app.BuildWebMux()
	rrINI := httptest.NewRecorder()
	iniBody, _ := json.Marshal(map[string]string{"action": "import", "uri": wgINI})
	mux.ServeHTTP(rrINI, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(string(iniBody))))
	if rrINI.Code != http.StatusOK {
		t.Fatalf("POST /api/nodes import WireGuard INI failed: %d %s", rrINI.Code, rrINI.Body.String())
	}

	edited := iniNode
	nktTrue := true
	err = protocol.ApplyNodeEditRequest(&edited, domain.NodeEditRequest{
		Name: "Edited-WG", Protocol: "wireguard", Address: "wg-new.example.org", Port: 51821,
		WgSecretKey: "newSecretKeyValue123=", WgPublicKey: "newPublicKeyValue123=", WgPreSharedKey: "newPskValue123=",
		WgLocalAddress: "172.16.0.5/32", WgAllowedIPs: "0.0.0.0/0", WgReserved: "1,2,3", WgMTU: 1400, WgKeepAlive: 15, WgNoKernelTun: &nktTrue,
	})
	if err != nil || edited.Address != "wg-new.example.org" || edited.Port != 51821 || edited.Name != "Edited-WG" {
		t.Fatalf("ApplyNodeEditRequest wireguard failed: %v %+v", err, edited)
	}

	st := app.LoadState()
	st.ProxyMode = "rule"
	st.Nodes = []domain.NodeProfile{edited}
	st.ActiveNode = edited.ID
	_ = app.SaveState(st)
	if err := app.PrepareRuntimeConfig(false); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}
	rtBytes, _ := os.ReadFile(app.RuntimeConfig)
	var rtCfg map[string]interface{}
	_ = json.Unmarshal(rtBytes, &rtCfg)
	var proxyOB map[string]interface{}
	for _, item := range rtCfg["outbounds"].([]interface{}) {
		if m, ok := item.(map[string]interface{}); ok && m["tag"] == "proxy" {
			proxyOB = m
			break
		}
	}
	if proxyOB == nil || proxyOB["protocol"] != "wireguard" {
		t.Fatalf("expected runtime proxy outbound protocol=wireguard, got %#v", proxyOB)
	}
	sockopt := proxyOB["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})
	if markVal, _ := sockopt["mark"].(float64); int(markVal) != domain.BypassMark {
		t.Fatalf("expected runtime WireGuard outbound sockopt.mark=%d, got %#v", domain.BypassMark, sockopt)
	}
	if !strings.Contains(string(rtBytes), "wg-new.example.org") {
		t.Fatalf("expected runtime config to bypass WireGuard endpoint domain wg-new.example.org")
	}

	mixedSub := strings.Join([]string{
		wgURI,
		`{"tag":"wg-json","remarks":"JSON-WG-Node","protocol":"wireguard","settings":{"secretKey":"abc=","address":["10.0.0.2/32"],"noKernelTun":true,"peers":[{"endpoint":"json-wg.example.com:51820","publicKey":"xyz="}]}}`,
	}, "\n")
	parsedPlain, err := protocol.ParseSubscriptionContent([]byte(mixedSub), "sub-wg-test")
	if err != nil || len(parsedPlain) != 2 || parsedPlain[0].Protocol != "wireguard" || parsedPlain[1].Protocol != "wireguard" {
		t.Fatalf("ParseSubscriptionContent mixed failed: %v %+v", err, parsedPlain)
	}
	if parsedPlain[0].SubID != "sub-wg-test" || parsedPlain[1].Name != "JSON-WG-Node" {
		t.Fatalf("unexpected SubID/Name on JSON+URI parsed nodes: %+v", parsedPlain)
	}
	b64Sub := base64.StdEncoding.EncodeToString([]byte(wgURI))
	if parsedB64, err := protocol.ParseSubscriptionContent([]byte(b64Sub), "sub-wg-b64"); err != nil || len(parsedB64) != 1 || parsedB64[0].Protocol != "wireguard" {
		t.Fatalf("base64 WireGuard sub parse failed: %v nodes=%+v", err, parsedB64)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket failed: %v", err)
	}
	defer pc.Close()
	_, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	udpPort, _ := strconv.Atoi(portStr)
	wgLocal := domain.NodeProfile{Protocol: "wireguard", Address: "127.0.0.1", Port: udpPort}
	if lat := app.MeasureWireGuardLatency(wgLocal, sys.DirectDialer(time.Second)); lat < 1 {
		t.Fatalf("expected positive WireGuard UDP probe latency against listening socket, got %d", lat)
	}
}

func TestInstagramAndDNSIsolationFixes(t *testing.T) {
	setupIsolatedTestEnv(t)

	var baseCfg map[string]interface{}
	_ = json.Unmarshal([]byte(domain.DefaultBaseConfigJSON), &baseCfg)
	baseServers := baseCfg["dns"].(map[string]interface{})["servers"].([]interface{})
	if baseServers[0].(map[string]interface{})["skipFallback"] != true {
		t.Fatalf("DefaultBaseConfigJSON servers[0] must set skipFallback: true")
	}

	bTrue := true
	testNode := domain.NodeProfile{
		ID: "n1", Name: "ProxyNode", Protocol: "vless", Address: "proxy-node.example.com", Port: 443,
		Outbound: map[string]interface{}{
			"tag": "proxy", "protocol": "vless",
			"settings": map[string]interface{}{
				"vnext": []interface{}{
					map[string]interface{}{"address": "proxy-node.example.com", "port": 443, "users": []interface{}{map[string]interface{}{"id": "uuid", "encryption": "none"}}},
				},
			},
		},
	}

	stRule := domain.PanelState{
		ProxyMode: "rule", ActiveNode: "n1", Nodes: []domain.NodeProfile{testNode},
		DNS: domain.DNSConfig{RemoteDNS: "https://dns.google/dns-query", DirectDNS: "1.1.1.1"},
		Geo: domain.GeoConfig{BypassIran: &bTrue, BypassCN: &bTrue, BlockAds: &bTrue, ProxyDomains: []string{"custom-force.instagram.com"}},
	}
	_ = app.SaveState(stRule)
	_ = app.PrepareRuntimeConfig(true)

	raw, _ := os.ReadFile(app.RuntimeConfig)
	var cfg map[string]interface{}
	_ = json.Unmarshal(raw, &cfg)

	dnsCfg := cfg["dns"].(map[string]interface{})
	hosts := dnsCfg["hosts"].(map[string]interface{})
	if hosts == nil || hosts["dns.google"] == nil || hosts["cloudflare-dns.com"] == nil {
		t.Fatalf("expected DoH static hosts for dns.google & cloudflare-dns.com, got: %v", hosts)
	}

	servers := dnsCfg["servers"].([]interface{})
	if len(servers) != 2 {
		t.Fatalf("expected 2 DNS servers in rule mode, got %d: %v", len(servers), servers)
	}
	s0 := servers[0].(map[string]interface{})
	s1 := servers[1].(map[string]interface{})
	if s0["tag"] != "dns-direct" || s0["skipFallback"] != true || s1["tag"] != "dns-remote" || s1["finalQuery"] != true {
		t.Errorf("unexpected server[0]/server[1] config: %v / %v", s0, s1)
	}

	rules := cfg["routing"].(map[string]interface{})["rules"].([]interface{})
	idxDnsDirectTag, idxDnsRemoteTag, idxForceProxy, idxIGGraph, idxAdsBlock, idxBypassIR := -1, -1, -1, -1, -1, -1
	for i, r := range rules {
		rm := r.(map[string]interface{})
		if inb, ok := rm["inboundTag"].([]interface{}); ok && len(inb) == 1 {
			if inb[0] == "dns-direct" && rm["outboundTag"] == "direct" {
				idxDnsDirectTag = i
			}
			if inb[0] == "dns-remote" && rm["outboundTag"] == "proxy" {
				idxDnsRemoteTag = i
			}
		}
		if doms, ok := rm["domain"].([]interface{}); ok {
			for _, d := range doms {
				switch d {
				case "custom-force.instagram.com":
					if rm["outboundTag"] == "proxy" {
						idxForceProxy = i
					}
				case "full:graph.instagram.com":
					if rm["outboundTag"] == "proxy" {
						idxIGGraph = i
					}
				case "geosite:category-ads-all":
					if rm["outboundTag"] == "block" {
						idxAdsBlock = i
					}
				case "geosite:ir":
					if rm["outboundTag"] == "direct" {
						idxBypassIR = i
					}
				}
			}
		}
	}
	if idxDnsDirectTag < 0 || idxDnsRemoteTag < 0 || idxForceProxy < 0 || idxIGGraph < 0 || idxAdsBlock < 0 || idxBypassIR < 0 {
		t.Fatalf("missing expected isolation/routing rules")
	}
	if idxForceProxy > idxAdsBlock || idxForceProxy > idxBypassIR || idxIGGraph > idxAdsBlock {
		t.Errorf("rule precedence mismatch: forceProxy=%d igGraph=%d ads=%d ir=%d", idxForceProxy, idxIGGraph, idxAdsBlock, idxBypassIR)
	}

	stGlobal := domain.PanelState{
		ProxyMode: "global", ActiveNode: "n1", Nodes: []domain.NodeProfile{testNode},
		DNS: domain.DNSConfig{RemoteDNS: "https://my-private-doh.example.org/dns-query", DirectDNS: "10.202.10.202"},
		Geo: domain.GeoConfig{BypassIran: &bTrue},
	}
	_ = app.SaveState(stGlobal)
	_ = app.PrepareRuntimeConfig(true)
	rawG, _ := os.ReadFile(app.RuntimeConfig)
	var cfgG map[string]interface{}
	_ = json.Unmarshal(rawG, &cfgG)
	serversG := cfgG["dns"].(map[string]interface{})["servers"].([]interface{})
	if len(serversG) != 3 {
		t.Fatalf("expected 3 servers in global mode with custom DoH, got %d: %v", len(serversG), serversG)
	}
	g0 := serversG[0].(map[string]interface{})
	for _, d := range g0["domains"].([]interface{}) {
		if d == "geosite:ir" || d == "domain:ir" {
			t.Errorf("global mode direct DNS should not handle domestic geosite:ir/domain:ir, got %v", g0["domains"])
		}
	}
	g1 := serversG[1].(map[string]interface{})
	if g1["skipFallback"] != true || g1["domains"].([]interface{})[0] != "full:my-private-doh.example.org" {
		t.Errorf("expected scoped custom DoH bootstrap server, got %v", g1)
	}
	g2 := serversG[2].(map[string]interface{})
	if g2["finalQuery"] != true || g2["address"] != "https://my-private-doh.example.org/dns-query" {
		t.Errorf("expected final remote DNS server in global mode, got %v", g2)
	}
}
