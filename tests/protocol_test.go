package tests

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"passwall-droid/internal/protocol"
)

func TestParseShareURIVless(t *testing.T) {
	t.Run("VLESS Reality TCP", func(t *testing.T) {
		uri := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@198.51.100.1:443?security=reality&sni=test.org&fp=chrome&pbk=abcdef123456&sid=1234&type=tcp&flow=xtls-rprx-vision#MyRealityNode"
		node, err := protocol.ParseShareURI(uri, "manual")
		if err != nil {
			t.Fatalf("ParseShareURI failed: %v", err)
		}
		if node.Protocol != "vless" || node.Address != "198.51.100.1" || node.Port != 443 || node.Name != "MyRealityNode" {
			t.Errorf("unexpected parsed vless node: %+v", node)
		}
		ob := node.Outbound
		if ob["protocol"] != "vless" {
			t.Errorf("outbound protocol mismatch: %v", ob["protocol"])
		}
		streamSettings, ok := ob["streamSettings"].(map[string]interface{})
		if !ok || streamSettings["security"] != "reality" {
			t.Fatalf("expected reality security, got: %v", streamSettings)
		}
		rs, _ := streamSettings["realitySettings"].(map[string]interface{})
		if rs["publicKey"] != "abcdef123456" || rs["serverName"] != "test.org" {
			t.Errorf("reality settings mismatch: %v", rs)
		}
	})

	t.Run("VLESS WebSocket TLS", func(t *testing.T) {
		uri := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:8443?security=tls&sni=cdn.example.com&type=ws&path=%2Fchat#WsNode"
		node, err := protocol.ParseShareURI(uri, "sub")
		if err != nil {
			t.Fatalf("ParseShareURI failed: %v", err)
		}
		if node.Protocol != "vless" || node.Port != 8443 {
			t.Errorf("unexpected protocol or port: %s:%d", node.Protocol, node.Port)
		}
		ss, _ := node.Outbound["streamSettings"].(map[string]interface{})
		if ss["network"] != "ws" || ss["security"] != "tls" {
			t.Errorf("stream settings mismatch: %v", ss)
		}
		ws, _ := ss["wsSettings"].(map[string]interface{})
		if ws["path"] != "/chat" {
			t.Errorf("ws path mismatch: %v", ws)
		}
	})

	t.Run("VLESS xhttp / splithttp", func(t *testing.T) {
		uri := "vless://uuid1@1.2.3.4:443?security=tls&type=xhttp&path=%2Fxhttp-path&host=xh.example.com#XhttpNode"
		node, err := protocol.ParseShareURI(uri, "manual")
		if err != nil {
			t.Fatalf("ParseShareURI xhttp failed: %v", err)
		}
		ss, _ := node.Outbound["streamSettings"].(map[string]interface{})
		if ss["network"] != "xhttp" {
			t.Errorf("expected network xhttp, got %v", ss["network"])
		}
	})
}

func TestParseShareURITrojan(t *testing.T) {
	uri := "trojan://mypassword@trojan.example.com:443?security=tls&sni=trojan.example.com#TrojanNode"
	node, err := protocol.ParseShareURI(uri, "manual")
	if err != nil {
		t.Fatalf("ParseShareURI trojan failed: %v", err)
	}
	if node.Protocol != "trojan" || node.Address != "trojan.example.com" || node.Port != 443 {
		t.Errorf("unexpected parsed trojan node: %+v", node)
	}
	settings, ok := node.Outbound["settings"].(map[string]interface{})
	if !ok {
		t.Fatalf("settings not found")
	}
	if _, hasServers := settings["servers"]; hasServers {
		t.Errorf("expected flat trojan settings without legacy servers array, got: %v", settings)
	}
	if settings["address"] != "trojan.example.com" || settings["port"] != 443 || settings["password"] != "mypassword" {
		t.Errorf("unexpected flat trojan settings: %v", settings)
	}
}

func TestParseShareURIVmess(t *testing.T) {
	vmessJSON := map[string]interface{}{
		"v": "2", "ps": "VmessServer", "add": "vmess.example.com", "port": 443,
		"id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890", "aid": 0, "net": "ws",
		"type": "none", "host": "vmess.example.com", "path": "/ws", "tls": "tls", "sni": "vmess.example.com",
	}
	rawJSON, _ := json.Marshal(vmessJSON)
	uri := "vmess://" + base64.StdEncoding.EncodeToString(rawJSON)

	node, err := protocol.ParseShareURI(uri, "sub")
	if err != nil {
		t.Fatalf("ParseShareURI vmess failed: %v", err)
	}
	if node.Protocol != "vmess" || node.Address != "vmess.example.com" || node.Port != 443 || node.Name != "VmessServer" {
		t.Errorf("unexpected parsed vmess node: %+v", node)
	}
}

func TestParseShareURIShadowsocks(t *testing.T) {
	t.Run("Standard Base64 Creds", func(t *testing.T) {
		creds := base64.URLEncoding.EncodeToString([]byte("aes-256-gcm:secretpassword"))
		uri := "ss://" + creds + "@ss.example.com:8388#ShadowsocksNode"

		node, err := protocol.ParseShareURI(uri, "manual")
		if err != nil {
			t.Fatalf("ParseShareURI ss failed: %v", err)
		}
		if node.Protocol != "shadowsocks" || node.Address != "ss.example.com" || node.Port != 8388 || node.Name != "ShadowsocksNode" {
			t.Errorf("unexpected parsed ss node: %+v", node)
		}
		settings := node.Outbound["settings"].(map[string]interface{})
		if _, hasServers := settings["servers"]; hasServers {
			t.Errorf("expected flat shadowsocks settings without legacy servers array, got: %v", settings)
		}
		if settings["method"] != "aes-256-gcm" || settings["password"] != "secretpassword" {
			t.Errorf("unexpected flat ss creds: %v", settings)
		}
	})

	t.Run("Legacy Full-Base64 format", func(t *testing.T) {
		fullPayload := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:p@ss!@192.0.2.1:8888"))
		node, err := protocol.ParseShareURI("ss://"+fullPayload+"#LegacySS", "sub")
		if err != nil {
			t.Fatalf("parse legacy ss failed: %v", err)
		}
		if node.Address != "192.0.2.1" || node.Port != 8888 {
			t.Errorf("unexpected addr:port %s:%d", node.Address, node.Port)
		}
	})
}

func TestParseShareURIHysteria(t *testing.T) {
	t.Run("Hysteria 2 Standard", func(t *testing.T) {
		uri := "hysteria2://mypassword@hy2.example.com:443?sni=sni.example.com&insecure=1&alpn=h3#MyHysteria2Node"
		node, err := protocol.ParseShareURI(uri, "manual")
		if err != nil {
			t.Fatalf("ParseShareURI failed: %v", err)
		}
		if node.Protocol != "hysteria2" || node.Address != "hy2.example.com" || node.Port != 443 || node.Name != "MyHysteria2Node" {
			t.Errorf("unexpected hysteria2 metadata: %+v", node)
		}
		ob := node.Outbound
		if ob["protocol"] != "hysteria" {
			t.Errorf("outbound protocol mismatch: %v", ob["protocol"])
		}
		ss := ob["streamSettings"].(map[string]interface{})
		if ss["network"] != "hysteria" || ss["security"] != "tls" {
			t.Fatalf("stream settings mismatch: %v", ss)
		}
		tlsSet := ss["tlsSettings"].(map[string]interface{})
		if tlsSet["serverName"] != "sni.example.com" || tlsSet["allowInsecure"] != true || tlsSet["fingerprint"] != "chrome" {
			t.Errorf("tls settings mismatch: %v", tlsSet)
		}
		hySet := ss["hysteriaSettings"].(map[string]interface{})
		if hySet["auth"] != "mypassword" || hySet["version"] != 2 || hySet["udpIdleTimeout"] != 60 {
			t.Errorf("hysteria settings mismatch: %v", hySet)
		}
	})

	t.Run("Hysteria 2 with Obfuscation & hy2 scheme", func(t *testing.T) {
		uri := "hy2://token123@198.51.100.5:8443?obfs=salamander&obfs-password=mask12345#ObfsHy2"
		node, err := protocol.ParseShareURI(uri, "sub")
		if err != nil {
			t.Fatalf("ParseShareURI hy2 failed: %v", err)
		}
		if node.Protocol != "hysteria2" || node.Port != 8443 {
			t.Errorf("expected hysteria2:8443, got %s:%d", node.Protocol, node.Port)
		}
		ss := node.Outbound["streamSettings"].(map[string]interface{})
		finalmask, ok := ss["finalmask"].(map[string]interface{})
		if !ok {
			t.Fatalf("expected finalmask for obfuscation, got: %v", ss)
		}
		udpArr := finalmask["udp"].([]interface{})
		if len(udpArr) == 0 || udpArr[0].(map[string]interface{})["type"] != "salamander" {
			t.Errorf("unexpected finalmask udp payload: %v", udpArr)
		}
		if udpmasks, ok := ss["udpmasks"].([]interface{}); !ok || len(udpmasks) == 0 {
			t.Errorf("expected udpmasks array in streamSettings for compatibility")
		}
	})

	t.Run("Hysteria 1 / legacy format with port range hopping", func(t *testing.T) {
		uri := "hysteria://hy.server.net:20000-40000?auth=legacyauth&insecure=1#LegacyHysteria"
		node, err := protocol.ParseShareURI(uri, "manual")
		if err != nil {
			t.Fatalf("parse legacy hysteria failed: %v", err)
		}
		if node.Port != 20000 {
			t.Errorf("expected base hopping port 20000, got %d", node.Port)
		}
		hySet := node.Outbound["streamSettings"].(map[string]interface{})["hysteriaSettings"].(map[string]interface{})
		if hySet["auth"] != "legacyauth" {
			t.Errorf("expected legacyauth, got %v", hySet["auth"])
		}
	})
}

func TestNormalizeLegacyOutboundFormatsAndFlatRoundTrip(t *testing.T) {
	legacyConfig := `{
		"remarks": "LegacyVLESS",
		"protocol": "vless",
		"settings": {
			"vnext": [{
				"address": "legacy.example.com",
				"port": 443,
				"users": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision"}]
			}]
		},
		"streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "legacy.example.com"}}
	}`
	nodes, err := protocol.ParseXrayJSONNodes(legacyConfig, "manual")
	if err != nil {
		t.Fatalf("ParseXrayJSONNodes failed: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	s := nodes[0].Outbound["settings"].(map[string]interface{})
	if _, hasVnext := s["vnext"]; hasVnext {
		t.Errorf("expected vnext removed after ParseXrayJSONNodes, got %v", s)
	}
	if s["address"] != "legacy.example.com" || s["id"] != "b831381d-6324-4d53-ad4f-8cda48b30811" || s["encryption"] != "none" || s["flow"] != "xtls-rprx-vision" {
		t.Errorf("unexpected normalized flat VLESS settings: %v", s)
	}

	// Share URI export + re-parse round-trip for flat VLESS, VMess, Trojan, Shadowsocks
	uris := []string{
		"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vless.example.com:443?type=ws&security=tls&sni=vless.example.com&path=%2Fws#VL",
		"trojan://pw123@trojan.example.com:8443?type=tcp&security=tls&sni=trojan.example.com#TJ",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:sspass")) + "@ss.example.com:8388#SS",
	}
	for _, rawURI := range uris {
		n, err := protocol.ParseShareURI(rawURI, "manual")
		if err != nil {
			t.Fatalf("ParseShareURI(%s) failed: %v", rawURI, err)
		}
		exported := protocol.BuildShareURI(n)
		if exported == "" {
			t.Fatalf("BuildShareURI returned empty for %s", rawURI)
		}
		n2, err := protocol.ParseShareURI(exported, "manual")
		if err != nil {
			t.Fatalf("re-parse BuildShareURI(%s) failed: %v", exported, err)
		}
		if n2.Protocol != n.Protocol || n2.Address != n.Address || n2.Port != n.Port {
			t.Errorf("round-trip mismatch for %s: got %+v vs %+v", rawURI, n2, n)
		}
	}
}
