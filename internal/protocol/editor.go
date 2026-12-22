package protocol

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"passwall-droid/internal/domain"
)

var nodeIDSeq uint64

// NextNodeID generates a unique node or subscription identifier with the given prefix.
func NextNodeID(prefix string) string {
	p := strings.TrimSpace(prefix)
	if p == "" {
		p = "node"
	}
	return fmt.Sprintf("%s-%d-%d", p, time.Now().UnixNano(), atomic.AddUint64(&nodeIDSeq, 1))
}

// NormalizeNodeProtocol maps protocol aliases (e.g. hy2, ss, wg) to canonical node protocol names.
func NormalizeNodeProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "hy2", "hysteria", "hysteria2":
		return "hysteria2"
	case "ss", "shadowsocks":
		return "shadowsocks"
	case "wg", "wireguard":
		return "wireguard"
	case "vless":
		return "vless"
	case "vmess":
		return "vmess"
	case "trojan":
		return "trojan"
	default:
		return strings.ToLower(strings.TrimSpace(p))
	}
}

// OutboundProtocolForNode returns the Xray outbound protocol name corresponding to node protocol p.
func OutboundProtocolForNode(p string) string {
	norm := NormalizeNodeProtocol(p)
	if norm == "hysteria2" {
		return "hysteria"
	}
	return norm
}

// StringSliceFromInterface extracts trimmed non-empty strings from []interface{} or []string.
func StringSliceFromInterface(raw interface{}) []string {
	var out []string
	switch v := raw.(type) {
	case []interface{}:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case []string:
		for _, s := range v {
			if strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}

// ParseWireGuardEndpoint splits a WireGuard host:port endpoint string.
func ParseWireGuardEndpoint(ep string) (string, int) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return "", 0
	}
	if h, pStr, err := net.SplitHostPort(ep); err == nil {
		port, _ := strconv.Atoi(pStr)
		return strings.Trim(h, "[]"), port
	}
	return strings.Trim(ep, "[]"), 0
}

// CleanWireGuardKey normalizes whitespace and URL-query '+' decoding artifacts in WireGuard keys.
func CleanWireGuardKey(s string) string {
	trimmed := strings.TrimSpace(s)
	// Query decoding converts unencoded '+' in base64 keys into ' '
	if strings.Contains(trimmed, " ") {
		trimmed = strings.ReplaceAll(trimmed, " ", "+")
	}
	return trimmed
}

// ParseWireGuardReserved parses 3-byte decimal CSV/dash/space, 6-char hex, or 3-byte base64 WireGuard reserved fields.
func ParseWireGuardReserved(raw string) ([]int, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, "[]")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return nil, nil
	}

	if strings.ContainsAny(trimmed, ",- ") {
		parts := strings.FieldsFunc(trimmed, func(r rune) bool {
			return r == ',' || r == '-' || r == ' ' || r == '\t'
		})
		if len(parts) != 3 {
			return nil, fmt.Errorf("wireguard reserved must have 3 bytes (got %d)", len(parts))
		}
		out := make([]int, 3)
		for i, p := range parts {
			v, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || v < 0 || v > 255 {
				return nil, fmt.Errorf("invalid wireguard reserved byte %q", p)
			}
			out[i] = v
		}
		return out, nil
	}

	if len(trimmed) == 6 && isHexString(trimmed) {
		out := make([]int, 3)
		for i := 0; i < 3; i++ {
			v, _ := strconv.ParseInt(trimmed[i*2:i*2+2], 16, 16)
			out[i] = int(v)
		}
		return out, nil
	}

	dec, err := domain.DecodeBase64Flexible(CleanWireGuardKey(trimmed))
	if err == nil && len(dec) == 3 {
		return []int{int(dec[0]), int(dec[1]), int(dec[2])}, nil
	}
	return nil, fmt.Errorf("invalid wireguard reserved %q (expected 3 comma-separated bytes, 6-char hex, or 3-byte base64)", raw)
}

func isHexString(s string) bool {
	for _, ch := range s {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	return true
}

// ExtractWireGuardReservedSlice normalizes a JSON/string reserved field into 3 integer bytes if valid.
func ExtractWireGuardReservedSlice(raw interface{}) []int {
	switch v := raw.(type) {
	case []int:
		if len(v) == 3 {
			return v
		}
	case []interface{}:
		if len(v) == 3 {
			return []int{domain.JSONIntValue(v[0]), domain.JSONIntValue(v[1]), domain.JSONIntValue(v[2])}
		}
	case string:
		if res, err := ParseWireGuardReserved(v); err == nil && len(res) == 3 {
			return res
		}
	}
	return nil
}

// FormatWireGuardReserved formats a WireGuard reserved field as "b0,b1,b2".
func FormatWireGuardReserved(raw interface{}) string {
	res := ExtractWireGuardReservedSlice(raw)
	if len(res) != 3 {
		return ""
	}
	return fmt.Sprintf("%d,%d,%d", res[0], res[1], res[2])
}

// ParseALPNList splits a comma-separated ALPN string into a []interface{} slice.
func ParseALPNList(raw string) []interface{} {
	var out []interface{}
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func joinALPNSlice(alpnArr []interface{}, sep string) string {
	if len(alpnArr) == 0 {
		return ""
	}
	parts := make([]string, 0, len(alpnArr))
	for _, a := range alpnArr {
		parts = append(parts, fmt.Sprintf("%v", a))
	}
	return strings.Join(parts, sep)
}

func firstVnextUser(settings map[string]interface{}) (addr string, port int, user map[string]interface{}) {
	if settings == nil {
		return "", 0, nil
	}
	vnext, _ := settings["vnext"].([]interface{})
	if len(vnext) == 0 {
		return "", 0, nil
	}
	vObj, _ := vnext[0].(map[string]interface{})
	if vObj == nil {
		return "", 0, nil
	}
	addr, _ = vObj["address"].(string)
	port = domain.JSONIntValue(vObj["port"])
	if users, ok := vObj["users"].([]interface{}); ok && len(users) > 0 {
		user, _ = users[0].(map[string]interface{})
	}
	return addr, port, user
}

func firstServerEntry(settings map[string]interface{}) (addr string, port int, srv map[string]interface{}) {
	if settings == nil {
		return "", 0, nil
	}
	servers, _ := settings["servers"].([]interface{})
	if len(servers) == 0 {
		return "", 0, nil
	}
	srv, _ = servers[0].(map[string]interface{})
	if srv == nil {
		return "", 0, nil
	}
	addr, _ = srv["address"].(string)
	port = domain.JSONIntValue(srv["port"])
	return addr, port, srv
}

func buildHTTPRequestHeader(path, host string) map[string]interface{} {
	reqPath := path
	if reqPath == "" {
		reqPath = "/"
	}
	reqHdr := map[string]interface{}{
		"version": "1.1",
		"method":  "GET",
		"path":    []interface{}{reqPath},
	}
	if host != "" {
		reqHdr["headers"] = map[string]interface{}{"Host": []interface{}{host}}
	}
	return map[string]interface{}{
		"header": map[string]interface{}{"type": "http", "request": reqHdr},
	}
}

func stringSliceToInterfaces(vals []string) []interface{} {
	arr := make([]interface{}, len(vals))
	for i, v := range vals {
		arr[i] = v
	}
	return arr
}

// VlessOutboundNeedsSecurityBypass reports whether an outbound triggers Xray-core's
// "vless without TLS or other encryption is prohibited unless the server address is a private IP or domain" check.
func VlessOutboundNeedsSecurityBypass(ob map[string]interface{}) (checkAddr string, dialAddr string, dialPort int, needs bool) {
	if ob == nil {
		return "", "", 0, false
	}
	proto, _ := ob["protocol"].(string)
	if !strings.EqualFold(strings.TrimSpace(proto), "vless") {
		return "", "", 0, false
	}

	ss, _ := ob["streamSettings"].(map[string]interface{})
	if ss != nil {
		sec, _ := ss["security"].(string)
		secLower := strings.ToLower(strings.TrimSpace(sec))
		if secLower != "" && secLower != "none" {
			return "", "", 0, false
		}
	}

	settings, _ := ob["settings"].(map[string]interface{})
	if settings == nil {
		return "", "", 0, false
	}

	var addr, enc string
	var port int
	if vAddr, vPort, uObj := firstVnextUser(settings); vAddr != "" || vPort > 0 || uObj != nil {
		addr, port = vAddr, vPort
		if uObj != nil {
			enc, _ = uObj["encryption"].(string)
		}
	} else {
		addr, _ = settings["address"].(string)
		port = domain.JSONIntValue(settings["port"])
		enc, _ = settings["encryption"].(string)
	}

	addr = strings.TrimSpace(addr)
	if addr == "" || port <= 0 {
		return "", "", 0, false
	}
	encLower := strings.ToLower(strings.TrimSpace(enc))
	if encLower != "" && encLower != "none" {
		return "", "", 0, false
	}
	if domain.IsPrivateOrLocalAddress(addr) {
		return "", "", 0, false
	}

	dialAddr = addr
	dialPort = port
	if ss != nil {
		if ssAddr, _ := ss["address"].(string); strings.TrimSpace(ssAddr) != "" {
			dialAddr = strings.TrimSpace(ssAddr)
		}
		if ssPort := domain.JSONIntValue(ss["port"]); ssPort > 0 {
			dialPort = ssPort
		}
	}
	return addr, dialAddr, dialPort, true
}

// ActiveNodeNeedsVlessSecurityBypass reports whether st's selected active node requires the VLESS security bypass bridge.
func ActiveNodeNeedsVlessSecurityBypass(st domain.PanelState) bool {
	if st.ActiveNode == "" {
		return false
	}
	for _, n := range st.Nodes {
		if n.ID == st.ActiveNode {
			_, _, _, needs := VlessOutboundNeedsSecurityBypass(n.Outbound)
			return needs
		}
	}
	return false
}

// PreserveVlessTransportHost preserves the original remote Host/Authority on a VLESS outbound before rewriting its target to loopback.
func PreserveVlessTransportHost(ob map[string]interface{}, origHost string) {
	if ob == nil || strings.TrimSpace(origHost) == "" {
		return
	}
	ss, _ := ob["streamSettings"].(map[string]interface{})
	if ss == nil {
		return
	}
	netName, _ := ss["network"].(string)
	switch strings.ToLower(strings.TrimSpace(netName)) {
	case "ws", "websocket":
		ws, _ := ss["wsSettings"].(map[string]interface{})
		if ws == nil {
			ws = map[string]interface{}{}
			ss["wsSettings"] = ws
		}
		curHost, _ := ws["host"].(string)
		headers, _ := ws["headers"].(map[string]interface{})
		hdrHost := ""
		if headers != nil {
			hdrHost, _ = headers["Host"].(string)
		}
		if strings.TrimSpace(curHost) == "" && strings.TrimSpace(hdrHost) == "" {
			ws["host"] = origHost
		}
	case "xhttp", "splithttp":
		key := "xhttpSettings"
		xh, _ := ss[key].(map[string]interface{})
		if xh == nil {
			if sh, ok := ss["splithttpSettings"].(map[string]interface{}); ok && sh != nil {
				key = "splithttpSettings"
				xh = sh
			} else {
				xh = map[string]interface{}{}
				ss[key] = xh
			}
		}
		if curHost, _ := xh["host"].(string); strings.TrimSpace(curHost) == "" {
			xh["host"] = origHost
		}
	case "httpupgrade":
		hu, _ := ss["httpupgradeSettings"].(map[string]interface{})
		if hu == nil {
			hu = map[string]interface{}{}
			ss["httpupgradeSettings"] = hu
		}
		if curHost, _ := hu["host"].(string); strings.TrimSpace(curHost) == "" {
			hu["host"] = origHost
		}
	case "grpc":
		if net.ParseIP(origHost) == nil {
			gs, _ := ss["grpcSettings"].(map[string]interface{})
			if gs == nil {
				gs = map[string]interface{}{}
				ss["grpcSettings"] = gs
			}
			if auth, _ := gs["authority"].(string); strings.TrimSpace(auth) == "" {
				gs["authority"] = origHost
			}
		}
	}
}

// RewriteVlessOutboundTarget updates the destination host/port of a VLESS outbound and strips streamSettings dial overrides.
func RewriteVlessOutboundTarget(ob map[string]interface{}, newAddr string, newPort int) {
	if ob == nil {
		return
	}
	if settings, ok := ob["settings"].(map[string]interface{}); ok && settings != nil {
		if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) > 0 {
			if vObj, ok := vnext[0].(map[string]interface{}); ok {
				vObj["address"] = newAddr
				vObj["port"] = newPort
			}
		} else if _, hasAddr := settings["address"]; hasAddr {
			settings["address"] = newAddr
			settings["port"] = newPort
		}
	}
	if ss, ok := ob["streamSettings"].(map[string]interface{}); ok && ss != nil {
		delete(ss, "address")
		delete(ss, "port")
	}
}

// SyncNodeProfileFromOutbound refreshes node.Protocol, Address, and Port from node.Outbound.
func SyncNodeProfileFromOutbound(node *domain.NodeProfile) {
	if node == nil || node.Outbound == nil {
		return
	}
	if proto, _ := node.Outbound["protocol"].(string); proto != "" {
		node.Protocol = NormalizeNodeProtocol(proto)
	}
	settings, ok := node.Outbound["settings"].(map[string]interface{})
	if !ok || settings == nil {
		return
	}
	if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
		if pObj, ok := peers[0].(map[string]interface{}); ok {
			if ep, _ := pObj["endpoint"].(string); ep != "" {
				h, p := ParseWireGuardEndpoint(ep)
				if h != "" {
					node.Address = h
				}
				if p > 0 {
					node.Port = p
				}
			}
			return
		}
	}
	if addr, port, _ := firstVnextUser(settings); addr != "" || port > 0 {
		if addr != "" {
			node.Address = addr
		}
		if port > 0 {
			node.Port = port
		}
		return
	}
	if addr, port, _ := firstServerEntry(settings); addr != "" || port > 0 {
		if addr != "" {
			node.Address = addr
		}
		if port > 0 {
			node.Port = port
		}
		return
	}
	if addr, _ := settings["address"].(string); addr != "" {
		node.Address = addr
	}
	if port := domain.JSONIntValue(settings["port"]); port > 0 {
		node.Port = port
	}
}

// ApplyNodeEditRequest validates and applies req fields onto node, rebuilding its Xray outbound map.
func ApplyNodeEditRequest(node *domain.NodeProfile, req domain.NodeEditRequest) error {
	proto := NormalizeNodeProtocol(req.Protocol)
	if proto == "" {
		proto = NormalizeNodeProtocol(node.Protocol)
	}
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "wireguard":
	default:
		return fmt.Errorf("unsupported protocol %q", proto)
	}

	addr := strings.TrimSpace(req.Address)
	if addr == "" {
		addr = strings.TrimSpace(node.Address)
	}
	if addr == "" {
		return fmt.Errorf("server address cannot be empty")
	}

	port, err := resolveNodeEditPort(proto, req.Port, node.Port)
	if err != nil {
		return err
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		if strings.TrimSpace(node.Name) != "" {
			name = strings.TrimSpace(node.Name)
		} else {
			name = fmt.Sprintf("%s-%s:%d", proto, addr, port)
		}
	}

	node.Name = name
	node.Protocol = proto
	node.Address = addr
	node.Port = port

	var ob map[string]interface{}
	if node.Outbound != nil && strings.EqualFold(OutboundProtocolForNode(proto), fmt.Sprintf("%v", node.Outbound["protocol"])) {
		ob = domain.DeepCloneMap(node.Outbound)
	} else {
		ob = map[string]interface{}{}
	}
	ob["tag"] = "proxy"
	ob["protocol"] = OutboundProtocolForNode(proto)

	settings, _ := ob["settings"].(map[string]interface{})
	if settings == nil {
		settings = map[string]interface{}{}
	}

	switch proto {
	case "vless":
		err = applyVlessEditSettings(settings, addr, port, req)
	case "vmess":
		err = applyVmessEditSettings(settings, addr, port, req)
	case "trojan":
		err = applyTrojanEditSettings(settings, addr, port, req)
	case "shadowsocks":
		err = applyShadowsocksEditSettings(settings, addr, port, req)
	case "hysteria2":
		applyHysteria2EditSettings(settings, addr, port)
	case "wireguard":
		err = applyWireGuardEditSettings(settings, addr, port, req)
	}
	if err != nil {
		return err
	}
	ob["settings"] = settings

	ss, _ := ob["streamSettings"].(map[string]interface{})
	if ss == nil {
		ss = map[string]interface{}{}
	}
	applyOutboundStreamSettings(proto, ob, ss, addr, req)

	if err := applySockoptDomainStrategy(ob, req.SockoptDomainStrategy); err != nil {
		return err
	}

	node.Outbound = ob
	return nil
}

func resolveNodeEditPort(proto string, reqPort, curPort int) (int, error) {
	port := reqPort
	if port <= 0 {
		port = curPort
	}
	if port > 0 && port <= 65535 {
		return port, nil
	}
	if port == 0 {
		switch proto {
		case "shadowsocks":
			return 8388, nil
		case "wireguard":
			return 51820, nil
		default:
			return 443, nil
		}
	}
	return 0, fmt.Errorf("port must be between 1 and 65535")
}

// copyMapFieldsIfEmpty copies keys from src into dst when missing or empty in dst.
func copyMapFieldsIfEmpty(dst, src map[string]interface{}, keys ...string) {
	if dst == nil || src == nil {
		return
	}
	for _, k := range keys {
		cur, exists := dst[k]
		empty := !exists || cur == nil
		switch v := cur.(type) {
		case string:
			empty = strings.TrimSpace(v) == ""
		case int:
			empty = v == 0
		case float64:
			empty = v == 0
		}
		if empty {
			if val, has := src[k]; has && val != nil {
				dst[k] = val
			}
		}
	}
}

// NormalizeOutboundForXray converts legacy nested "vnext"/"servers" outbound settings
// into Xray-core's flat settings format in place.
func NormalizeOutboundForXray(ob map[string]interface{}) {
	if ob == nil {
		return
	}
	rawProto, _ := ob["protocol"].(string)
	proto := strings.ToLower(strings.TrimSpace(rawProto))
	settings, ok := ob["settings"].(map[string]interface{})
	if ok && settings != nil {
		switch proto {
		case "vless", "vmess":
			if vnext, has := settings["vnext"].([]interface{}); has && len(vnext) > 0 {
				if vObj, ok := vnext[0].(map[string]interface{}); ok && vObj != nil {
					copyMapFieldsIfEmpty(settings, vObj, "address", "port")
					if users, ok := vObj["users"].([]interface{}); ok && len(users) > 0 {
						if uObj, ok := users[0].(map[string]interface{}); ok && uObj != nil {
							if proto == "vless" {
								copyMapFieldsIfEmpty(settings, uObj, "id", "encryption", "flow", "level", "email", "seed", "testpre", "testseed", "reverse")
							} else {
								copyMapFieldsIfEmpty(settings, uObj, "id", "security", "experiments", "level", "email")
							}
						}
					}
				}
			}
			delete(settings, "vnext")
			if proto == "vless" {
				if enc, _ := settings["encryption"].(string); strings.TrimSpace(enc) == "" {
					settings["encryption"] = "none"
				}
			}
		case "trojan", "shadowsocks", "socks", "http":
			if servers, has := settings["servers"].([]interface{}); has && len(servers) > 0 {
				if sObj, ok := servers[0].(map[string]interface{}); ok && sObj != nil {
					copyMapFieldsIfEmpty(settings, sObj, "address", "port", "level", "email")
					switch proto {
					case "trojan":
						copyMapFieldsIfEmpty(settings, sObj, "password")
					case "shadowsocks":
						copyMapFieldsIfEmpty(settings, sObj, "method", "password")
					case "socks", "http":
						copyMapFieldsIfEmpty(settings, sObj, "user", "pass")
						if users, ok := sObj["users"].([]interface{}); ok && len(users) > 0 {
							if uObj, ok := users[0].(map[string]interface{}); ok && uObj != nil {
								copyMapFieldsIfEmpty(settings, uObj, "user", "pass", "level", "email")
							}
						}
					}
				}
			}
			delete(settings, "servers")
		}
	}
}

func deleteMapKeys(m map[string]interface{}, keys ...string) {
	for _, k := range keys {
		delete(m, k)
	}
}

func applyVlessEditSettings(settings map[string]interface{}, addr string, port int, req domain.NodeEditRequest) error {
	_, _, prevUser := firstVnextUser(settings)
	curID, _ := settings["id"].(string)
	if curID == "" && prevUser != nil {
		curID, _ = prevUser["id"].(string)
	}
	curEnc, _ := settings["encryption"].(string)
	if curEnc == "" && prevUser != nil {
		curEnc, _ = prevUser["encryption"].(string)
	}
	curFlow, _ := settings["flow"].(string)
	if curFlow == "" && prevUser != nil {
		curFlow, _ = prevUser["flow"].(string)
	}
	if prevUser != nil {
		copyMapFieldsIfEmpty(settings, prevUser, "level", "email", "seed", "testpre", "testseed", "reverse")
	}

	deleteMapKeys(settings, "vnext", "servers", "version", "password", "method", "alterId", "security", "experiments",
		"peers", "secretKey", "noKernelTun", "mtu", "reserved", "remoteDNS")

	uuidVal := strings.TrimSpace(req.UUID)
	if uuidVal == "" {
		uuidVal = strings.TrimSpace(curID)
	}
	if uuidVal == "" {
		return fmt.Errorf("VLESS UUID is required")
	}

	enc := strings.TrimSpace(req.Encryption)
	if enc == "" && !req.FullEdit {
		enc = strings.TrimSpace(curEnc)
	}
	if enc == "" {
		enc = "none"
	}

	flow := strings.TrimSpace(req.Flow)
	if flow == "" && !req.FullEdit {
		flow = strings.TrimSpace(curFlow)
	}

	settings["address"] = addr
	settings["port"] = port
	settings["id"] = uuidVal
	settings["encryption"] = enc
	if flow != "" {
		settings["flow"] = flow
	} else {
		delete(settings, "flow")
	}
	return nil
}

func applyVmessEditSettings(settings map[string]interface{}, addr string, port int, req domain.NodeEditRequest) error {
	_, _, prevUser := firstVnextUser(settings)
	curID, _ := settings["id"].(string)
	if curID == "" && prevUser != nil {
		curID, _ = prevUser["id"].(string)
	}
	curSec, _ := settings["security"].(string)
	if curSec == "" && prevUser != nil {
		curSec, _ = prevUser["security"].(string)
	}
	if prevUser != nil {
		copyMapFieldsIfEmpty(settings, prevUser, "level", "email", "experiments")
	}

	deleteMapKeys(settings, "vnext", "servers", "version", "encryption", "flow", "password", "method", "alterId",
		"seed", "testpre", "testseed", "reverse", "peers", "secretKey", "noKernelTun", "mtu", "reserved", "remoteDNS")

	uuidVal := strings.TrimSpace(req.UUID)
	if uuidVal == "" {
		uuidVal = strings.TrimSpace(curID)
	}
	if uuidVal == "" {
		return fmt.Errorf("VMess UUID is required")
	}

	vmSec := strings.TrimSpace(req.VmessSecurity)
	if vmSec == "" && !req.FullEdit {
		vmSec = strings.TrimSpace(curSec)
	}
	if vmSec == "" {
		vmSec = "auto"
	}

	settings["address"] = addr
	settings["port"] = port
	settings["id"] = uuidVal
	settings["security"] = vmSec
	if req.AlterID > 0 {
		settings["alterId"] = req.AlterID
	}
	return nil
}

func applyTrojanEditSettings(settings map[string]interface{}, addr string, port int, req domain.NodeEditRequest) error {
	_, _, prevSrv := firstServerEntry(settings)
	pw := req.Password
	if pw == "" {
		pw, _ = settings["password"].(string)
	}
	if pw == "" && prevSrv != nil {
		pw, _ = prevSrv["password"].(string)
	}
	if pw == "" {
		return fmt.Errorf("Trojan password is required")
	}
	if prevSrv != nil {
		copyMapFieldsIfEmpty(settings, prevSrv, "level", "email")
	}

	deleteMapKeys(settings, "vnext", "servers", "version", "id", "encryption", "flow", "method", "alterId", "security",
		"experiments", "seed", "multiplex", "reverse", "testpre", "testseed",
		"peers", "secretKey", "noKernelTun", "mtu", "reserved", "remoteDNS")

	settings["address"] = addr
	settings["port"] = port
	settings["password"] = pw
	return nil
}

func applyShadowsocksEditSettings(settings map[string]interface{}, addr string, port int, req domain.NodeEditRequest) error {
	_, _, prevSrv := firstServerEntry(settings)
	method := strings.TrimSpace(req.SSMethod)
	if method == "" {
		method, _ = settings["method"].(string)
	}
	if method == "" && prevSrv != nil {
		method, _ = prevSrv["method"].(string)
	}
	if method == "" {
		method = "aes-256-gcm"
	}

	pw := req.Password
	if pw == "" && req.SSMethod == "" {
		pw, _ = settings["password"].(string)
		if pw == "" && prevSrv != nil {
			pw, _ = prevSrv["password"].(string)
		}
	}
	if prevSrv != nil {
		copyMapFieldsIfEmpty(settings, prevSrv, "level", "email")
	}

	deleteMapKeys(settings, "vnext", "servers", "version", "id", "encryption", "flow", "alterId", "security",
		"experiments", "seed", "multiplex", "reverse", "testpre", "testseed",
		"peers", "secretKey", "noKernelTun", "mtu", "reserved", "remoteDNS")

	settings["address"] = addr
	settings["port"] = port
	settings["method"] = method
	settings["password"] = pw
	return nil
}

func applyHysteria2EditSettings(settings map[string]interface{}, addr string, port int) {
	deleteMapKeys(settings, "vnext", "servers", "peers", "secretKey", "noKernelTun", "mtu", "reserved", "remoteDNS",
		"id", "encryption", "flow", "password", "method", "alterId", "security", "experiments",
		"seed", "multiplex", "reverse", "testpre", "testseed", "level", "email")
	settings["version"] = 2
	settings["address"] = addr
	settings["port"] = port
}

func applyWireGuardEditSettings(settings map[string]interface{}, addr string, port int, req domain.NodeEditRequest) error {
	if _, isStr := settings["address"].(string); isStr {
		delete(settings, "address")
	}
	deleteMapKeys(settings, "vnext", "servers", "version", "port",
		"id", "encryption", "flow", "password", "method", "alterId", "security", "experiments",
		"seed", "multiplex", "reverse", "testpre", "testseed", "level", "email")

	var p0 map[string]interface{}
	if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
		p0, _ = peers[0].(map[string]interface{})
	}
	if p0 == nil {
		p0 = map[string]interface{}{}
	}

	secret := CleanWireGuardKey(req.WgSecretKey)
	if secret == "" {
		if cur, _ := settings["secretKey"].(string); cur != "" {
			secret = cur
		}
	}
	if secret == "" {
		return fmt.Errorf("WireGuard secretKey (private key) is required")
	}

	pub := CleanWireGuardKey(req.WgPublicKey)
	if pub == "" {
		if cur, _ := p0["publicKey"].(string); cur != "" {
			pub = cur
		}
	}
	if pub == "" {
		return fmt.Errorf("WireGuard peer publicKey is required")
	}

	settings["secretKey"] = secret
	if req.WgNoKernelTun != nil {
		settings["noKernelTun"] = *req.WgNoKernelTun
	} else if _, hasNKT := settings["noKernelTun"]; !hasNKT {
		settings["noKernelTun"] = true
	}

	if localAddrs := domain.ParseCommaSeparatedList(req.WgLocalAddress); len(localAddrs) > 0 {
		settings["address"] = stringSliceToInterfaces(localAddrs)
	} else if req.FullEdit {
		delete(settings, "address")
	}

	if req.WgMTU > 0 {
		settings["mtu"] = req.WgMTU
	} else if req.FullEdit {
		delete(settings, "mtu")
	}

	if strings.TrimSpace(req.WgReserved) != "" {
		resBytes, err := ParseWireGuardReserved(req.WgReserved)
		if err != nil {
			return err
		}
		if len(resBytes) == 3 {
			settings["reserved"] = []interface{}{resBytes[0], resBytes[1], resBytes[2]}
		}
	} else if req.FullEdit {
		delete(settings, "reserved")
	}

	p0["endpoint"] = net.JoinHostPort(addr, strconv.Itoa(port))
	p0["publicKey"] = pub
	if psk := CleanWireGuardKey(req.WgPreSharedKey); psk != "" {
		p0["preSharedKey"] = psk
	} else if req.FullEdit {
		delete(p0, "preSharedKey")
	}
	if allowed := domain.ParseCommaSeparatedList(req.WgAllowedIPs); len(allowed) > 0 {
		p0["allowedIPs"] = stringSliceToInterfaces(allowed)
	} else if req.FullEdit {
		delete(p0, "allowedIPs")
	}
	if req.WgKeepAlive > 0 {
		p0["keepAlive"] = req.WgKeepAlive
	} else if req.FullEdit {
		delete(p0, "keepAlive")
	}
	settings["peers"] = []interface{}{p0}
	return nil
}

func applyOutboundStreamSettings(proto string, ob, ss map[string]interface{}, addr string, req domain.NodeEditRequest) {
	switch proto {
	case "wireguard":
		deleteMapKeys(ss, "network", "security", "wsSettings", "xhttpSettings", "splithttpSettings", "httpupgradeSettings", "grpcSettings", "kcpSettings", "tcpSettings", "tlsSettings", "realitySettings", "hysteriaSettings", "finalmask", "udpmasks")
		if len(ss) > 0 {
			ob["streamSettings"] = ss
		} else {
			delete(ob, "streamSettings")
		}
	case "hysteria2":
		applyHysteria2StreamSettings(ss, addr, req)
		ob["streamSettings"] = ss
	default:
		deleteMapKeys(ss, "hysteriaSettings", "finalmask", "udpmasks")
		netType := strings.ToLower(strings.TrimSpace(req.Network))
		if netType == "splithttp" {
			netType = "xhttp"
		}
		sec := strings.ToLower(strings.TrimSpace(req.Security))
		if proto == "shadowsocks" && (netType == "" || netType == "tcp") && (sec == "" || sec == "none") && strings.TrimSpace(req.TcpHeaderType) != "http" {
			delete(ob, "streamSettings")
			return
		}
		if netType == "" {
			netType = "tcp"
		}
		ss["network"] = netType
		applyTransportStreamSettings(ss, netType, req)
		applySecurityStreamSettings(ss, sec, req)
		ob["streamSettings"] = ss
	}
}

func applyHysteria2StreamSettings(ss map[string]interface{}, addr string, req domain.NodeEditRequest) {
	deleteMapKeys(ss, "wsSettings", "xhttpSettings", "splithttpSettings", "httpupgradeSettings", "grpcSettings", "kcpSettings", "tcpSettings", "realitySettings")
	ss["network"] = "hysteria"
	ss["security"] = "tls"

	hySet, _ := ss["hysteriaSettings"].(map[string]interface{})
	if hySet == nil {
		hySet = map[string]interface{}{}
	}
	hySet["version"] = 2
	hySet["auth"] = req.Password
	if domain.JSONIntValue(hySet["udpIdleTimeout"]) <= 0 {
		hySet["udpIdleTimeout"] = 60
	}
	if up := strings.TrimSpace(req.HyUp); up != "" {
		if !strings.Contains(up, " ") {
			up += " mbps"
		}
		hySet["up"] = up
	} else {
		delete(hySet, "up")
	}
	if down := strings.TrimSpace(req.HyDown); down != "" {
		if !strings.Contains(down, " ") {
			down += " mbps"
		}
		hySet["down"] = down
	} else {
		delete(hySet, "down")
	}
	ss["hysteriaSettings"] = hySet

	obfsType := strings.TrimSpace(req.HyObfsType)
	obfsPass := req.HyObfsPass
	if obfsType != "" && obfsPass != "" {
		maskObj := []interface{}{
			map[string]interface{}{
				"type":     obfsType,
				"settings": map[string]interface{}{"password": obfsPass},
			},
		}
		ss["finalmask"] = map[string]interface{}{"udp": maskObj}
		ss["udpmasks"] = maskObj
	} else {
		deleteMapKeys(ss, "finalmask", "udpmasks")
	}

	tlsSet, _ := ss["tlsSettings"].(map[string]interface{})
	if tlsSet == nil {
		tlsSet = map[string]interface{}{}
	}
	sni := strings.TrimSpace(req.SNI)
	if sni == "" {
		sni = addr
	}
	tlsSet["serverName"] = sni
	fp := strings.TrimSpace(req.Fingerprint)
	if fp == "" {
		fp = "chrome"
	}
	tlsSet["fingerprint"] = fp
	alpnList := ParseALPNList(req.ALPN)
	if len(alpnList) == 0 {
		alpnList = []interface{}{"h3"}
	}
	tlsSet["alpn"] = alpnList
	if req.AllowInsecure != nil {
		tlsSet["allowInsecure"] = *req.AllowInsecure
	} else {
		tlsSet["allowInsecure"] = false
	}
	if pin := strings.TrimSpace(req.PinnedSha256); pin != "" {
		tlsSet["pinnedPeerCertificateSha256"] = pin
	} else {
		delete(tlsSet, "pinnedPeerCertificateSha256")
	}
	ss["tlsSettings"] = tlsSet
}

func applyTransportStreamSettings(ss map[string]interface{}, netType string, req domain.NodeEditRequest) {
	transportSettingsKeys := map[string]string{
		"ws":          "wsSettings",
		"xhttp":       "xhttpSettings",
		"httpupgrade": "httpupgradeSettings",
		"grpc":        "grpcSettings",
		"kcp":         "kcpSettings",
		"tcp":         "tcpSettings",
		"raw":         "tcpSettings",
	}
	keepKey := transportSettingsKeys[netType]
	for _, k := range []string{"wsSettings", "xhttpSettings", "splithttpSettings", "httpupgradeSettings", "grpcSettings", "kcpSettings", "tcpSettings"} {
		if k != keepKey {
			delete(ss, k)
		}
	}

	path := strings.TrimSpace(req.Path)
	host := strings.TrimSpace(req.Host)

	switch netType {
	case "tcp", "raw":
		if strings.EqualFold(strings.TrimSpace(req.TcpHeaderType), "http") {
			ss["tcpSettings"] = buildHTTPRequestHeader(path, host)
		} else {
			delete(ss, "tcpSettings")
		}
	case "ws":
		if path == "" {
			path = "/"
		}
		ws := map[string]interface{}{"path": path}
		if host != "" {
			ws["host"] = host
			ws["headers"] = map[string]interface{}{"Host": host}
		}
		ss["wsSettings"] = ws
	case "xhttp":
		if path == "" {
			path = "/"
		}
		xh, _ := ss["xhttpSettings"].(map[string]interface{})
		if xh == nil {
			xh = map[string]interface{}{}
		}
		xh["path"] = path
		if host != "" {
			xh["host"] = host
		} else {
			delete(xh, "host")
		}
		if mode := strings.TrimSpace(req.XhttpMode); mode != "" {
			xh["mode"] = mode
		} else {
			delete(xh, "mode")
		}
		ss["xhttpSettings"] = xh
	case "httpupgrade":
		if path == "" {
			path = "/"
		}
		hu := map[string]interface{}{"path": path}
		if host != "" {
			hu["host"] = host
		}
		ss["httpupgradeSettings"] = hu
	case "grpc":
		gs := map[string]interface{}{
			"serviceName": strings.TrimSpace(req.ServiceName),
		}
		if req.GrpcMultiMode {
			gs["multiMode"] = true
		}
		if auth := strings.TrimSpace(req.GrpcAuthority); auth != "" {
			gs["authority"] = auth
		}
		ss["grpcSettings"] = gs
	case "kcp":
		ks := map[string]interface{}{}
		hdrType := strings.TrimSpace(req.KcpHeaderType)
		if hdrType != "" && hdrType != "none" {
			ks["header"] = map[string]interface{}{"type": hdrType}
		}
		if seed := strings.TrimSpace(req.KcpSeed); seed != "" {
			ks["seed"] = seed
		}
		ss["kcpSettings"] = ks
	}
}

func applySecurityStreamSettings(ss map[string]interface{}, sec string, req domain.NodeEditRequest) {
	switch sec {
	case "tls":
		ss["security"] = "tls"
		delete(ss, "realitySettings")
		tlsSet, _ := ss["tlsSettings"].(map[string]interface{})
		if tlsSet == nil {
			tlsSet = map[string]interface{}{}
		}
		if sni := strings.TrimSpace(req.SNI); sni != "" {
			tlsSet["serverName"] = sni
		} else {
			delete(tlsSet, "serverName")
		}
		if fp := strings.TrimSpace(req.Fingerprint); fp != "" {
			tlsSet["fingerprint"] = fp
		} else {
			delete(tlsSet, "fingerprint")
		}
		if alpn := ParseALPNList(req.ALPN); len(alpn) > 0 {
			tlsSet["alpn"] = alpn
		} else {
			delete(tlsSet, "alpn")
		}
		if req.AllowInsecure != nil && *req.AllowInsecure {
			tlsSet["allowInsecure"] = true
		} else {
			delete(tlsSet, "allowInsecure")
		}
		if pin := strings.TrimSpace(req.PinnedSha256); pin != "" {
			tlsSet["pinnedPeerCertificateSha256"] = pin
		} else {
			delete(tlsSet, "pinnedPeerCertificateSha256")
		}
		ss["tlsSettings"] = tlsSet
	case "reality":
		ss["security"] = "reality"
		delete(ss, "tlsSettings")
		fp := strings.TrimSpace(req.Fingerprint)
		if fp == "" {
			fp = "chrome"
		}
		ss["realitySettings"] = map[string]interface{}{
			"serverName":  strings.TrimSpace(req.SNI),
			"fingerprint": fp,
			"publicKey":   strings.TrimSpace(req.RealityPBK),
			"shortId":     strings.TrimSpace(req.RealitySID),
			"spiderX":     strings.TrimSpace(req.RealitySPX),
		}
	default:
		deleteMapKeys(ss, "security", "tlsSettings", "realitySettings")
	}
}

func applySockoptDomainStrategy(ob map[string]interface{}, dsPtr *string) error {
	if dsPtr == nil {
		return nil
	}
	ds := strings.TrimSpace(*dsPtr)
	if ds != "" {
		switch ds {
		case "AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4", "ForceIP", "ForceIPv4", "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4":
		default:
			return fmt.Errorf("unsupported sockopt domainStrategy %q", ds)
		}
		curSS, _ := ob["streamSettings"].(map[string]interface{})
		if curSS == nil {
			curSS = map[string]interface{}{}
		}
		sockopt, _ := curSS["sockopt"].(map[string]interface{})
		if sockopt == nil {
			sockopt = map[string]interface{}{}
		}
		sockopt["domainStrategy"] = ds
		curSS["sockopt"] = sockopt
		ob["streamSettings"] = curSS
		return nil
	}
	if curSS, ok := ob["streamSettings"].(map[string]interface{}); ok {
		if sockopt, ok := curSS["sockopt"].(map[string]interface{}); ok {
			delete(sockopt, "domainStrategy")
			if len(sockopt) == 0 {
				delete(curSS, "sockopt")
			}
		}
		if len(curSS) == 0 {
			delete(ob, "streamSettings")
		}
	}
	return nil
}

// BuildShareURI serializes node into its protocol share URI (vmess/vless/trojan/ss/hysteria2/wireguard), or "" if invalid.
func BuildShareURI(node domain.NodeProfile) string {
	ob := node.Outbound
	if ob == nil {
		return ""
	}
	settings, _ := ob["settings"].(map[string]interface{})
	ss, _ := ob["streamSettings"].(map[string]interface{})

	switch NormalizeNodeProtocol(node.Protocol) {
	case "shadowsocks":
		return buildShadowsocksShareURI(node, settings)
	case "vmess":
		return buildVMessShareURI(node, settings, ss)
	case "hysteria2":
		return buildHysteria2ShareURI(node, settings, ss)
	case "wireguard":
		return buildWireGuardShareURI(node, settings, ss)
	case "vless", "trojan":
		return buildVlessOrTrojanShareURI(NormalizeNodeProtocol(node.Protocol), node, settings, ss)
	default:
		return ""
	}
}

func resolveNodeEndpointFromVnext(node domain.NodeProfile, settings map[string]interface{}) (string, int, map[string]interface{}) {
	if addr, port, uObj := firstVnextUser(settings); addr != "" || port > 0 || uObj != nil {
		if addr == "" {
			addr = node.Address
		}
		if port <= 0 {
			port = node.Port
		}
		return addr, port, uObj
	}
	if settings != nil {
		addr, _ := settings["address"].(string)
		port := domain.JSONIntValue(settings["port"])
		if addr == "" {
			addr = node.Address
		}
		if port <= 0 {
			port = node.Port
		}
		return addr, port, settings
	}
	return node.Address, node.Port, nil
}

func resolveNodeEndpointFromServers(node domain.NodeProfile, settings map[string]interface{}) (string, int, map[string]interface{}) {
	if addr, port, sObj := firstServerEntry(settings); addr != "" || port > 0 || sObj != nil {
		if addr == "" {
			addr = node.Address
		}
		if port <= 0 {
			port = node.Port
		}
		return addr, port, sObj
	}
	if settings != nil {
		addr, _ := settings["address"].(string)
		port := domain.JSONIntValue(settings["port"])
		if addr == "" {
			addr = node.Address
		}
		if port <= 0 {
			port = node.Port
		}
		return addr, port, settings
	}
	return node.Address, node.Port, nil
}

func buildShadowsocksShareURI(node domain.NodeProfile, settings map[string]interface{}) string {
	addr, port, srv := resolveNodeEndpointFromServers(node, settings)
	if addr == "" || port <= 0 {
		return ""
	}
	method, _ := srv["method"].(string)
	pw, _ := srv["password"].(string)
	creds := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + pw))
	u := url.URL{
		Scheme:   "ss",
		User:     url.User(creds),
		Host:     net.JoinHostPort(addr, strconv.Itoa(port)),
		Fragment: node.Name,
	}
	return u.String()
}

func buildVMessShareURI(node domain.NodeProfile, settings, ss map[string]interface{}) string {
	addr, port, uObj := resolveNodeEndpointFromVnext(node, settings)
	if addr == "" || port <= 0 {
		return ""
	}
	uuidVal, _ := uObj["id"].(string)
	vmSec, _ := uObj["security"].(string)
	aid := domain.JSONIntValue(uObj["alterId"])
	payload := map[string]interface{}{
		"v":    "2",
		"ps":   node.Name,
		"add":  addr,
		"port": port,
		"id":   uuidVal,
		"aid":  aid,
		"scy":  vmSec,
		"net":  "tcp",
		"type": "none",
	}
	if ss != nil {
		if netType, _ := ss["network"].(string); netType != "" {
			payload["net"] = netType
		}
		if sec, _ := ss["security"].(string); sec == "tls" {
			payload["tls"] = "tls"
			if tlsSet, _ := ss["tlsSettings"].(map[string]interface{}); tlsSet != nil {
				if sni, _ := tlsSet["serverName"].(string); sni != "" {
					payload["sni"] = sni
				}
				if fp, _ := tlsSet["fingerprint"].(string); fp != "" {
					payload["fp"] = fp
				}
				if alpnArr, ok := tlsSet["alpn"].([]interface{}); ok && len(alpnArr) > 0 {
					payload["alpn"] = joinALPNSlice(alpnArr, ",")
				}
				if allow, ok := tlsSet["allowInsecure"].(bool); ok && allow {
					payload["allowInsecure"] = true
				}
			}
		}
		switch payload["net"] {
		case "ws":
			if ws, _ := ss["wsSettings"].(map[string]interface{}); ws != nil {
				payload["path"], _ = ws["path"].(string)
				if h, _ := ws["host"].(string); h != "" {
					payload["host"] = h
				} else if hdrs, _ := ws["headers"].(map[string]interface{}); hdrs != nil {
					payload["host"], _ = hdrs["Host"].(string)
				}
			}
		case "xhttp", "splithttp":
			if xh, _ := ss["xhttpSettings"].(map[string]interface{}); xh != nil {
				payload["path"], _ = xh["path"].(string)
				payload["host"], _ = xh["host"].(string)
			}
		case "httpupgrade":
			if hu, _ := ss["httpupgradeSettings"].(map[string]interface{}); hu != nil {
				payload["path"], _ = hu["path"].(string)
				payload["host"], _ = hu["host"].(string)
			}
		case "grpc":
			if gs, _ := ss["grpcSettings"].(map[string]interface{}); gs != nil {
				payload["path"], _ = gs["serviceName"].(string)
				if mm, _ := gs["multiMode"].(bool); mm {
					payload["type"] = "multi"
				}
			}
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	return "vmess://" + base64.StdEncoding.EncodeToString(raw)
}

func buildHysteria2ShareURI(node domain.NodeProfile, settings, ss map[string]interface{}) string {
	var addr string
	var port int
	if settings != nil {
		addr, _ = settings["address"].(string)
		port = domain.JSONIntValue(settings["port"])
	}
	if addr == "" {
		addr = node.Address
	}
	if port <= 0 {
		port = node.Port
	}
	if addr == "" || port <= 0 {
		return ""
	}
	q := url.Values{}
	var auth string
	if ss != nil {
		if hySet, _ := ss["hysteriaSettings"].(map[string]interface{}); hySet != nil {
			auth, _ = hySet["auth"].(string)
			if up, _ := hySet["up"].(string); up != "" {
				q.Set("up", strings.TrimSuffix(up, " mbps"))
			}
			if down, _ := hySet["down"].(string); down != "" {
				q.Set("down", strings.TrimSuffix(down, " mbps"))
			}
		}
		if tlsSet, _ := ss["tlsSettings"].(map[string]interface{}); tlsSet != nil {
			if sni, _ := tlsSet["serverName"].(string); sni != "" {
				q.Set("sni", sni)
			}
			if fp, _ := tlsSet["fingerprint"].(string); fp != "" {
				q.Set("fp", fp)
			}
			if allow, _ := tlsSet["allowInsecure"].(bool); allow {
				q.Set("insecure", "1")
			}
			if pin, _ := tlsSet["pinnedPeerCertificateSha256"].(string); pin != "" {
				q.Set("pinSHA256", pin)
			}
			if alpnArr, ok := tlsSet["alpn"].([]interface{}); ok && len(alpnArr) > 0 {
				q.Set("alpn", joinALPNSlice(alpnArr, ","))
			}
		}
		if fm, _ := ss["finalmask"].(map[string]interface{}); fm != nil {
			if udpArr, ok := fm["udp"].([]interface{}); ok && len(udpArr) > 0 {
				if mObj, ok := udpArr[0].(map[string]interface{}); ok {
					if t, _ := mObj["type"].(string); t != "" {
						q.Set("obfs", t)
					}
					if mSet, _ := mObj["settings"].(map[string]interface{}); mSet != nil {
						if op, _ := mSet["password"].(string); op != "" {
							q.Set("obfs-password", op)
						}
					}
				}
			}
		}
	}
	u := url.URL{
		Scheme:   "hysteria2",
		User:     url.User(auth),
		Host:     net.JoinHostPort(addr, strconv.Itoa(port)),
		RawQuery: q.Encode(),
		Fragment: node.Name,
	}
	return u.String()
}

func buildWireGuardShareURI(node domain.NodeProfile, settings, ss map[string]interface{}) string {
	if settings == nil {
		return ""
	}
	secret, _ := settings["secretKey"].(string)
	var addr, pub, psk string
	var port, keepAlive int
	var allowedIPs []string
	if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
		if p0, ok := peers[0].(map[string]interface{}); ok {
			ep, _ := p0["endpoint"].(string)
			addr, port = ParseWireGuardEndpoint(ep)
			pub, _ = p0["publicKey"].(string)
			psk, _ = p0["preSharedKey"].(string)
			keepAlive = domain.JSONIntValue(p0["keepAlive"])
			allowedIPs = append(allowedIPs, StringSliceFromInterface(p0["allowedIPs"])...)
		}
	}
	if addr == "" {
		addr = node.Address
	}
	if port <= 0 {
		port = node.Port
	}
	if addr == "" || port <= 0 {
		return ""
	}
	q := url.Values{}
	if pub != "" {
		q.Set("publickey", pub)
	}
	if psk != "" {
		q.Set("presharedkey", psk)
	}
	if parts := StringSliceFromInterface(settings["address"]); len(parts) > 0 {
		q.Set("address", strings.Join(parts, ","))
	}
	if mtu := domain.JSONIntValue(settings["mtu"]); mtu > 0 {
		q.Set("mtu", strconv.Itoa(mtu))
	}
	if resStr := FormatWireGuardReserved(settings["reserved"]); resStr != "" {
		q.Set("reserved", resStr)
	}
	if len(allowedIPs) > 0 {
		q.Set("allowedips", strings.Join(allowedIPs, ","))
	}
	if keepAlive > 0 {
		q.Set("keepalive", strconv.Itoa(keepAlive))
	}
	if nkt, ok := settings["noKernelTun"].(bool); ok {
		if nkt {
			q.Set("nokerneltun", "1")
		} else {
			q.Set("nokerneltun", "0")
		}
	}
	if ss != nil {
		if sockopt, ok := ss["sockopt"].(map[string]interface{}); ok {
			if ds, _ := sockopt["domainStrategy"].(string); ds != "" {
				q.Set("domainstrategy", ds)
			}
		}
	}
	u := url.URL{
		Scheme:   "wireguard",
		User:     url.User(secret),
		Host:     net.JoinHostPort(addr, strconv.Itoa(port)),
		RawQuery: q.Encode(),
		Fragment: node.Name,
	}
	return u.String()
}

func buildVlessOrTrojanShareURI(proto string, node domain.NodeProfile, settings, ss map[string]interface{}) string {
	var addr, userCred string
	var port int
	q := url.Values{}
	if proto == "vless" {
		var uObj map[string]interface{}
		addr, port, uObj = resolveNodeEndpointFromVnext(node, settings)
		userCred, _ = uObj["id"].(string)
		enc, _ := uObj["encryption"].(string)
		if enc == "" {
			enc = "none"
		}
		q.Set("encryption", enc)
		if flow, _ := uObj["flow"].(string); flow != "" {
			q.Set("flow", flow)
		}
	} else {
		var sObj map[string]interface{}
		addr, port, sObj = resolveNodeEndpointFromServers(node, settings)
		userCred, _ = sObj["password"].(string)
	}
	if addr == "" || port <= 0 {
		return ""
	}

	if ss != nil {
		netType := "tcp"
		if nt, _ := ss["network"].(string); nt != "" {
			netType = nt
		}
		q.Set("type", netType)

		sec, _ := ss["security"].(string)
		if sec == "" {
			sec = "none"
		}
		q.Set("security", sec)

		populateSecurityQueryParams(q, sec, ss)
		populateTransportQueryParams(q, netType, ss)
	}
	u := url.URL{
		Scheme:   proto,
		User:     url.User(userCred),
		Host:     net.JoinHostPort(addr, strconv.Itoa(port)),
		RawQuery: q.Encode(),
		Fragment: node.Name,
	}
	return u.String()
}

func populateSecurityQueryParams(q url.Values, sec string, ss map[string]interface{}) {
	switch sec {
	case "tls":
		if tlsSet, _ := ss["tlsSettings"].(map[string]interface{}); tlsSet != nil {
			if sni, _ := tlsSet["serverName"].(string); sni != "" {
				q.Set("sni", sni)
			}
			if fp, _ := tlsSet["fingerprint"].(string); fp != "" {
				q.Set("fp", fp)
			}
			if allow, _ := tlsSet["allowInsecure"].(bool); allow {
				q.Set("allowInsecure", "1")
			}
			if alpnArr, ok := tlsSet["alpn"].([]interface{}); ok && len(alpnArr) > 0 {
				q.Set("alpn", joinALPNSlice(alpnArr, ","))
			}
		}
	case "reality":
		if rs, _ := ss["realitySettings"].(map[string]interface{}); rs != nil {
			if sni, _ := rs["serverName"].(string); sni != "" {
				q.Set("sni", sni)
			}
			if fp, _ := rs["fingerprint"].(string); fp != "" {
				q.Set("fp", fp)
			}
			if pbk, _ := rs["publicKey"].(string); pbk != "" {
				q.Set("pbk", pbk)
			}
			if sid, _ := rs["shortId"].(string); sid != "" {
				q.Set("sid", sid)
			}
			if spx, _ := rs["spiderX"].(string); spx != "" {
				q.Set("spx", spx)
			}
		}
	}
}

func populateTransportQueryParams(q url.Values, netType string, ss map[string]interface{}) {
	switch netType {
	case "ws":
		if ws, _ := ss["wsSettings"].(map[string]interface{}); ws != nil {
			if p, _ := ws["path"].(string); p != "" {
				q.Set("path", p)
			}
			if h, _ := ws["host"].(string); h != "" {
				q.Set("host", h)
			} else if hdrs, _ := ws["headers"].(map[string]interface{}); hdrs != nil {
				if h, _ := hdrs["Host"].(string); h != "" {
					q.Set("host", h)
				}
			}
		}
	case "xhttp", "splithttp":
		if xh, _ := ss["xhttpSettings"].(map[string]interface{}); xh != nil {
			if p, _ := xh["path"].(string); p != "" {
				q.Set("path", p)
			}
			if h, _ := xh["host"].(string); h != "" {
				q.Set("host", h)
			}
			if m, _ := xh["mode"].(string); m != "" {
				q.Set("mode", m)
			}
		}
	case "httpupgrade":
		if hu, _ := ss["httpupgradeSettings"].(map[string]interface{}); hu != nil {
			if p, _ := hu["path"].(string); p != "" {
				q.Set("path", p)
			}
			if h, _ := hu["host"].(string); h != "" {
				q.Set("host", h)
			}
		}
	case "grpc":
		if gs, _ := ss["grpcSettings"].(map[string]interface{}); gs != nil {
			if sn, _ := gs["serviceName"].(string); sn != "" {
				q.Set("serviceName", sn)
			}
			if mm, _ := gs["multiMode"].(bool); mm {
				q.Set("mode", "multi")
			}
			if auth, _ := gs["authority"].(string); auth != "" {
				q.Set("authority", auth)
			}
		}
	case "tcp", "raw":
		if ts, _ := ss["tcpSettings"].(map[string]interface{}); ts != nil {
			if hdr, _ := ts["header"].(map[string]interface{}); hdr != nil {
				if ht, _ := hdr["type"].(string); ht == "http" {
					q.Set("headerType", "http")
					if rObj, _ := hdr["request"].(map[string]interface{}); rObj != nil {
						if pArr, ok := rObj["path"].([]interface{}); ok && len(pArr) > 0 {
							q.Set("path", fmt.Sprintf("%v", pArr[0]))
						}
						if hMap, _ := rObj["headers"].(map[string]interface{}); hMap != nil {
							if hArr, ok := hMap["Host"].([]interface{}); ok && len(hArr) > 0 {
								q.Set("host", fmt.Sprintf("%v", hArr[0]))
							}
						}
					}
				}
			}
		}
	case "kcp":
		if ks, _ := ss["kcpSettings"].(map[string]interface{}); ks != nil {
			if hdr, _ := ks["header"].(map[string]interface{}); hdr != nil {
				if ht, _ := hdr["type"].(string); ht != "" {
					q.Set("headerType", ht)
				}
			}
			if seed, _ := ks["seed"].(string); seed != "" {
				q.Set("seed", seed)
			}
		}
	}
}

// UpdateNodeOutboundAddressAndPort updates the server address, port, and TLS/Reality SNI inside node.Outbound.
func UpdateNodeOutboundAddressAndPort(node *domain.NodeProfile, newAddr string, newPort int, newSNI string) {
	if node.Outbound == nil {
		node.Outbound = make(map[string]interface{})
	}
	if settings, ok := node.Outbound["settings"].(map[string]interface{}); ok && settings != nil {
		if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
			if pObj, ok := peers[0].(map[string]interface{}); ok {
				ep, _ := pObj["endpoint"].(string)
				curHost, curPort := ParseWireGuardEndpoint(ep)
				if newAddr != "" {
					curHost = newAddr
				}
				if newPort > 0 {
					curPort = newPort
				}
				if curHost != "" && curPort > 0 {
					pObj["endpoint"] = net.JoinHostPort(curHost, strconv.Itoa(curPort))
				}
			}
		} else if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) > 0 {
			if vObj, ok := vnext[0].(map[string]interface{}); ok {
				if newAddr != "" {
					vObj["address"] = newAddr
				}
				if newPort > 0 {
					vObj["port"] = newPort
				}
			}
		} else if servers, ok := settings["servers"].([]interface{}); ok && len(servers) > 0 {
			if sObj, ok := servers[0].(map[string]interface{}); ok {
				if newAddr != "" {
					sObj["address"] = newAddr
				}
				if newPort > 0 {
					sObj["port"] = newPort
				}
			}
		} else {
			if newAddr != "" {
				settings["address"] = newAddr
			}
			if newPort > 0 {
				settings["port"] = newPort
			}
		}
	}
	if newSNI != "" {
		if ss, ok := node.Outbound["streamSettings"].(map[string]interface{}); ok && ss != nil {
			if tlsSettings, ok := ss["tlsSettings"].(map[string]interface{}); ok && tlsSettings != nil {
				tlsSettings["serverName"] = newSNI
			}
			if realitySettings, ok := ss["realitySettings"].(map[string]interface{}); ok && realitySettings != nil {
				realitySettings["serverName"] = newSNI
			}
		}
	}
}
