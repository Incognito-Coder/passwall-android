package protocol

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"passwall-droid/internal/domain"
)

var portHopRe = regexp.MustCompile(`:(\d+)[-,][0-9,-]*([/?#].*|$)`)

// DeriveSubName derives a display label for a subscription from its URL host or fallback index.
func DeriveSubName(rawURL string, index int) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return fmt.Sprintf("Sub %d", index)
}

// BuildWireGuardOutbound constructs an Xray WireGuard outbound JSON map.
func BuildWireGuardOutbound(secretKey, publicKey, preSharedKey, endpoint string, addresses, allowedIPs, remoteDNS []string, reserved []int, mtu, keepAlive int, noKernelTun bool, sockoptDomainStrategy string) map[string]interface{} {
	peer := map[string]interface{}{
		"endpoint":  endpoint,
		"publicKey": publicKey,
	}
	if preSharedKey != "" {
		peer["preSharedKey"] = preSharedKey
	}
	if len(allowedIPs) > 0 {
		peer["allowedIPs"] = stringSliceToInterfaces(allowedIPs)
	}
	if keepAlive > 0 {
		peer["keepAlive"] = keepAlive
	}

	settings := map[string]interface{}{
		"secretKey":   secretKey,
		"noKernelTun": noKernelTun,
		"peers":       []interface{}{peer},
	}
	if len(addresses) > 0 {
		settings["address"] = stringSliceToInterfaces(addresses)
	}
	if len(remoteDNS) > 0 {
		settings["remoteDNS"] = stringSliceToInterfaces(remoteDNS)
	}
	if mtu > 0 {
		settings["mtu"] = mtu
	}
	if len(reserved) == 3 {
		settings["reserved"] = []interface{}{reserved[0], reserved[1], reserved[2]}
	}

	ob := map[string]interface{}{
		"tag":      "proxy",
		"protocol": "wireguard",
		"settings": settings,
	}
	if ds := strings.TrimSpace(sockoptDomainStrategy); ds != "" {
		ob["streamSettings"] = map[string]interface{}{
			"sockopt": map[string]interface{}{
				"domainStrategy": ds,
			},
		}
	}
	return ob
}

// ParseWireGuardURI parses a wg:// or wireguard:// URI into a NodeProfile.
func ParseWireGuardURI(rawURI, id, group string) (domain.NodeProfile, error) {
	lower := strings.ToLower(rawURI)
	schemeLen := len("wireguard://")
	if strings.HasPrefix(lower, "wg://") {
		schemeLen = len("wg://")
	} else if !strings.HasPrefix(lower, "wireguard://") {
		return domain.NodeProfile{}, fmt.Errorf("not a wireguard URI")
	}

	rest := rawURI[schemeLen:]
	frag := ""
	if fIdx := strings.Index(rest, "#"); fIdx != -1 {
		frag = rest[fIdx+1:]
		rest = rest[:fIdx]
	}
	if decFrag, err := url.PathUnescape(frag); err == nil {
		frag = decFrag
	}
	queryStr := ""
	if qIdx := strings.Index(rest, "?"); qIdx != -1 {
		queryStr = rest[qIdx+1:]
		rest = rest[:qIdx]
	}

	var userPart, hostPortPart string
	if atIdx := strings.LastIndex(rest, "@"); atIdx != -1 {
		userPart = rest[:atIdx]
		hostPortPart = rest[atIdx+1:]
	} else {
		hostPortPart = rest
	}
	hostPortPart = strings.TrimRight(hostPortPart, "/")

	q, err := url.ParseQuery(queryStr)
	if err != nil {
		return domain.NodeProfile{}, fmt.Errorf("invalid wireguard query parameters: %v", err)
	}
	getQ := func(keys ...string) string {
		for _, want := range keys {
			if v := q.Get(want); v != "" {
				return v
			}
			for k, vals := range q {
				if strings.EqualFold(k, want) && len(vals) > 0 && vals[0] != "" {
					return vals[0]
				}
			}
		}
		return ""
	}

	if ep := strings.TrimSpace(getQ("endpoint")); ep != "" && hostPortPart == "" {
		hostPortPart = ep
	}
	addr, port := ParseWireGuardEndpoint(hostPortPart)
	if ep := strings.TrimSpace(getQ("endpoint")); ep != "" && addr == "" {
		addr, port = ParseWireGuardEndpoint(ep)
	}
	if addr == "" {
		return domain.NodeProfile{}, fmt.Errorf("wireguard endpoint address is required")
	}
	if port <= 0 || port > 65535 {
		port = 51820
	}

	secretKey := ""
	if userPart != "" {
		if unesc, err := url.PathUnescape(userPart); err == nil {
			secretKey = strings.TrimSpace(unesc)
		} else {
			secretKey = strings.TrimSpace(userPart)
		}
	}
	if secretKey == "" {
		secretKey = CleanWireGuardKey(getQ("secretkey", "secret_key", "privatekey", "private_key", "sk"))
	}
	if secretKey == "" {
		return domain.NodeProfile{}, fmt.Errorf("wireguard secretKey (private key) is required")
	}

	pubKey := CleanWireGuardKey(getQ("publickey", "public_key", "peerpublickey", "peer_public_key", "pk"))
	if pubKey == "" {
		return domain.NodeProfile{}, fmt.Errorf("wireguard peer publicKey is required")
	}
	psk := CleanWireGuardKey(getQ("presharedkey", "pre_shared_key", "psk"))

	addresses := domain.ParseCommaSeparatedList(getQ("address", "addresses", "localaddress", "local_address", "ip"))
	allowedIPs := domain.ParseCommaSeparatedList(getQ("allowedips", "allowed_ips"))
	remoteDNS := domain.ParseCommaSeparatedList(getQ("remotedns", "remote_dns", "dns"))

	var reserved []int
	if resRaw := getQ("reserved"); resRaw != "" {
		reserved, err = ParseWireGuardReserved(resRaw)
		if err != nil {
			return domain.NodeProfile{}, err
		}
	}

	mtu := 0
	if mtuRaw := strings.TrimSpace(getQ("mtu")); mtuRaw != "" {
		if m, mErr := strconv.Atoi(mtuRaw); mErr == nil && m > 0 {
			mtu = m
		}
	}
	keepAlive := 0
	if kaRaw := strings.TrimSpace(getQ("keepalive", "keep_alive", "persistentkeepalive", "persistent_keepalive")); kaRaw != "" {
		if ka, kaErr := strconv.Atoi(kaRaw); kaErr == nil && ka > 0 {
			keepAlive = ka
		}
	}

	noKernelTun := true
	if nktRaw := strings.ToLower(strings.TrimSpace(getQ("nokerneltun", "no_kernel_tun"))); nktRaw == "0" || nktRaw == "false" {
		noKernelTun = false
	}

	ds := strings.TrimSpace(getQ("domainstrategy", "domain_strategy"))
	name := strings.TrimSpace(frag)
	if name == "" {
		name = fmt.Sprintf("wg-%s:%d", addr, port)
	}

	ob := BuildWireGuardOutbound(secretKey, pubKey, psk, net.JoinHostPort(addr, strconv.Itoa(port)), addresses, allowedIPs, remoteDNS, reserved, mtu, keepAlive, noKernelTun, ds)
	return domain.NodeProfile{
		ID: id, Name: name, Group: group, Protocol: "wireguard", Address: addr, Port: port, Outbound: ob,
	}, nil
}

// ParseWireGuardINI parses an INI-style WireGuard configuration block into a NodeProfile.
func ParseWireGuardINI(raw string, group string) (domain.NodeProfile, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	section := ""
	name := ""
	var secretKey, pubKey, psk, endpoint string
	var addresses, allowedIPs, remoteDNS []string
	var reserved []int
	mtu := 0
	keepAlive := 0

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			comment := strings.TrimSpace(strings.TrimLeft(trimmed, "#;"))
			lowerComment := strings.ToLower(comment)
			if name == "" && (strings.HasPrefix(lowerComment, "name:") || strings.HasPrefix(lowerComment, "remark:") || strings.HasPrefix(lowerComment, "remarks:")) {
				if parts := strings.SplitN(comment, ":", 2); len(parts) == 2 {
					name = strings.TrimSpace(parts[1])
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			continue
		}
		if cIdx := strings.IndexAny(trimmed, "#;"); cIdx != -1 {
			trimmed = strings.TrimSpace(trimmed[:cIdx])
		}
		eqIdx := strings.Index(trimmed, "=")
		if eqIdx == -1 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(trimmed[:eqIdx]))
		val := strings.TrimSpace(trimmed[eqIdx+1:])
		if val == "" {
			continue
		}
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				secretKey = val
			case "address":
				addresses = append(addresses, domain.ParseCommaSeparatedList(val)...)
			case "mtu":
				if m, err := strconv.Atoi(val); err == nil && m > 0 {
					mtu = m
				}
			case "dns":
				remoteDNS = append(remoteDNS, domain.ParseCommaSeparatedList(val)...)
			case "reserved":
				if res, err := ParseWireGuardReserved(val); err == nil {
					reserved = res
				}
			}
		case "peer":
			switch key {
			case "publickey":
				if pubKey == "" {
					pubKey = val
				}
			case "presharedkey":
				if psk == "" {
					psk = val
				}
			case "endpoint":
				if endpoint == "" {
					endpoint = val
				}
			case "allowedips":
				if len(allowedIPs) == 0 {
					allowedIPs = domain.ParseCommaSeparatedList(val)
				}
			case "persistentkeepalive":
				if keepAlive == 0 {
					if ka, err := strconv.Atoi(val); err == nil && ka > 0 {
						keepAlive = ka
					}
				}
			case "reserved":
				if len(reserved) == 0 {
					if res, err := ParseWireGuardReserved(val); err == nil {
						reserved = res
					}
				}
			}
		}
	}

	if secretKey == "" || pubKey == "" || endpoint == "" {
		return domain.NodeProfile{}, fmt.Errorf("invalid WireGuard config: requires PrivateKey, PublicKey, and Endpoint")
	}
	addr, port := ParseWireGuardEndpoint(endpoint)
	if addr == "" {
		return domain.NodeProfile{}, fmt.Errorf("invalid WireGuard endpoint %q", endpoint)
	}
	if port <= 0 || port > 65535 {
		port = 51820
	}
	if name == "" {
		name = fmt.Sprintf("wg-%s:%d", addr, port)
	}
	ob := BuildWireGuardOutbound(secretKey, pubKey, psk, net.JoinHostPort(addr, strconv.Itoa(port)), addresses, allowedIPs, remoteDNS, reserved, mtu, keepAlive, true, "")
	return domain.NodeProfile{
		ID: NextNodeID(group), Name: name, Group: group, Protocol: "wireguard", Address: addr, Port: port, Outbound: ob,
	}, nil
}

// OutboundMapToNode converts a raw Xray outbound object map into a NodeProfile if supported.
func OutboundMapToNode(ob map[string]interface{}, nameHint, group string) (domain.NodeProfile, bool) {
	if ob == nil {
		return domain.NodeProfile{}, false
	}
	rawProto, _ := ob["protocol"].(string)
	proto := NormalizeNodeProtocol(rawProto)
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "wireguard":
	default:
		return domain.NodeProfile{}, false
	}

	obCopy := domain.DeepCloneMap(ob)
	tag, _ := obCopy["tag"].(string)
	obCopy["tag"] = "proxy"
	obCopy["protocol"] = OutboundProtocolForNode(proto)

	name := strings.TrimSpace(nameHint)
	if name == "" {
		if r, _ := ob["remarks"].(string); strings.TrimSpace(r) != "" {
			name = strings.TrimSpace(r)
		} else if tag != "" && !strings.EqualFold(tag, "proxy") && !strings.EqualFold(tag, "out") {
			name = tag
		}
	}

	node := domain.NodeProfile{
		ID:       NextNodeID(group),
		Name:     name,
		Group:    group,
		Protocol: proto,
		Outbound: obCopy,
	}
	SyncNodeProfileFromOutbound(&node)
	if node.Address == "" || node.Port <= 0 {
		return domain.NodeProfile{}, false
	}
	if node.Name == "" {
		node.Name = fmt.Sprintf("%s-%s:%d", node.Protocol, node.Address, node.Port)
	}
	return node, true
}

// ExtractNodesFromJSONObj extracts proxy nodes from either an Xray full config object or a single outbound map.
func ExtractNodesFromJSONObj(obj map[string]interface{}, group string) []domain.NodeProfile {
	var nodes []domain.NodeProfile
	remark, _ := obj["remarks"].(string)
	if remark == "" {
		remark, _ = obj["ps"].(string)
	}
	if remark == "" {
		remark, _ = obj["name"].(string)
	}

	if obs, ok := obj["outbounds"].([]interface{}); ok {
		for _, item := range obs {
			if obMap, ok := item.(map[string]interface{}); ok {
				hint := remark
				if len(nodes) > 0 {
					hint = ""
				}
				if n, okNode := OutboundMapToNode(obMap, hint, group); okNode {
					nodes = append(nodes, n)
				}
			}
		}
		return nodes
	}

	if n, okNode := OutboundMapToNode(obj, remark, group); okNode {
		nodes = append(nodes, n)
	}
	return nodes
}

// ParseXrayJSONNodes parses an Xray JSON object or array into NodeProfiles.
func ParseXrayJSONNodes(raw string, group string) ([]domain.NodeProfile, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("empty JSON")
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []map[string]interface{}
		if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
			return nil, fmt.Errorf("invalid JSON array: %v", err)
		}
		var nodes []domain.NodeProfile
		for _, obj := range arr {
			nodes = append(nodes, ExtractNodesFromJSONObj(obj, group)...)
		}
		if len(nodes) == 0 {
			return nil, fmt.Errorf("no valid proxy outbounds found in JSON array")
		}
		return nodes, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return nil, fmt.Errorf("invalid JSON object: %v", err)
		}
		nodes := ExtractNodesFromJSONObj(obj, group)
		if len(nodes) == 0 {
			return nil, fmt.Errorf("no valid proxy outbounds found in JSON")
		}
		return nodes, nil
	}
	return nil, fmt.Errorf("not a JSON config")
}

// ParseShareURI parses a single share link (vmess/vless/trojan/ss/hysteria2/wireguard), INI block, or JSON outbound.
func ParseShareURI(rawURI string, group string) (domain.NodeProfile, error) {
	rawURI = strings.TrimSpace(rawURI)
	id := NextNodeID(group)

	if strings.HasPrefix(rawURI, "{") || strings.HasPrefix(rawURI, "[") {
		if strings.Contains(rawURI, "[Interface]") && strings.Contains(rawURI, "[Peer]") {
			return ParseWireGuardINI(rawURI, group)
		}
		nodes, err := ParseXrayJSONNodes(rawURI, group)
		if err != nil {
			return domain.NodeProfile{}, err
		}
		return nodes[0], nil
	}
	if strings.Contains(rawURI, "[Interface]") && strings.Contains(rawURI, "[Peer]") {
		return ParseWireGuardINI(rawURI, group)
	}
	lowerURI := strings.ToLower(rawURI)
	if strings.HasPrefix(lowerURI, "wireguard://") || strings.HasPrefix(lowerURI, "wg://") {
		return ParseWireGuardURI(rawURI, id, group)
	}
	if strings.HasPrefix(rawURI, "vmess://") {
		return parseVMessURI(rawURI, id, group)
	}
	if strings.HasPrefix(rawURI, "ss://") {
		return parseShadowsocksURI(rawURI, id, group)
	}

	normalizedURI := portHopRe.ReplaceAllString(rawURI, ":$1$2")
	u, err := url.Parse(normalizedURI)
	if err != nil {
		return domain.NodeProfile{}, fmt.Errorf("invalid URI: %v", err)
	}
	proto := strings.ToLower(u.Scheme)
	if proto != "vless" && proto != "trojan" && proto != "hysteria" && proto != "hysteria2" && proto != "hy2" {
		return domain.NodeProfile{}, fmt.Errorf("unsupported scheme %q", proto)
	}

	addr := u.Hostname()
	portStr := u.Port()
	if idx := strings.IndexAny(portStr, "-,"); idx != -1 {
		portStr = portStr[:idx]
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port == 0 {
		port = 443
	}

	var userID string
	if u.User != nil {
		userID = u.User.Username()
		if pw, hasPw := u.User.Password(); hasPw && proto == "trojan" {
			userID = userID + ":" + pw
		}
	}

	name := u.Fragment
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", proto, addr, port)
	}

	if proto == "hysteria" || proto == "hysteria2" || proto == "hy2" {
		return parseHysteria2URL(u, userID, addr, port, name, id, group)
	}
	return parseVlessOrTrojanURL(u, proto, userID, addr, port, name, id, group)
}

func parseVMessURI(rawURI, id, group string) (domain.NodeProfile, error) {
	decoded, err := domain.DecodeBase64Flexible(strings.TrimPrefix(rawURI, "vmess://"))
	if err != nil {
		return domain.NodeProfile{}, fmt.Errorf("invalid vmess base64: %v", err)
	}
	var v map[string]interface{}
	if err := json.Unmarshal(decoded, &v); err != nil {
		return domain.NodeProfile{}, fmt.Errorf("invalid vmess json: %v", err)
	}
	addr, _ := v["add"].(string)
	uuid, _ := v["id"].(string)
	ps, _ := v["ps"].(string)
	netType, _ := v["net"].(string)
	hdrType, _ := v["type"].(string)
	tlsType, _ := v["tls"].(string)
	host, _ := v["host"].(string)
	path, _ := v["path"].(string)
	sni, _ := v["sni"].(string)
	fp, _ := v["fp"].(string)
	alpn, _ := v["alpn"].(string)
	scy, _ := v["scy"].(string)
	if scy == "" {
		scy = "auto"
	}
	aid := domain.JSONIntValue(v["aid"])
	if aid < 0 {
		aid = 0
	}
	port := domain.JSONIntValue(v["port"])
	if port <= 0 {
		port = 443
	}
	if ps == "" {
		ps = fmt.Sprintf("vmess-%s:%d", addr, port)
	}
	if netType == "" {
		netType = "tcp"
	}
	if netType == "splithttp" {
		netType = "xhttp"
	}
	ss := map[string]interface{}{"network": netType}
	if strings.EqualFold(tlsType, "tls") {
		ss["security"] = "tls"
		if sni == "" {
			sni = host
		}
		tlsSet := map[string]interface{}{}
		if sni != "" {
			tlsSet["serverName"] = sni
		}
		if fp != "" {
			tlsSet["fingerprint"] = fp
		}
		if alpnArr := ParseALPNList(alpn); len(alpnArr) > 0 {
			tlsSet["alpn"] = alpnArr
		}
		allowInsec := isVMessAllowInsecure(v)
		if allowInsec {
			tlsSet["allowInsecure"] = true
		}
		ss["tlsSettings"] = tlsSet
	}
	switch netType {
	case "ws":
		ws := map[string]interface{}{"path": path}
		if host != "" {
			ws["headers"] = map[string]interface{}{"Host": host}
		}
		ss["wsSettings"] = ws
	case "xhttp":
		xh := map[string]interface{}{"path": path}
		if host != "" {
			xh["host"] = host
		}
		ss["xhttpSettings"] = xh
	case "httpupgrade":
		hu := map[string]interface{}{"path": path}
		if host != "" {
			hu["host"] = host
		}
		ss["httpupgradeSettings"] = hu
	case "grpc":
		gs := map[string]interface{}{"serviceName": path}
		if hdrType == "multi" {
			gs["multiMode"] = true
		}
		ss["grpcSettings"] = gs
	case "tcp":
		if hdrType == "http" {
			ss["tcpSettings"] = buildHTTPRequestHeader(path, host)
		}
	}
	ob := map[string]interface{}{
		"tag":      "proxy",
		"protocol": "vmess",
		"settings": map[string]interface{}{
			"vnext": []interface{}{
				map[string]interface{}{
					"address": addr,
					"port":    port,
					"users": []interface{}{
						map[string]interface{}{"id": uuid, "alterId": aid, "security": scy},
					},
				},
			},
		},
		"streamSettings": ss,
	}
	return domain.NodeProfile{
		ID: id, Name: ps, Group: group, Protocol: "vmess", Address: addr, Port: port, Outbound: ob,
	}, nil
}

func isVMessAllowInsecure(v map[string]interface{}) bool {
	switch ai := v["allowInsecure"].(type) {
	case bool:
		if ai {
			return true
		}
	case float64:
		if ai != 0 {
			return true
		}
	case string:
		if ai == "1" || strings.EqualFold(ai, "true") {
			return true
		}
	}
	if insecStr, ok := v["insecure"].(string); ok {
		return insecStr == "1" || strings.EqualFold(insecStr, "true")
	}
	return false
}

func parseShadowsocksURI(rawURI, id, group string) (domain.NodeProfile, error) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return domain.NodeProfile{}, fmt.Errorf("invalid ss URI: %v", err)
	}
	name := u.Fragment
	var method, password, addr string
	var port int

	if u.Host != "" && u.User != nil {
		addr = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
		userInfo := u.User.Username()
		if pw, hasPw := u.User.Password(); hasPw {
			method = userInfo
			password = pw
		} else if dec, err := domain.DecodeBase64Flexible(userInfo); err == nil {
			parts := strings.SplitN(string(dec), ":", 2)
			if len(parts) == 2 {
				method, password = parts[0], parts[1]
			}
		}
	} else {
		rawBody := strings.TrimPrefix(rawURI, "ss://")
		if idx := strings.Index(rawBody, "#"); idx != -1 {
			rawBody = rawBody[:idx]
		}
		dec, err := domain.DecodeBase64Flexible(rawBody)
		if err != nil {
			return domain.NodeProfile{}, fmt.Errorf("invalid legacy ss URI: %v", err)
		}
		atIdx := strings.LastIndex(string(dec), "@")
		if atIdx == -1 {
			return domain.NodeProfile{}, fmt.Errorf("malformed ss payload")
		}
		creds := strings.SplitN(string(dec)[:atIdx], ":", 2)
		hostPort := string(dec)[atIdx+1:]
		h, pStr, err := net.SplitHostPort(hostPort)
		if err != nil || len(creds) != 2 {
			return domain.NodeProfile{}, fmt.Errorf("malformed ss host:port")
		}
		method, password, addr = creds[0], creds[1], h
		port, _ = strconv.Atoi(pStr)
	}
	if port == 0 {
		port = 8388
	}
	if name == "" {
		name = fmt.Sprintf("ss-%s:%d", addr, port)
	}
	ob := map[string]interface{}{
		"tag":      "proxy",
		"protocol": "shadowsocks",
		"settings": map[string]interface{}{
			"servers": []interface{}{
				map[string]interface{}{
					"address":  addr,
					"port":     port,
					"method":   method,
					"password": password,
				},
			},
		},
	}
	return domain.NodeProfile{
		ID: id, Name: name, Group: group, Protocol: "shadowsocks", Address: addr, Port: port, Outbound: ob,
	}, nil
}

func parseHysteria2URL(u *url.URL, userID, addr string, port int, name, id, group string) (domain.NodeProfile, error) {
	q := u.Query()
	auth := userID
	if u.User != nil {
		if pw, hasPw := u.User.Password(); hasPw {
			auth = userID + ":" + pw
		}
	}
	if auth == "" {
		auth = q.Get("auth")
	}

	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	if sni == "" {
		sni = addr
	}

	insecureVal := q.Get("insecure")
	if insecureVal == "" {
		insecureVal = q.Get("allowInsecure")
	}
	allowInsecure := insecureVal == "1" || strings.EqualFold(insecureVal, "true")

	alpnList := ParseALPNList(q.Get("alpn"))
	if len(alpnList) == 0 {
		alpnList = []interface{}{"h3"}
	}

	fp := q.Get("fp")
	if fp == "" {
		fp = q.Get("fingerprint")
	}
	if fp == "" {
		fp = "chrome"
	}

	tlsSettings := map[string]interface{}{
		"serverName":    sni,
		"alpn":          alpnList,
		"allowInsecure": allowInsecure,
		"fingerprint":   fp,
	}
	if pin := q.Get("pinSHA256"); pin != "" {
		tlsSettings["pinnedPeerCertificateSha256"] = pin
	}

	hysteriaSettings := map[string]interface{}{
		"version":        2,
		"auth":           auth,
		"udpIdleTimeout": 60,
	}
	if up := q.Get("up"); up != "" {
		if !strings.Contains(up, " ") {
			up += " mbps"
		}
		hysteriaSettings["up"] = up
	} else if up := q.Get("upmbps"); up != "" {
		if !strings.Contains(up, " ") {
			up += " mbps"
		}
		hysteriaSettings["up"] = up
	}
	if down := q.Get("down"); down != "" {
		if !strings.Contains(down, " ") {
			down += " mbps"
		}
		hysteriaSettings["down"] = down
	} else if down := q.Get("downmbps"); down != "" {
		if !strings.Contains(down, " ") {
			down += " mbps"
		}
		hysteriaSettings["down"] = down
	}

	ss := map[string]interface{}{
		"network":          "hysteria",
		"security":         "tls",
		"tlsSettings":      tlsSettings,
		"hysteriaSettings": hysteriaSettings,
	}
	if obfsType, obfsPass := q.Get("obfs"), q.Get("obfs-password"); obfsType != "" && obfsPass != "" {
		maskObj := []interface{}{
			map[string]interface{}{
				"type":     obfsType,
				"settings": map[string]interface{}{"password": obfsPass},
			},
		}
		ss["finalmask"] = map[string]interface{}{"udp": maskObj}
		ss["udpmasks"] = maskObj
	}

	ob := map[string]interface{}{
		"tag":      "proxy",
		"protocol": "hysteria",
		"settings": map[string]interface{}{
			"version": 2,
			"address": addr,
			"port":    port,
		},
		"streamSettings": ss,
	}
	return domain.NodeProfile{
		ID: id, Name: name, Group: group, Protocol: "hysteria2", Address: addr, Port: port, Outbound: ob,
	}, nil
}

func parseVlessOrTrojanURL(u *url.URL, proto, userID, addr string, port int, name, id, group string) (domain.NodeProfile, error) {
	q := u.Query()
	netType := strings.ToLower(q.Get("type"))
	if netType == "" {
		netType = "tcp"
	}
	security := strings.ToLower(q.Get("security"))
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("host")
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = q.Get("fingerprint")
	}
	path := q.Get("path")
	if path == "" {
		path = "/"
	}
	host := q.Get("host")

	ss := map[string]interface{}{"network": netType}
	if security == "tls" {
		tlsSet := map[string]interface{}{}
		if sni != "" {
			tlsSet["serverName"] = sni
		}
		if fp != "" {
			tlsSet["fingerprint"] = fp
		}
		if alpnArr := ParseALPNList(q.Get("alpn")); len(alpnArr) > 0 {
			tlsSet["alpn"] = alpnArr
		}
		insecVal := q.Get("allowInsecure")
		if insecVal == "" {
			insecVal = q.Get("insecure")
		}
		if insecVal == "1" || strings.EqualFold(insecVal, "true") {
			tlsSet["allowInsecure"] = true
		}
		if pin := q.Get("pinSHA256"); pin != "" {
			tlsSet["pinnedPeerCertificateSha256"] = pin
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = tlsSet
	} else if security == "reality" {
		if fp == "" {
			fp = "chrome"
		}
		ss["security"] = "reality"
		ss["realitySettings"] = map[string]interface{}{
			"serverName":  sni,
			"fingerprint": fp,
			"publicKey":   q.Get("pbk"),
			"shortId":     q.Get("sid"),
			"spiderX":     q.Get("spx"),
		}
	}

	switch netType {
	case "tcp", "raw":
		ss["network"] = "tcp"
		if strings.EqualFold(q.Get("headerType"), "http") {
			ss["tcpSettings"] = buildHTTPRequestHeader(path, host)
		}
	case "ws":
		ws := map[string]interface{}{"path": path}
		if host != "" {
			ws["headers"] = map[string]interface{}{"Host": host}
		}
		ss["wsSettings"] = ws
	case "xhttp", "splithttp":
		xh := map[string]interface{}{"path": path}
		if host != "" {
			xh["host"] = host
		}
		if mode := q.Get("mode"); mode != "" {
			xh["mode"] = mode
		}
		ss["network"] = "xhttp"
		ss["xhttpSettings"] = xh
	case "httpupgrade":
		hu := map[string]interface{}{"path": path}
		if host != "" {
			hu["host"] = host
		}
		ss["httpupgradeSettings"] = hu
	case "grpc":
		gs := map[string]interface{}{"serviceName": q.Get("serviceName")}
		if strings.EqualFold(q.Get("mode"), "multi") {
			gs["multiMode"] = true
		}
		if auth := q.Get("authority"); auth != "" {
			gs["authority"] = auth
		}
		ss["grpcSettings"] = gs
	case "kcp":
		ks := map[string]interface{}{}
		if ht := q.Get("headerType"); ht != "" && ht != "none" {
			ks["header"] = map[string]interface{}{"type": ht}
		}
		if seed := q.Get("seed"); seed != "" {
			ks["seed"] = seed
		}
		ss["kcpSettings"] = ks
	}

	var settings map[string]interface{}
	if proto == "vless" {
		enc := strings.TrimSpace(q.Get("encryption"))
		if enc == "" {
			enc = "none"
		}
		userObj := map[string]interface{}{
			"id":         userID,
			"encryption": enc,
		}
		if flow := q.Get("flow"); flow != "" {
			userObj["flow"] = flow
		}
		settings = map[string]interface{}{
			"vnext": []interface{}{
				map[string]interface{}{
					"address": addr,
					"port":    port,
					"users":   []interface{}{userObj},
				},
			},
		}
	} else {
		settings = map[string]interface{}{
			"servers": []interface{}{
				map[string]interface{}{
					"address":  addr,
					"port":     port,
					"password": userID,
				},
			},
		}
	}

	ob := map[string]interface{}{
		"tag":            "proxy",
		"protocol":       proto,
		"settings":       settings,
		"streamSettings": ss,
	}
	return domain.NodeProfile{
		ID: id, Name: name, Group: group, Protocol: proto, Address: addr, Port: port, Outbound: ob,
	}, nil
}

// ParseNodesFromText parses JSON, WireGuard INI, base64-encoded payloads, or newline-separated share URIs.
func ParseNodesFromText(rawBody []byte, group, subID string) ([]domain.NodeProfile, error) {
	text := strings.TrimSpace(string(rawBody))
	if text == "" {
		return nil, fmt.Errorf("input content is empty")
	}
	looksLikeStructured := strings.Contains(text, "://") ||
		strings.HasPrefix(text, "{") ||
		strings.HasPrefix(text, "[") ||
		(strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]"))
	if !looksLikeStructured {
		if decoded, decErr := domain.DecodeBase64Flexible(text); decErr == nil {
			decText := strings.TrimSpace(string(decoded))
			if decText != "" {
				text = decText
			}
		}
	}

	var parsedNodes []domain.NodeProfile
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		if !(strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]")) {
			if jsonNodes, err := ParseXrayJSONNodes(text, group); err == nil && len(jsonNodes) > 0 {
				parsedNodes = append(parsedNodes, jsonNodes...)
			}
		}
	}

	if len(parsedNodes) == 0 && strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]") {
		chunks := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "[Interface]")
		for _, chunk := range chunks {
			chunk = strings.TrimSpace(chunk)
			if chunk == "" || !strings.Contains(chunk, "[Peer]") {
				continue
			}
			if node, err := ParseWireGuardINI("[Interface]\n"+chunk, group); err == nil {
				parsedNodes = append(parsedNodes, node)
			}
		}
	}

	if len(parsedNodes) == 0 {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || (!strings.Contains(line, "://") && !strings.HasPrefix(line, "{")) {
				continue
			}
			if node, err := ParseShareURI(line, group); err == nil {
				parsedNodes = append(parsedNodes, node)
			}
		}
	}

	if len(parsedNodes) == 0 {
		return nil, fmt.Errorf("no valid vless/trojan/vmess/ss/hysteria/wireguard nodes found")
	}
	for i := range parsedNodes {
		parsedNodes[i].Group = group
		parsedNodes[i].SubID = subID
	}
	return parsedNodes, nil
}

// ParseSubscriptionContent parses raw subscription payload bytes into subscription-grouped NodeProfiles.
func ParseSubscriptionContent(rawBody []byte, subID string) ([]domain.NodeProfile, error) {
	return ParseNodesFromText(rawBody, "sub", subID)
}
