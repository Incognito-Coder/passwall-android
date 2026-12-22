package xray

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/url"
	"strings"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/protocol"
)

// AllocateFreeLoopbackPort finds the lowest unused loopback TCP+UDP port starting at start.
func AllocateFreeLoopbackPort(start int, used map[int]bool) int {
	for p := start; p < 65000; p++ {
		if used[p] {
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		_ = ln.Close()
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		_ = pc.Close()
		return p
	}
	return start
}

// BuildRuntimeConfig merges rawBase config.json with panel state to produce Xray's runtime JSON config.
func BuildRuntimeConfig(rawBase []byte, st domain.PanelState, tproxySupported bool) ([]byte, error) {
	var cfg map[string]interface{}
	if err := json.Unmarshal(rawBase, &cfg); err != nil {
		return nil, fmt.Errorf("invalid base config.json: %v", err)
	}

	remoteDNS := strings.TrimSpace(st.DNS.RemoteDNS)
	if remoteDNS == "" {
		remoteDNS = "tcp://1.1.1.1"
	}
	directDNS := strings.TrimSpace(st.DNS.DirectDNS)
	if directDNS == "" {
		directDNS = "1.1.1.1"
	}
	directQueryStrategy := st.DNS.EffectiveDirectQueryStrategy()
	remoteQueryStrategy := st.DNS.EffectiveRemoteQueryStrategy()
	queryStrategy := domain.CombinedTopLevelQueryStrategy(directQueryStrategy, remoteQueryStrategy)

	activeNodeDomain, activeNodeIP := resolveActiveNodeHost(st)
	defaultOutbound := "proxy"
	if st.ActiveNode == "" || st.ProxyMode == "direct" {
		defaultOutbound = "direct"
	}

	injectActiveProxyOutbound(cfg, st)
	normalizeAllOutboundsForXray(cfg)
	ensureOutboundMarksAndStrategies(cfg, directQueryStrategy)
	applyXrayGlobalPolicyAndLog(cfg, st.Xray)
	usedInboundPorts := configureInbounds(cfg, tproxySupported, st.Xray)

	var bridgeRules []interface{}
	var extraDirectDomains, extraDirectIPs []string
	if st.AllowInsecureVless {
		bridgeRules, extraDirectDomains, extraDirectIPs = configureVlessSecurityBridges(
			cfg, usedInboundPorts, activeNodeDomain, activeNodeIP,
		)
	}

	bootstrapDomains, directDomains, subHosts := collectDirectAndSubHosts(st, activeNodeDomain, extraDirectDomains)
	directHost := domain.ExtractHost(directDNS)
	remoteHost := domain.ExtractHost(remoteDNS)

	cfg["dns"] = buildDNSConfig(
		cfg, st, defaultOutbound, remoteDNS, directDNS, remoteHost,
		directQueryStrategy, remoteQueryStrategy, queryStrategy, bootstrapDomains, directDomains,
	)

	rules := append([]interface{}{}, bridgeRules...)
	rules = appendBaseDNSAndBypassRules(
		rules, cfg, st, defaultOutbound, remoteDNS, remoteHost, directHost,
		activeNodeDomain, activeNodeIP, extraDirectDomains, extraDirectIPs, subHosts,
	)
	rules = appendModeRoutingRules(rules, st, defaultOutbound)
	rules = append(rules, map[string]interface{}{
		"type":        "field",
		"network":     "tcp,udp",
		"outboundTag": defaultOutbound,
	})

	routing, _ := cfg["routing"].(map[string]interface{})
	if routing == nil {
		routing = map[string]interface{}{}
		cfg["routing"] = routing
	}
	routing["domainStrategy"] = st.Geo.EffectiveDomainStrategy()
	routing["domainMatcher"] = st.Geo.EffectiveDomainMatcher()
	routing["rules"] = rules

	return json.MarshalIndent(cfg, "", "  ")
}

func resolveActiveNodeHost(st domain.PanelState) (domainName, ipStr string) {
	for _, n := range st.Nodes {
		if n.ID != st.ActiveNode {
			continue
		}
		addr := strings.TrimSpace(n.Address)
		if net.ParseIP(addr) != nil {
			return "", addr
		}
		return addr, ""
	}
	return "", ""
}

func injectActiveProxyOutbound(cfg map[string]interface{}, st domain.PanelState) {
	if st.ActiveNode == "" {
		return
	}
	for _, n := range st.Nodes {
		if n.ID != st.ActiveNode || n.Outbound == nil {
			continue
		}
		outCopy := domain.DeepCloneMap(n.Outbound)
		outCopy["tag"] = "proxy"
		if st.Xray.Fragment {
			applyFragmentFinalmask(outCopy, st.Xray)
		}
		if outbounds, ok := cfg["outbounds"].([]interface{}); ok {
			replaced := false
			for i, item := range outbounds {
				if ob, ok := item.(map[string]interface{}); ok && ob["tag"] == "proxy" {
					outbounds[i] = outCopy
					replaced = true
					break
				}
			}
			if !replaced {
				cfg["outbounds"] = append([]interface{}{outCopy}, outbounds...)
			}
		} else {
			cfg["outbounds"] = []interface{}{outCopy}
		}
		return
	}
}

func normalizeAllOutboundsForXray(cfg map[string]interface{}) {
	outbounds, ok := cfg["outbounds"].([]interface{})
	if !ok {
		return
	}
	for _, item := range outbounds {
		if ob, ok := item.(map[string]interface{}); ok {
			protocol.NormalizeOutboundForXray(ob)
			if ss, ok := ob["streamSettings"].(map[string]interface{}); ok {
				if tlsSet, ok := ss["tlsSettings"].(map[string]interface{}); ok {
					if pin, _ := tlsSet["pinnedPeerCertSha256"].(string); strings.TrimSpace(pin) == "" {
						if legacyPin, _ := tlsSet["pinnedPeerCertificateSha256"].(string); strings.TrimSpace(legacyPin) != "" {
							tlsSet["pinnedPeerCertSha256"] = strings.TrimSpace(legacyPin)
						}
					}
				}
			}
		}
	}
}

func ensureOutboundMarksAndStrategies(cfg map[string]interface{}, directQueryStrategy string) {
	outbounds, ok := cfg["outbounds"].([]interface{})
	if !ok {
		return
	}
	for _, item := range outbounds {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		tag, _ := ob["tag"].(string)
		if tag != "direct" && tag != "proxy" {
			continue
		}
		ss, _ := ob["streamSettings"].(map[string]interface{})
		if ss == nil {
			ss = map[string]interface{}{}
			ob["streamSettings"] = ss
		}
		sockopt, _ := ss["sockopt"].(map[string]interface{})
		if sockopt == nil {
			sockopt = map[string]interface{}{}
			ss["sockopt"] = sockopt
		}
		sockopt["mark"] = domain.BypassMark

		if proto, _ := ob["protocol"].(string); proto == "freedom" || tag == "direct" {
			if settings, ok := ob["settings"].(map[string]interface{}); ok {
				if ds, ok := settings["domainStrategy"].(string); ok && ds != "" {
					sockopt["domainStrategy"] = ds
					delete(settings, "domainStrategy")
				}
			}
			if tag == "direct" || sockopt["domainStrategy"] == nil || sockopt["domainStrategy"] == "" {
				sockopt["domainStrategy"] = directQueryStrategy
			}
		}
	}
}

func applyFragmentFinalmask(ob map[string]interface{}, x domain.XraySettings) {
	if ob == nil || !x.Fragment {
		return
	}
	proto, _ := ob["protocol"].(string)
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto == "wireguard" || proto == "hysteria" || proto == "hysteria2" || proto == "blackhole" || proto == "freedom" {
		return
	}
	ss, _ := ob["streamSettings"].(map[string]interface{})
	if ss == nil {
		ss = map[string]interface{}{}
		ob["streamSettings"] = ss
	}
	netType, _ := ss["network"].(string)
	switch strings.ToLower(strings.TrimSpace(netType)) {
	case "", "tcp", "raw", "ws", "httpupgrade", "grpc", "xhttp", "splithttp":
	default:
		return
	}
	fm, _ := ss["finalmask"].(map[string]interface{})
	if fm == nil {
		fm = map[string]interface{}{}
		ss["finalmask"] = fm
	}
	if existingTCP, ok := fm["tcp"].([]interface{}); ok && len(existingTCP) > 0 {
		return
	}

	packets, ok := domain.NormalizeFragmentPackets(x.FragmentPackets)
	if !ok || packets == "" {
		packets = "tlshello"
	}
	lengths, _, _ := domain.NormalizeFragmentRangeList(x.FragmentLengths, "3-5,6-8,10-20", 1, 65535)
	delays, _, _ := domain.NormalizeFragmentRangeList(x.FragmentDelays, "10-20", 0, 60000)
	maxSplit, ok := domain.IsValidRangeSpec(x.FragmentMaxSplit, 1, 1024)
	if !ok || maxSplit == "" {
		maxSplit = "3-6"
	}
	fm["tcp"] = []interface{}{
		map[string]interface{}{
			"type": "fragment",
			"settings": map[string]interface{}{
				"packets":  packets,
				"lengths":  lengths,
				"delays":   delays,
				"maxSplit": maxSplit,
			},
		},
	}
}

func applyXrayGlobalPolicyAndLog(cfg map[string]interface{}, x domain.XraySettings) {
	if lvl, ok := domain.NormalizeXrayLogLevel(x.LogLevel); ok && lvl != "" {
		logCfg, _ := cfg["log"].(map[string]interface{})
		if logCfg == nil {
			logCfg = map[string]interface{}{}
			cfg["log"] = logCfg
		}
		logCfg["loglevel"] = lvl
	}
	if x.BufferSize > 0 {
		policy, _ := cfg["policy"].(map[string]interface{})
		if policy == nil {
			policy = map[string]interface{}{}
			cfg["policy"] = policy
		}
		levels, _ := policy["levels"].(map[string]interface{})
		if levels == nil {
			levels = map[string]interface{}{}
			policy["levels"] = levels
		}
		lvl0, _ := levels["0"].(map[string]interface{})
		if lvl0 == nil {
			lvl0 = map[string]interface{}{}
			levels["0"] = lvl0
		}
		lvl0["bufferSize"] = x.BufferSize
	}
}

func buildSniffingConfig(x domain.XraySettings) map[string]interface{} {
	sniff := map[string]interface{}{
		"enabled":      x.IsSniffingEnabled(),
		"destOverride": []string{"http", "tls", "quic"},
		"metadataOnly": false,
		"routeOnly":    !x.SniffingOverrideDest,
	}
	if x.SniffingOverrideDest && len(x.ExcludedDomains) > 0 {
		sniff["domainsExcluded"] = domain.CloneStringSlice(x.ExcludedDomains)
	}
	return sniff
}

func configureInbounds(cfg map[string]interface{}, tproxySupported bool, x domain.XraySettings) map[int]bool {
	sniffCfg := buildSniffingConfig(x)
	usedPorts := map[int]bool{1053: true, domain.TproxyPort: true, 10808: true}
	inbounds, ok := cfg["inbounds"].([]interface{})
	if !ok {
		return usedPorts
	}
	hasSocks := false
	hasDNSIn := false
	for _, item := range inbounds {
		inb, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if p := domain.JSONIntValue(inb["port"]); p > 0 {
			usedPorts[p] = true
		}
		tag, _ := inb["tag"].(string)
		switch tag {
		case "socks-in":
			hasSocks = true
			inb["sniffing"] = sniffCfg
		case "tproxy-in":
			inb["listen"] = "0.0.0.0"
			inb["sniffing"] = sniffCfg
			ss, _ := inb["streamSettings"].(map[string]interface{})
			if ss == nil {
				ss = map[string]interface{}{}
				inb["streamSettings"] = ss
			}
			sockopt, _ := ss["sockopt"].(map[string]interface{})
			if sockopt == nil {
				sockopt = map[string]interface{}{}
				ss["sockopt"] = sockopt
			}
			if tproxySupported {
				sockopt["tproxy"] = "tproxy"
			} else {
				sockopt["tproxy"] = "redirect"
			}
		case "dns-in":
			hasDNSIn = true
		}
	}
	if !hasSocks {
		inbounds = append(inbounds, map[string]interface{}{
			"tag":      "socks-in",
			"listen":   "127.0.0.1",
			"port":     10808,
			"protocol": "socks",
			"settings": map[string]interface{}{
				"auth": "noauth",
				"udp":  true,
			},
			"sniffing": sniffCfg,
		})
	}
	if !hasDNSIn {
		inbounds = append(inbounds, map[string]interface{}{
			"tag":      "dns-in",
			"listen":   "0.0.0.0",
			"port":     1053,
			"protocol": "dokodemo-door",
			"settings": map[string]interface{}{
				"network": "tcp,udp",
				"address": "1.1.1.1",
				"port":    53,
			},
		})
	}
	cfg["inbounds"] = inbounds
	return usedPorts
}

func configureVlessSecurityBridges(
	cfg map[string]interface{},
	usedPorts map[int]bool,
	activeNodeDomain, activeNodeIP string,
) (bridgeRules []interface{}, extraDirectDomains, extraDirectIPs []string) {
	outbounds, ok := cfg["outbounds"].([]interface{})
	if !ok {
		return nil, nil, nil
	}
	var bridgeInbounds []interface{}
	nextBridgePort := 10819

	for _, item := range outbounds {
		ob, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		origHost, dialAddr, dialPort, needs := protocol.VlessOutboundNeedsSecurityBypass(ob)
		if !needs {
			continue
		}
		bridgePort := AllocateFreeLoopbackPort(nextBridgePort, usedPorts)
		usedPorts[bridgePort] = true
		nextBridgePort = bridgePort + 1

		protocol.PreserveVlessTransportHost(ob, origHost)
		protocol.RewriteVlessOutboundTarget(ob, "127.0.0.1", bridgePort)

		bridgeTag := fmt.Sprintf("vless-plain-bridge-%d", len(bridgeInbounds))
		bridgeInbounds = append(bridgeInbounds, map[string]interface{}{
			"tag":      bridgeTag,
			"listen":   "127.0.0.1",
			"port":     bridgePort,
			"protocol": "dokodemo-door",
			"settings": map[string]interface{}{
				"network": "tcp,udp",
				"address": dialAddr,
				"port":    dialPort,
			},
		})
		bridgeRules = append(bridgeRules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{bridgeTag},
			"outboundTag": "direct",
		})

		if net.ParseIP(dialAddr) == nil {
			if dialAddr != activeNodeDomain {
				extraDirectDomains = append(extraDirectDomains, dialAddr)
			}
		} else if dialAddr != activeNodeIP {
			extraDirectIPs = append(extraDirectIPs, dialAddr)
		}

		tag, _ := ob["tag"].(string)
		log.Printf("[passwall-droid] VLESS TLS/encryption bypass enabled for outbound %q (%s:%d -> 127.0.0.1:%d)", tag, dialAddr, dialPort, bridgePort)
	}

	if len(bridgeInbounds) > 0 {
		if inbList, ok := cfg["inbounds"].([]interface{}); ok {
			cfg["inbounds"] = append(inbList, bridgeInbounds...)
		} else {
			cfg["inbounds"] = bridgeInbounds
		}
	}
	return bridgeRules, extraDirectDomains, extraDirectIPs
}

func collectDirectAndSubHosts(
	st domain.PanelState,
	activeNodeDomain string,
	extraDirectDomains []string,
) (bootstrapDomains, directDomains, subHosts []string) {
	for _, d := range st.Geo.DirectDomains {
		if trimmed := strings.TrimSpace(d); trimmed != "" {
			bootstrapDomains = append(bootstrapDomains, trimmed)
		}
	}
	if activeNodeDomain != "" {
		bootstrapDomains = append(bootstrapDomains, activeNodeDomain)
	}
	bootstrapDomains = append(bootstrapDomains, extraDirectDomains...)

	seenSubHost := map[string]bool{}
	addSubURLHost := func(rawSubURL string) {
		rawSubURL = strings.TrimSpace(rawSubURL)
		if rawSubURL == "" {
			return
		}
		if subU, err := url.Parse(rawSubURL); err == nil && subU.Hostname() != "" {
			h := subU.Hostname()
			if !seenSubHost[h] {
				seenSubHost[h] = true
				subHosts = append(subHosts, h)
				if net.ParseIP(h) == nil {
					bootstrapDomains = append(bootstrapDomains, h)
				}
			}
		}
	}
	addSubURLHost(st.SubURL)
	for _, s := range st.Subscriptions {
		addSubURLHost(s.URL)
	}

	if st.Geo.IsBypassIran() {
		directDomains = append(directDomains, "domain:ir", "geosite:ir", "geosite:category-ir")
	}
	if st.Geo.IsBypassCN() {
		directDomains = append(directDomains, "geosite:cn")
	}
	directDomains = append(directDomains, bootstrapDomains...)
	return bootstrapDomains, directDomains, subHosts
}

func buildDNSConfig(
	cfg map[string]interface{},
	st domain.PanelState,
	defaultOutbound, remoteDNS, directDNS, remoteHost,
	directQueryStrategy, remoteQueryStrategy, queryStrategy string,
	bootstrapDomains, directDomains []string,
) map[string]interface{} {
	var dnsHosts map[string]interface{}
	if origDNS, ok := cfg["dns"].(map[string]interface{}); ok {
		if h, ok := origDNS["hosts"].(map[string]interface{}); ok {
			dnsHosts = domain.DeepCloneMap(h)
		}
	}
	if dnsHosts == nil {
		dnsHosts = map[string]interface{}{}
	}
	defaultDoHHosts := map[string][]string{
		"dns.google":          {"8.8.8.8", "8.8.4.4"},
		"cloudflare-dns.com":  {"1.1.1.1", "1.0.0.1"},
		"one.one.one.one":     {"1.1.1.1", "1.0.0.1"},
		"dns.quad9.net":       {"9.9.9.9", "149.112.112.112"},
		"dns.adguard-dns.com": {"94.140.14.14", "94.140.15.15"},
		"dns.adguard.com":     {"94.140.14.14", "94.140.15.15"},
	}
	for host, ips := range defaultDoHHosts {
		if _, exists := dnsHosts[host]; !exists {
			if _, existsFull := dnsHosts["full:"+host]; !existsFull {
				dnsHosts[host] = ips
			}
		}
	}

	buildDirectDNSServer := func(addr string, domains []string) map[string]interface{} {
		entry := map[string]interface{}{
			"address":       addr,
			"tag":           "dns-direct",
			"queryStrategy": directQueryStrategy,
		}
		if len(domains) > 0 {
			entry["domains"] = domains
			// skipFallback=true is critical in Xray: otherwise Xray places this direct DNS
			// before remoteDNS for ALL unmatched foreign domains (leaking/poisoning DNS).
			entry["skipFallback"] = true
		}
		return entry
	}
	buildRemoteDNSServer := func(addr string, final bool) map[string]interface{} {
		entry := map[string]interface{}{
			"address":       addr,
			"tag":           "dns-remote",
			"queryStrategy": remoteQueryStrategy,
		}
		if final {
			entry["finalQuery"] = true
		}
		return entry
	}
	needsRemoteBootstrap := func(scopedDomains []string) bool {
		if remoteHost == "" || remoteHost == "localhost" || net.ParseIP(remoteHost) != nil {
			return false
		}
		if _, exists := dnsHosts[remoteHost]; exists {
			return false
		}
		if _, existsFull := dnsHosts["full:"+remoteHost]; existsFull {
			return false
		}
		for _, item := range scopedDomains {
			if item == remoteHost || item == "full:"+remoteHost || item == "domain:"+remoteHost {
				return false
			}
		}
		return true
	}

	var dnsServers []interface{}
	if st.ProxyMode == "direct" || defaultOutbound == "direct" {
		dnsServers = []interface{}{
			buildDirectDNSServer(directDNS, nil),
			buildDirectDNSServer("1.1.1.1", nil),
		}
	} else {
		scoped := directDomains
		if st.ProxyMode == "global" {
			scoped = bootstrapDomains
		}
		if len(scoped) > 0 {
			dnsServers = append(dnsServers, buildDirectDNSServer(directDNS, scoped))
		}
		if needsRemoteBootstrap(scoped) {
			dnsServers = append(dnsServers, buildDirectDNSServer(directDNS, []string{"full:" + remoteHost}))
		}
		dnsServers = append(dnsServers, buildRemoteDNSServer(remoteDNS, true))
	}

	return map[string]interface{}{
		"hosts":         dnsHosts,
		"servers":       dnsServers,
		"queryStrategy": queryStrategy,
	}
}

func appendBaseDNSAndBypassRules(
	rules []interface{},
	cfg map[string]interface{},
	st domain.PanelState,
	defaultOutbound, remoteDNS, remoteHost, directHost,
	activeNodeDomain, activeNodeIP string,
	extraDirectDomains, extraDirectIPs, subHosts []string,
) []interface{} {
	rules = append(rules, map[string]interface{}{
		"type":        "field",
		"inboundTag":  []string{"dns-in"},
		"outboundTag": "dns-out",
	})
	if st.DNS.IsDNSRedirect() {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"tproxy-in", "socks-in"},
			"port":        "53",
			"outboundTag": "dns-out",
		})
	}
	rules = append(rules,
		map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"dns-direct"},
			"outboundTag": "direct",
		},
		map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{"dns-remote"},
			"outboundTag": defaultOutbound,
		},
	)

	if net.ParseIP(directHost) != nil {
		rule := map[string]interface{}{
			"type":        "field",
			"ip":          []string{directHost},
			"port":        "53",
			"outboundTag": "direct",
		}
		if directHost == remoteHost && strings.HasPrefix(remoteDNS, "tcp://") {
			rule["network"] = "udp"
		}
		rules = append(rules, rule)
	} else if directHost != "" && directHost != "localhost" {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      []string{directHost},
			"port":        "53",
			"outboundTag": "direct",
		})
	}

	if defaultOutbound == "proxy" {
		if net.ParseIP(remoteHost) != nil {
			if remoteHost != directHost {
				rules = append(rules, map[string]interface{}{
					"type":        "field",
					"ip":          []string{remoteHost},
					"outboundTag": "proxy",
				})
			} else if strings.HasPrefix(remoteDNS, "tcp://") {
				rules = append(rules, map[string]interface{}{
					"type":        "field",
					"ip":          []string{remoteHost},
					"port":        "53",
					"network":     "tcp",
					"outboundTag": "proxy",
				})
			}
		} else if remoteHost != "" && remoteHost != "localhost" && remoteHost != directHost {
			rules = append(rules, map[string]interface{}{
				"type":        "field",
				"domain":      []string{remoteHost},
				"outboundTag": "proxy",
			})
		}
	}

	if activeNodeDomain != "" {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      []string{activeNodeDomain},
			"outboundTag": "direct",
		})
	}
	if len(extraDirectDomains) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      domain.SanitizeStringList(extraDirectDomains),
			"outboundTag": "direct",
		})
	}
	if activeNodeIP != "" {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"ip":          []string{activeNodeIP},
			"outboundTag": "direct",
		})
	}
	if len(extraDirectIPs) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"ip":          domain.SanitizeStringList(extraDirectIPs),
			"outboundTag": "direct",
		})
	}

	var subDirectDomains, subDirectIPs []string
	for _, subHost := range subHosts {
		if subHost == "" || subHost == activeNodeDomain || subHost == activeNodeIP {
			continue
		}
		if net.ParseIP(subHost) != nil {
			subDirectIPs = append(subDirectIPs, subHost)
		} else {
			subDirectDomains = append(subDirectDomains, subHost)
		}
	}
	if len(subDirectIPs) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"ip":          domain.SanitizeStringList(subDirectIPs),
			"outboundTag": "direct",
		})
	}
	if len(subDirectDomains) > 0 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      domain.SanitizeStringList(subDirectDomains),
			"outboundTag": "direct",
		})
	}

	if origRouting, ok := cfg["routing"].(map[string]interface{}); ok {
		if origRules, ok := origRouting["rules"].([]interface{}); ok {
			for _, r := range origRules {
				if rMap, ok := r.(map[string]interface{}); ok {
					if port, _ := rMap["port"].(string); port == "53" && rMap["outboundTag"] == "dns-out" {
						continue
					}
					rules = append(rules, rMap)
				}
			}
		}
	}
	return rules
}

func appendModeRoutingRules(rules []interface{}, st domain.PanelState, defaultOutbound string) []interface{} {
	switch st.ProxyMode {
	case "rule":
		if customBlockDomains := domain.SanitizeStringList(st.Geo.BlockDomains); len(customBlockDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": customBlockDomains, "outboundTag": "block",
			})
		}
		if blockIPs := domain.SanitizeStringList(st.Geo.BlockIPs); len(blockIPs) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "ip": blockIPs, "outboundTag": "block",
			})
		}
		if proxyDomains := domain.SanitizeStringList(st.Geo.ProxyDomains); len(proxyDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": proxyDomains, "outboundTag": defaultOutbound,
			})
		}
		if proxyIPs := domain.SanitizeStringList(st.Geo.ProxyIPs); len(proxyIPs) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "ip": proxyIPs, "outboundTag": defaultOutbound,
			})
		}
		if customDirectDomains := domain.SanitizeStringList(st.Geo.DirectDomains); len(customDirectDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": customDirectDomains, "outboundTag": "direct",
			})
		}
		if customDirectIPs := domain.SanitizeStringList(st.Geo.DirectIPs); len(customDirectIPs) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "ip": customDirectIPs, "outboundTag": "direct",
			})
		}
		// geosite:category-ads-all includes graph.instagram.com & graph-fallback.instagram.com,
		// which breaks Instagram video/Reels playback & GraphQL API functions if blackholed.
		if st.Geo.IsBlockAds() {
			rules = append(rules,
				map[string]interface{}{
					"type": "field", "domain": []string{"full:graph.instagram.com", "full:graph-fallback.instagram.com"}, "outboundTag": defaultOutbound,
				},
				map[string]interface{}{
					"type": "field", "domain": []string{"geosite:category-ads-all"}, "outboundTag": "block",
				},
			)
		}
		var builtinDirectDomains []string
		if st.Geo.IsBypassIran() {
			builtinDirectDomains = append(builtinDirectDomains, "domain:ir", "geosite:ir", "geosite:category-ir")
		}
		if st.Geo.IsBypassCN() {
			builtinDirectDomains = append(builtinDirectDomains, "geosite:cn")
		}
		if len(builtinDirectDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": builtinDirectDomains, "outboundTag": "direct",
			})
		}
		builtinDirectIPs := []string{"geoip:private"}
		if st.Geo.IsBypassIran() {
			builtinDirectIPs = append(builtinDirectIPs, "geoip:ir")
		}
		if st.Geo.IsBypassCN() {
			builtinDirectIPs = append(builtinDirectIPs, "geoip:cn")
		}
		rules = append(rules, map[string]interface{}{
			"type": "field", "ip": builtinDirectIPs, "outboundTag": "direct",
		})
	case "global":
		if customDirectDomains := domain.SanitizeStringList(st.Geo.DirectDomains); len(customDirectDomains) > 0 {
			rules = append(rules, map[string]interface{}{
				"type": "field", "domain": customDirectDomains, "outboundTag": "direct",
			})
		}
		customDirectIPs := append([]string{"geoip:private"}, domain.SanitizeStringList(st.Geo.DirectIPs)...)
		rules = append(rules, map[string]interface{}{
			"type": "field", "ip": customDirectIPs, "outboundTag": "direct",
		})
	}
	return rules
}
