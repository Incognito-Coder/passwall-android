package app

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"passwall-droid/internal/protocol"
	"passwall-droid/internal/sys"
)

// FetchSubscriptionNodes fetches a subscription URL over direct WAN and parses all proxy nodes.
func FetchSubscriptionNodes(subURL string, insecure bool, subID string) ([]NodeProfile, error) {
	subURL = strings.TrimSpace(subURL)
	if subURL == "" {
		return nil, fmt.Errorf("subscription URL is empty")
	}

	tr := &http.Transport{
		DialContext: sys.DirectDialer(12 * time.Second).DialContext,
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	client := &http.Client{
		Timeout:   20 * time.Second,
		Transport: tr,
	}

	req, err := http.NewRequest(http.MethodGet, subURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Passwall-Android/1.2")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from subscription server", resp.StatusCode)
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, err
	}

	return protocol.ParseSubscriptionContent(rawBody, subID)
}

// UpdateSubscriptionByID refreshes nodes for the subscription identified by subID.
func UpdateSubscriptionByID(subID string) (int, error) {
	st := LoadState()
	targetIdx := findSubscriptionIndex(st.Subscriptions, subID)
	if targetIdx == -1 {
		return 0, fmt.Errorf("subscription %q not found", subID)
	}
	sub := st.Subscriptions[targetIdx]
	parsedNodes, err := FetchSubscriptionNodes(sub.URL, sub.Insecure, sub.ID)
	if err != nil {
		return 0, err
	}

	// Reload fresh state before merging in case concurrent edits occurred during HTTP fetch.
	st = LoadState()
	targetIdx = findSubscriptionIndex(st.Subscriptions, subID)
	if targetIdx == -1 {
		return 0, fmt.Errorf("subscription %q was removed during update", subID)
	}

	protocol.ApplySubscriptionNodes(&st, subID, parsedNodes)
	nowStr := time.Now().Format("2006-01-02 15:04")
	st.Subscriptions[targetIdx].LastUpdate = nowStr
	st.LastSubUpdate = nowStr
	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		return 0, err
	}
	log.Printf("[passwall-droid] subscription %q updated: %d nodes imported (active_node=%s)", st.Subscriptions[targetIdx].Name, len(parsedNodes), st.ActiveNode)
	return len(parsedNodes), nil
}

// UpdateAllSubscriptions updates every enabled subscription feed sequentially.
func UpdateAllSubscriptions() (int, []string, error) {
	st := LoadState()
	if len(st.Subscriptions) == 0 {
		return 0, nil, fmt.Errorf("no subscriptions configured")
	}
	var ids []string
	for _, s := range st.Subscriptions {
		if s.IsEnabled() && strings.TrimSpace(s.URL) != "" {
			ids = append(ids, s.ID)
		}
	}
	if len(ids) == 0 {
		return 0, nil, fmt.Errorf("no enabled subscriptions to update")
	}

	total := 0
	var errs []string
	for _, id := range ids {
		count, err := UpdateSubscriptionByID(id)
		if err != nil {
			errs = append(errs, err.Error())
		} else {
			total += count
		}
	}
	if total == 0 && len(errs) > 0 {
		return 0, errs, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return total, errs, nil
}

// UpdateSubscription updates or creates a primary subscription matching subURL and imports its nodes.
func UpdateSubscription(subURL string, insecure bool) (int, error) {
	subURL = strings.TrimSpace(subURL)
	if subURL == "" {
		return 0, fmt.Errorf("subscription URL is empty")
	}

	st := LoadState()
	targetID := ""
	for i := range st.Subscriptions {
		if st.Subscriptions[i].URL == subURL {
			targetID = st.Subscriptions[i].ID
			st.Subscriptions[i].Insecure = insecure
			break
		}
	}
	if targetID == "" {
		if len(st.Subscriptions) == 0 {
			bTrue := true
			targetID = "sub-default"
			st.Subscriptions = []SubProfile{{
				ID:       targetID,
				Name:     protocol.DeriveSubName(subURL, 1),
				URL:      subURL,
				Insecure: insecure,
				Enabled:  &bTrue,
			}}
		} else {
			targetID = st.Subscriptions[0].ID
			st.Subscriptions[0].URL = subURL
			st.Subscriptions[0].Insecure = insecure
		}
	}
	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		return 0, err
	}
	return UpdateSubscriptionByID(targetID)
}

// SubscriptionAutoUpdater periodically refreshes subscriptions whose AutoUpdateHours interval has elapsed.
func SubscriptionAutoUpdater() {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		st := LoadState()
		updatedAny := false
		for _, sub := range st.Subscriptions {
			if !sub.IsEnabled() || sub.AutoUpdateHours <= 0 || strings.TrimSpace(sub.URL) == "" {
				continue
			}
			needUpdate := true
			if sub.LastUpdate != "" {
				if last, err := time.ParseInLocation("2006-01-02 15:04", sub.LastUpdate, time.Local); err == nil {
					if time.Since(last) < time.Duration(sub.AutoUpdateHours)*time.Hour {
						needUpdate = false
					}
				}
			}
			if needUpdate {
				if count, err := UpdateSubscriptionByID(sub.ID); err == nil && count > 0 {
					updatedAny = true
				}
			}
		}
		if updatedAny {
			_ = RestartEngineIfActive()
			notifyAsync("sub_autoupdate", 0,
				"Subscriptions Synced",
				"Scheduled subscription node refresh completed.",
				"success",
				"passwall-sub",
			)
		}
	}
}

// MeasureHysteriaLatency probes Hysteria/QUIC reachability and RTT in milliseconds.
func MeasureHysteriaLatency(n NodeProfile, dialer *net.Dialer) int {
	target := net.JoinHostPort(n.Address, strconv.Itoa(n.Port))
	start := time.Now()

	uConn, err := dialer.Dial("udp", target)
	if err != nil {
		return -1
	}
	defer uConn.Close()

	probe := make([]byte, 1200)
	probe[0] = 0xc0
	probe[1], probe[2], probe[3], probe[4] = 0x1a, 0x2a, 0x3a, 0x4a
	probe[5] = 8
	copy(probe[6:14], []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
	probe[14] = 8
	copy(probe[15:23], []byte{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01})

	_ = uConn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if _, err := uConn.Write(probe); err != nil {
		return -1
	}

	buf := make([]byte, 1500)
	if nBytes, err := uConn.Read(buf); err == nil && nBytes > 0 {
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return ms
	}

	tcpDialer := sys.DirectDialer(1500 * time.Millisecond)
	tcpStart := time.Now()
	if tConn, tErr := tcpDialer.Dial("tcp", target); tErr == nil {
		_ = tConn.Close()
		ms := int(time.Since(tcpStart).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return ms
	}

	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	if ms < 1000 {
		return ms
	}
	return -1
}

// MeasureWireGuardLatency sends a WireGuard UDP probe and measures reachable RTT in milliseconds.
func MeasureWireGuardLatency(n NodeProfile, dialer *net.Dialer) int {
	target := net.JoinHostPort(n.Address, strconv.Itoa(n.Port))
	start := time.Now()

	uConn, err := dialer.Dial("udp", target)
	if err != nil {
		return -1
	}
	defer uConn.Close()

	dialMs := int(time.Since(start).Milliseconds())
	if dialMs < 1 {
		dialMs = 1
	}

	probe := make([]byte, 148)
	probe[0] = 0x01
	_ = uConn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := uConn.Write(probe); err != nil {
		return -1
	}

	buf := make([]byte, 256)
	_, readErr := uConn.Read(buf)
	if readErr != nil {
		msg := strings.ToLower(readErr.Error())
		if strings.Contains(msg, "connection refused") || strings.Contains(msg, "port unreachable") {
			return -1
		}
	}
	return dialMs
}

// MeasureNodeLatency measures node reachability/latency in milliseconds, or -1 if unreachable.
func MeasureNodeLatency(n NodeProfile) int {
	dialer := sys.DirectDialer(4 * time.Second)
	if n.Protocol == "hysteria2" || n.Protocol == "hysteria" {
		return MeasureHysteriaLatency(n, dialer)
	}
	if n.Protocol == "wireguard" {
		return MeasureWireGuardLatency(n, dialer)
	}

	target := net.JoinHostPort(n.Address, strconv.Itoa(n.Port))
	start := time.Now()
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return -1
	}
	defer conn.Close()

	if ss, ok := n.Outbound["streamSettings"].(map[string]interface{}); ok {
		sec, _ := ss["security"].(string)
		if sec == "tls" || sec == "reality" {
			sni := n.Address
			if tlsSet, ok := ss["tlsSettings"].(map[string]interface{}); ok {
				if sn, _ := tlsSet["serverName"].(string); sn != "" {
					sni = sn
				}
			} else if realSet, ok := ss["realitySettings"].(map[string]interface{}); ok {
				if sn, _ := realSet["serverName"].(string); sn != "" {
					sni = sn
				}
			}
			_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
			tlsConn := tls.Client(conn, &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: true,
			})
			if err := tlsConn.Handshake(); err != nil {
				return -1
			}
		}
	}

	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms
}

// PingNodes benchmarks either a single targetID or all configured nodes concurrently and optionally selects the fastest.
func PingNodes(targetID string, selectFastest bool) {
	st := LoadState()
	if len(st.Nodes) == 0 {
		return
	}

	var wg sync.WaitGroup
	var resMu sync.Mutex
	sem := make(chan struct{}, 6)
	latByID := map[string]int{}

	for _, n := range st.Nodes {
		if targetID != "" && n.ID != targetID {
			continue
		}
		wg.Add(1)
		go func(node NodeProfile) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ms := MeasureNodeLatency(node)
			resMu.Lock()
			latByID[node.ID] = ms
			resMu.Unlock()
		}(n)
	}
	wg.Wait()

	st = LoadState()
	bestID := ""
	bestMs := 999999
	for i := range st.Nodes {
		if ms, ok := latByID[st.Nodes[i].ID]; ok {
			st.Nodes[i].LatencyMs = ms
		}
		if st.Nodes[i].LatencyMs > 0 && st.Nodes[i].LatencyMs < bestMs {
			bestMs = st.Nodes[i].LatencyMs
			bestID = st.Nodes[i].ID
		}
	}

	switched := false
	if selectFastest && bestID != "" && st.ActiveNode != bestID {
		st.ActiveNode = bestID
		switched = true
	}
	_ = SaveState(st)
	if switched {
		log.Printf("[passwall-droid] auto-selected fastest node (%d ms)", bestMs)
		_ = RestartProxyEngine()
	}
}

// CheckTargetConnectivity issues a GET probe against targetURL using client and records reachability and latency.
func CheckTargetConnectivity(client *http.Client, targetURL string) TargetStatus {
	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return TargetStatus{Reachable: false, LatencyMs: -1, Status: err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return TargetStatus{Reachable: false, LatencyMs: -1, Status: "Connection error"}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return TargetStatus{Reachable: true, LatencyMs: ms, Status: fmt.Sprintf("%d OK", resp.StatusCode)}
	}
	return TargetStatus{Reachable: false, LatencyMs: ms, Status: fmt.Sprintf("HTTP %d", resp.StatusCode)}
}

// CheckConnectivity tests Google and GitHub reachability through the local SOCKS5 inbound when active.
func CheckConnectivity() ConnectivityStatus {
	active, _ := IsEngineActive()
	if !active {
		return ConnectivityStatus{
			Google: TargetStatus{Reachable: false, LatencyMs: -1, Status: "Proxy stopped"},
			Github: TargetStatus{Reachable: false, LatencyMs: -1, Status: "Proxy stopped"},
		}
	}

	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	if proxyURL, err := url.Parse("socks5://127.0.0.1:10808"); err == nil {
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   6 * time.Second,
	}

	var res ConnectivityStatus
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		res.Google = CheckTargetConnectivity(client, "https://www.google.com/generate_204")
	}()
	go func() {
		defer wg.Done()
		res.Github = CheckTargetConnectivity(client, "https://github.com")
	}()
	wg.Wait()
	return res
}
