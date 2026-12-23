package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/geoview"
	"passwall-droid/internal/protocol"
	"passwall-droid/internal/sys"
	"passwall-droid/web"
)

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeStaticAsset(w http.ResponseWriter, contentType, body string) {
	writeStaticAssetBytes(w, contentType, []byte(body))
}

func writeStaticAssetBytes(w http.ResponseWriter, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

func findSubscriptionIndex(subs []SubProfile, id string) int {
	for i := range subs {
		if subs[i].ID == id {
			return i
		}
	}
	return -1
}

func findNodeIndex(nodes []NodeProfile, id string) int {
	for i := range nodes {
		if nodes[i].ID == id {
			return i
		}
	}
	return -1
}

func removeSubNodesAndUpdateActive(st *PanelState, subID string, isPrimary bool) (activeDeleted bool) {
	var kept []NodeProfile
	for _, n := range st.Nodes {
		belongs := (n.SubID == subID) || (n.Group == "sub" && n.SubID == "" && isPrimary)
		if belongs {
			if n.ID == st.ActiveNode {
				activeDeleted = true
			}
			continue
		}
		kept = append(kept, n)
	}
	st.Nodes = kept
	if len(st.Subscriptions) == 0 {
		st.SubURL = ""
		st.SubInsecure = false
		st.AutoUpdateHours = 0
		st.LastSubUpdate = ""
	}
	if activeDeleted {
		st.ActiveNode = ""
		if len(st.Nodes) > 0 {
			st.ActiveNode = st.Nodes[0].ID
		}
	}
	return activeDeleted
}

// BuildWebMux constructs the HTTP router for the Web UI static assets and REST API endpoints.
func BuildWebMux() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeStaticAsset(w, "text/html; charset=utf-8", web.DashboardHTML)
	})
	mux.HandleFunc("/static/styles.css", func(w http.ResponseWriter, r *http.Request) {
		writeStaticAsset(w, "text/css; charset=utf-8", web.DashboardCSS)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		writeStaticAsset(w, "application/javascript; charset=utf-8", web.DashboardJS)
	})
	for _, asset := range []struct {
		route       string
		contentType string
		data        []byte
	}{
		{"/manifest.webmanifest", "application/manifest+json; charset=utf-8", web.ManifestJSON},
		{"/static/manifest.webmanifest", "application/manifest+json; charset=utf-8", web.ManifestJSON},
		{"/favicon.ico", "image/x-icon", web.FaviconICO},
		{"/static/favicon.ico", "image/x-icon", web.FaviconICO},
		{"/static/favicon.svg", "image/svg+xml; charset=utf-8", []byte(web.FaviconSVG)},
		{"/static/icon-192.png", "image/png", web.Icon192PNG},
		{"/static/icon-512.png", "image/png", web.Icon512PNG},
		{"/static/icon-maskable-512.png", "image/png", web.IconMaskable512PNG},
		{"/apple-touch-icon.png", "image/png", web.AppleTouchIconPNG},
		{"/static/apple-touch-icon.png", "image/png", web.AppleTouchIconPNG},
	} {
		a := asset
		mux.HandleFunc(a.route, func(w http.ResponseWriter, r *http.Request) {
			writeStaticAssetBytes(w, a.contentType, a.data)
		})
	}

	mux.HandleFunc("/api/status", handleStatus)
	mux.HandleFunc("/api/traffic", handleTraffic)
	mux.HandleFunc("/api/control", handleControl)
	mux.HandleFunc("/api/mode", handleMode)
	mux.HandleFunc("/api/localhost_proxy", handleLocalhostProxy)
	mux.HandleFunc("/api/vless_insecure", handleVlessInsecure)
	mux.HandleFunc("/api/backup", handleBackup)
	mux.HandleFunc("/api/restore", handleRestore)
	mux.HandleFunc("/api/connectivity", handleConnectivity)
	mux.HandleFunc("/api/dns", handleDNS)
	mux.HandleFunc("/api/geo", handleGeo)
	mux.HandleFunc("/api/geo/update", handleGeoUpdate)
	mux.HandleFunc("/api/geo/view/tags", handleGeoviewTags)
	mux.HandleFunc("/api/geo/view/entries", handleGeoviewEntries)
	mux.HandleFunc("/api/geo/view/lookup", handleGeoviewLookup)
	mux.HandleFunc("/api/sub", handleSubscriptions)
	mux.HandleFunc("/api/ping", handlePing)
	mux.HandleFunc("/api/nodes", handleNodes)
	mux.HandleFunc("/api/apps", handleApps)
	mux.HandleFunc("/api/clients", handleClients)
	mux.HandleFunc("/api/clients/flush", handleClientsFlush)
	mux.HandleFunc("/api/settings/delay", handleDelaySettings)
	mux.HandleFunc("/api/settings/forwarding", handleForwardingSettings)
	mux.HandleFunc("/api/settings/xray", handleXraySettings)
	mux.HandleFunc("/api/settings/notify", handleNotifySettings)
	mux.HandleFunc("/api/notify/test", handleNotifyTest)
	mux.HandleFunc("/api/update", handleUpdateCheck)
	mux.HandleFunc("/api/config", handleConfig)
	mux.HandleFunc("/api/config/reset", handleConfigReset)
	mux.HandleFunc("/api/logs", handleLogs)

	return mux
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	active, tproxy := IsEngineActive()
	st := LoadState()
	netMode := "REDIRECT (nat)"
	if tproxy {
		netMode = "TPROXY (mangle)"
	}

	daemonPID := os.Getpid()
	currentXrayPID := GetXrayPID()
	batPct, batStatus := sys.GetBatteryStatus()
	modCPU := sys.GetProcessCPU(daemonPID)
	modRAMBytes, modRAMStr := sys.GetProcessRAM(daemonPID)
	traffic := TrafficMonitor.GetLiveTrafficStats(ProcNetDevPath, ProcNetRoutePath)

	var xrayCPU float64
	var xrayRAMBytes int64
	xrayRAMStr := "0 B"
	if currentXrayPID > 0 {
		xrayCPU = sys.GetProcessCPU(currentXrayPID)
		xrayRAMBytes, xrayRAMStr = sys.GetProcessRAM(currentXrayPID)
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"running":               active,
		"service_enabled":       st.IsServiceEnabled(),
		"notifications_enabled": st.IsNotificationsEnabled(),
		"daemon_pid":            daemonPID,
		"net_mode":              netMode,
		"proxy_mode":            st.ProxyMode,
		"active_node":           st.ActiveNode,
		"sub_url":               st.SubURL,
		"sub_insecure":          st.SubInsecure,
		"auto_update_hours":     st.AutoUpdateHours,
		"last_sub_update":       st.LastSubUpdate,
		"subscriptions":         st.Subscriptions,
		"app_filter_mode":       st.AppFilterMode,
		"selected_uids":         st.SelectedUIDs,
		"localhost_proxy":       st.LocalhostProxy,
		"allow_insecure_vless":  st.AllowInsecureVless,
		"vless_insecure_needed": protocol.ActiveNodeNeedsVlessSecurityBypass(st),
		"dns":                   st.DNS,
		"geo":                   st.Geo,
		"delay":                 st.Delay,
		"forwarding":            st.Forwarding,
		"xray":                  st.Xray,
		"module_version":        GetModuleVersion(),
		"xray_version":          GetXrayVersion(),
		"update":                GetCachedUpdateStatus(),
		"nodes":                 st.Nodes,
		"battery_pct":           batPct,
		"battery_status":        batStatus,
		"module_pid":            daemonPID,
		"module_cpu":            modCPU,
		"module_ram":            modRAMBytes,
		"module_ram_str":        modRAMStr,
		"xray_pid":              currentXrayPID,
		"xray_cpu":              xrayCPU,
		"xray_ram":              xrayRAMBytes,
		"xray_ram_str":          xrayRAMStr,
		"traffic":               traffic,
	})
}

func handleTraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var req struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Action == "reset" {
			TrafficMonitor.ResetTrafficStats(ProcNetDevPath, ProcNetRoutePath)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"traffic": TrafficMonitor.GetLiveTrafficStats(ProcNetDevPath, ProcNetRoutePath),
	})
}

func handleControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	var err error
	switch req.Action {
	case "start":
		_ = SetServiceEnabled(true)
		err = StartProxyEngine()
	case "stop":
		_ = SetServiceEnabled(false)
		StopProxyEngine()
	case "restart":
		_ = SetServiceEnabled(true)
		err = RestartProxyEngine()
	default:
		err = fmt.Errorf("unknown action")
	}
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ProxyMode string `json:"proxy_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	st := LoadState()
	st.ProxyMode = req.ProxyMode
	_ = SaveState(st)
	log.Printf("[passwall-droid] routing mode set to %s", req.ProxyMode)

	active, _ := IsEngineActive()
	if err := RestartEngineIfActive(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "ok",
		"mode":      req.ProxyMode,
		"restarted": active,
	})
}

func handleLocalhostProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		LocalhostProxy bool `json:"localhost_proxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	st := LoadState()
	st.LocalhostProxy = req.LocalhostProxy
	_ = SaveState(st)
	log.Printf("[passwall-droid] localhost proxy set to %v", req.LocalhostProxy)
	_ = RestartProxyEngine()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleVlessInsecure(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AllowInsecureVless bool `json:"allow_insecure_vless"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	st := LoadState()
	st.AllowInsecureVless = req.AllowInsecureVless
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("[passwall-droid] VLESS without TLS/encryption bypass set to %v", req.AllowInsecureVless)

	active, _ := IsEngineActive()
	if active {
		_ = RestartProxyEngine()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":               "ok",
		"allow_insecure_vless": st.AllowInsecureVless,
		"restarted":            active,
	})
}

func handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	data, err := CreateBackupBundle()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if dl := r.URL.Query().Get("download"); dl == "1" || dl == "true" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"passwall-backup-%s.json\"", time.Now().Format("20060102-150405")))
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	}
	_, _ = w.Write(data)
}

func handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}

	var rawData []byte
	var err error
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err = r.ParseMultipartForm(16 << 20); err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid multipart upload: "+err.Error())
			return
		}
		f, _, formErr := r.FormFile("file")
		if formErr != nil {
			writeJSONError(w, http.StatusBadRequest, "Missing backup file field: "+formErr.Error())
			return
		}
		defer f.Close()
		rawData, err = io.ReadAll(io.LimitReader(f, 16<<20))
	} else {
		rawData, err = io.ReadAll(io.LimitReader(r.Body, 16<<20))
	}
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	restoredState, configRestored, err := RestoreBackupBundle(rawData)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	active, _ := IsEngineActive()
	if active {
		_ = RestartProxyEngine()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":          "ok",
		"nodes":           len(restoredState.Nodes),
		"config_restored": configRestored,
		"restarted":       active,
	})
}

func handleConnectivity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, CheckConnectivity())
}

func handleDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, LoadState().DNS)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}

	var req DNSConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, field := range []struct {
		name string
		val  string
	}{
		{"query_strategy", req.QueryStrategy},
		{"direct_query_strategy", req.DirectQueryStrategy},
		{"remote_query_strategy", req.RemoteQueryStrategy},
	} {
		if s := strings.TrimSpace(field.val); s != "" && !domain.IsValidQueryStrategy(s) {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid %s %q (expected UseIP, UseIPv4, or UseIPv6)", field.name, s))
			return
		}
	}

	st := LoadState()
	if s := strings.TrimSpace(req.RemoteDNS); s != "" {
		st.DNS.RemoteDNS = s
	}
	if s := strings.TrimSpace(req.DirectDNS); s != "" {
		st.DNS.DirectDNS = s
	}
	legacyQS := strings.TrimSpace(req.QueryStrategy)
	if s := strings.TrimSpace(req.DirectQueryStrategy); s != "" {
		st.DNS.DirectQueryStrategy = s
	} else if legacyQS != "" {
		st.DNS.DirectQueryStrategy = legacyQS
	}
	if s := strings.TrimSpace(req.RemoteQueryStrategy); s != "" {
		st.DNS.RemoteQueryStrategy = s
	} else if legacyQS != "" {
		st.DNS.RemoteQueryStrategy = legacyQS
	}
	if req.DNSRedirect != nil {
		v := *req.DNSRedirect
		st.DNS.DNSRedirect = &v
	}

	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("[passwall-droid] updated DNS settings: remote=%s (%s) direct=%s (%s) dns_redirect=%v",
		st.DNS.RemoteDNS, st.DNS.EffectiveRemoteQueryStrategy(),
		st.DNS.DirectDNS, st.DNS.EffectiveDirectQueryStrategy(),
		st.DNS.IsDNSRedirect())

	active, _ := IsEngineActive()
	if active {
		_ = RestartProxyEngine()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":    "ok",
		"dns":       st.DNS,
		"restarted": active,
	})
}

func handleGeo(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"bypass_iran":          st.Geo.IsBypassIran(),
			"bypass_cn":            st.Geo.IsBypassCN(),
			"block_ads":            st.Geo.IsBlockAds(),
			"domain_strategy":      st.Geo.EffectiveDomainStrategy(),
			"domain_matcher":       st.Geo.EffectiveDomainMatcher(),
			"direct_domains":       st.Geo.DirectDomains,
			"direct_ips":           st.Geo.DirectIPs,
			"proxy_domains":        st.Geo.ProxyDomains,
			"proxy_ips":            st.Geo.ProxyIPs,
			"block_domains":        st.Geo.BlockDomains,
			"block_ips":            st.Geo.BlockIPs,
			"geo_source":           st.Geo.EffectiveGeoSource(),
			"installed_geo_source": st.Geo.EffectiveInstalledGeoSourceFor(DefaultGeoSource),
			"geo_presets":          domain.BuiltinGeoPresets,
			"geoip_url":            st.Geo.GeoIPURL,
			"geosite_url":          st.Geo.GeoSiteURL,
			"insecure":             st.Geo.Insecure,
			"last_geo_update":      st.Geo.LastGeoUpdate,
			"assets":               GetGeoAssetInfo(),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		BypassIran     *bool    `json:"bypass_iran"`
		BypassCN       *bool    `json:"bypass_cn"`
		BlockAds       *bool    `json:"block_ads"`
		DomainStrategy string   `json:"domain_strategy"`
		DomainMatcher  string   `json:"domain_matcher"`
		DirectDomains  []string `json:"direct_domains"`
		DirectIPs      []string `json:"direct_ips"`
		ProxyDomains   []string `json:"proxy_domains"`
		ProxyIPs       []string `json:"proxy_ips"`
		BlockDomains   []string `json:"block_domains"`
		BlockIPs       []string `json:"block_ips"`
		GeoSource      string   `json:"geo_source"`
		GeoIPURL       string   `json:"geoip_url"`
		GeoSiteURL     string   `json:"geosite_url"`
		Insecure       *bool    `json:"insecure,omitempty"`
		GeoInsecure    *bool    `json:"geo_insecure,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid request body: "+err.Error())
		return
	}
	if s := strings.TrimSpace(req.DomainStrategy); s != "" && !domain.IsValidDomainStrategy(s) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid domain_strategy %q (expected AsIs, IPIfNonMatch, or IPOnDemand)", s))
		return
	}
	if s := strings.TrimSpace(req.DomainMatcher); s != "" && !domain.IsValidDomainMatcher(s) {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid domain_matcher %q (expected hybrid or linear)", s))
		return
	}

	st := LoadState()
	resolvedSource, resolvedIPURL, resolvedSiteURL, err := domain.ResolveGeoTargets(req.GeoSource, req.GeoIPURL, req.GeoSiteURL, st.Geo, DefaultGeoSource)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.BypassIran != nil {
		st.Geo.BypassIran = req.BypassIran
	}
	if req.BypassCN != nil {
		st.Geo.BypassCN = req.BypassCN
	}
	if req.BlockAds != nil {
		st.Geo.BlockAds = req.BlockAds
	}
	if s := strings.TrimSpace(req.DomainStrategy); s != "" {
		st.Geo.DomainStrategy = s
	}
	if s := strings.TrimSpace(req.DomainMatcher); s != "" {
		st.Geo.DomainMatcher = s
	}
	if req.DirectDomains != nil {
		st.Geo.DirectDomains = domain.SanitizeStringList(req.DirectDomains)
	}
	if req.DirectIPs != nil {
		st.Geo.DirectIPs = domain.SanitizeStringList(req.DirectIPs)
	}
	if req.ProxyDomains != nil {
		st.Geo.ProxyDomains = domain.SanitizeStringList(req.ProxyDomains)
	}
	if req.ProxyIPs != nil {
		st.Geo.ProxyIPs = domain.SanitizeStringList(req.ProxyIPs)
	}
	if req.BlockDomains != nil {
		st.Geo.BlockDomains = domain.SanitizeStringList(req.BlockDomains)
	}
	if req.BlockIPs != nil {
		st.Geo.BlockIPs = domain.SanitizeStringList(req.BlockIPs)
	}
	st.Geo.GeoSource = resolvedSource
	st.Geo.GeoIPURL = resolvedIPURL
	st.Geo.GeoSiteURL = resolvedSiteURL
	if req.Insecure != nil {
		st.Geo.Insecure = *req.Insecure
	} else if req.GeoInsecure != nil {
		st.Geo.Insecure = *req.GeoInsecure
	}
	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("[passwall-droid] updated geo routing rules (bypass_iran=%v bypass_cn=%v block_ads=%v domain_strategy=%s domain_matcher=%s geo_source=%s)",
		st.Geo.IsBypassIran(), st.Geo.IsBypassCN(), st.Geo.IsBlockAds(),
		st.Geo.EffectiveDomainStrategy(), st.Geo.EffectiveDomainMatcher(), st.Geo.EffectiveGeoSource())

	_ = RestartEngineIfActive()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":               "ok",
		"geo_source":           st.Geo.EffectiveGeoSource(),
		"installed_geo_source": st.Geo.EffectiveInstalledGeoSourceFor(DefaultGeoSource),
		"geoip_url":            st.Geo.GeoIPURL,
		"geosite_url":          st.Geo.GeoSiteURL,
		"insecure":             st.Geo.Insecure,
	})
}

func handleGeoUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		GeoSource   string `json:"geo_source"`
		GeoIPURL    string `json:"geoip_url"`
		GeoSiteURL  string `json:"geosite_url"`
		Insecure    *bool  `json:"insecure,omitempty"`
		GeoInsecure *bool  `json:"geo_insecure,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "Invalid request body: "+err.Error())
		return
	}
	if s := strings.TrimSpace(req.GeoSource); s != "" && domain.NormalizeGeoPresetID(s) == "" {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid geo_source %q (expected chocolate4u, fdeghy, loyalsoldier, or custom)", s))
		return
	}
	insecPtr := req.Insecure
	if insecPtr == nil {
		insecPtr = req.GeoInsecure
	}

	if err := UpdateGeoAssetsWithOptions(req.GeoSource, req.GeoIPURL, req.GeoSiteURL, insecPtr); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	st := LoadState()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":               "ok",
		"geo_source":           st.Geo.EffectiveGeoSource(),
		"installed_geo_source": st.Geo.EffectiveInstalledGeoSourceFor(DefaultGeoSource),
		"geoip_url":            st.Geo.GeoIPURL,
		"geosite_url":          st.Geo.GeoSiteURL,
		"insecure":             st.Geo.Insecure,
		"last_geo_update":      st.Geo.LastGeoUpdate,
		"assets":               GetGeoAssetInfo(),
	})
}

func handleGeoviewTags(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	res, err := GeoviewListTags(q.Get("file"), q.Get("q"))
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, geoview.ErrInvalidFile) {
			status = http.StatusBadRequest
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func handleGeoviewEntries(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	offset, _ := strconv.Atoi(strings.TrimSpace(q.Get("offset")))
	limit, _ := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
	res, err := GeoviewBrowseTag(q.Get("file"), q.Get("tag"), q.Get("attr"), q.Get("q"), offset, limit)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, geoview.ErrTagNotFound) || os.IsNotExist(err) {
			status = http.StatusNotFound
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func handleGeoviewLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET required", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	target := strings.TrimSpace(q.Get("q"))
	if target == "" {
		target = strings.TrimSpace(q.Get("query"))
	}
	limit, _ := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
	res, err := GeoviewLookup(q.Get("file"), q.Get("mode"), target, limit)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type subRequestPayload struct {
	Action          string `json:"action"`
	ID              string `json:"id"`
	Name            string `json:"name"`
	URL             string `json:"url"`
	SubURL          string `json:"sub_url"`
	AutoUpdateHours int    `json:"auto_update_hours"`
	Insecure        *bool  `json:"insecure,omitempty"`
	SubInsecure     *bool  `json:"sub_insecure,omitempty"`
	Enabled         *bool  `json:"enabled,omitempty"`
	FetchNow        bool   `json:"fetch_now"`
}

func handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"subscriptions": LoadState().Subscriptions,
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}
	var req subRequestPayload
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	subURL := strings.TrimSpace(req.URL)
	if subURL == "" {
		subURL = strings.TrimSpace(req.SubURL)
	}
	var insecureVal, hasInsecure bool
	if req.Insecure != nil {
		insecureVal, hasInsecure = *req.Insecure, true
	} else if req.SubInsecure != nil {
		insecureVal, hasInsecure = *req.SubInsecure, true
	}

	st := LoadState()
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "":
		handleSubLegacyUpsert(w, &st, req, subURL, insecureVal, hasInsecure)
	case "add", "create":
		handleSubCreate(w, &st, req, subURL, insecureVal)
	case "edit", "update":
		handleSubEdit(w, &st, req, subURL, insecureVal, hasInsecure)
	case "toggle":
		handleSubToggle(w, &st, req)
	case "fetch", "sync", "refresh":
		handleSubFetch(w, req)
	case "delete", "remove":
		handleSubDelete(w, &st, req)
	default:
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported subscription action %q", req.Action))
	}
}

func handleSubLegacyUpsert(w http.ResponseWriter, st *PanelState, req subRequestPayload, subURL string, insecureVal, hasInsecure bool) {
	if subURL == "" {
		if len(st.Subscriptions) > 0 {
			targetID := st.Subscriptions[0].ID
			st.Subscriptions = st.Subscriptions[1:]
			activeDeleted := removeSubNodesAndUpdateActive(st, targetID, true)
			SanitizePanelState(st)
			_ = SaveState(*st)
			if activeDeleted {
				_ = RestartEngineIfActive()
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
		return
	}

	var targetID string
	if len(st.Subscriptions) == 0 {
		bTrue := true
		targetID = fmt.Sprintf("sub-%d", time.Now().UnixNano())
		st.Subscriptions = []SubProfile{{
			ID:              targetID,
			Name:            protocol.DeriveSubName(subURL, 1),
			URL:             subURL,
			Insecure:        insecureVal,
			AutoUpdateHours: req.AutoUpdateHours,
			Enabled:         &bTrue,
		}}
	} else {
		targetID = st.Subscriptions[0].ID
		st.Subscriptions[0].URL = subURL
		if name := strings.TrimSpace(req.Name); name != "" {
			st.Subscriptions[0].Name = name
		}
		st.Subscriptions[0].AutoUpdateHours = req.AutoUpdateHours
		if hasInsecure {
			st.Subscriptions[0].Insecure = insecureVal
		}
	}
	SanitizePanelState(st)
	_ = SaveState(*st)
	if req.FetchNow {
		count, err := UpdateSubscriptionByID(targetID)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = RestartEngineIfActive()
		stUpdated := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "imported": count, "subscriptions": stUpdated.Subscriptions})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
}

func handleSubCreate(w http.ResponseWriter, st *PanelState, req subRequestPayload, subURL string, insecureVal bool) {
	if subURL == "" {
		writeJSONError(w, http.StatusBadRequest, "subscription URL is required")
		return
	}
	bTrue := true
	enabledPtr := &bTrue
	if req.Enabled != nil {
		v := *req.Enabled
		enabledPtr = &v
	}
	newID := protocol.NextNodeID("subfeed")
	subName := strings.TrimSpace(req.Name)
	if subName == "" {
		subName = protocol.DeriveSubName(subURL, len(st.Subscriptions)+1)
	}
	st.Subscriptions = append(st.Subscriptions, SubProfile{
		ID:              newID,
		Name:            subName,
		URL:             subURL,
		Insecure:        insecureVal,
		AutoUpdateHours: req.AutoUpdateHours,
		Enabled:         enabledPtr,
	})
	SanitizePanelState(st)
	if err := SaveState(*st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.FetchNow {
		count, err := UpdateSubscriptionByID(newID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "id": newID})
			return
		}
		_ = RestartEngineIfActive()
		stUpdated := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "id": newID, "imported": count, "subscriptions": stUpdated.Subscriptions})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "id": newID, "subscriptions": st.Subscriptions})
}

func handleSubEdit(w http.ResponseWriter, st *PanelState, req subRequestPayload, subURL string, insecureVal, hasInsecure bool) {
	foundIdx := findSubscriptionIndex(st.Subscriptions, req.ID)
	if foundIdx == -1 {
		writeJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}
	if subURL != "" {
		st.Subscriptions[foundIdx].URL = subURL
	}
	if name := strings.TrimSpace(req.Name); name != "" {
		st.Subscriptions[foundIdx].Name = name
	}
	st.Subscriptions[foundIdx].AutoUpdateHours = req.AutoUpdateHours
	if hasInsecure {
		st.Subscriptions[foundIdx].Insecure = insecureVal
	}
	if req.Enabled != nil {
		v := *req.Enabled
		st.Subscriptions[foundIdx].Enabled = &v
	}
	SanitizePanelState(st)
	_ = SaveState(*st)
	if req.FetchNow {
		count, err := UpdateSubscriptionByID(req.ID)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = RestartEngineIfActive()
		stUpdated := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "imported": count, "subscriptions": stUpdated.Subscriptions})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
}

func handleSubToggle(w http.ResponseWriter, st *PanelState, req subRequestPayload) {
	foundIdx := findSubscriptionIndex(st.Subscriptions, req.ID)
	if foundIdx == -1 {
		writeJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}
	nextVal := !st.Subscriptions[foundIdx].IsEnabled()
	if req.Enabled != nil {
		nextVal = *req.Enabled
	}
	st.Subscriptions[foundIdx].Enabled = &nextVal
	SanitizePanelState(st)
	_ = SaveState(*st)
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
}

func handleSubFetch(w http.ResponseWriter, req subRequestPayload) {
	if id := strings.TrimSpace(req.ID); id != "" {
		count, err := UpdateSubscriptionByID(id)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = RestartEngineIfActive()
		stUpdated := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "imported": count, "subscriptions": stUpdated.Subscriptions})
		return
	}
	total, errs, err := UpdateAllSubscriptions()
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = RestartEngineIfActive()
	stUpdated := LoadState()
	resp := map[string]interface{}{"status": "ok", "imported": total, "subscriptions": stUpdated.Subscriptions}
	if len(errs) > 0 {
		resp["warnings"] = errs
	}
	writeJSON(w, http.StatusOK, resp)
}

func handleSubDelete(w http.ResponseWriter, st *PanelState, req subRequestPayload) {
	foundIdx := findSubscriptionIndex(st.Subscriptions, req.ID)
	if foundIdx == -1 {
		writeJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}
	isPrimary := foundIdx == 0
	st.Subscriptions = append(st.Subscriptions[:foundIdx], st.Subscriptions[foundIdx+1:]...)
	activeDeleted := removeSubNodesAndUpdateActive(st, req.ID, isPrimary)
	SanitizePanelState(st)
	_ = SaveState(*st)
	if activeDeleted {
		_ = RestartEngineIfActive()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "subscriptions": st.Subscriptions})
}

func handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID            string `json:"id"`
		SelectFastest bool   `json:"select_fastest"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	PingNodes(req.ID, req.SelectFastest)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	st := LoadState()
	var req NodeEditRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	switch req.Action {
	case "parse_uri":
		node, err := protocol.ParseShareURI(req.URI, "manual")
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "node": node})
	case "export_uri":
		handleNodeExportURI(w, st, req)
	case "import":
		handleNodeImport(w, &st, req)
	case "create", "add":
		handleNodeCreate(w, &st, req)
	case "edit", "update":
		handleNodeEdit(w, &st, req)
	case "select":
		st.ActiveNode = req.ID
		_ = SaveState(st)
		log.Printf("[passwall-droid] active node switched: %s", req.ID)
		_ = RestartProxyEngine()
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	case "delete":
		filtered := []NodeProfile{}
		for _, n := range st.Nodes {
			if n.ID != req.ID {
				filtered = append(filtered, n)
			}
		}
		st.Nodes = filtered
		activeDeleted := st.ActiveNode == req.ID
		if activeDeleted {
			st.ActiveNode = ""
		}
		SanitizePanelState(&st)
		_ = SaveState(st)
		if activeDeleted {
			_ = RestartEngineIfActive()
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	default:
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func handleNodeExportURI(w http.ResponseWriter, st PanelState, req NodeEditRequest) {
	var targetNode NodeProfile
	found := false
	if req.Outbound != nil {
		targetNode = NodeProfile{
			Name:     req.Name,
			Protocol: req.Protocol,
			Address:  req.Address,
			Port:     req.Port,
			Outbound: req.Outbound,
		}
		protocol.SyncNodeProfileFromOutbound(&targetNode)
		found = true
	}
	if !found && req.ID != "" {
		if idx := findNodeIndex(st.Nodes, req.ID); idx != -1 {
			targetNode = st.Nodes[idx]
			found = true
		}
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}
	uri := protocol.BuildShareURI(targetNode)
	if uri == "" {
		writeJSONError(w, http.StatusBadRequest, "unable to build share URI for this node")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "uri": uri})
}

func handleNodeImport(w http.ResponseWriter, st *PanelState, req NodeEditRequest) {
	rawTrim := strings.TrimSpace(req.URI)
	var importedNodes []NodeProfile
	if strings.Contains(rawTrim, "\n") || strings.HasPrefix(rawTrim, "[") || strings.Contains(rawTrim, "\"outbounds\"") {
		if multi, err := protocol.ParseNodesFromText([]byte(rawTrim), "manual", ""); err == nil && len(multi) > 0 {
			importedNodes = multi
		}
	}
	if len(importedNodes) == 0 {
		single, err := protocol.ParseShareURI(req.URI, "manual")
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		importedNodes = []NodeProfile{single}
	}
	st.Nodes = append(st.Nodes, importedNodes...)
	st.ActiveNode = importedNodes[0].ID
	SanitizePanelState(st)
	_ = SaveState(*st)
	for _, node := range importedNodes {
		log.Printf("[passwall-droid] imported manual node: %s (%s:%d)", node.Name, node.Address, node.Port)
	}
	_ = RestartProxyEngine()
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "imported": len(importedNodes)})
}

func handleNodeCreate(w http.ResponseWriter, st *PanelState, req NodeEditRequest) {
	var node NodeProfile
	if strings.TrimSpace(req.URI) != "" {
		parsed, err := protocol.ParseShareURI(req.URI, "manual")
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		node = parsed
		if name := strings.TrimSpace(req.Name); name != "" {
			node.Name = name
		}
	} else if req.Outbound != nil {
		node = NodeProfile{
			ID:       protocol.NextNodeID("manual"),
			Name:     strings.TrimSpace(req.Name),
			Group:    "manual",
			Protocol: protocol.NormalizeNodeProtocol(req.Protocol),
			Address:  strings.TrimSpace(req.Address),
			Port:     req.Port,
			Outbound: domain.DeepCloneMap(req.Outbound),
		}
		node.Outbound["tag"] = "proxy"
		protocol.SyncNodeProfileFromOutbound(&node)
		if node.Address == "" || node.Port <= 0 {
			writeJSONError(w, http.StatusBadRequest, "outbound must include valid server address and port")
			return
		}
		if node.Name == "" {
			node.Name = fmt.Sprintf("%s-%s:%d", node.Protocol, node.Address, node.Port)
		}
	} else {
		node = NodeProfile{
			ID:    protocol.NextNodeID("manual"),
			Group: "manual",
		}
		if err := protocol.ApplyNodeEditRequest(&node, req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	st.Nodes = append(st.Nodes, node)
	if req.Activate || st.ActiveNode == "" {
		st.ActiveNode = node.ID
	}
	SanitizePanelState(st)
	_ = SaveState(*st)
	log.Printf("[passwall-droid] created manual node: %s (%s, %s:%d)", node.Name, node.Protocol, node.Address, node.Port)
	if st.ActiveNode == node.ID {
		_ = RestartEngineIfActive()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "id": node.ID, "node": node})
}

func handleNodeEdit(w http.ResponseWriter, st *PanelState, req NodeEditRequest) {
	foundIdx := findNodeIndex(st.Nodes, req.ID)
	if foundIdx == -1 {
		writeJSONError(w, http.StatusNotFound, "node not found")
		return
	}

	if strings.TrimSpace(req.URI) != "" {
		parsed, err := protocol.ParseShareURI(req.URI, st.Nodes[foundIdx].Group)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		parsed.ID = st.Nodes[foundIdx].ID
		parsed.SubID = st.Nodes[foundIdx].SubID
		if name := strings.TrimSpace(req.Name); name != "" {
			parsed.Name = name
		}
		st.Nodes[foundIdx] = parsed
	} else if req.Outbound != nil {
		obCopy := domain.DeepCloneMap(req.Outbound)
		obCopy["tag"] = "proxy"
		st.Nodes[foundIdx].Outbound = obCopy
		if name := strings.TrimSpace(req.Name); name != "" {
			st.Nodes[foundIdx].Name = name
		}
		protocol.SyncNodeProfileFromOutbound(&st.Nodes[foundIdx])
		if st.Nodes[foundIdx].Address == "" || st.Nodes[foundIdx].Port <= 0 {
			writeJSONError(w, http.StatusBadRequest, "outbound must include valid server address and port")
			return
		}
	} else if req.FullEdit || req.Protocol != "" {
		if err := protocol.ApplyNodeEditRequest(&st.Nodes[foundIdx], req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		if name := strings.TrimSpace(req.Name); name != "" {
			st.Nodes[foundIdx].Name = name
		}
		if addr := strings.TrimSpace(req.Address); addr != "" {
			st.Nodes[foundIdx].Address = addr
		}
		if req.Port > 0 && req.Port <= 65535 {
			st.Nodes[foundIdx].Port = req.Port
		}
		protocol.UpdateNodeOutboundAddressAndPort(&st.Nodes[foundIdx], strings.TrimSpace(req.Address), req.Port, strings.TrimSpace(req.SNI))
	}

	SanitizePanelState(st)
	_ = SaveState(*st)
	log.Printf("[passwall-droid] updated node: %s (%s, %s:%d)", st.Nodes[foundIdx].ID, st.Nodes[foundIdx].Name, st.Nodes[foundIdx].Address, st.Nodes[foundIdx].Port)
	if st.ActiveNode == req.ID {
		_ = RestartEngineIfActive()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func handleApps(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := LoadState()
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"apps":            sys.ListInstalledApps(PackagesFile),
			"app_filter_mode": st.AppFilterMode,
			"selected_uids":   st.SelectedUIDs,
		})
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			AppFilterMode string `json:"app_filter_mode"`
			SelectedUIDs  []int  `json:"selected_uids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		st := LoadState()
		if req.AppFilterMode == "bypass" || req.AppFilterMode == "proxy" {
			st.AppFilterMode = req.AppFilterMode
		}
		if req.SelectedUIDs == nil {
			req.SelectedUIDs = []int{}
		}
		st.SelectedUIDs = req.SelectedUIDs
		_ = SaveState(st)
		log.Printf("[passwall-droid] updated per-app split tunnel (%s, %d UIDs)", st.AppFilterMode, len(st.SelectedUIDs))
		_ = RestartProxyEngine()
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

// GetTetherClients returns the current snapshot of connected Wi-Fi hotspot and USB tethered devices.
func GetTetherClients() TetherClientsSnapshot {
	return sys.DiscoverTetherClients(tetherDiscoveryConfig())
}

// FlushDisconnectedTetherClients deletes kernel neighbor entries and suppresses stale leases for non-active clients.
func FlushDisconnectedTetherClients() TetherFlushResult {
	return sys.FlushDisconnectedTetherClients(tetherDiscoveryConfig())
}

func tetherDiscoveryConfig() sys.TetherDiscoveryConfig {
	return sys.TetherDiscoveryConfig{
		ProcNetDevPath:    ProcNetDevPath,
		ProcNetRoutePath:  ProcNetRoutePath,
		ProcNetArpPath:    ProcNetArpPath,
		SysClassNetDir:    SysClassNetDir,
		DHCPLeaseGlobs:    DHCPLeaseGlobs,
		FlushedLeasesFile: FlushedClientsFile,
		RunCommand:        TetherCmdRunner,
	}
}

func handleClients(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, GetTetherClients())
}

func handleClientsFlush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	res := FlushDisconnectedTetherClients()
	log.Printf("[passwall-droid] flushed not-connected tether clients (removed=%d, neighbors=%d, leases=%d, remaining=%d)",
		res.RemovedCount, res.FlushedNeighbors, res.FlushedLeases, res.Snapshot.TotalCount)
	writeJSON(w, http.StatusOK, res)
}

func handleDelaySettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := LoadState()
		writeJSON(w, http.StatusOK, st.Delay)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req DelayConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if req.StartDelay < 0 || req.StartDelay > 86400 {
		writeJSONError(w, http.StatusBadRequest, "start_delay must be between 0 and 86400 seconds")
		return
	}
	if _, ok := domain.NormalizeDelayWeekMode(req.StopWeekMode, false); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid stop_week_mode")
		return
	}
	if _, ok := domain.NormalizeDelayWeekMode(req.StartWeekMode, false); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid start_week_mode")
		return
	}
	if _, ok := domain.NormalizeDelayWeekMode(req.RestartWeekMode, true); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid restart_week_mode")
		return
	}
	if _, _, _, ok := domain.NormalizeScheduleTime(req.StopTimeMode); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid stop_time_mode (expected H:MM)")
		return
	}
	if _, _, _, ok := domain.NormalizeScheduleTime(req.StartTimeMode); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid start_time_mode (expected H:MM)")
		return
	}
	if _, _, _, ok := domain.NormalizeScheduleTime(req.RestartTimeMode); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid restart_time_mode (expected H:MM)")
		return
	}
	if req.RestartWeekMode == "8" && (req.RestartIntervalHour < 1 || req.RestartIntervalHour > 24) {
		writeJSONError(w, http.StatusBadRequest, "restart_interval_mode must be between 1 and 24 hours")
		return
	}

	st := LoadState()
	if req.StartDaemon == nil {
		prev := st.Delay.IsStartDaemon()
		req.StartDaemon = &prev
	}
	if req.RestartIntervalHour == 0 {
		req.RestartIntervalHour = st.Delay.EffectiveRestartIntervalHours()
	}
	domain.SanitizeDelayConfig(&req)
	st.Delay = req
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	DefaultDelayScheduler.ResetBaseline(time.Now())
	log.Printf("[passwall-droid] updated delay settings (start_daemon=%v start_delay=%ds stop=%s@%s start=%s@%s restart=%s@%s/%dh)",
		st.Delay.IsStartDaemon(), st.Delay.StartDelay,
		st.Delay.StopWeekMode, st.Delay.StopTimeMode,
		st.Delay.StartWeekMode, st.Delay.StartTimeMode,
		st.Delay.RestartWeekMode, st.Delay.RestartTimeMode, st.Delay.RestartIntervalHour)
	writeJSON(w, http.StatusOK, st.Delay)
}

func handleForwardingSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := LoadState()
		writeJSON(w, http.StatusOK, st.Forwarding)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req ForwardingConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if _, ok := domain.NormalizeProxyMethod(req.ProxyMethod); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid proxy_method (expected auto, tproxy, or redirect)")
		return
	}
	if _, _, ok := domain.NormalizePortSpec(req.TCPNoRedirPorts, "disable"); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid tcp_no_redir_ports format (expected disable, 1:65535, or comma ports/ranges)")
		return
	}
	if _, _, ok := domain.NormalizePortSpec(req.UDPNoRedirPorts, "disable"); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid udp_no_redir_ports format (expected disable, 1:65535, or comma ports/ranges)")
		return
	}
	if _, _, ok := domain.NormalizePortSpec(req.TCPProxyDropPorts, "disable"); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid tcp_proxy_drop_ports format (expected disable, 1:65535, or comma ports/ranges)")
		return
	}
	if _, _, ok := domain.NormalizePortSpec(req.UDPProxyDropPorts, "disable"); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid udp_proxy_drop_ports format (expected disable, 443, or comma ports/ranges)")
		return
	}

	st := LoadState()
	if req.BlockIPv6 == nil {
		prev := st.Forwarding.IsBlockIPv6()
		req.BlockIPv6 = &prev
	}
	if req.BlockDoT == nil {
		prev := st.Forwarding.IsBlockDoT()
		req.BlockDoT = &prev
	}
	if req.DisableTetherOffload == nil {
		prev := st.Forwarding.IsDisableTetherOffload()
		req.DisableTetherOffload = &prev
	}
	domain.SanitizeForwardingConfig(&req)
	st.Forwarding = req
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = RestartEngineIfActive()
	log.Printf("[passwall-droid] updated forwarding settings (proxy_method=%s tcp_no_redir=%s udp_no_redir=%s tcp_drop=%s udp_drop=%s block_ipv6=%v block_dot=%v disable_offload=%v)",
		st.Forwarding.ProxyMethod, st.Forwarding.TCPNoRedirPorts, st.Forwarding.UDPNoRedirPorts,
		st.Forwarding.TCPProxyDropPorts, st.Forwarding.UDPProxyDropPorts,
		st.Forwarding.IsBlockIPv6(), st.Forwarding.IsBlockDoT(), st.Forwarding.IsDisableTetherOffload())
	writeJSON(w, http.StatusOK, st.Forwarding)
}

func handleXraySettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st := LoadState()
		writeJSON(w, http.StatusOK, st.Xray)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req XraySettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if _, ok := domain.NormalizeXrayLogLevel(req.LogLevel); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid log_level (expected default, none, error, warning, info, or debug)")
		return
	}
	if _, ok := domain.NormalizeFragmentPackets(req.FragmentPackets); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid fragment_packets (expected tlshello or N-M)")
		return
	}
	if _, _, ok := domain.NormalizeFragmentRangeList(req.FragmentLengths, "3-5,6-8,10-20", 1, 65535); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid fragment_lengths (expected comma-separated numbers/ranges like 3-5,6-8,10-20)")
		return
	}
	if _, _, ok := domain.NormalizeFragmentRangeList(req.FragmentDelays, "10-20", 0, 60000); !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid fragment_delays (expected comma-separated ms values/ranges like 10-20)")
		return
	}
	if strings.TrimSpace(req.FragmentMaxSplit) != "" {
		if _, ok := domain.IsValidRangeSpec(req.FragmentMaxSplit, 1, 1024); !ok {
			writeJSONError(w, http.StatusBadRequest, "invalid fragment_max_split (expected N or N-M like 3-6)")
			return
		}
	}
	if req.BufferSize < 0 || req.BufferSize > 65536 {
		writeJSONError(w, http.StatusBadRequest, "buffer_size must be between 0 and 65536 KiB")
		return
	}

	st := LoadState()
	if req.SniffingEnabled == nil {
		prev := st.Xray.IsSniffingEnabled()
		req.SniffingEnabled = &prev
	}
	domain.SanitizeXraySettings(&req)
	st.Xray = req
	if err := SaveState(st); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = RestartEngineIfActive()
	log.Printf("[passwall-droid] updated Xray settings (log=%q sniffing=%v override_dest=%v excluded=%d fragment=%v packets=%s buffer=%dkB)",
		st.Xray.LogLevel, st.Xray.IsSniffingEnabled(), st.Xray.SniffingOverrideDest,
		len(st.Xray.ExcludedDomains), st.Xray.Fragment, st.Xray.FragmentPackets, st.Xray.BufferSize)
	writeJSON(w, http.StatusOK, st.Xray)
}

func handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		raw, err := os.ReadFile(BaseConfig)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			Action  string `json:"action"`
			RawJSON string `json:"raw_json"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Action == "reset" {
			if err := ResetBaseConfig(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = RestartProxyEngine()
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "Config reset to factory default"})
			return
		}
		var testObj interface{}
		if err := json.Unmarshal([]byte(req.RawJSON), &testObj); err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON: "+err.Error())
			return
		}
		var pretty bytes.Buffer
		_ = json.Indent(&pretty, []byte(req.RawJSON), "", "  ")
		if err := applyBaseConfigBytes(pretty.Bytes()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		log.Println("[passwall-droid] updated base config.json")
		_ = RestartProxyEngine()
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func handleConfigReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := ResetBaseConfig(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = RestartProxyEngine()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "Config reset to factory default"})
}

func handleNotifySettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		refresh := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
		writeJSON(w, http.StatusOK, GetNotifyStatus(refresh))
	case http.MethodPost:
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid request body: "+err.Error())
			return
		}
		if req.Enabled != nil {
			if err := SetNotificationsEnabled(*req.Enabled); err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			log.Printf("[passwall-droid] android notifications enabled=%v", *req.Enabled)
		}
		writeJSON(w, http.StatusOK, GetNotifyStatus(true))
	default:
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
	}
}

func handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Title   string `json:"title"`
		Message string `json:"message"`
		Type    string `json:"type"`
		Tag     string `json:"tag"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "Invalid request body: "+err.Error())
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "Passwall Helper"
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = "Test notification from Passwall Android WebUI."
	}
	level := sys.NormalizeNotifyType(req.Type)
	if strings.TrimSpace(req.Type) == "" {
		level = "success"
	}
	if err := SendNotificationNow(title, msg, level, strings.TrimSpace(req.Tag)); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, sys.ErrNotifyHelperNotInstalled) {
			status = http.StatusBadRequest
		}
		writeJSONError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"message": "Notification dispatched to Passwall Helper.",
	})
}

func handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	var force bool
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		force = q.Get("refresh") == "1" || q.Get("refresh") == "true" || q.Get("force") == "1"
	case http.MethodPost:
		force = true
		var req struct {
			Refresh *bool `json:"refresh"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.Refresh != nil {
			force = *req.Refresh
		}
	default:
		http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		return
	}

	res := CheckForUpdate(force)
	if res.Error != "" {
		writeJSON(w, http.StatusBadGateway, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		FlushLogs()
		writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
		return
	}
	data, err := os.ReadFile(LogFile)
	if dl := r.URL.Query().Get("download"); dl == "1" || dl == "true" {
		if err != nil {
			data = []byte("No logs recorded yet.\n")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"passwall-runtime-%s.log\"", time.Now().Format("20060102-150405")))
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		_, _ = w.Write([]byte("No logs yet."))
		return
	}
	_, _ = w.Write(data)
}

// StartWebDashboard binds WebListenAddr and serves BuildWebMux in a background goroutine.
func StartWebDashboard() {
	mux := BuildWebMux()

	ln, err := net.Listen("tcp4", WebListenAddr)
	if err != nil {
		log.Printf("[passwall-droid] web dashboard bind warning (%s): %v", WebListenAddr, err)
		return
	}
	log.Printf("[passwall-droid] web control panel active at http://%s", WebListenAddr)
	srv := &http.Server{
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[passwall-droid] web server error: %v", err)
		}
	}()
}
