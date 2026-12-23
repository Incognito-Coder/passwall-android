package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"passwall-droid/internal/app"
	"passwall-droid/internal/domain"
	"passwall-droid/internal/protocol"
	"passwall-droid/web"
)

func TestApiStatusIncludesVersions(t *testing.T) {
	setupIsolatedTestEnv(t)

	propContent := "id=passwall-android\nversion=v1.2.3\nversionCode=123\n"
	_ = os.WriteFile(filepath.Join(app.BaseDir, "module.prop"), []byte(propContent), 0644)

	mux := app.BuildWebMux()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))

	if rr.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rr.Code)
	}
	var res map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatalf("unmarshal status response failed: %v", err)
	}
	if res["module_version"] != "v1.2.3" {
		t.Errorf("expected module_version v1.2.3, got %v", res["module_version"])
	}
	if _, ok := res["xray_version"]; !ok {
		t.Error("expected xray_version field in status response")
	}
}

func TestApiLocalhostProxyAndConnectivityEndpoints(t *testing.T) {
	setupIsolatedTestEnv(t)
	mux := app.BuildWebMux()

	recStatus := httptest.NewRecorder()
	mux.ServeHTTP(recStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var statusRes map[string]interface{}
	if err := json.Unmarshal(recStatus.Body.Bytes(), &statusRes); err != nil {
		t.Fatalf("failed to decode status response: %v", err)
	}
	if statusRes["localhost_proxy"] != true {
		t.Errorf("expected localhost_proxy true, got %v", statusRes["localhost_proxy"])
	}

	recToggle := httptest.NewRecorder()
	mux.ServeHTTP(recToggle, httptest.NewRequest(http.MethodPost, "/api/localhost_proxy", bytes.NewBufferString(`{"localhost_proxy":false}`)))
	if recToggle.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", recToggle.Code)
	}
	if st := app.LoadState(); st.LocalhostProxy {
		t.Errorf("expected state LocalhostProxy to be false, got true")
	}

	recConn := httptest.NewRecorder()
	mux.ServeHTTP(recConn, httptest.NewRequest(http.MethodGet, "/api/connectivity", nil))
	var connRes domain.ConnectivityStatus
	_ = json.Unmarshal(recConn.Body.Bytes(), &connRes)
	if connRes.Google.Reachable || connRes.Github.Reachable {
		t.Errorf("expected connectivity to be false when engine stopped, got %v", connRes)
	}
	if connRes.Google.Status != "Proxy stopped" {
		t.Errorf("expected status 'Proxy stopped', got %q", connRes.Google.Status)
	}
}

func TestApiModeSwitchAndAutoRestart(t *testing.T) {
	setupIsolatedTestEnv(t)
	_ = app.SaveState(domain.PanelState{ProxyMode: "rule", Nodes: []domain.NodeProfile{}})

	mux := app.BuildWebMux()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/mode", bytes.NewBufferString(`{"proxy_mode":"global"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if saved := app.LoadState(); saved.ProxyMode != "global" {
		t.Errorf("expected mode global, got %s", saved.ProxyMode)
	}
}

func TestButtonAndBadgeCSSStyles(t *testing.T) {
	compacted := compactCSSForTest(web.DashboardCSS)
	if !strings.Contains(compacted, "display:inline-flex;align-items:center;justify-content:center") {
		t.Errorf("expected inline-flex vertical centering styles in web.DashboardCSS")
	}
	if !strings.Contains(web.DashboardCSS, ".badge-ver") {
		t.Errorf("expected .badge-ver in web.DashboardCSS")
	}
}

func TestWebListenAddrIsAllInterfaces(t *testing.T) {
	if app.WebListenAddr != "0.0.0.0:9090" {
		t.Errorf("expected WebListenAddr to be 0.0.0.0:9090, got %q", app.WebListenAddr)
	}
}

func TestCSSVerticalCenteringStyles(t *testing.T) {
	compacted := compactCSSForTest(web.DashboardCSS)
	if !strings.Contains(compacted, "line-height:1;") {
		t.Errorf("expected line-height: 1 in web.DashboardCSS")
	}
	if !strings.Contains(compacted, "appearance:none;-webkit-appearance:none;") {
		t.Errorf("expected appearance: none and -webkit-appearance: none in web.DashboardCSS")
	}
	if !strings.Contains(web.DashboardCSS, ".btn-sm") {
		t.Errorf("expected .btn-sm class in web.DashboardCSS")
	}
}

func TestApiConfigReset(t *testing.T) {
	setupIsolatedTestEnv(t)

	_ = os.WriteFile(app.BaseConfig, []byte(`{"corrupted":true}`), 0644)
	_ = app.SaveState(domain.PanelState{ActiveNode: "old-node"})

	mux := app.BuildWebMux()

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/config", strings.NewReader(`{"action":"reset"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/config action:reset, got %d", rec.Code)
	}
	data, _ := os.ReadFile(app.BaseConfig)
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil || cfg["inbounds"] == nil {
		t.Fatalf("BaseConfig was not reset properly: %s", string(data))
	}

	_ = os.WriteFile(app.BaseConfig, []byte(`{"custom":123}`), 0644)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/config/reset", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/config/reset, got %d", rec2.Code)
	}
	data2, _ := os.ReadFile(app.BaseConfig)
	if strings.Contains(string(data2), `"custom"`) {
		t.Errorf("expected config to be reset, but still contains custom")
	}
}

func TestWebUIConfigResetButton(t *testing.T) {
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{`onclick="resetConfig()"`})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{`function resetConfig()`, `/api/config/reset`})
}

func TestWebUIGeoTabExists(t *testing.T) {
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="t-geo" onclick="showTab('geo')">Geo Rules</div>`,
		`id="p-geo" class="card hidden"`,
		`id="geoBypassIranChk"`,
		`id="geoBypassCNChk"`,
		`id="geoBlockAdsChk"`,
		`id="geoDirectDomains"`,
		`id="geoDirectIPs"`,
		`id="geoProxyDomains"`,
		`id="geoProxyIPs"`,
		`id="geoBlockDomains"`,
		`id="geoBlockIPs"`,
		`id="btnUpdateGeo"`,
		`id="btnSaveGeoSource"`,
		`id="geoSourceSel"`,
		`id="geoSourceBadge"`,
		`id="geoPreset-chocolate4u"`,
		`id="geoPreset-fdeghy"`,
		`id="geoPreset-loyalsoldier"`,
		`FDeghy/Iran-v2ray-rules`,
		`Chocolate4U/Iran-v2ray-rules`,
		`id="geoIpUrlInput"`,
		`id="geoSiteUrlInput"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`function loadGeo()`,
		`function saveGeo()`,
		`function saveGeoSource()`,
		`function updateGeoDatabases()`,
		`function onGeoSourceSelect(`,
		`function syncGeoSourceSelection()`,
		`function setGeoPreset(`,
		`/api/geo`,
		`/api/geo/update`,
		`name === "geo"`,
	})
}

func TestApiGeoGetAndPost(t *testing.T) {
	setupIsolatedTestEnv(t)
	mux := app.BuildWebMux()

	rrGet := httptest.NewRecorder()
	mux.ServeHTTP(rrGet, httptest.NewRequest(http.MethodGet, "/api/geo", nil))
	if rrGet.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rrGet.Code)
	}
	var getRes map[string]interface{}
	_ = json.NewDecoder(rrGet.Body).Decode(&getRes)
	if getRes["bypass_iran"] != true || getRes["bypass_cn"] != true || getRes["block_ads"] != true {
		t.Errorf("expected default booleans to be true, got %v", getRes)
	}

	bFalse := false
	postBody := map[string]interface{}{
		"bypass_iran":    true,
		"bypass_cn":      bFalse,
		"block_ads":      bFalse,
		"direct_domains": []string{"custom-direct.com", "geosite:category-tech-ir"},
		"direct_ips":     []string{"192.168.10.0/24", "geoip:ir"},
		"proxy_domains":  []string{"geosite:google", "blocked-service.com"},
		"proxy_ips":      []string{"geoip:telegram", "91.108.4.0/22"},
		"block_domains":  []string{"tracker.test", "ads.example.com"},
		"block_ips":      []string{"198.51.100.44"},
		"geoip_url":      "https://example.com/geoip.dat",
		"geosite_url":    "https://example.com/geosite.dat",
	}
	bodyBytes, _ := json.Marshal(postBody)
	rrPost := httptest.NewRecorder()
	mux.ServeHTTP(rrPost, httptest.NewRequest(http.MethodPost, "/api/geo", bytes.NewReader(bodyBytes)))
	if rrPost.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on POST, got %d", rrPost.Code)
	}

	stUpdated := app.LoadState()
	if !stUpdated.Geo.IsBypassIran() || stUpdated.Geo.IsBypassCN() || stUpdated.Geo.IsBlockAds() {
		t.Errorf("unexpected boolean flags: %+v", stUpdated.Geo)
	}
	if len(stUpdated.Geo.DirectDomains) != 2 || stUpdated.Geo.DirectDomains[0] != "custom-direct.com" {
		t.Errorf("unexpected DirectDomains: %v", stUpdated.Geo.DirectDomains)
	}
	if len(stUpdated.Geo.ProxyDomains) != 2 || stUpdated.Geo.ProxyDomains[0] != "geosite:google" {
		t.Errorf("unexpected ProxyDomains: %v", stUpdated.Geo.ProxyDomains)
	}
	if len(stUpdated.Geo.BlockDomains) != 2 || stUpdated.Geo.BlockDomains[0] != "tracker.test" {
		t.Errorf("unexpected BlockDomains: %v", stUpdated.Geo.BlockDomains)
	}
	if stUpdated.Geo.GeoIPURL != "https://example.com/geoip.dat" {
		t.Errorf("unexpected GeoIPURL: %s", stUpdated.Geo.GeoIPURL)
	}
}

func TestApiNodesEditAction(t *testing.T) {
	setupIsolatedTestEnv(t)

	node, err := protocol.ParseShareURI("vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=reality&sni=orig.sni.com&fp=chrome&pbk=12345&sid=abcdef&type=tcp#TestNode", "manual")
	if err != nil {
		t.Fatalf("failed to parse initial share URI: %v", err)
	}
	st := app.LoadState()
	st.Nodes = []domain.NodeProfile{node}
	st.ActiveNode = node.ID
	_ = app.SaveState(st)

	mux := app.BuildWebMux()
	editBody := map[string]interface{}{
		"action":  "edit",
		"id":      node.ID,
		"name":    "Updated-Node-Alias",
		"address": "new-server.org",
		"port":    8443,
		"sni":     "new.sni.com",
	}
	bodyBytes, _ := json.Marshal(editBody)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/nodes", bytes.NewReader(bodyBytes)))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on node edit, got %d: %s", rr.Code, rr.Body.String())
	}

	stAfter := app.LoadState()
	if len(stAfter.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(stAfter.Nodes))
	}
	updated := stAfter.Nodes[0]
	if updated.Name != "Updated-Node-Alias" || updated.Address != "new-server.org" || updated.Port != 8443 {
		t.Errorf("unexpected updated metadata: %+v", updated)
	}
	stSettings := updated.Outbound["settings"].(map[string]interface{})
	if _, hasVnext := stSettings["vnext"]; hasVnext {
		t.Errorf("expected flat outbound settings without legacy vnext, got: %v", stSettings)
	}
	if stSettings["address"] != "new-server.org" || stSettings["port"] != float64(8443) && stSettings["port"] != 8443 {
		t.Errorf("expected flat outbound address/port to be updated, got: %v", stSettings)
	}
	if stSettings["id"] == nil || stSettings["id"] == "" {
		t.Errorf("expected partial edit to preserve flat VLESS UUID id, got: %v", stSettings)
	}
	reality := updated.Outbound["streamSettings"].(map[string]interface{})["realitySettings"].(map[string]interface{})
	if reality["serverName"] != "new.sni.com" {
		t.Errorf("expected reality serverName to be updated, got: %v", reality)
	}

	badBytes, _ := json.Marshal(map[string]interface{}{"action": "edit", "id": "non-existent-id", "name": "Bad"})
	rrBad := httptest.NewRecorder()
	mux.ServeHTTP(rrBad, httptest.NewRequest(http.MethodPost, "/api/nodes", bytes.NewReader(badBytes)))
	if rrBad.Code != http.StatusNotFound {
		t.Errorf("expected 404 for missing node, got %d", rrBad.Code)
	}
}

func TestApiLogsDownload(t *testing.T) {
	setupIsolatedTestEnv(t)

	logContent := "2026-11-20 00:00:01 [info] passwall started\n2026-11-20 00:00:02 [info] connected to proxy\n"
	if err := os.WriteFile(app.LogFile, []byte(logContent), 0644); err != nil {
		t.Fatalf("failed to write mock log: %v", err)
	}

	mux := app.BuildWebMux()
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/logs?download=1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rr.Code)
	}
	disp := rr.Header().Get("Content-Disposition")
	if !strings.Contains(disp, "attachment; filename=\"passwall-runtime-") {
		t.Errorf("unexpected Content-Disposition header: %s", disp)
	}
	if rr.Body.String() != logContent {
		t.Errorf("downloaded logs mismatch: got %q, want %q", rr.Body.String(), logContent)
	}

	// Verify GET /api/logs returns full log without 120-line truncation.
	var longBuf strings.Builder
	for i := 1; i <= 250; i++ {
		fmt.Fprintf(&longBuf, "2026-12-18 09:00:%02d [info] runtime-log-entry-%03d\n", i%60, i)
	}
	fullLog := longBuf.String()
	if err := os.WriteFile(app.LogFile, []byte(fullLog), 0644); err != nil {
		t.Fatalf("failed to write long mock log: %v", err)
	}
	rrFull := httptest.NewRecorder()
	mux.ServeHTTP(rrFull, httptest.NewRequest(http.MethodGet, "/api/logs", nil))
	if rrFull.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for GET /api/logs, got %d", rrFull.Code)
	}
	if rrFull.Body.String() != fullLog {
		t.Errorf("expected GET /api/logs to return full %d bytes, got %d bytes", len(fullLog), rrFull.Body.Len())
	}
	assertContainsAll(t, "GET /api/logs", rrFull.Body.String(), []string{
		"runtime-log-entry-001",
		"runtime-log-entry-125",
		"runtime-log-entry-250",
	})

	compactedCSS := compactCSSForTest(web.DashboardCSS)
	if !strings.Contains(compactedCSS, "pre{") || !strings.Contains(compactedCSS, "overflow-y:auto") || !strings.Contains(compactedCSS, "max-height:460px") || !strings.Contains(compactedCSS, "max-height:min(65vh,520px)") {
		t.Errorf("expected pre style to be vertically scrollable with bounded max-height in web.DashboardCSS")
	}

	// Verify stop, start, and restart actions flush previous log entries.
	_ = os.WriteFile(app.LogFile, []byte("stale-before-stop\n"), 0644)
	recStop := httptest.NewRecorder()
	mux.ServeHTTP(recStop, httptest.NewRequest(http.MethodPost, "/api/control", strings.NewReader(`{"action":"stop"}`)))
	if recStop.Code != http.StatusOK {
		t.Fatalf("POST /api/control stop returned %d: %s", recStop.Code, recStop.Body.String())
	}
	if afterStop, _ := os.ReadFile(app.LogFile); strings.Contains(string(afterStop), "stale-before-stop") {
		t.Errorf("expected stop to flush stale logs, got %q", string(afterStop))
	}

	_ = os.WriteFile(app.LogFile, []byte("stale-before-start\n"), 0644)
	recStart := httptest.NewRecorder()
	mux.ServeHTTP(recStart, httptest.NewRequest(http.MethodPost, "/api/control", strings.NewReader(`{"action":"start"}`)))
	if afterStart, _ := os.ReadFile(app.LogFile); strings.Contains(string(afterStart), "stale-before-start") {
		t.Errorf("expected start to flush stale logs, got %q", string(afterStart))
	}
	_ = os.WriteFile(app.LogFile, []byte("stale-before-restart\n"), 0644)
	recRestart := httptest.NewRecorder()
	mux.ServeHTTP(recRestart, httptest.NewRequest(http.MethodPost, "/api/control", strings.NewReader(`{"action":"restart"}`)))
	if afterRestart, _ := os.ReadFile(app.LogFile); strings.Contains(string(afterRestart), "stale-before-restart") {
		t.Errorf("expected restart to flush stale logs, got %q", string(afterRestart))
	}
	app.StopProxyEngine()

	// Verify DELETE /api/logs clears via FlushLogs.
	_ = os.WriteFile(app.LogFile, []byte("stale-before-delete\n"), 0644)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, "/api/logs", nil))
	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE /api/logs returned %d: %s", recDel.Code, recDel.Body.String())
	}
	if afterDel, _ := os.ReadFile(app.LogFile); len(afterDel) != 0 {
		t.Errorf("expected empty log after DELETE /api/logs, got %q", string(afterDel))
	}
}

func TestApiStatusResourceMetricsAndBattery(t *testing.T) {
	setupIsolatedTestEnv(t)
	mux := app.BuildWebMux()

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rr.Code)
	}
	var res map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatalf("json unmarshal failed: %v", err)
	}
	for _, field := range []string{"battery_pct", "module_cpu", "module_ram_str", "xray_cpu", "xray_ram_str"} {
		if _, ok := res[field]; !ok {
			t.Errorf("expected %s field in status response", field)
		}
	}
}

func TestWebUIStatusTabAndEditModalElements(t *testing.T) {
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="t-status" onclick="showTab('status')">Status</div>`,
		`id="p-status" class="card"`,
		`id="statBattery"`,
		`id="statModule"`,
		`id="statXray"`,
		`id="statCardBattery"`,
		`id="statCardModuleCPU"`,
		`id="statCardXrayCPU"`,
		`id="nodeEditModal" class="modal-bg hidden"`,
		`id="editNodeName"`,
		`id="editNodeAddress"`,
		`id="editNodePort"`,
		`Rule`,
	})
	compactedCSS := compactCSSForTest(web.DashboardCSS)
	assertContainsAll(t, "web.DashboardCSS", compactedCSS, []string{
		`.hidden{display:none !important}`,
		`.modal-bg.hidden{display:none !important}`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`m.style.display = "none"`,
		`m.style.display = "flex"`,
		`function openEditNode(`,
		`function closeEditNode()`,
		`function saveEditNode()`,
		`function downloadLogs()`,
		`document.addEventListener("visibilitychange"`,
	})
}

func TestBackupAndRestoreAPIAndBundle(t *testing.T) {
	setupIsolatedTestEnv(t)

	bypassIranFalse := false
	node, err := protocol.ParseShareURI("vless://11111111-2222-3333-4444-555555555555@vpn.example.org:80?type=ws&security=none&path=%2Fws#PlainWS", "manual")
	if err != nil {
		t.Fatalf("ParseShareURI failed: %v", err)
	}
	st := domain.PanelState{
		ProxyMode:          "global",
		ActiveNode:         node.ID,
		SubURL:             "https://sub.example.org/feed",
		SubInsecure:        true,
		AutoUpdateHours:    12,
		LastSubUpdate:      "2026-11-25 10:00",
		AppFilterMode:      "proxy",
		SelectedUIDs:       []int{10101, 10202},
		LocalhostProxy:     false,
		AllowInsecureVless: true,
		DNS:                domain.DNSConfig{RemoteDNS: "https://dns.google/dns-query", DirectDNS: "10.202.10.202", QueryStrategy: "UseIP"},
		Geo:                domain.GeoConfig{BypassIran: &bypassIranFalse, ProxyDomains: []string{"geosite:openai"}},
		Nodes:              []domain.NodeProfile{node},
	}
	_ = app.SaveState(st)
	customCfg := `{"log":{"loglevel":"info"},"inbounds":[{"tag":"tproxy-in","listen":"0.0.0.0","port":12345,"protocol":"dokodemo-door"}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","domain":["custom.org"],"outboundTag":"direct"}]}}`
	_ = os.WriteFile(app.BaseConfig, []byte(customCfg), 0644)

	mux := app.BuildWebMux()
	rrBk := httptest.NewRecorder()
	mux.ServeHTTP(rrBk, httptest.NewRequest(http.MethodGet, "/api/backup?download=1", nil))
	if rrBk.Code != http.StatusOK {
		t.Fatalf("GET /api/backup failed with %d: %s", rrBk.Code, rrBk.Body.String())
	}
	if disp := rrBk.Header().Get("Content-Disposition"); !strings.Contains(disp, "passwall-backup-") {
		t.Errorf("unexpected Content-Disposition: %q", disp)
	}
	backupBytes := rrBk.Body.Bytes()

	_ = app.ResetBaseConfig()
	_ = app.SaveState(domain.PanelState{ProxyMode: "direct", LocalhostProxy: true, Nodes: []domain.NodeProfile{}})

	rrRes := httptest.NewRecorder()
	mux.ServeHTTP(rrRes, httptest.NewRequest(http.MethodPost, "/api/restore", bytes.NewReader(backupBytes)))
	if rrRes.Code != http.StatusOK {
		t.Fatalf("POST /api/restore failed with %d: %s", rrRes.Code, rrRes.Body.String())
	}

	restored := app.LoadState()
	if restored.ProxyMode != "global" || restored.LocalhostProxy || !restored.AllowInsecureVless {
		t.Errorf("restored flags mismatch: %+v", restored)
	}
	if len(restored.Nodes) != 1 || restored.Nodes[0].ID != node.ID {
		t.Errorf("expected restored node %s, got %+v", node.ID, restored.Nodes)
	}
	if restored.Geo.IsBypassIran() || len(restored.Geo.ProxyDomains) != 1 || restored.Geo.ProxyDomains[0] != "geosite:openai" {
		t.Errorf("expected Geo fields preserved, got %+v", restored.Geo)
	}
	if len(restored.SelectedUIDs) != 2 || restored.SelectedUIDs[1] != 10202 {
		t.Errorf("expected SelectedUIDs preserved, got %v", restored.SelectedUIDs)
	}
	if cfgBytes, err := os.ReadFile(app.BaseConfig); err != nil || !strings.Contains(string(cfgBytes), "custom.org") {
		t.Errorf("expected custom BaseConfig restored, got: %s (err=%v)", string(cfgBytes), err)
	}
	if persistCfgBytes, err := os.ReadFile(app.PersistBaseConfig); err != nil || !strings.Contains(string(persistCfgBytes), "custom.org") {
		t.Errorf("expected PersistBaseConfig restored")
	}

	_ = app.SaveState(domain.PanelState{ProxyMode: "rule", LocalhostProxy: true, Nodes: []domain.NodeProfile{}})
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, _ := mw.CreateFormFile("file", "backup.json")
	_, _ = fw.Write(backupBytes)
	_ = mw.Close()

	reqMp := httptest.NewRequest(http.MethodPost, "/api/restore", &mpBuf)
	reqMp.Header.Set("Content-Type", mw.FormDataContentType())
	rrMp := httptest.NewRecorder()
	mux.ServeHTTP(rrMp, reqMp)
	if rrMp.Code != http.StatusOK {
		t.Fatalf("multipart /api/restore failed with %d: %s", rrMp.Code, rrMp.Body.String())
	}
	if stAfter := app.LoadState(); stAfter.ProxyMode != "global" || !stAfter.AllowInsecureVless {
		t.Errorf("multipart restore did not restore expected fields: %+v", stAfter)
	}

	rrBad := httptest.NewRecorder()
	mux.ServeHTTP(rrBad, httptest.NewRequest(http.MethodPost, "/api/restore", strings.NewReader(`{"format":"unknown","version":99}`)))
	if rrBad.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for invalid backup format, got %d", rrBad.Code)
	}
}

func TestFullNodeEditorCreateEditExportAndRawJSON(t *testing.T) {
	setupIsolatedTestEnv(t)
	mux := app.BuildWebMux()

	createPayload := `{
		"action": "create", "full_edit": true, "name": "FullVlessNode", "protocol": "vless",
		"address": "node1.example.org", "port": 443, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
		"flow": "", "encryption": "none", "network": "xhttp", "host": "cdn.example.org",
		"path": "/xhttp-v1", "xhttp_mode": "packet-up", "security": "reality",
		"sni": "www.microsoft.com", "fp": "chrome", "pbk": "REALITY_PUB_KEY", "sid": "a1b2", "spx": "/spx", "activate": true
	}`
	rrCr := httptest.NewRecorder()
	mux.ServeHTTP(rrCr, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(createPayload)))
	if rrCr.Code != http.StatusOK {
		t.Fatalf("create full node failed: %d %s", rrCr.Code, rrCr.Body.String())
	}
	var crResp map[string]interface{}
	_ = json.Unmarshal(rrCr.Body.Bytes(), &crResp)
	nodeID, _ := crResp["id"].(string)
	if nodeID == "" {
		t.Fatalf("expected created node id")
	}

	st := app.LoadState()
	if len(st.Nodes) != 1 || st.ActiveNode != nodeID {
		t.Fatalf("expected 1 active node %s, got %+v", nodeID, st)
	}
	ss := st.Nodes[0].Outbound["streamSettings"].(map[string]interface{})
	if ss["network"] != "xhttp" || ss["security"] != "reality" {
		t.Errorf("unexpected streamSettings: %+v", ss)
	}
	xh := ss["xhttpSettings"].(map[string]interface{})
	if xh["path"] != "/xhttp-v1" || xh["host"] != "cdn.example.org" || xh["mode"] != "packet-up" {
		t.Errorf("unexpected xhttpSettings: %+v", xh)
	}

	editPayload := fmt.Sprintf(`{
		"action": "edit", "full_edit": true, "id": %q, "name": "EditedTrojanNode", "protocol": "trojan",
		"address": "trojan.example.org", "port": 8443, "password": "super-secret-password",
		"network": "grpc", "service_name": "myGrpcSvc", "grpc_multi_mode": true, "grpc_authority": "auth.example.org",
		"security": "tls", "sni": "trojan.example.org", "fp": "firefox", "alpn": "h2,http/1.1", "allow_insecure": true
	}`, nodeID)
	rrEd := httptest.NewRecorder()
	mux.ServeHTTP(rrEd, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(editPayload)))
	if rrEd.Code != http.StatusOK {
		t.Fatalf("full edit failed: %d %s", rrEd.Code, rrEd.Body.String())
	}

	st2 := app.LoadState()
	edited := st2.Nodes[0]
	if edited.Protocol != "trojan" || edited.Address != "trojan.example.org" || edited.Port != 8443 {
		t.Errorf("unexpected edited node metadata: %+v", edited)
	}
	gs := edited.Outbound["streamSettings"].(map[string]interface{})["grpcSettings"].(map[string]interface{})
	if gs["serviceName"] != "myGrpcSvc" || gs["multiMode"] != true || gs["authority"] != "auth.example.org" {
		t.Errorf("unexpected grpcSettings: %+v", gs)
	}

	rrExp := httptest.NewRecorder()
	mux.ServeHTTP(rrExp, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(fmt.Sprintf(`{"action":"export_uri","id":%q}`, nodeID))))
	if rrExp.Code != http.StatusOK {
		t.Fatalf("export_uri failed: %d %s", rrExp.Code, rrExp.Body.String())
	}
	var expResp map[string]string
	_ = json.Unmarshal(rrExp.Body.Bytes(), &expResp)
	if !strings.HasPrefix(expResp["uri"], "trojan://super-secret-password@trojan.example.org:8443") {
		t.Errorf("unexpected exported URI: %s", expResp["uri"])
	}

	rrParse := httptest.NewRecorder()
	mux.ServeHTTP(rrParse, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(fmt.Sprintf(`{"action":"parse_uri","uri":%q}`, expResp["uri"]))))
	if rrParse.Code != http.StatusOK {
		t.Fatalf("parse_uri failed: %d %s", rrParse.Code, rrParse.Body.String())
	}

	rawEditPayload := fmt.Sprintf(`{
		"action": "edit", "id": %q, "name": "RawHy2",
		"outbound": {
			"protocol": "hysteria",
			"settings": {"version": 2, "address": "hy2.example.org", "port": 9443},
			"streamSettings": {
				"network": "hysteria", "security": "tls",
				"tlsSettings": {"serverName": "hy2.example.org", "alpn": ["h3"]},
				"hysteriaSettings": {"version": 2, "auth": "hy2pass"}
			}
		}
	}`, nodeID)
	rrRaw := httptest.NewRecorder()
	mux.ServeHTTP(rrRaw, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(rawEditPayload)))
	if rrRaw.Code != http.StatusOK {
		t.Fatalf("raw outbound edit failed: %d %s", rrRaw.Code, rrRaw.Body.String())
	}
	if st3 := app.LoadState(); st3.Nodes[0].Protocol != "hysteria2" || st3.Nodes[0].Address != "hy2.example.org" || st3.Nodes[0].Port != 9443 {
		t.Errorf("raw outbound sync mismatch: %+v", st3.Nodes[0])
	}

	// Verify export_uri with unsaved outbound edits overrides saved node lookup by id
	rrUnsavedExp := httptest.NewRecorder()
	mux.ServeHTTP(rrUnsavedExp, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(fmt.Sprintf(`{
		"action": "export_uri", "id": %q, "name": "UnsavedHy2",
		"outbound": {
			"protocol": "hysteria",
			"settings": {"version": 2, "address": "unsaved.example.org", "port": 10443},
			"streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": {"serverName": "unsaved.example.org", "alpn": ["h3"]}, "hysteriaSettings": {"version": 2, "auth": "hy2pass"}}
		}
	}`, nodeID))))
	if rrUnsavedExp.Code != http.StatusOK {
		t.Fatalf("export_uri with unsaved outbound failed: %d %s", rrUnsavedExp.Code, rrUnsavedExp.Body.String())
	}
	if !strings.Contains(rrUnsavedExp.Body.String(), "unsaved.example.org:10443") {
		t.Errorf("expected unsaved outbound host/port in exported URI, got %s", rrUnsavedExp.Body.String())
	}
}

func TestWebUINewFeaturesElements(t *testing.T) {
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="allowInsecureVlessChk"`,
		`id="vlessInsecureAlert"`,
		`id="btnDownloadBackup"`,
		`id="restoreFileInput"`,
		`id="btnRestoreBackup"`,
		`id="btnNewNode"`,
		`id="editNodeProtocol"`,
		`id="editNodeUUID"`,
		`id="editNodeFlow"`,
		`id="editNodeVlessEncryption"`,
		`id="editNodeNetwork"`,
		`id="editNodeSecurity"`,
		`id="editNodeRealityPBK"`,
		`id="editNodeRawJSON"`,
		`id="dnsRedirectChk"`,
		`id="dnsRemoteStrategySel"`,
		`id="dnsDirectStrategySel"`,
		`id="geoDomainStrategySel"`,
		`id="geoDomainMatcherSel"`,
		`id="editNodeDomainStrategy"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`function toggleAllowInsecureVless(`,
		`/api/vless_insecure`,
		`function downloadBackup()`,
		`function restoreBackup()`,
		`/api/backup`,
		`/api/restore`,
		`function openCreateNode()`,
		`function setEditTab(`,
		`function duplicateEditNode()`,
		`function applyDNSUI(`,
	})
}

func TestPasswall2APIsBackupAndSockoptDomainStrategy(t *testing.T) {
	setupIsolatedTestEnv(t)
	mux := app.BuildWebMux()

	rrBadDNS := httptest.NewRecorder()
	mux.ServeHTTP(rrBadDNS, httptest.NewRequest(http.MethodPost, "/api/dns", strings.NewReader(`{"direct_query_strategy":"BadVal"}`)))
	if rrBadDNS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid direct_query_strategy, got %d", rrBadDNS.Code)
	}

	rrDNS := httptest.NewRecorder()
	mux.ServeHTTP(rrDNS, httptest.NewRequest(http.MethodPost, "/api/dns", strings.NewReader(`{
		"remote_dns":"https://dns.google/dns-query", "direct_dns":"77.88.8.8",
		"direct_query_strategy":"UseIP", "remote_query_strategy":"UseIPv6", "dns_redirect":false
	}`)))
	if rrDNS.Code != http.StatusOK {
		t.Fatalf("POST /api/dns failed: %d %s", rrDNS.Code, rrDNS.Body.String())
	}

	rrDNSGet := httptest.NewRecorder()
	mux.ServeHTTP(rrDNSGet, httptest.NewRequest(http.MethodGet, "/api/dns", nil))
	var dnsResp domain.DNSConfig
	_ = json.Unmarshal(rrDNSGet.Body.Bytes(), &dnsResp)
	if dnsResp.DirectQueryStrategy != "UseIP" || dnsResp.RemoteQueryStrategy != "UseIPv6" || dnsResp.IsDNSRedirect() {
		t.Fatalf("unexpected GET /api/dns response: %+v", dnsResp)
	}

	rrBadGeo := httptest.NewRecorder()
	mux.ServeHTTP(rrBadGeo, httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(`{"domain_strategy":"BadStrategy"}`)))
	if rrBadGeo.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid domain_strategy, got %d", rrBadGeo.Code)
	}
	rrBadMatcher := httptest.NewRecorder()
	mux.ServeHTTP(rrBadMatcher, httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(`{"domain_matcher":"mph-only"}`)))
	if rrBadMatcher.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid domain_matcher, got %d", rrBadMatcher.Code)
	}

	rrGeo := httptest.NewRecorder()
	mux.ServeHTTP(rrGeo, httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(`{"domain_strategy":"IPOnDemand","domain_matcher":"linear"}`)))
	if rrGeo.Code != http.StatusOK {
		t.Fatalf("POST /api/geo failed: %d %s", rrGeo.Code, rrGeo.Body.String())
	}
	rrGeoGet := httptest.NewRecorder()
	mux.ServeHTTP(rrGeoGet, httptest.NewRequest(http.MethodGet, "/api/geo", nil))
	var geoResp map[string]interface{}
	_ = json.Unmarshal(rrGeoGet.Body.Bytes(), &geoResp)
	if geoResp["domain_strategy"] != "IPOnDemand" || geoResp["domain_matcher"] != "linear" {
		t.Fatalf("unexpected GET /api/geo domain options: %v", geoResp)
	}

	rrCreate := httptest.NewRecorder()
	mux.ServeHTTP(rrCreate, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(`{
		"action":"create","full_edit":true,"name":"SS-Sockopt","protocol":"shadowsocks",
		"address":"ss.example.org","port":8388,"password":"secret","ss_method":"aes-256-gcm",
		"network":"tcp","security":"none","sockopt_domain_strategy":"UseIPv4"
	}`)))
	if rrCreate.Code != http.StatusOK {
		t.Fatalf("create ss node failed: %d %s", rrCreate.Code, rrCreate.Body.String())
	}
	stAfterCreate := app.LoadState()
	if len(stAfterCreate.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(stAfterCreate.Nodes))
	}
	sockDS := stAfterCreate.Nodes[0].Outbound["streamSettings"].(map[string]interface{})["sockopt"].(map[string]interface{})["domainStrategy"]
	if sockDS != "UseIPv4" {
		t.Errorf("expected sockopt.domainStrategy UseIPv4 on created node, got %v", sockDS)
	}

	rrBkp := httptest.NewRecorder()
	mux.ServeHTTP(rrBkp, httptest.NewRequest(http.MethodGet, "/api/backup", nil))
	if rrBkp.Code != http.StatusOK {
		t.Fatalf("backup failed: %d", rrBkp.Code)
	}
	_ = app.SaveState(domain.PanelState{ProxyMode: "direct"})
	rrRes := httptest.NewRecorder()
	mux.ServeHTTP(rrRes, httptest.NewRequest(http.MethodPost, "/api/restore", bytes.NewReader(rrBkp.Body.Bytes())))
	if rrRes.Code != http.StatusOK {
		t.Fatalf("restore failed: %d %s", rrRes.Code, rrRes.Body.String())
	}
	restored := app.LoadState()
	if restored.DNS.DirectQueryStrategy != "UseIP" || restored.DNS.RemoteQueryStrategy != "UseIPv6" || restored.DNS.IsDNSRedirect() {
		t.Errorf("DNS settings not preserved after restore: %+v", restored.DNS)
	}
	if restored.Geo.EffectiveDomainStrategy() != "IPOnDemand" || restored.Geo.EffectiveDomainMatcher() != "linear" {
		t.Errorf("Geo domain strategy/matcher not preserved after restore: %+v", restored.Geo)
	}

	clearDS := ""
	if err := protocol.ApplyNodeEditRequest(&restored.Nodes[0], domain.NodeEditRequest{
		FullEdit: true, Protocol: "shadowsocks", Address: "ss.example.org", Port: 8388,
		Password: "secret", SSMethod: "aes-256-gcm", Network: "tcp", Security: "none",
		SockoptDomainStrategy: &clearDS,
	}); err != nil {
		t.Fatalf("clear sockopt_domain_strategy: %v", err)
	}
	if _, hasSS := restored.Nodes[0].Outbound["streamSettings"]; hasSS {
		t.Errorf("expected streamSettings cleaned up when clearing sockopt_domain_strategy on plain shadowsocks")
	}
}

func TestWebDashboardEmbeddedAndServed(t *testing.T) {
	mux := app.BuildWebMux()
	for _, tc := range []struct {
		diskPath    string
		route       string
		embedded    string
		contentType string
		prefix      string
	}{
		{repoPath("web", "dashboard.html"), "/", web.DashboardHTML, "text/html", "<!DOCTYPE html>"},
		{repoPath("web", "static", "styles.css"), "/static/styles.css", web.DashboardCSS, "text/css", ""},
		{repoPath("web", "static", "app.js"), "/static/app.js", web.DashboardJS, "application/javascript", ""},
	} {
		rawFile, err := os.ReadFile(tc.diskPath)
		if err != nil {
			t.Fatalf("failed reading %s: %v", tc.diskPath, err)
		}
		if tc.embedded != string(rawFile) {
			t.Fatalf("embedded asset for %s does not match file on disk", tc.diskPath)
		}
		if tc.prefix != "" && !strings.HasPrefix(tc.embedded, tc.prefix) {
			t.Fatalf("embedded %s missing prefix %q", tc.diskPath, tc.prefix)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, tc.route, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200 for GET %s, got %d", tc.route, rr.Code)
		}
		if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, tc.contentType) {
			t.Errorf("GET %s expected content-type %q, got %q", tc.route, tc.contentType, ct)
		}
		if cc := rr.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("GET %s expected Cache-Control: no-store, got %q", tc.route, cc)
		}
		if rr.Body.String() != tc.embedded {
			t.Errorf("GET %s body mismatch against embedded asset", tc.route)
		}
	}

	// Verify PWA manifest, favicons, and mobile home-screen icons are embedded and served cleanly.
	for _, binAsset := range []struct {
		diskPath    string
		route       string
		embedded    []byte
		contentType string
	}{
		{repoPath("web", "static", "manifest.webmanifest"), "/manifest.webmanifest", web.ManifestJSON, "application/manifest+json"},
		{repoPath("web", "static", "favicon.ico"), "/favicon.ico", web.FaviconICO, "image/x-icon"},
		{repoPath("web", "static", "favicon.svg"), "/static/favicon.svg", []byte(web.FaviconSVG), "image/svg+xml"},
		{repoPath("web", "static", "icon-192.png"), "/static/icon-192.png", web.Icon192PNG, "image/png"},
		{repoPath("web", "static", "icon-512.png"), "/static/icon-512.png", web.Icon512PNG, "image/png"},
		{repoPath("web", "static", "icon-maskable-512.png"), "/static/icon-maskable-512.png", web.IconMaskable512PNG, "image/png"},
		{repoPath("web", "static", "apple-touch-icon.png"), "/apple-touch-icon.png", web.AppleTouchIconPNG, "image/png"},
	} {
		diskBytes, err := os.ReadFile(binAsset.diskPath)
		if err != nil {
			t.Fatalf("failed reading %s: %v", binAsset.diskPath, err)
		}
		if !bytes.Equal(diskBytes, binAsset.embedded) {
			t.Fatalf("embedded asset mismatch for %s", binAsset.diskPath)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, binAsset.route, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", binAsset.route, rr.Code)
		}
		if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, binAsset.contentType) {
			t.Errorf("GET %s expected content-type %q, got %q", binAsset.route, binAsset.contentType, ct)
		}
		if !bytes.Equal(rr.Body.Bytes(), binAsset.embedded) {
			t.Errorf("GET %s body mismatch", binAsset.route)
		}
	}

	var manifestObj struct {
		Name    string        `json:"name"`
		Display string        `json:"display"`
		Icons   []interface{} `json:"icons"`
	}
	if err := json.Unmarshal(web.ManifestJSON, &manifestObj); err != nil {
		t.Fatalf("manifest.webmanifest JSON invalid: %v", err)
	}
	if manifestObj.Name != "Passwall Android" || manifestObj.Display != "standalone" || len(manifestObj.Icons) < 3 {
		t.Fatalf("unexpected manifest metadata: %+v", manifestObj)
	}

	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`rel="manifest" href="/manifest.webmanifest"`,
		`href="/static/favicon.svg"`,
		`href="/favicon.ico"`,
		`href="/static/apple-touch-icon.png"`,
		`name="theme-color"`,
	})

	manifestXML, err := os.ReadFile(repoPath("android", "app", "src", "main", "AndroidManifest.xml"))
	if err != nil {
		t.Fatalf("read AndroidManifest.xml failed: %v", err)
	}
	assertContainsAll(t, "AndroidManifest.xml", string(manifestXML), []string{
		`android:icon="@mipmap/ic_launcher"`,
		`android:roundIcon="@mipmap/ic_launcher_round"`,
	})
	for _, resRel := range []string{
		"drawable/ic_launcher_background.xml",
		"drawable/ic_launcher_foreground.xml",
		"drawable/ic_launcher_monochrome.xml",
		"drawable/ic_notification.xml",
		"mipmap-anydpi-v26/ic_launcher.xml",
		"mipmap-anydpi-v26/ic_launcher_round.xml",
		"mipmap-xxxhdpi/ic_launcher.png",
		"mipmap-xxxhdpi/ic_launcher_round.png",
	} {
		if _, err := os.Stat(repoPath("android", "app", "src", "main", "res", resRel)); err != nil {
			t.Errorf("missing Android icon resource %s: %v", resRel, err)
		}
	}
}

func TestDelaySettingsAPIValidationSchedulerAndUI(t *testing.T) {
	setupIsolatedTestEnv(t)
	mux := app.BuildWebMux()

	// 1. Default GET /api/settings/delay and /api/status delay defaults
	rrGet := httptest.NewRecorder()
	mux.ServeHTTP(rrGet, httptest.NewRequest(http.MethodGet, "/api/settings/delay", nil))
	if rrGet.Code != http.StatusOK {
		t.Fatalf("expected 200 GET /api/settings/delay, got %d: %s", rrGet.Code, rrGet.Body.String())
	}
	var defCfg domain.DelayConfig
	if err := json.Unmarshal(rrGet.Body.Bytes(), &defCfg); err != nil {
		t.Fatalf("unmarshal default delay config: %v", err)
	}
	if !defCfg.IsStartDaemon() || defCfg.StartDelay != 0 || defCfg.RestartIntervalHour != 2 {
		t.Fatalf("unexpected default DelayConfig: %+v", defCfg)
	}

	rrStatus := httptest.NewRecorder()
	mux.ServeHTTP(rrStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rrStatus.Code != http.StatusOK {
		t.Fatalf("GET /api/status failed: %d", rrStatus.Code)
	}
	var statusBody map[string]interface{}
	_ = json.Unmarshal(rrStatus.Body.Bytes(), &statusBody)
	if statusBody["delay"] == nil {
		t.Fatalf("expected /api/status to include delay field, got %v", statusBody)
	}

	// 2. Reject invalid inputs cleanly with 400
	badPayloads := []string{
		`{"start_delay":-1}`,
		`{"stop_week_mode":"8"}`,
		`{"start_week_mode":"9"}`,
		`{"restart_week_mode":"bad"}`,
		`{"stop_week_mode":"7","stop_time_mode":"25:00"}`,
		`{"restart_week_mode":"8","restart_interval_mode":30}`,
	}
	for _, body := range badPayloads {
		rrBad := httptest.NewRecorder()
		mux.ServeHTTP(rrBad, httptest.NewRequest(http.MethodPost, "/api/settings/delay", strings.NewReader(body)))
		if rrBad.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for payload %s, got %d: %s", body, rrBad.Code, rrBad.Body.String())
		}
	}

	// 3. Valid POST persists state and survives backup/restore
	validPayload := `{
		"start_daemon": false,
		"start_delay": 60,
		"stop_week_mode": "7",
		"stop_time_mode": "02:30",
		"start_week_mode": "1",
		"start_time_mode": "7:00",
		"restart_week_mode": "8",
		"restart_time_mode": "0:00",
		"restart_interval_mode": 4
	}`
	rrPost := httptest.NewRecorder()
	mux.ServeHTTP(rrPost, httptest.NewRequest(http.MethodPost, "/api/settings/delay", strings.NewReader(validPayload)))
	if rrPost.Code != http.StatusOK {
		t.Fatalf("POST /api/settings/delay failed: %d: %s", rrPost.Code, rrPost.Body.String())
	}
	st := app.LoadState()
	if st.Delay.IsStartDaemon() || st.Delay.StartDelay != 60 ||
		st.Delay.StopWeekMode != "7" || st.Delay.StopTimeMode != "2:30" ||
		st.Delay.StartWeekMode != "1" || st.Delay.StartTimeMode != "7:00" ||
		st.Delay.RestartWeekMode != "8" || st.Delay.RestartIntervalHour != 4 {
		t.Fatalf("unexpected persisted DelayConfig: %+v", st.Delay)
	}

	bundle, err := app.CreateBackupBundle()
	if err != nil {
		t.Fatalf("CreateBackupBundle failed: %v", err)
	}
	_ = os.Remove(app.StateFile)
	_ = os.Remove(app.PersistStateFile)
	app.InvalidateStateCache()
	restored, _, err := app.RestoreBackupBundle(bundle)
	if err != nil {
		t.Fatalf("RestoreBackupBundle failed: %v", err)
	}
	if restored.Delay.StartDelay != 60 || restored.Delay.IsStartDaemon() || restored.Delay.RestartIntervalHour != 4 {
		t.Fatalf("DelayConfig lost across backup/restore: %+v", restored.Delay)
	}

	// 4. Verify DelayScheduler day/time + loop triggers + single-fire per minute
	sched := app.NewDelayScheduler()
	cfg := st.Delay
	mon230 := time.Date(2026, 12, 7, 2, 30, 10, 0, time.Local) // Monday 02:30
	if got := sched.Evaluate(cfg, mon230); len(got) != 1 || got[0] != "stop" {
		t.Fatalf("expected [stop] at Monday 02:30, got %v", got)
	}
	if got := sched.Evaluate(cfg, mon230.Add(30*time.Second)); len(got) != 0 {
		t.Fatalf("expected duplicate trigger in same minute to be skipped, got %v", got)
	}
	mon700 := time.Date(2026, 12, 7, 7, 0, 5, 0, time.Local) // Monday 07:00 -> start fires + loop (+4h30m >= 4h!)
	gotMon7 := sched.Evaluate(cfg, mon700)
	if len(gotMon7) != 2 || gotMon7[0] != "start" || gotMon7[1] != "restart" {
		t.Fatalf("expected [start restart] at Monday 07:00 (+4.5h), got %v", gotMon7)
	}
	tue700 := time.Date(2026, 12, 8, 7, 0, 5, 0, time.Local) // Tuesday 07:00 -> Monday-only start must NOT fire, loop (+24h >= 4h) fires restart
	gotTue7 := sched.Evaluate(cfg, tue700)
	if len(gotTue7) != 1 || gotTue7[0] != "restart" {
		t.Fatalf("expected only [restart] on Tuesday 07:00, got %v", gotTue7)
	}

	// 5. Verify startup delay can be cancelled cleanly by StopProxyEngine without waiting
	sigCh := make(chan os.Signal, 1)
	doneWait := make(chan bool, 1)
	go func() {
		doneWait <- app.WaitStartupDelay(10, sigCh)
	}()
	time.Sleep(30 * time.Millisecond)
	app.StopProxyEngine()
	select {
	case res := <-doneWait:
		if res {
			t.Fatalf("expected WaitStartupDelay cancelled by StopProxyEngine to return false")
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("WaitStartupDelay did not cancel promptly")
	}

	// 6. Verify Settings tab HTML & JS markers
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="t-settings" onclick="showTab('settings')">Settings</div>`,
		`id="p-settings" class="card hidden"`,
		`Delay Settings`,
		`id="delayStartDaemonChk"`,
		`id="delayStartInput"`,
		`id="delayStopWeekSel"`,
		`id="delayStopTimeSel"`,
		`id="delayStartWeekSel"`,
		`id="delayStartTimeSel"`,
		`id="delayRestartWeekSel"`,
		`id="delayRestartTimeSel"`,
		`id="delayRestartIntervalSel"`,
		`id="btnSaveDelaySettings"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`name === "settings"`,
		`function loadSettings()`,
		`function saveDelaySettings()`,
		`function syncDelaySettingsVisibility()`,
		`function saveForwardingSettings()`,
		`function saveXraySettings()`,
		`/api/settings/delay`,
		`/api/settings/forwarding`,
		`/api/settings/xray`,
	})
}

func TestForwardingAndXraySettingsAPIAndRuntime(t *testing.T) {
	setupIsolatedTestEnv(t)

	// Configure a sample VLESS TLS TCP node as active node
	stInit := app.LoadState()
	stInit.ActiveNode = "vless-test-1"
	stInit.Nodes = []domain.NodeProfile{
		{
			ID:       "vless-test-1",
			Name:     "FragmentTestNode",
			Protocol: "vless",
			Address:  "cdn.example.org",
			Port:     443,
			Outbound: map[string]interface{}{
				"tag":      "proxy",
				"protocol": "vless",
				"settings": map[string]interface{}{
					"vnext": []interface{}{
						map[string]interface{}{
							"address": "cdn.example.org",
							"port":    443,
							"users": []interface{}{
								map[string]interface{}{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"},
							},
						},
					},
				},
				"streamSettings": map[string]interface{}{
					"network":     "ws",
					"security":    "tls",
					"tlsSettings": map[string]interface{}{"serverName": "cdn.example.org"},
				},
			},
		},
	}
	if err := app.SaveState(stInit); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}

	mux := app.BuildWebMux()

	// 1. Verify /api/settings/forwarding defaults and validation
	rrFwdGet := httptest.NewRecorder()
	mux.ServeHTTP(rrFwdGet, httptest.NewRequest(http.MethodGet, "/api/settings/forwarding", nil))
	if rrFwdGet.Code != http.StatusOK {
		t.Fatalf("GET /api/settings/forwarding failed: %d", rrFwdGet.Code)
	}
	var fwdDef domain.ForwardingConfig
	_ = json.Unmarshal(rrFwdGet.Body.Bytes(), &fwdDef)
	if fwdDef.EffectiveProxyMethod() != "auto" || fwdDef.UDPProxyDropPorts != "443" || !fwdDef.IsBlockIPv6() || !fwdDef.IsBlockDoT() || !fwdDef.IsDisableTetherOffload() {
		t.Fatalf("unexpected default ForwardingConfig: %+v", fwdDef)
	}

	for _, bad := range []string{
		`{"proxy_method":"nftables"}`,
		`{"tcp_no_redir_ports":"abc"}`,
		`{"udp_no_redir_ports":"5000:100"}`,
		`{"udp_proxy_drop_ports":"99999"}`,
	} {
		rrBad := httptest.NewRecorder()
		mux.ServeHTTP(rrBad, httptest.NewRequest(http.MethodPost, "/api/settings/forwarding", strings.NewReader(bad)))
		if rrBad.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for forwarding payload %s, got %d", bad, rrBad.Code)
		}
	}

	rrFwdPost := httptest.NewRecorder()
	mux.ServeHTTP(rrFwdPost, httptest.NewRequest(http.MethodPost, "/api/settings/forwarding", strings.NewReader(`{
		"proxy_method": "redirect",
		"tcp_no_redir_ports": "22, 1000-2000",
		"udp_no_redir_ports": "500,4500",
		"tcp_proxy_drop_ports": "8443",
		"udp_proxy_drop_ports": "disable",
		"block_ipv6": false,
		"block_dot": false,
		"disable_tether_offload": false
	}`)))
	if rrFwdPost.Code != http.StatusOK {
		t.Fatalf("POST /api/settings/forwarding failed: %d: %s", rrFwdPost.Code, rrFwdPost.Body.String())
	}

	// 2. Verify /api/settings/xray defaults and validation
	rrXrayGet := httptest.NewRecorder()
	mux.ServeHTTP(rrXrayGet, httptest.NewRequest(http.MethodGet, "/api/settings/xray", nil))
	if rrXrayGet.Code != http.StatusOK {
		t.Fatalf("GET /api/settings/xray failed: %d", rrXrayGet.Code)
	}
	var xrayDef domain.XraySettings
	_ = json.Unmarshal(rrXrayGet.Body.Bytes(), &xrayDef)
	if !xrayDef.IsSniffingEnabled() || xrayDef.SniffingOverrideDest || xrayDef.Fragment || xrayDef.BufferSize != 0 {
		t.Fatalf("unexpected default XraySettings: %+v", xrayDef)
	}

	for _, bad := range []string{
		`{"log_level":"verbose"}`,
		`{"fragment_packets":"invalid"}`,
		`{"fragment_lengths":"abc"}`,
		`{"buffer_size":-5}`,
	} {
		rrBad := httptest.NewRecorder()
		mux.ServeHTTP(rrBad, httptest.NewRequest(http.MethodPost, "/api/settings/xray", strings.NewReader(bad)))
		if rrBad.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for xray payload %s, got %d", bad, rrBad.Code)
		}
	}

	rrXrayPost := httptest.NewRecorder()
	mux.ServeHTTP(rrXrayPost, httptest.NewRequest(http.MethodPost, "/api/settings/xray", strings.NewReader(`{
		"log_level": "debug",
		"sniffing_enabled": true,
		"sniffing_override_dest": true,
		"excluded_domains": ["bank.ir", "geosite:ir"],
		"fragment": true,
		"fragment_packets": "tlshello",
		"fragment_lengths": "5-10,20-30",
		"fragment_delays": "15-25",
		"fragment_max_split": "2-4",
		"buffer_size": 16
	}`)))
	if rrXrayPost.Code != http.StatusOK {
		t.Fatalf("POST /api/settings/xray failed: %d: %s", rrXrayPost.Code, rrXrayPost.Body.String())
	}

	// 3. Verify PrepareRuntimeConfig applies XraySettings to runtime.json
	if err := app.PrepareRuntimeConfig(false); err != nil {
		t.Fatalf("PrepareRuntimeConfig failed: %v", err)
	}
	rawRT, err := os.ReadFile(app.RuntimeConfig)
	if err != nil {
		t.Fatalf("read runtime config failed: %v", err)
	}
	var rt map[string]interface{}
	if err := json.Unmarshal(rawRT, &rt); err != nil {
		t.Fatalf("unmarshal runtime config failed: %v", err)
	}
	if rt["log"].(map[string]interface{})["loglevel"] != "debug" {
		t.Errorf("expected log.loglevel=debug, got %v", rt["log"])
	}
	lvl0 := rt["policy"].(map[string]interface{})["levels"].(map[string]interface{})["0"].(map[string]interface{})
	if int(lvl0["bufferSize"].(float64)) != 16 {
		t.Errorf("expected bufferSize=16, got %v", lvl0["bufferSize"])
	}

	var tproxySniff map[string]interface{}
	for _, inbRaw := range rt["inbounds"].([]interface{}) {
		inb := inbRaw.(map[string]interface{})
		if inb["tag"] == "tproxy-in" {
			tproxySniff = inb["sniffing"].(map[string]interface{})
		}
	}
	if tproxySniff["routeOnly"] != false {
		t.Errorf("expected sniffing routeOnly=false when override_dest enabled, got %v", tproxySniff["routeOnly"])
	}
	excl := tproxySniff["domainsExcluded"].([]interface{})
	if len(excl) != 2 || excl[0] != "bank.ir" {
		t.Errorf("expected domainsExcluded=[bank.ir geosite:ir], got %v", excl)
	}

	var proxyOB map[string]interface{}
	for _, obRaw := range rt["outbounds"].([]interface{}) {
		ob := obRaw.(map[string]interface{})
		if ob["tag"] == "proxy" {
			proxyOB = ob
		}
	}
	fragList := proxyOB["streamSettings"].(map[string]interface{})["finalmask"].(map[string]interface{})["tcp"].([]interface{})
	fragItem := fragList[0].(map[string]interface{})
	if fragItem["type"] != "fragment" {
		t.Fatalf("expected finalmask fragment type, got %v", fragItem)
	}
	fragSet := fragItem["settings"].(map[string]interface{})
	if fragSet["packets"] != "tlshello" || fragSet["maxSplit"] != "2-4" {
		t.Errorf("unexpected fragment settings: %v", fragSet)
	}

	// 4. Verify backup/restore preserves Forwarding + Xray settings and /api/status includes them
	bundle, err := app.CreateBackupBundle()
	if err != nil {
		t.Fatalf("CreateBackupBundle failed: %v", err)
	}
	_ = os.Remove(app.StateFile)
	_ = os.Remove(app.PersistStateFile)
	app.InvalidateStateCache()
	restored, _, err := app.RestoreBackupBundle(bundle)
	if err != nil {
		t.Fatalf("RestoreBackupBundle failed: %v", err)
	}
	if restored.Forwarding.EffectiveProxyMethod() != "redirect" || restored.Forwarding.TCPNoRedirPorts != "22,1000:2000" || restored.Forwarding.IsBlockIPv6() {
		t.Errorf("ForwardingConfig mismatch after restore: %+v", restored.Forwarding)
	}
	if !restored.Xray.Fragment || restored.Xray.BufferSize != 16 || restored.Xray.LogLevel != "debug" {
		t.Errorf("XraySettings mismatch after restore: %+v", restored.Xray)
	}

	rrStatus := httptest.NewRecorder()
	mux.ServeHTTP(rrStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var stBody map[string]interface{}
	_ = json.Unmarshal(rrStatus.Body.Bytes(), &stBody)
	if stBody["forwarding"] == nil || stBody["xray"] == nil {
		t.Errorf("expected /api/status to expose forwarding and xray sections, got %v", stBody)
	}

	// 5. Verify Settings UI HTML elements
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`Forwarding Settings`,
		`id="fwdProxyMethodSel"`,
		`id="fwdTcpNoRedirInput"`,
		`id="fwdUdpNoRedirInput"`,
		`id="fwdTcpDropInput"`,
		`id="fwdUdpDropInput"`,
		`id="fwdBlockIpv6Chk"`,
		`id="fwdBlockDotChk"`,
		`id="fwdDisableOffloadChk"`,
		`id="btnSaveForwardingSettings"`,
		`Xray Settings`,
		`id="xrayLogLevelSel"`,
		`id="xrayBufferSizeInput"`,
		`id="xraySniffingChk"`,
		`id="xrayOverrideDestChk"`,
		`id="xrayExcludedDomainsBox"`,
		`id="xrayFragmentChk"`,
		`id="xrayFragPacketsSel"`,
		`id="xrayFragMaxSplitInput"`,
		`id="xrayFragLengthsInput"`,
		`id="xrayFragDelaysInput"`,
		`id="btnSaveXraySettings"`,
	})
}

func TestWebUIHTMLCSSJSIntegrity(t *testing.T) {
	// Verify every HTML element ID is unique and every static JS getElementById matches an HTML element.
	idRe := regexp.MustCompile(`\bid=["']([^"']+)["']`)
	idMatches := idRe.FindAllStringSubmatch(web.DashboardHTML, -1)
	htmlIDs := make(map[string]int, len(idMatches))
	for _, m := range idMatches {
		htmlIDs[m[1]]++
		if htmlIDs[m[1]] > 1 {
			t.Errorf("duplicate HTML element id=%q in web.DashboardHTML", m[1])
		}
	}

	jsIDRe := regexp.MustCompile(`getElementById\(["']([^"']+)["']\)`)
	for _, m := range jsIDRe.FindAllStringSubmatch(web.DashboardJS, -1) {
		if htmlIDs[m[1]] == 0 {
			t.Errorf("web.DashboardJS calls getElementById(%q), but id does not exist in web.DashboardHTML", m[1])
		}
	}

	// Verify balanced braces and no duplicate footer rule in CSS.
	if strings.Count(web.DashboardCSS, "{") != strings.Count(web.DashboardCSS, "}") {
		t.Errorf("unbalanced CSS braces: open=%d close=%d",
			strings.Count(web.DashboardCSS, "{"), strings.Count(web.DashboardCSS, "}"))
	}
	if count := strings.Count(web.DashboardCSS, ".modal-footer button"); count != 1 {
		t.Errorf("expected exactly 1 .modal-footer button rule in CSS, got %d", count)
	}

	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`<html lang="en">`,
		`id="xrayExcludedDomainsBox" class="textarea-md"`,
		`id="clientSearch" type="text"`,
		`oninput="renderClients()"`,
		`oninput="renderApps()"`,
	})
	if strings.Contains(web.DashboardHTML, `onclick="if(event.target===this)closeEditNode()"`) {
		t.Errorf("nodeEditModal should use mousedown+click guard in app.js instead of inline onclick backdrop check")
	}

	compactedCSS := compactCSSForTest(web.DashboardCSS)
	assertContainsAll(t, "web.DashboardCSS", compactedCSS, []string{
		`.mt-8{margin-top:8px;}`,
		`.seg-track button:not(.btn-active):hover:not(:disabled)`,
		`button.icon-btn:hover:not(:disabled)`,
		`.switch input:disabled + .slider{opacity:0.48;cursor:not-allowed;}`,
		`.chk-inline input[type=checkbox]{flex:0 0 auto;`,
	})

	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`function safeJSONParse(`,
		`el.textContent = txt ? String(txt) : ""`,
		`currentEditTab === "json" && tab !== "json"`,
		`connCheckedOnce = false;`,
		`settingsInitialized = false;`,
		`badge-ver badge-warn`,
		`modalMouseDownTarget`,
		`meta[name="theme-color"]`,
	})
}
