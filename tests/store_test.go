package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"passwall-droid/internal/app"
	"passwall-droid/internal/domain"
	"passwall-droid/web"
)

func TestLoadStateDNSDefaults(t *testing.T) {
	setupIsolatedTestEnv(t)

	st := app.LoadState()
	if st.DNS.RemoteDNS != "tcp://1.1.1.1" {
		t.Errorf("expected default remote DNS tcp://1.1.1.1, got %q", st.DNS.RemoteDNS)
	}
	if st.DNS.DirectDNS != "1.1.1.1" {
		t.Errorf("expected default direct DNS 1.1.1.1, got %q", st.DNS.DirectDNS)
	}
	if st.DNS.QueryStrategy != "UseIPv4" {
		t.Errorf("expected default query strategy UseIPv4, got %q", st.DNS.QueryStrategy)
	}
}

func TestPersistentStateBackupAndRestore(t *testing.T) {
	setupIsolatedTestEnv(t)

	customState := domain.PanelState{
		ProxyMode:     "global",
		ActiveNode:    "custom-node-123",
		SubURL:        "https://mysub.link/all",
		SubInsecure:   true,
		AppFilterMode: "proxy",
		SelectedUIDs:  []int{10150, 10151},
		DNS: domain.DNSConfig{
			RemoteDNS:     "https://dns.google/dns-query",
			DirectDNS:     "10.202.10.202",
			QueryStrategy: "UseIP",
		},
		Nodes: []domain.NodeProfile{
			{ID: "custom-node-123", Name: "MyPersistentNode", Protocol: "vless", Address: "vpn.test.org", Port: 443},
		},
	}

	if err := app.SaveState(customState); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	if _, err := os.Stat(app.StateFile); err != nil {
		t.Fatalf("StateFile not created: %v", err)
	}
	if _, err := os.Stat(app.PersistStateFile); err != nil {
		t.Fatalf("PersistStateFile not created: %v", err)
	}

	_ = os.Remove(app.StateFile)
	if _, err := os.Stat(app.StateFile); !os.IsNotExist(err) {
		t.Fatal("expected StateFile to be deleted")
	}

	restoredState := app.LoadState()
	if restoredState.ActiveNode != "custom-node-123" || restoredState.ProxyMode != "global" {
		t.Errorf("unexpected restored mode/active: %+v", restoredState)
	}
	if restoredState.DNS.RemoteDNS != "https://dns.google/dns-query" {
		t.Errorf("expected remote DNS https://dns.google/dns-query, got %q", restoredState.DNS.RemoteDNS)
	}
	if len(restoredState.SelectedUIDs) != 2 || restoredState.SelectedUIDs[0] != 10150 {
		t.Errorf("expected UIDs [10150, 10151], got %v", restoredState.SelectedUIDs)
	}
	if len(restoredState.Nodes) != 1 || restoredState.Nodes[0].Name != "MyPersistentNode" {
		t.Errorf("expected preserved nodes, got %v", restoredState.Nodes)
	}
	if _, err := os.Stat(app.StateFile); err != nil {
		t.Errorf("expected StateFile to be restored on disk: %v", err)
	}
}

func TestPersistentConfigBackupAndRestore(t *testing.T) {
	setupIsolatedTestEnv(t)

	_ = os.Remove(app.PersistBaseConfig)
	customJSON := `{"log":{"loglevel":"debug"},"customKey":"customValue"}`
	if err := os.WriteFile(app.BaseConfig, []byte(customJSON), 0644); err != nil {
		t.Fatalf("failed to write custom base config: %v", err)
	}

	app.SyncPersistentConfigs()

	data, err := os.ReadFile(app.PersistBaseConfig)
	if err != nil {
		t.Fatalf("PersistBaseConfig not created: %v", err)
	}
	if string(data) != customJSON {
		t.Errorf("expected %q, got %q", customJSON, string(data))
	}

	_ = os.Remove(app.BaseConfig)
	app.SyncPersistentConfigs()

	restoredData, err := os.ReadFile(app.BaseConfig)
	if err != nil {
		t.Fatalf("BaseConfig not restored: %v", err)
	}
	if string(restoredData) != customJSON {
		t.Errorf("expected restored config %q, got %q", customJSON, string(restoredData))
	}
}

func TestLocalhostProxyStateDefaultAndToggle(t *testing.T) {
	setupIsolatedTestEnv(t)

	st := app.LoadState()
	if !st.LocalhostProxy {
		t.Errorf("expected LocalhostProxy default to be true, got false")
	}

	st.LocalhostProxy = false
	if err := app.SaveState(st); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	if app.LoadState().LocalhostProxy {
		t.Errorf("expected LocalhostProxy to be false after save, got true")
	}

	st.LocalhostProxy = true
	if err := app.SaveState(st); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	if !app.LoadState().LocalhostProxy {
		t.Errorf("expected LocalhostProxy to be true after toggle back, got false")
	}
}

func TestDirectDNSPreservesCustomValue(t *testing.T) {
	setupIsolatedTestEnv(t)

	st := domain.PanelState{
		DNS: domain.DNSConfig{
			DirectDNS: "223.5.5.5",
			RemoteDNS: "tcp://1.1.1.1",
		},
	}
	if err := app.SaveState(st); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	if loaded := app.LoadState(); loaded.DNS.DirectDNS != "223.5.5.5" {
		t.Errorf("expected DirectDNS to remain 223.5.5.5, got %q", loaded.DNS.DirectDNS)
	}

	st.DNS.DirectDNS = "10.202.10.202"
	if err := app.SaveState(st); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	if loaded := app.LoadState(); loaded.DNS.DirectDNS != "10.202.10.202" {
		t.Errorf("expected DirectDNS to remain 10.202.10.202, got %q", loaded.DNS.DirectDNS)
	}
}

func TestActiveNodeAutoSelectionOnBoot(t *testing.T) {
	setupIsolatedTestEnv(t)

	st := domain.PanelState{
		ActiveNode: "",
		Nodes: []domain.NodeProfile{
			{ID: "node-first", Name: "First Node", Protocol: "vless"},
			{ID: "node-second", Name: "Second Node", Protocol: "vless"},
		},
	}
	data, _ := json.Marshal(st)
	_ = os.WriteFile(app.StateFile, data, 0644)
	_ = os.WriteFile(app.PersistStateFile, data, 0644)
	app.InvalidateStateCache()

	if loaded := app.LoadState(); loaded.ActiveNode != "node-first" {
		t.Errorf("expected ActiveNode to auto-fallback to first node 'node-first', got %q", loaded.ActiveNode)
	}

	st.ActiveNode = "non-existent-id"
	data, _ = json.Marshal(st)
	_ = os.WriteFile(app.StateFile, data, 0644)
	_ = os.WriteFile(app.PersistStateFile, data, 0644)
	app.InvalidateStateCache()

	if loaded := app.LoadState(); loaded.ActiveNode != "node-first" {
		t.Errorf("expected ActiveNode pointing to invalid ID to fallback to 'node-first', got %q", loaded.ActiveNode)
	}
}

func TestResetBaseConfig(t *testing.T) {
	setupIsolatedTestEnv(t)

	_ = os.WriteFile(app.BaseConfig, []byte(`{"custom":"bad-config"}`), 0644)
	_ = app.SaveState(domain.PanelState{ActiveNode: "node-123"})

	if err := app.ResetBaseConfig(); err != nil {
		t.Fatalf("ResetBaseConfig failed: %v", err)
	}

	baseData, err := os.ReadFile(app.BaseConfig)
	if err != nil {
		t.Fatalf("read BaseConfig failed: %v", err)
	}
	var testObj map[string]interface{}
	if err := json.Unmarshal(baseData, &testObj); err != nil {
		t.Fatalf("restored config is invalid JSON: %v", err)
	}
	if _, ok := testObj["inbounds"]; !ok {
		t.Errorf("restored config missing inbounds")
	}

	persistData, err := os.ReadFile(app.PersistBaseConfig)
	if err != nil {
		t.Fatalf("read PersistBaseConfig failed: %v", err)
	}
	if string(persistData) != string(baseData) {
		t.Errorf("PersistBaseConfig does not match BaseConfig")
	}

	if loadedSt := app.LoadState(); loadedSt.ActiveNode != "" {
		t.Errorf("expected ActiveNode to be reset to empty, got %q", loadedSt.ActiveNode)
	}
}

func TestCheckGeositeTags(t *testing.T) {
	geositePath := repoPath("dist", "passwall-android", "bin", "geosite.dat")
	data, err := os.ReadFile(geositePath)
	if err != nil {
		t.Skip("geosite.dat not present in dist")
	}

	foundTags := map[string]bool{}
	for i := 0; i < len(data)-10; i++ {
		if data[i] == 0x0a {
			l := int(data[i+1])
			if l > 0 && l < 30 && i+2+l <= len(data) {
				tag := string(data[i+2 : i+2+l])
				isAlphanum := true
				for _, c := range tag {
					if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '@') {
						isAlphanum = false
						break
					}
				}
				if isAlphanum && len(tag) >= 2 {
					foundTags[strings.ToLower(tag)] = true
				}
			}
		}
	}
	for tag := range foundTags {
		if strings.Contains(tag, "ir") || strings.Contains(tag, "ad") || strings.Contains(tag, "geo") || tag == "cn" {
			t.Logf("Relevant Geosite Tag: %s", tag)
		}
	}
}

func TestGeoConfigDefaultsAndLoadState(t *testing.T) {
	setupIsolatedTestEnv(t)

	st := app.LoadState()
	if !st.Geo.IsBypassIran() || !st.Geo.IsBypassCN() || !st.Geo.IsBlockAds() {
		t.Errorf("expected default geo booleans true: %+v", st.Geo)
	}
	if st.Geo.DirectDomains == nil || len(st.Geo.DirectDomains) != 0 ||
		st.Geo.DirectIPs == nil || len(st.Geo.DirectIPs) != 0 ||
		st.Geo.ProxyDomains == nil || len(st.Geo.ProxyDomains) != 0 ||
		st.Geo.ProxyIPs == nil || len(st.Geo.ProxyIPs) != 0 ||
		st.Geo.BlockDomains == nil || len(st.Geo.BlockDomains) != 0 ||
		st.Geo.BlockIPs == nil || len(st.Geo.BlockIPs) != 0 {
		t.Errorf("expected empty non-nil geo slices: %+v", st.Geo)
	}
	if app.DefaultGeoSource != "fdeghy" {
		t.Errorf("expected default app.DefaultGeoSource fdeghy, got %q", app.DefaultGeoSource)
	}
	if st.Geo.GeoSource != "fdeghy" || !strings.Contains(st.Geo.GeoIPURL, "FDeghy/Iran-v2ray-rules") || !strings.Contains(st.Geo.GeoSiteURL, "FDeghy/Iran-v2ray-rules") {
		t.Errorf("unexpected default geo URLs: %+v", st.Geo)
	}
}

func TestDownloadAndApiGeoUpdate(t *testing.T) {
	setupIsolatedTestEnv(t)

	mockIPData := make([]byte, 4096)
	for i := range mockIPData {
		mockIPData[i] = 0xAA
	}
	mockSiteData := make([]byte, 8192)
	for i := range mockSiteData {
		mockSiteData[i] = 0xBB
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(mockIPData)
		case "/geosite.dat":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(mockSiteData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	if err := app.UpdateGeoAssets(server.URL+"/geoip.dat", server.URL+"/geosite.dat"); err != nil {
		t.Fatalf("UpdateGeoAssets failed: %v", err)
	}

	ipBytes, err := os.ReadFile(filepath.Join(app.AssetDir, "geoip.dat"))
	if err != nil || len(ipBytes) != 4096 {
		t.Fatalf("geoip.dat not downloaded properly, size: %d, err: %v", len(ipBytes), err)
	}
	siteBytes, err := os.ReadFile(filepath.Join(app.AssetDir, "geosite.dat"))
	if err != nil || len(siteBytes) != 8192 {
		t.Fatalf("geosite.dat not downloaded properly, size: %d, err: %v", len(siteBytes), err)
	}

	st := app.LoadState()
	if st.Geo.LastGeoUpdate == "" {
		t.Errorf("expected LastGeoUpdate timestamp to be set")
	}
	if st.Geo.GeoIPURL != server.URL+"/geoip.dat" {
		t.Errorf("unexpected GeoIPURL: %s", st.Geo.GeoIPURL)
	}
}

func TestGeoSourcePresetsAndSwitching(t *testing.T) {
	setupIsolatedTestEnv(t)
	origPresets := append([]domain.GeoPreset(nil), domain.BuiltinGeoPresets...)
	t.Cleanup(func() {
		domain.BuiltinGeoPresets = origPresets
	})

	pFdeghy, ok := domain.LookupGeoPreset("fdeghy")
	if !ok {
		t.Fatal("missing fdeghy preset")
	}
	pChoco, ok := domain.LookupGeoPreset("chocolate4u")
	if !ok {
		t.Fatal("missing chocolate4u preset")
	}

	if app.DefaultGeoSource != "fdeghy" {
		t.Fatalf("expected initial DefaultGeoSource to be fdeghy, got %q", app.DefaultGeoSource)
	}

	app.DefaultGeoSource = "fdeghy"
	app.InvalidateStateCache()
	stDefaultFdeghy := app.LoadState()
	if stDefaultFdeghy.Geo.GeoSource != "fdeghy" || stDefaultFdeghy.Geo.GeoIPURL != pFdeghy.GeoIPURL {
		t.Errorf("expected DefaultGeoSource=fdeghy to initialize FDeghy URLs, got %+v", stDefaultFdeghy.Geo)
	}
	if stDefaultFdeghy.Geo.EffectiveInstalledGeoSourceFor(app.DefaultGeoSource) != "fdeghy" {
		t.Errorf("expected EffectiveInstalledGeoSourceFor fdeghy, got %q", stDefaultFdeghy.Geo.EffectiveInstalledGeoSourceFor(app.DefaultGeoSource))
	}

	app.DefaultGeoSource = "chocolate4u"
	app.InvalidateStateCache()

	mux := app.BuildWebMux()

	rrGet0 := httptest.NewRecorder()
	mux.ServeHTTP(rrGet0, httptest.NewRequest(http.MethodGet, "/api/geo", nil))
	if rrGet0.Code != http.StatusOK {
		t.Fatalf("GET /api/geo failed: %d", rrGet0.Code)
	}
	var resp0 map[string]interface{}
	_ = json.Unmarshal(rrGet0.Body.Bytes(), &resp0)
	if resp0["geo_source"] != "chocolate4u" || resp0["installed_geo_source"] != "chocolate4u" {
		t.Fatalf("expected initial chocolate4u geo_source, got geo_source=%v installed=%v", resp0["geo_source"], resp0["installed_geo_source"])
	}

	rrBadSrc := httptest.NewRecorder()
	mux.ServeHTTP(rrBadSrc, httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(`{"geo_source":"nonexistent"}`)))
	if rrBadSrc.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid geo_source on /api/geo, got %d", rrBadSrc.Code)
	}
	rrBadUpd := httptest.NewRecorder()
	mux.ServeHTTP(rrBadUpd, httptest.NewRequest(http.MethodPost, "/api/geo/update", strings.NewReader(`{"geo_source":"nonexistent"}`)))
	if rrBadUpd.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid geo_source on /api/geo/update, got %d", rrBadUpd.Code)
	}

	rrPostF := httptest.NewRecorder()
	mux.ServeHTTP(rrPostF, httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(`{"geo_source":"fdeghy"}`)))
	if rrPostF.Code != http.StatusOK {
		t.Fatalf("POST /api/geo switch to fdeghy failed: %d %s", rrPostF.Code, rrPostF.Body.String())
	}
	stAfterSwitch := app.LoadState()
	if stAfterSwitch.Geo.GeoSource != "fdeghy" || stAfterSwitch.Geo.GeoIPURL != pFdeghy.GeoIPURL || stAfterSwitch.Geo.GeoSiteURL != pFdeghy.GeoSiteURL {
		t.Fatalf("expected state switched to fdeghy URLs, got %+v", stAfterSwitch.Geo)
	}

	rrPostC := httptest.NewRecorder()
	mux.ServeHTTP(rrPostC, httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(`{"geo_source":"chocolate4u"}`)))
	if rrPostC.Code != http.StatusOK {
		t.Fatalf("POST /api/geo switch to chocolate4u failed: %d %s", rrPostC.Code, rrPostC.Body.String())
	}
	if st := app.LoadState(); st.Geo.GeoSource != "chocolate4u" || st.Geo.GeoIPURL != pChoco.GeoIPURL {
		t.Fatalf("expected state switched back to chocolate4u, got %+v", st.Geo)
	}

	chocoIP := bytes.Repeat([]byte("CHOCO_IP"), 256)
	chocoSite := bytes.Repeat([]byte("CHOCO_SITE"), 256)
	fdeghyIP := bytes.Repeat([]byte("FDEGHY_IP"), 256)
	fdeghySite := bytes.Repeat([]byte("FDEGHY_SITE"), 256)

	mockCDN := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/chocolate4u/geoip.dat":
			_, _ = w.Write(chocoIP)
		case "/chocolate4u/geosite.dat":
			_, _ = w.Write(chocoSite)
		case "/fdeghy/geoip.dat":
			_, _ = w.Write(fdeghyIP)
		case "/fdeghy/geosite.dat":
			_, _ = w.Write(fdeghySite)
		case "/broken/geoip.dat":
			_, _ = w.Write(bytes.Repeat([]byte("BROKEN_IP"), 256))
		case "/broken/geosite.dat":
			http.Error(w, "upstream failure", http.StatusBadGateway)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockCDN.Close()

	domain.BuiltinGeoPresets = []domain.GeoPreset{
		{
			ID: "chocolate4u", Label: "Iran Rules (Chocolate4U)", Repo: "Chocolate4U/Iran-v2ray-rules",
			GeoIPURL: mockCDN.URL + "/chocolate4u/geoip.dat", GeoSiteURL: mockCDN.URL + "/chocolate4u/geosite.dat",
		},
		{
			ID: "fdeghy", Label: "Iran Rules (FDeghy)", Repo: "FDeghy/Iran-v2ray-rules",
			GeoIPURL: mockCDN.URL + "/fdeghy/geoip.dat", GeoSiteURL: mockCDN.URL + "/fdeghy/geosite.dat",
		},
		{
			ID: "loyalsoldier", Label: "Global Rules (Loyalsoldier)", Repo: "Loyalsoldier/v2ray-rules-dat",
			GeoIPURL: mockCDN.URL + "/loyalsoldier/geoip.dat", GeoSiteURL: mockCDN.URL + "/loyalsoldier/geosite.dat",
		},
	}

	rrUpdF := httptest.NewRecorder()
	mux.ServeHTTP(rrUpdF, httptest.NewRequest(http.MethodPost, "/api/geo/update", strings.NewReader(`{"geo_source":"fdeghy"}`)))
	if rrUpdF.Code != http.StatusOK {
		t.Fatalf("POST /api/geo/update fdeghy failed: %d %s", rrUpdF.Code, rrUpdF.Body.String())
	}
	var updFResp map[string]interface{}
	_ = json.Unmarshal(rrUpdF.Body.Bytes(), &updFResp)
	if updFResp["geo_source"] != "fdeghy" || updFResp["installed_geo_source"] != "fdeghy" {
		t.Fatalf("expected fdeghy after update, got %v", updFResp)
	}
	gotIP, _ := os.ReadFile(filepath.Join(app.AssetDir, "geoip.dat"))
	gotSite, _ := os.ReadFile(filepath.Join(app.AssetDir, "geosite.dat"))
	if !bytes.Equal(gotIP, fdeghyIP) || !bytes.Equal(gotSite, fdeghySite) {
		t.Fatalf("expected FDeghy dat files installed on disk")
	}
	persistIP, _ := os.ReadFile(filepath.Join(app.PersistDir, "geoip.dat"))
	if !bytes.Equal(persistIP, fdeghyIP) {
		t.Fatalf("expected FDeghy geoip.dat persisted to PersistDir")
	}

	rrFail := httptest.NewRecorder()
	mux.ServeHTTP(rrFail, httptest.NewRequest(http.MethodPost, "/api/geo/update", strings.NewReader(fmt.Sprintf(`{"geoip_url":%q,"geosite_url":%q}`, mockCDN.URL+"/broken/geoip.dat", mockCDN.URL+"/broken/geosite.dat"))))
	if rrFail.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on broken geosite download, got %d", rrFail.Code)
	}
	gotIPAfterFail, _ := os.ReadFile(filepath.Join(app.AssetDir, "geoip.dat"))
	if !bytes.Equal(gotIPAfterFail, fdeghyIP) {
		t.Fatalf("partial geo update failure overwrote existing geoip.dat")
	}
	if stAfterFail := app.LoadState(); stAfterFail.Geo.EffectiveInstalledGeoSourceFor(app.DefaultGeoSource) != "fdeghy" {
		t.Fatalf("partial geo update failure changed installed source: %+v", stAfterFail.Geo)
	}

	rrUpdC := httptest.NewRecorder()
	mux.ServeHTTP(rrUpdC, httptest.NewRequest(http.MethodPost, "/api/geo/update", strings.NewReader(`{"geo_source":"chocolate4u"}`)))
	if rrUpdC.Code != http.StatusOK {
		t.Fatalf("POST /api/geo/update chocolate4u failed: %d %s", rrUpdC.Code, rrUpdC.Body.String())
	}
	gotIP2, _ := os.ReadFile(filepath.Join(app.AssetDir, "geoip.dat"))
	gotSite2, _ := os.ReadFile(filepath.Join(app.AssetDir, "geosite.dat"))
	if !bytes.Equal(gotIP2, chocoIP) || !bytes.Equal(gotSite2, chocoSite) {
		t.Fatalf("expected Chocolate4U dat files installed after switch back")
	}
	if stAfterC := app.LoadState(); stAfterC.Geo.EffectiveInstalledGeoSourceFor(app.DefaultGeoSource) != "chocolate4u" || stAfterC.Geo.EffectiveGeoSource() != "chocolate4u" {
		t.Fatalf("expected chocolate4u in state after switch back, got %+v", stAfterC.Geo)
	}

	rrCustom := httptest.NewRecorder()
	mux.ServeHTTP(rrCustom, httptest.NewRequest(http.MethodPost, "/api/geo", strings.NewReader(`{"geoip_url":"https://cdn.jsdelivr.net/gh/FDeghy/Iran-v2ray-rules@release/geoip.dat","geosite_url":"https://cdn.jsdelivr.net/gh/FDeghy/Iran-v2ray-rules@release/geosite.dat"}`)))
	if rrCustom.Code != http.StatusOK {
		t.Fatalf("POST /api/geo custom URL failed: %d %s", rrCustom.Code, rrCustom.Body.String())
	}
	stCustom := app.LoadState()
	if stCustom.Geo.EffectiveGeoSource() != "custom" || !strings.Contains(stCustom.Geo.GeoIPURL, "cdn.jsdelivr.net/gh/FDeghy") {
		t.Fatalf("expected custom jsDelivr URL preserved with source=custom, got %+v", stCustom.Geo)
	}
}

func TestGeoUpdateWithInsecureSSL(t *testing.T) {
	setupIsolatedTestEnv(t)

	ipPayload := bytes.Repeat([]byte("GEOIP-TLS-TEST\n"), 150)
	sitePayload := bytes.Repeat([]byte("GEOSITE-TLS-TEST\n"), 180)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write(ipPayload)
		case "/geosite.dat":
			_, _ = w.Write(sitePayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()

	mux := app.BuildWebMux()
	ipURL := tlsSrv.URL + "/geoip.dat"
	siteURL := tlsSrv.URL + "/geosite.dat"

	strictBody, _ := json.Marshal(map[string]interface{}{
		"geo_source":  "custom",
		"geoip_url":   ipURL,
		"geosite_url": siteURL,
		"insecure":    false,
	})
	rrFail := httptest.NewRecorder()
	mux.ServeHTTP(rrFail, httptest.NewRequest(http.MethodPost, "/api/geo/update", bytes.NewReader(strictBody)))
	if rrFail.Code != http.StatusInternalServerError {
		t.Fatalf("expected TLS failure with insecure=false, got %d (%s)", rrFail.Code, rrFail.Body.String())
	}

	saveGeoBody, _ := json.Marshal(map[string]interface{}{
		"geo_source":  "custom",
		"geoip_url":   ipURL,
		"geosite_url": siteURL,
		"insecure":    true,
	})
	rrSave := httptest.NewRecorder()
	mux.ServeHTTP(rrSave, httptest.NewRequest(http.MethodPost, "/api/geo", bytes.NewReader(saveGeoBody)))
	if rrSave.Code != http.StatusOK {
		t.Fatalf("POST /api/geo with insecure=true failed: %d %s", rrSave.Code, rrSave.Body.String())
	}

	rrGet := httptest.NewRecorder()
	mux.ServeHTTP(rrGet, httptest.NewRequest(http.MethodGet, "/api/geo", nil))
	var getResp map[string]interface{}
	_ = json.Unmarshal(rrGet.Body.Bytes(), &getResp)
	if insec, _ := getResp["insecure"].(bool); !insec {
		t.Fatalf("expected GET /api/geo insecure=true, got %#v", getResp["insecure"])
	}

	updBody, _ := json.Marshal(map[string]interface{}{
		"geo_source":  "custom",
		"geoip_url":   ipURL,
		"geosite_url": siteURL,
	})
	rrOK := httptest.NewRecorder()
	mux.ServeHTTP(rrOK, httptest.NewRequest(http.MethodPost, "/api/geo/update", bytes.NewReader(updBody)))
	if rrOK.Code != http.StatusOK {
		t.Fatalf("POST /api/geo/update with persisted insecure=true failed: %d %s", rrOK.Code, rrOK.Body.String())
	}
	gotIP, _ := os.ReadFile(filepath.Join(app.AssetDir, "geoip.dat"))
	gotSite, _ := os.ReadFile(filepath.Join(app.AssetDir, "geosite.dat"))
	if !bytes.Equal(gotIP, ipPayload) || !bytes.Equal(gotSite, sitePayload) {
		t.Fatalf("downloaded geoip/geosite bytes do not match TLS server payloads")
	}

	if !strings.Contains(web.DashboardHTML, `id="geoInsecureChk"`) {
		t.Errorf("web.DashboardHTML missing geoInsecureChk checkbox")
	}
}
