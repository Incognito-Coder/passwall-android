package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"passwall-droid/internal/app"
	"passwall-droid/internal/domain"
	"passwall-droid/internal/sys"
	"passwall-droid/web"
)

func TestCappedLogWriter(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "test.log")

	writer := sys.NewCappedLogWriter(logPath)
	msg := []byte("test log entry line\n")
	n, err := writer.Write(msg)
	if err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if n != len(msg) {
		t.Errorf("expected %d bytes written, got %d", len(msg), n)
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log failed: %v", err)
	}
	if string(content) != string(msg) {
		t.Errorf("expected %q, got %q", string(msg), string(content))
	}

	if err := writer.Reset(); err != nil {
		t.Fatalf("reset failed: %v", err)
	}
	contentAfterReset, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log after reset failed: %v", err)
	}
	if len(contentAfterReset) != 0 {
		t.Errorf("expected empty log after reset, got %q", string(contentAfterReset))
	}
}

func TestWriteSysctlOptimization(t *testing.T) {
	tmpDir := t.TempDir()
	sysctlPath := filepath.Join(tmpDir, "ip_forward")

	sys.WriteSysctl(sysctlPath, "1")
	data, err := os.ReadFile(sysctlPath)
	if err != nil || strings.TrimSpace(string(data)) != "1" {
		t.Fatalf("expected initial write to be 1, got %s, err %v", string(data), err)
	}

	stat1, err := os.Stat(sysctlPath)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}

	time.Sleep(20 * time.Millisecond)

	sys.WriteSysctl(sysctlPath, "1")
	stat2, err := os.Stat(sysctlPath)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if !stat1.ModTime().Equal(stat2.ModTime()) {
		t.Errorf("expected WriteSysctl with identical value to skip write, modtime changed from %v to %v", stat1.ModTime(), stat2.ModTime())
	}

	sys.WriteSysctl(sysctlPath, "0")
	data2, _ := os.ReadFile(sysctlPath)
	if strings.TrimSpace(string(data2)) != "0" {
		t.Errorf("expected updated value 0, got %s", string(data2))
	}
}

func TestGetModuleVersion(t *testing.T) {
	setupIsolatedTestEnv(t)
	origAppVer := app.AppVersion
	t.Cleanup(func() {
		app.AppVersion = origAppVer
		app.InvalidateModuleVersion()
	})

	propContent := "id=passwall-android\nname=Passwall\nversion=v1.2.9\nversionCode=129\n"
	if err := os.WriteFile(filepath.Join(app.BaseDir, "module.prop"), []byte(propContent), 0644); err != nil {
		t.Fatalf("failed to write module.prop: %v", err)
	}
	if v := app.GetModuleVersion(); v != "v1.2.9" {
		t.Errorf("expected version v1.2.9 from module.prop, got %q", v)
	}

	_ = os.Remove(filepath.Join(app.BaseDir, "module.prop"))
	app.AppVersion = "v2.0.0-custom"
	if v := app.GetModuleVersion(); v != "v2.0.0-custom" {
		t.Errorf("expected fallback to AppVersion v2.0.0-custom, got %q", v)
	}
}

func TestGetXrayVersion(t *testing.T) {
	setupIsolatedTestEnv(t)
	app.XrayBin = "/non/existent/xray/bin"
	if v := app.GetXrayVersion(); v != "Unknown" {
		t.Errorf("expected Unknown for missing binary, got %q", v)
	}
}

func TestGetAssetDir(t *testing.T) {
	tmp := setupIsolatedTestEnv(t)
	binDir := filepath.Join(tmp, "custom_bin")
	_ = os.MkdirAll(binDir, 0755)
	_ = os.WriteFile(filepath.Join(binDir, "geoip.dat"), []byte("test"), 0644)

	app.AssetDir = binDir
	app.BaseDir = tmp

	if dir := app.GetAssetDir(); dir != binDir {
		t.Errorf("expected %s, got %s", binDir, dir)
	}

	cfgDir := filepath.Join(tmp, "config")
	_ = os.MkdirAll(cfgDir, 0755)
	_ = os.WriteFile(filepath.Join(cfgDir, "geoip.dat"), []byte("test"), 0644)
	app.AssetDir = filepath.Join(tmp, "nonexistent")
	_ = os.Remove(filepath.Join(binDir, "geoip.dat"))

	if dir := app.GetAssetDir(); dir != cfgDir {
		t.Errorf("expected %s, got %s", cfgDir, dir)
	}
}

func TestGetGeoAssetInfoAndFormatBytes(t *testing.T) {
	if fb := domain.FormatBytes(500); fb != "500 B" {
		t.Errorf("expected '500 B', got %s", fb)
	}
	if fb := domain.FormatBytes(2048); fb != "2.00 KB" {
		t.Errorf("expected '2.00 KB', got %s", fb)
	}
	if fb := domain.FormatBytes(1048576 * 3); fb != "3.00 MB" {
		t.Errorf("expected '3.00 MB', got %s", fb)
	}

	tmpDir := setupIsolatedTestEnv(t)
	emptyDir := filepath.Join(tmpDir, "empty_assets")
	_ = os.MkdirAll(emptyDir, 0755)
	app.AssetDir = emptyDir
	app.BaseDir = emptyDir

	infoNone := app.GetGeoAssetInfo()
	if infoNone.GeoIP.Exists || infoNone.GeoSite.Exists {
		t.Errorf("expected both assets not to exist in empty temp dir")
	}

	_ = os.WriteFile(filepath.Join(emptyDir, "geoip.dat"), make([]byte, 2048), 0644)
	_ = os.WriteFile(filepath.Join(emptyDir, "geosite.dat"), make([]byte, 4096), 0644)

	infoExists := app.GetGeoAssetInfo()
	if !infoExists.GeoIP.Exists || infoExists.GeoIP.SizeBytes != 2048 {
		t.Errorf("expected geoip.dat to exist with size 2048: %+v", infoExists.GeoIP)
	}
	if !infoExists.GeoSite.Exists || infoExists.GeoSite.SizeBytes != 4096 {
		t.Errorf("expected geosite.dat to exist with size 4096: %+v", infoExists.GeoSite)
	}
}

func TestLiveNetworkSpeedParsingAndAPI(t *testing.T) {
	tmp := setupIsolatedTestEnv(t)

	mockNetDev := filepath.Join(tmp, "proc_net_dev")
	mockNetRoute := filepath.Join(tmp, "proc_net_route")
	app.ProcNetDevPath = mockNetDev
	app.ProcNetRoutePath = mockNetRoute

	netDevInitial := strings.Join([]string{
		"Inter-|   Receive                                                |  Transmit",
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
		"    lo: 9999999   1000    0    0    0     0          0         0  9999999   1000    0    0    0     0       0          0",
		"rmnet_ipa0: 5000000 500  0    0    0     0          0         0  1000000   100    0    0    0     0       0          0",
		"rmnet_data0: 2000000 200 0    0    0     0          0         0   500000   100    0    0    0     0       0          0",
		"   ap0: 1500000   150    0    0    0     0          0         0   800000   120    0    0    0     0       0          0",
		" wlan0:1000000000 9000   0    0    0     0          0         0 250000000 4000   0    0    0     0       0          0",
	}, "\n")
	if err := os.WriteFile(mockNetDev, []byte(netDevInitial), 0644); err != nil {
		t.Fatalf("write mock net/dev failed: %v", err)
	}

	ifs, names, ok := sys.ParseProcNetDev(mockNetDev, mockNetRoute)
	if !ok {
		t.Fatalf("expected ParseProcNetDev ok=true")
	}
	if _, hasLo := ifs["lo"]; hasLo {
		t.Fatalf("expected lo excluded")
	}
	if _, hasAP := ifs["ap0"]; hasAP {
		t.Fatalf("expected hotspot ap0 excluded")
	}
	if _, hasIPA := ifs["rmnet_ipa0"]; hasIPA {
		t.Fatalf("expected Qualcomm rmnet_ipa0 excluded when rmnet_data0 exists")
	}
	if ifs["wlan0"].Rx != 1000000000 || ifs["wlan0"].Tx != 250000000 {
		t.Fatalf("unexpected wlan0 counters: %+v", ifs["wlan0"])
	}
	if len(names) != 2 || names[0] != "rmnet_data0" || names[1] != "wlan0" {
		t.Fatalf("unexpected active WAN interfaces: %v", names)
	}

	routeContent := strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		"wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0",
	}, "\n")
	if err := os.WriteFile(mockNetRoute, []byte(routeContent), 0644); err != nil {
		t.Fatalf("write mock net/route failed: %v", err)
	}

	app.TrafficMonitor.ResetTrafficStats(mockNetDev, mockNetRoute)

	time.Sleep(120 * time.Millisecond)
	netDevNext := strings.Join([]string{
		"Inter-|   Receive                                                |  Transmit",
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
		"    lo: 9999999   1000    0    0    0     0          0         0  9999999   1000    0    0    0     0       0          0",
		" wlan0:1000204800 9100   0    0    0     0          0         0 250051200 4050   0    0    0     0       0          0",
	}, "\n")
	if err := os.WriteFile(mockNetDev, []byte(netDevNext), 0644); err != nil {
		t.Fatalf("write updated net/dev failed: %v", err)
	}

	mux := app.BuildWebMux()
	rrSt := httptest.NewRecorder()
	mux.ServeHTTP(rrSt, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rrSt.Code != http.StatusOK {
		t.Fatalf("GET /api/status failed: %d", rrSt.Code)
	}
	var stResp struct {
		Traffic domain.TrafficStats `json:"traffic"`
	}
	if err := json.Unmarshal(rrSt.Body.Bytes(), &stResp); err != nil {
		t.Fatalf("decode /api/status traffic failed: %v", err)
	}
	if !stResp.Traffic.Available || stResp.Traffic.RxBps <= 0 || stResp.Traffic.TxBps <= 0 {
		t.Fatalf("expected positive live in/out speeds, got %+v", stResp.Traffic)
	}
	if stResp.Traffic.RxTotal != 204800 || stResp.Traffic.TxTotal != 51200 {
		t.Fatalf("expected session rx_total=204800 tx_total=51200, got %+v", stResp.Traffic)
	}
	if len(stResp.Traffic.Interfaces) != 1 || stResp.Traffic.Interfaces[0] != "wlan0" {
		t.Fatalf("expected default-route interface [wlan0], got %v", stResp.Traffic.Interfaces)
	}

	rrReset := httptest.NewRecorder()
	mux.ServeHTTP(rrReset, httptest.NewRequest(http.MethodPost, "/api/traffic", strings.NewReader(`{"action":"reset"}`)))
	if rrReset.Code != http.StatusOK {
		t.Fatalf("POST /api/traffic reset failed: %d", rrReset.Code)
	}
	var rstResp struct {
		Traffic domain.TrafficStats `json:"traffic"`
	}
	_ = json.Unmarshal(rrReset.Body.Bytes(), &rstResp)
	if rstResp.Traffic.RxTotal != 0 || rstResp.Traffic.TxTotal != 0 {
		t.Fatalf("expected reset totals 0, got %+v", rstResp.Traffic)
	}

	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="statCardNetIn"`,
		`id="statCardNetInTotal"`,
		`id="statCardNetOut"`,
		`id="statCardNetOutTotal"`,
		`id="statCardNetIfs"`,
		`id="btnResetTraffic"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`function resetTrafficCounters()`,
	})
}
