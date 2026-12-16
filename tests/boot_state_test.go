package tests

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"passwall-droid/internal/app"
	"passwall-droid/internal/domain"
)

func TestServiceEnabledDefaultAndPersistence(t *testing.T) {
	setupIsolatedTestEnv(t)

	// Fresh state defaults to boot-enabled for new installs and upgrades.
	st := app.LoadState()
	if !st.IsServiceEnabled() {
		t.Fatalf("expected fresh state IsServiceEnabled=true, got false")
	}

	// ClonePanelState creates an independent copy of ServiceEnabled.
	cloned := app.ClonePanelState(st)
	*cloned.ServiceEnabled = false
	if !st.IsServiceEnabled() {
		t.Fatalf("mutating cloned state mutated original ServiceEnabled")
	}

	// Stopping persists false to both active and persistent state files.
	if err := app.SetServiceEnabled(false); err != nil {
		t.Fatalf("SetServiceEnabled(false) failed: %v", err)
	}
	if got := app.LoadState(); got.IsServiceEnabled() {
		t.Fatalf("expected persisted IsServiceEnabled=false, got true")
	}

	// Removing module state file still recovers disabled state from /data/adb/passwall/state.json.
	if err := os.Remove(app.StateFile); err != nil {
		t.Fatalf("failed removing StateFile: %v", err)
	}
	app.InvalidateStateCache()
	app.SyncPersistentConfigs()
	if got := app.LoadState(); got.IsServiceEnabled() {
		t.Fatalf("expected SyncPersistentConfigs to preserve IsServiceEnabled=false across StateFile loss")
	}
}

func TestAPIControlPersistsServiceEnabledStateAndStatus(t *testing.T) {
	setupIsolatedTestEnv(t)
	mux := app.BuildWebMux()

	recStop := httptest.NewRecorder()
	mux.ServeHTTP(recStop, httptest.NewRequest(http.MethodPost, "/api/control", bytes.NewBufferString(`{"action":"stop"}`)))
	if recStop.Code != http.StatusOK {
		t.Fatalf("POST /api/control stop returned %d: %s", recStop.Code, recStop.Body.String())
	}
	if st := app.LoadState(); st.IsServiceEnabled() {
		t.Fatalf("expected ServiceEnabled=false after Web UI stop, got true")
	}

	recStatus := httptest.NewRecorder()
	mux.ServeHTTP(recStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recStatus.Code != http.StatusOK {
		t.Fatalf("GET /api/status returned %d", recStatus.Code)
	}
	var statusBody map[string]interface{}
	if err := json.Unmarshal(recStatus.Body.Bytes(), &statusBody); err != nil {
		t.Fatalf("unmarshal /api/status failed: %v", err)
	}
	if enabled, ok := statusBody["service_enabled"].(bool); !ok || enabled {
		t.Fatalf("expected status service_enabled=false after stop, got %#v", statusBody["service_enabled"])
	}

	// Explicit start attempt flips service_enabled back to true even when iptables cannot run in unit tests.
	recStart := httptest.NewRecorder()
	mux.ServeHTTP(recStart, httptest.NewRequest(http.MethodPost, "/api/control", bytes.NewBufferString(`{"action":"start"}`)))
	if st := app.LoadState(); !st.IsServiceEnabled() {
		t.Fatalf("expected ServiceEnabled=true after Web UI start request, got false")
	}

	// Stop again then verify restart re-enables service_enabled.
	_ = app.SetServiceEnabled(false)
	recRestart := httptest.NewRecorder()
	mux.ServeHTTP(recRestart, httptest.NewRequest(http.MethodPost, "/api/control", bytes.NewBufferString(`{"action":"restart"}`)))
	if st := app.LoadState(); !st.IsServiceEnabled() {
		t.Fatalf("expected ServiceEnabled=true after Web UI restart request, got false")
	}
}

func TestBootSkipsAutostartAfterStopAndResumesAfterStart(t *testing.T) {
	setupIsolatedTestEnv(t)
	origLogOut := log.Writer()
	defer log.SetOutput(origLogOut)

	// Fresh state (enabled=true): boot action proceeds into daemon startup (returns false).
	if handled := app.RunCLIAction("boot", []string{"passwall-droid", "boot"}); handled {
		t.Fatalf("expected boot action to proceed when enabled on first boot, got handled=true")
	}

	// Explicit CLI stop persists service_enabled=false and handles cleanly.
	if handled := app.RunCLIAction("stop", []string{"passwall-droid", "stop"}); !handled {
		t.Fatalf("expected stop action to return handled=true")
	}
	if st := app.LoadState(); st.IsServiceEnabled() {
		t.Fatalf("expected ServiceEnabled=false after CLI stop, got true")
	}

	// Simulated reboot while stopped: boot skips startup and logs why.
	app.InvalidateStateCache()
	if handled := app.RunCLIAction("boot", []string{"passwall-droid", "boot"}); !handled {
		t.Fatalf("expected boot action to skip startup when previously stopped, got handled=false")
	}
	if _, err := os.Stat(app.PidFile); !os.IsNotExist(err) {
		t.Fatalf("expected no PidFile when boot startup is skipped")
	}
	if st := app.LoadState(); st.IsServiceEnabled() {
		t.Fatalf("expected ServiceEnabled to stay false when boot skipped, got true")
	}
	logRaw, err := os.ReadFile(app.LogFile)
	if err != nil {
		t.Fatalf("expected log file entry on skipped boot, read error: %v", err)
	}
	if !strings.Contains(string(logRaw), "boot autostart skipped") {
		t.Errorf("expected boot skip message in log, got:\n%s", string(logRaw))
	}

	// Manual start re-enables boot autostart.
	if handled := app.RunCLIAction("start", []string{"passwall-droid", "start"}); handled {
		t.Fatalf("expected manual start action to proceed to daemon startup, got handled=true")
	}
	if st := app.LoadState(); !st.IsServiceEnabled() {
		t.Fatalf("expected ServiceEnabled=true after manual start, got false")
	}

	// Next reboot proceeds with startup.
	app.InvalidateStateCache()
	if handled := app.RunCLIAction("boot", []string{"passwall-droid", "boot"}); handled {
		t.Fatalf("expected boot action to resume autostart after manual start, got handled=true")
	}
}

func TestBootScriptCallsBootAction(t *testing.T) {
	serviceRaw, err := os.ReadFile(repoPath("module", "service.sh"))
	if err != nil {
		t.Fatalf("failed reading module/service.sh: %v", err)
	}
	serviceText := string(serviceRaw)
	if !strings.Contains(serviceText, `"$MODDIR/bin/passwall-droid" boot`) {
		t.Errorf("expected module/service.sh to run passwall-droid boot, got:\n%s", serviceText)
	}
	if strings.Contains(serviceText, `"$MODDIR/bin/passwall-droid" start`) {
		t.Errorf("module/service.sh must invoke boot instead of unconditional start:\n%s", serviceText)
	}

	actionRaw, err := os.ReadFile(repoPath("module", "action.sh"))
	if err != nil {
		t.Fatalf("failed reading module/action.sh: %v", err)
	}
	actionText := string(actionRaw)
	assertContainsAll(t, "module/action.sh", actionText, []string{
		`"$MODDIR/bin/passwall-droid" stop`,
		`"$MODDIR/bin/passwall-droid" start`,
	})
}

func TestBackupRestorePreservesServiceEnabled(t *testing.T) {
	setupIsolatedTestEnv(t)

	if err := app.SaveState(domain.PanelState{
		ServiceEnabled: domain.BoolPtr(false),
		ProxyMode:      "rule",
		ActiveNode:     "n1",
		Nodes:          []domain.NodeProfile{{ID: "n1", Name: "Node1", Protocol: "vless", Address: "example.com", Port: 443}},
	}); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}
	bundle, err := app.CreateBackupBundle()
	if err != nil {
		t.Fatalf("CreateBackupBundle failed: %v", err)
	}

	_ = app.SetServiceEnabled(true)
	restored, _, err := app.RestoreBackupBundle(bundle)
	if err != nil {
		t.Fatalf("RestoreBackupBundle failed: %v", err)
	}
	if restored.IsServiceEnabled() {
		t.Fatalf("expected RestoreBackupBundle to preserve ServiceEnabled=false from backup")
	}
}
