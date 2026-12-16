package tests

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"passwall-droid/internal/app"
	"passwall-droid/internal/domain"
	"passwall-droid/internal/sys"
)

func setupIsolatedTestEnv(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()

	origBaseDir := app.BaseDir
	origBase := app.BaseConfig
	origPersistBase := app.PersistBaseConfig
	origState := app.StateFile
	origPersistState := app.PersistStateFile
	origFlushedClients := app.FlushedClientsFile
	origPersistDir := app.PersistDir
	origRuntime := app.RuntimeConfig
	origAssetDir := app.AssetDir
	origXray := app.XrayBin
	origLogFile := app.LogFile
	origPidFile := app.PidFile
	origPackages := app.PackagesFile
	origSysPackages := sys.PackagesListPath
	origInitEnviron := sys.InitEnvironPaths
	origNetDev := app.ProcNetDevPath
	origNetRoute := app.ProcNetRoutePath
	origNetArp := app.ProcNetArpPath
	origSysNet := app.SysClassNetDir
	origLeaseGlobs := app.DHCPLeaseGlobs
	origTetherRunner := app.TetherCmdRunner
	origDefaultGeo := app.DefaultGeoSource
	origDomainGeo := domain.DefaultGeoSource

	t.Cleanup(func() {
		app.BaseDir = origBaseDir
		app.BaseConfig = origBase
		app.PersistBaseConfig = origPersistBase
		app.StateFile = origState
		app.PersistStateFile = origPersistState
		app.FlushedClientsFile = origFlushedClients
		app.PersistDir = origPersistDir
		app.RuntimeConfig = origRuntime
		app.AssetDir = origAssetDir
		app.XrayBin = origXray
		app.LogFile = origLogFile
		app.PidFile = origPidFile
		app.LogSink.SetPath(origLogFile)
		app.PackagesFile = origPackages
		sys.PackagesListPath = origSysPackages
		sys.InitEnvironPaths = origInitEnviron
		app.ProcNetDevPath = origNetDev
		app.ProcNetRoutePath = origNetRoute
		app.ProcNetArpPath = origNetArp
		app.SysClassNetDir = origSysNet
		app.DHCPLeaseGlobs = origLeaseGlobs
		app.TetherCmdRunner = origTetherRunner
		app.DefaultGeoSource = origDefaultGeo
		domain.DefaultGeoSource = origDomainGeo
		app.TrafficMonitor.ResetTrafficStats(origNetDev, origNetRoute)
		app.InvalidateStateCache()
		app.InvalidateModuleVersion()
		app.InvalidateXrayVersion()
	})

	app.BaseDir = filepath.Join(tmpDir, "mod")
	app.PersistDir = filepath.Join(tmpDir, "persist")
	app.BaseConfig = filepath.Join(app.BaseDir, "config", "config.json")
	app.PersistBaseConfig = filepath.Join(app.PersistDir, "config.json")
	app.StateFile = filepath.Join(app.BaseDir, "config", "state.json")
	app.PersistStateFile = filepath.Join(app.PersistDir, "state.json")
	app.FlushedClientsFile = filepath.Join(app.PersistDir, "flushed_clients.json")
	app.RuntimeConfig = filepath.Join(tmpDir, "runtime.json")
	app.AssetDir = filepath.Join(app.BaseDir, "bin")
	app.XrayBin = "/nonexistent/xray"
	app.LogFile = filepath.Join(tmpDir, "passwall-android.log")
	app.PidFile = filepath.Join(tmpDir, "passwall-droid.pid")
	app.LogSink.SetPath(app.LogFile)
	app.PackagesFile = filepath.Join(tmpDir, "packages.list")
	sys.PackagesListPath = app.PackagesFile
	sys.InitEnvironPaths = nil
	app.ProcNetDevPath = filepath.Join(tmpDir, "proc_net_dev")
	app.ProcNetRoutePath = filepath.Join(tmpDir, "proc_net_route")
	app.ProcNetArpPath = filepath.Join(tmpDir, "proc_net_arp")
	app.SysClassNetDir = filepath.Join(tmpDir, "sys_class_net")
	app.DHCPLeaseGlobs = []string{filepath.Join(tmpDir, "leases", "*lease*")}
	app.TetherCmdRunner = nil

	_ = os.MkdirAll(filepath.Dir(app.BaseConfig), 0755)
	_ = os.MkdirAll(app.PersistDir, 0755)
	_ = os.MkdirAll(app.AssetDir, 0755)
	_ = os.WriteFile(app.BaseConfig, []byte(domain.DefaultBaseConfigJSON), 0644)
	_ = os.WriteFile(app.PersistBaseConfig, []byte(domain.DefaultBaseConfigJSON), 0644)
	app.InvalidateStateCache()
	app.InvalidateModuleVersion()
	app.InvalidateXrayVersion()
	return tmpDir
}

// repoPath resolves a path relative to the repository root regardless of whether
// tests execute with cwd in the repo root or in tests/.
func repoPath(parts ...string) string {
	direct := filepath.Join(parts...)
	if _, err := os.Stat(direct); err == nil {
		return direct
	}
	return filepath.Join(append([]string{".."}, parts...)...)
}

func compactCSSForTest(css string) string {
	lines := strings.Split(strings.ReplaceAll(css, "\r\n", "\n"), "\n")
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(strings.TrimSpace(line))
	}
	r := strings.NewReplacer(
		": ", ":",
		" {", "{",
		"{ ", "{",
		" }", "}",
		"; ", ";",
		", ", ",",
	)
	return r.Replace(b.String())
}

func assertContainsAll(t *testing.T, label, haystack string, needles []string) {
	t.Helper()
	for _, needle := range needles {
		if !strings.Contains(haystack, needle) {
			t.Errorf("%s missing expected marker: %s", label, needle)
		}
	}
}
