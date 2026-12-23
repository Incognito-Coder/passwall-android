package app

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/sys"
)

func isRunning() (int, bool) {
	data, err := os.ReadFile(PidFile)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return 0, false
	}
	if err := proc.Signal(syscall.Signal(0)); err != nil {
		return 0, false
	}
	return pid, true
}

// RunCLIAction handles single-shot CLI actions and boot state checks, returning true when the process should exit instead of starting the daemon.
func RunCLIAction(action string, args []string) bool {
	binName := "passwall-droid"
	if len(args) > 0 {
		binName = filepath.Base(args[0])
	}

	switch action {
	case "stop":
		wasRunning := false
		if pid, ok := isRunning(); ok {
			wasRunning = true
			p, _ := os.FindProcess(pid)
			_ = p.Signal(syscall.SIGTERM)
			for i := 0; i < 20; i++ {
				if _, alive := isRunning(); !alive {
					break
				}
				time.Sleep(150 * time.Millisecond)
			}
		}
		CleanupIptables()
		CleanupPolicyRouting()
		_ = os.Remove(PidFile)
		_ = os.Remove(RuntimeConfig)
		SyncPersistentConfigs()
		if err := SetServiceEnabled(false); err != nil {
			fmt.Printf("Warning: failed saving stopped state: %v\n", err)
		}
		if !wasRunning {
			FlushLogs()
		}
		fmt.Println("Stopped passwall-droid.")
		return true

	case "status":
		if pid, ok := isRunning(); ok {
			mode := "REDIRECT (nat)"
			if DetectTproxy() {
				mode = "TPROXY (mangle)"
			}
			fmt.Printf("Running (PID %d, Mode: %s, WebUI: http://127.0.0.1:9090 or http://%s)\n", pid, mode, WebListenAddr)
			os.Exit(0)
		}
		fmt.Println("Stopped")
		os.Exit(1)

	case "reset-config":
		if err := ResetBaseConfig(); err != nil {
			fmt.Printf("Failed to reset config: %v\n", err)
			os.Exit(1)
		}
		if pid, ok := isRunning(); ok {
			p, _ := os.FindProcess(pid)
			_ = p.Signal(syscall.SIGHUP)
			fmt.Println("Base Xray config reset to default. Sent reload signal to passwall-droid.")
		} else {
			fmt.Println("Base Xray config reset to default.")
		}
		return true

	case "geo-source":
		handleCLIGeoSource(binName, args)
		return true

	case "update-geo":
		handleCLIUpdateGeo(args)
		return true

	case "backup":
		handleCLIBackup(args)
		return true

	case "restore":
		handleCLIRestore(binName, args)
		return true

	case "clients":
		if len(args) >= 3 && strings.EqualFold(strings.TrimSpace(args[2]), "flush") {
			res := FlushDisconnectedTetherClients()
			fmt.Printf("Flushed not-connected clients: removed=%d (neighbors=%d, leases=%d, active_kept=%d)\n",
				res.RemovedCount, res.FlushedNeighbors, res.FlushedLeases, res.ActiveKept)
			for _, msg := range res.Errors {
				fmt.Printf("  warning: %s\n", msg)
			}
			fmt.Print(sys.FormatTetherClientsSummary(res.Snapshot))
			return true
		}
		fmt.Print(sys.FormatTetherClientsSummary(GetTetherClients()))
		return true

	case "geoview":
		handleCLIGeoview(binName, args)
		return true

	case "notify":
		handleCLINotify(binName, args)
		return true

	case "check-update":
		res := CheckForUpdate(true)
		fmt.Print(FormatUpdateStatus(res))
		if res.Error != "" {
			os.Exit(1)
		}
		return true

	case "boot":
		if pid, ok := isRunning(); ok {
			fmt.Printf("Already running (PID %d)\n", pid)
			return true
		}
		SyncPersistentConfigs()
		st := LoadState()
		if !st.IsServiceEnabled() {
			LogSink.SetPath(LogFile)
			log.SetOutput(LogSink)
			log.Println("[passwall-droid] boot autostart skipped: module was stopped before reboot")
			fmt.Println("Stopped (boot autostart skipped: module was stopped before reboot)")
			_ = SendModuleNotification("boot_skipped", 0,
				"Passwall Stopped on Boot",
				"Autostart skipped because Passwall was stopped before reboot.",
				"info",
				"passwall-status",
			)
			return true
		}
		return false

	case "start":
		if pid, ok := isRunning(); ok {
			fmt.Printf("Already running (PID %d)\n", pid)
			return true
		}
		SyncPersistentConfigs()
		if err := SetServiceEnabled(true); err != nil {
			fmt.Printf("Warning: failed saving enabled state: %v\n", err)
		}
		return false

	default:
		fmt.Printf("Usage: %s [start|boot|stop|status|clients [flush]|geoview [list|view|lookup]|notify <title> <msg> [type]|check-update|reset-config|update-geo [chocolate4u|fdeghy|loyalsoldier]|geo-source [chocolate4u|fdeghy|loyalsoldier]|backup|restore]\n", binName)
		os.Exit(1)
	}
	return true
}

func handleCLINotify(binName string, args []string) {
	if len(args) < 4 || strings.TrimSpace(args[3]) == "" {
		fmt.Printf("Usage: %s notify <title> <message> [info|success|warning|error] [tag]\n", binName)
		os.Exit(1)
	}
	title := strings.TrimSpace(args[2])
	msg := strings.TrimSpace(args[3])
	level := "info"
	if len(args) >= 5 && strings.TrimSpace(args[4]) != "" {
		level = strings.TrimSpace(args[4])
	}
	tag := ""
	if len(args) >= 6 {
		tag = strings.TrimSpace(args[5])
	}
	if err := SendNotificationNow(title, msg, level, tag); err != nil {
		fmt.Printf("Notify failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Notification sent.")
}

func handleCLIGeoSource(binName string, args []string) {
	if len(args) < 3 || strings.TrimSpace(args[2]) == "" {
		st := LoadState()
		fmt.Printf("Configured Geo Source: %s\n", st.Geo.EffectiveGeoSource())
		fmt.Printf("Installed Geo Source:  %s\n", st.Geo.EffectiveInstalledGeoSourceFor(DefaultGeoSource))
		fmt.Printf("GeoIP URL:   %s\n", st.Geo.GeoIPURL)
		fmt.Printf("GeoSite URL: %s\n", st.Geo.GeoSiteURL)
		if st.Geo.LastGeoUpdate != "" {
			fmt.Printf("Last Update: %s\n", st.Geo.LastGeoUpdate)
		}
		return
	}
	sourceArg := strings.TrimSpace(args[2])
	p, ok := domain.LookupGeoPreset(sourceArg)
	if !ok {
		fmt.Printf("Unknown geo source %q (expected: chocolate4u, fdeghy, or loyalsoldier)\n", sourceArg)
		os.Exit(1)
	}
	st := LoadState()
	st.Geo.GeoSource = p.ID
	st.Geo.GeoIPURL = p.GeoIPURL
	st.Geo.GeoSiteURL = p.GeoSiteURL
	SanitizePanelState(&st)
	if err := SaveState(st); err != nil {
		fmt.Printf("Failed saving geo source: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Switched configured geo source to %s (%s). Run '%s update-geo' to download.\n", p.ID, p.Repo, binName)
}

func handleCLIUpdateGeo(args []string) {
	sourceArg := ""
	if len(args) > 2 {
		sourceArg = strings.TrimSpace(args[2])
	}
	if sourceArg != "" {
		fmt.Printf("Switching to geo source %q and updating GeoIP and GeoSite databases over direct WAN...\n", sourceArg)
	} else {
		fmt.Println("Updating GeoIP and GeoSite databases over direct WAN...")
	}
	if err := UpdateGeoAssetsWithSource(sourceArg, "", ""); err != nil {
		fmt.Printf("Error updating geo assets: %v\n", err)
		os.Exit(1)
	}
	if pid, ok := isRunning(); ok {
		p, _ := os.FindProcess(pid)
		_ = p.Signal(syscall.SIGHUP)
		fmt.Println("Geo databases updated successfully. Sent reload signal to passwall-droid.")
	} else {
		fmt.Println("Geo databases updated successfully.")
	}
}

func handleCLIGeoview(binName string, args []string) {
	sub := "list"
	if len(args) >= 3 && strings.TrimSpace(args[2]) != "" {
		sub = strings.ToLower(strings.TrimSpace(args[2]))
	}
	switch sub {
	case "list":
		fileArg, queryArg := "", ""
		if len(args) >= 4 {
			fileArg = strings.TrimSpace(args[3])
		}
		if len(args) >= 5 {
			queryArg = strings.TrimSpace(args[4])
		}
		res, err := GeoviewListTags(fileArg, queryArg)
		if err != nil {
			fmt.Printf("Geoview list failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(FormatGeoviewListSummary(res))
	case "view":
		if len(args) < 4 || strings.TrimSpace(args[3]) == "" {
			fmt.Printf("Usage: %s geoview view <geosite|geoip|geosite:tag|geoip:tag> [tag[@attr]] [filter]\n", binName)
			os.Exit(1)
		}
		arg3 := strings.TrimSpace(args[3])
		fileArg, tagArg, queryArg := "", "", ""
		lower3 := strings.ToLower(arg3)
		if strings.HasPrefix(lower3, "geosite:") || strings.HasPrefix(lower3, "geoip:") {
			tagArg = arg3
			if len(args) >= 5 {
				queryArg = strings.TrimSpace(args[4])
			}
		} else {
			fileArg = arg3
			if len(args) < 5 || strings.TrimSpace(args[4]) == "" {
				fmt.Printf("Usage: %s geoview view <geosite|geoip> <tag[@attr]> [filter]\n", binName)
				os.Exit(1)
			}
			tagArg = strings.TrimSpace(args[4])
			if len(args) >= 6 {
				queryArg = strings.TrimSpace(args[5])
			}
		}
		res, err := GeoviewBrowseTag(fileArg, tagArg, "", queryArg, 0, 200)
		if err != nil {
			fmt.Printf("Geoview view failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(FormatGeoviewBrowseSummary(res))
	case "lookup":
		if len(args) < 4 || strings.TrimSpace(args[3]) == "" {
			fmt.Printf("Usage: %s geoview lookup <domain-or-ip-or-keyword> [all|geosite|geoip]\n", binName)
			os.Exit(1)
		}
		fileFilter := "all"
		if len(args) >= 5 && strings.TrimSpace(args[4]) != "" {
			fileFilter = strings.TrimSpace(args[4])
		}
		res, err := GeoviewLookup(fileFilter, "auto", strings.TrimSpace(args[3]), 100)
		if err != nil {
			fmt.Printf("Geoview lookup failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Print(FormatGeoviewLookupSummary(res))
	default:
		fmt.Printf("Usage: %s geoview [list [geosite|geoip] [filter]|view <geosite|geoip> <tag[@attr]> [filter]|lookup <domain-or-ip> [all|geosite|geoip]]\n", binName)
		os.Exit(1)
	}
}

func handleCLIBackup(args []string) {
	data, err := CreateBackupBundle()
	if err != nil {
		fmt.Printf("Backup failed: %v\n", err)
		os.Exit(1)
	}
	if len(args) > 2 && strings.TrimSpace(args[2]) != "" {
		outPath := strings.TrimSpace(args[2])
		if err := WriteSyncedFile(outPath, data); err != nil {
			fmt.Printf("Failed writing backup file %s: %v\n", outPath, err)
			os.Exit(1)
		}
		fmt.Printf("Backup saved to %s\n", outPath)
		return
	}
	fmt.Println(string(data))
}

func handleCLIRestore(binName string, args []string) {
	if len(args) < 3 || strings.TrimSpace(args[2]) == "" {
		fmt.Printf("Usage: %s restore <backup-file.json>\n", binName)
		os.Exit(1)
	}
	raw, err := os.ReadFile(strings.TrimSpace(args[2]))
	if err != nil {
		fmt.Printf("Failed reading backup file: %v\n", err)
		os.Exit(1)
	}
	stRestored, cfgRestored, err := RestoreBackupBundle(raw)
	if err != nil {
		fmt.Printf("Restore failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Backup restored (%d nodes, config=%v).\n", len(stRestored.Nodes), cfgRestored)
}

// Run executes the CLI command or long-lived Passwall daemon using args (typically os.Args).
func Run(args []string) {
	action := "start"
	if len(args) > 1 {
		action = args[1]
	}
	if RunCLIAction(action, args) {
		return
	}

	LogSink.SetPath(LogFile)
	log.SetOutput(LogSink)
	SyncPersistentConfigs()
	_ = os.WriteFile(PidFile, []byte(strconv.Itoa(os.Getpid())), 0644)
	defer os.Remove(PidFile)
	defer os.Remove(RuntimeConfig)

	kernelTproxyDetected = DetectTproxy()
	st := LoadState()
	useTproxy = resolveEffectiveTproxy(st)
	StartWebDashboard()
	go WatchdogLoop()
	go SubscriptionAutoUpdater()
	go DelaySchedulerLoop()
	go TetherNotifyLoop()

	sigCh := sys.NotifySignals()
	if st.Delay.StartDelay <= 0 || WaitStartupDelay(st.Delay.StartDelay, sigCh) {
		if err := StartProxyEngine(); err != nil {
			log.Printf("[passwall-droid] initial proxy start warning: %v (WebUI active at http://%s)", err, WebListenAddr)
			notifyAsync("engine_error", 60*time.Second,
				"Passwall Start Warning",
				err.Error(),
				"error",
				"passwall-alert",
			)
		}
	}

	<-sigCh
	StopProxyEngine()
	log.Println("[passwall-droid] daemon shutdown complete")
}
