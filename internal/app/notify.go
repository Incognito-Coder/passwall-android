package app

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/sys"
)

// NotifyStatus describes companion APK availability and notification preference state.
type NotifyStatus struct {
	HelperInstalled bool   `json:"helper_installed"`
	HelperPackage   string `json:"helper_package"`
	Enabled         bool   `json:"enabled"`
}

var (
	notifyCooldownMu    sync.Mutex
	notifyLastSent      = map[string]time.Time{}
	tetherNotifyMu      sync.Mutex
	lastTetherNotifyKey string
)

// GetNotifyStatus inspects whether Passwall Helper is installed and whether notifications are enabled.
func GetNotifyStatus(refreshCache bool) NotifyStatus {
	sys.PackagesListPath = PackagesFile
	if refreshCache {
		sys.InvalidateNotifyCache()
	}
	st := LoadState()
	return NotifyStatus{
		HelperInstalled: sys.IsNotifyHelperInstalled(!refreshCache),
		HelperPackage:   sys.NotifyHelperPackage,
		Enabled:         st.IsNotificationsEnabled(),
	}
}

// SendNotificationNow delivers an explicit Android notification through Passwall Helper.
func SendNotificationNow(title, message, level, tag string) error {
	sys.PackagesListPath = PackagesFile
	sys.InvalidateNotifyCache()
	return sys.SendNotification(title, message, level, tag)
}

func allowNotificationEvent(eventKey string, cooldown time.Duration) bool {
	if eventKey == "" || cooldown <= 0 {
		return true
	}
	notifyCooldownMu.Lock()
	defer notifyCooldownMu.Unlock()
	if prev, ok := notifyLastSent[eventKey]; ok && time.Since(prev) < cooldown {
		return false
	}
	notifyLastSent[eventKey] = time.Now()
	return true
}

// ResetNotificationCooldowns clears event rate-limit timestamps (primarily for isolated tests).
func ResetNotificationCooldowns() {
	notifyCooldownMu.Lock()
	notifyLastSent = map[string]time.Time{}
	notifyCooldownMu.Unlock()
}

// SendModuleNotification dispatches a notification when enabled, rate-limiting repeated eventKey alerts.
func SendModuleNotification(eventKey string, cooldown time.Duration, title, message, level, tag string) error {
	sys.PackagesListPath = PackagesFile
	if !LoadState().IsNotificationsEnabled() {
		return nil
	}
	if !allowNotificationEvent(eventKey, cooldown) {
		return nil
	}
	return sys.SendNotification(title, message, level, tag)
}

func notifyAsync(eventKey string, cooldown time.Duration, title, message, level, tag string) {
	sys.PackagesListPath = PackagesFile
	if !LoadState().IsNotificationsEnabled() {
		return
	}
	if !allowNotificationEvent(eventKey, cooldown) {
		return
	}
	go func() {
		if err := sys.SendNotification(title, message, level, tag); err != nil && err != sys.ErrNotifyHelperNotInstalled {
			log.Printf("[passwall-droid] notification warning: %v", err)
		}
	}()
}

func activeNodeLabel(st PanelState) string {
	for _, n := range st.Nodes {
		if n.ID == st.ActiveNode {
			name := strings.TrimSpace(n.Name)
			if name != "" {
				return name
			}
			return fmt.Sprintf("%s:%d", n.Address, n.Port)
		}
	}
	if st.ActiveNode != "" {
		return st.ActiveNode
	}
	return "Default"
}

// ResetTetherNotifyState clears the tracked active Hotspot/USB tethering signature (primarily for tests).
func ResetTetherNotifyState() {
	tetherNotifyMu.Lock()
	lastTetherNotifyKey = ""
	tetherNotifyMu.Unlock()
}

// BuildTetherInterfacesNotification formats an Android notification summarizing active Hotspot / USB interface IPs.
func BuildTetherInterfacesNotification(ifaces []domain.TetherInterface) (stateKey, title, message, level string, ok bool) {
	var active []domain.TetherInterface
	for _, iface := range ifaces {
		if iface.Up && strings.TrimSpace(iface.IP) != "" {
			active = append(active, iface)
		}
	}
	if len(active) == 0 {
		return "", "", "", "", false
	}

	sort.Slice(active, func(i, j int) bool {
		if active[i].Type != active[j].Type {
			return active[i].Type < active[j].Type
		}
		return active[i].Name < active[j].Name
	})

	hasHotspot := false
	hasUSB := false
	keyParts := make([]string, 0, len(active))
	descParts := make([]string, 0, len(active))
	primaryHostIP := ""

	for _, iface := range active {
		ipRaw := strings.TrimSpace(iface.IP)
		hostIP := strings.SplitN(ipRaw, "/", 2)[0]
		if primaryHostIP == "" {
			primaryHostIP = hostIP
		}
		label := "Hotspot"
		if iface.Type == "usb" {
			label = "USB"
			hasUSB = true
		} else {
			hasHotspot = true
		}
		keyParts = append(keyParts, fmt.Sprintf("%s:%s=%s", iface.Type, iface.Name, ipRaw))
		descParts = append(descParts, fmt.Sprintf("%s %s: %s", label, iface.Name, ipRaw))
	}

	stateKey = strings.Join(keyParts, ",")
	level = "info"

	switch {
	case hasHotspot && hasUSB:
		title = "Hotspot & USB Tether Active"
		message = fmt.Sprintf("%s · WebUI: http://%s:9090", strings.Join(descParts, " | "), primaryHostIP)
	case len(active) == 1 && hasUSB:
		title = "USB Tethering Active"
		message = fmt.Sprintf("Interface %s IP: %s (WebUI: http://%s:9090)", active[0].Name, strings.TrimSpace(active[0].IP), primaryHostIP)
	case len(active) == 1 && hasHotspot:
		title = "Wi-Fi Hotspot Active"
		message = fmt.Sprintf("Interface %s IP: %s (WebUI: http://%s:9090)", active[0].Name, strings.TrimSpace(active[0].IP), primaryHostIP)
	case hasUSB:
		title = "USB Tethering Active"
		message = fmt.Sprintf("%s · WebUI: http://%s:9090", strings.Join(descParts, " | "), primaryHostIP)
	default:
		title = "Wi-Fi Hotspot Active"
		message = fmt.Sprintf("%s · WebUI: http://%s:9090", strings.Join(descParts, " | "), primaryHostIP)
	}
	return stateKey, title, message, level, true
}

// CheckAndNotifyTetherInterfaces checks active Hotspot/USB interfaces and sends a notification whenever
// interfaces or their assigned IPs become active or change.
func CheckAndNotifyTetherInterfaces() error {
	sys.PackagesListPath = PackagesFile
	if !LoadState().IsNotificationsEnabled() || !sys.IsNotifyHelperInstalled(true) {
		ResetTetherNotifyState()
		return nil
	}

	ifaces := sys.DiscoverActiveTetherInterfaces(tetherDiscoveryConfig())
	key, title, msg, level, ok := BuildTetherInterfacesNotification(ifaces)

	tetherNotifyMu.Lock()
	if !ok {
		lastTetherNotifyKey = ""
		tetherNotifyMu.Unlock()
		return nil
	}
	if key == lastTetherNotifyKey {
		tetherNotifyMu.Unlock()
		return nil
	}
	lastTetherNotifyKey = key
	tetherNotifyMu.Unlock()

	if err := sys.SendNotification(title, msg, level, "passwall-tether"); err != nil {
		ResetTetherNotifyState()
		return err
	}
	log.Printf("[passwall-droid] notified tether interface IP (%s)", key)
	return nil
}

// TetherNotifyLoop periodically checks for newly enabled or IP-changed Hotspot/USB tethering interfaces.
func TetherNotifyLoop() {
	time.Sleep(2 * time.Second)
	_ = CheckAndNotifyTetherInterfaces()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		_ = CheckAndNotifyTetherInterfaces()
	}
}
