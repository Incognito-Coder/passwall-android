package sys

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"passwall-droid/internal/domain"
)

type procCPUSample struct {
	utime uint64
	stime uint64
	sys   uint64
	time  time.Time
}

var (
	cpuSampleMu    sync.Mutex
	lastCPUSamples = make(map[int]procCPUSample)
)

// NetIfCounters holds raw RX and TX byte counters read from /proc/net/dev.
type NetIfCounters struct {
	Rx uint64
	Tx uint64
}

// TrafficMonitor tracks WAN byte counter deltas to report live speeds and session totals.
type TrafficMonitor struct {
	mu               sync.Mutex
	prevIfs          map[string]NetIfCounters
	prevTime         time.Time
	prevValid        bool
	sessionTrafficRx uint64
	sessionTrafficTx uint64
}

// NewTrafficMonitor initializes an empty TrafficMonitor.
func NewTrafficMonitor() *TrafficMonitor {
	return &TrafficMonitor{}
}

// GetBatteryStatus reads Android/Linux battery percentage and charging status from sysfs.
func GetBatteryStatus() (int, string) {
	paths := []string{
		"/sys/class/power_supply/battery",
		"/sys/class/power_supply/bms",
	}
	if matches, err := filepath.Glob("/sys/class/power_supply/*"); err == nil {
		for _, m := range matches {
			found := false
			for _, p := range paths {
				if p == m {
					found = true
					break
				}
			}
			if !found {
				paths = append(paths, m)
			}
		}
	}

	for _, p := range paths {
		capFile := filepath.Join(p, "capacity")
		if data, err := os.ReadFile(capFile); err == nil {
			trimmed := strings.TrimSpace(string(data))
			if val, err := strconv.Atoi(trimmed); err == nil && val >= 0 && val <= 100 {
				status := ""
				if statData, err := os.ReadFile(filepath.Join(p, "status")); err == nil {
					status = strings.TrimSpace(string(statData))
				}
				return val, status
			}
		}
	}
	return -1, ""
}

// GetProcessRAM reads resident memory usage in bytes and formatted form for pid from procfs.
func GetProcessRAM(pid int) (int64, string) {
	if pid <= 0 {
		return 0, "0 B"
	}
	statmPath := fmt.Sprintf("/proc/%d/statm", pid)
	if data, err := os.ReadFile(statmPath); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 2 {
			if pages, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				b := pages * int64(os.Getpagesize())
				return b, domain.FormatBytes(b)
			}
		}
	}
	statusPath := fmt.Sprintf("/proc/%d/status", pid)
	if data, err := os.ReadFile(statusPath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "VmRSS:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
						b := kb * 1024
						return b, domain.FormatBytes(b)
					}
				}
			}
		}
	}
	return 0, "0 B"
}

// GetProcessCPU estimates percentage CPU utilization for pid across consecutive samples.
func GetProcessCPU(pid int) float64 {
	if pid <= 0 {
		return 0.0
	}
	statData, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0.0
	}
	statStr := string(statData)
	lastRP := strings.LastIndex(statStr, ")")
	if lastRP == -1 || lastRP+2 >= len(statStr) {
		return 0.0
	}
	fields := strings.Fields(statStr[lastRP+2:])
	if len(fields) < 13 {
		return 0.0
	}
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0.0
	}

	var totalSys uint64
	if sysData, err := os.ReadFile("/proc/stat"); err == nil {
		for _, l := range strings.Split(string(sysData), "\n") {
			if strings.HasPrefix(l, "cpu ") {
				for _, nStr := range strings.Fields(l)[1:] {
					if nVal, err := strconv.ParseUint(nStr, 10, 64); err == nil {
						totalSys += nVal
					}
				}
				break
			}
		}
	}

	now := time.Now()
	cpuSampleMu.Lock()
	defer cpuSampleMu.Unlock()

	prev, exists := lastCPUSamples[pid]
	lastCPUSamples[pid] = procCPUSample{
		utime: utime,
		stime: stime,
		sys:   totalSys,
		time:  now,
	}

	if !exists {
		return 0.0
	}

	var procDelta float64
	if utime+stime >= prev.utime+prev.stime {
		procDelta = float64((utime + stime) - (prev.utime + prev.stime))
	}

	if totalSys > prev.sys && prev.sys > 0 {
		sysDelta := float64(totalSys - prev.sys)
		if sysDelta > 0 {
			pct := (procDelta / sysDelta) * 100.0
			return math.Round(pct*10) / 10
		}
	}

	elapsed := now.Sub(prev.time).Seconds()
	if elapsed > 0.1 {
		pct := (procDelta / 100.0 / elapsed) * 100.0
		if pct > 100.0 {
			pct = 100.0
		}
		return math.Round(pct*10) / 10
	}

	return 0.0
}

// ReadDefaultRouteInterfaces parses /proc/net/route and returns interface names holding default routes.
func ReadDefaultRouteInterfaces(path string) map[string]bool {
	out := map[string]bool{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if fields[1] == "00000000" {
			flags, err := strconv.ParseUint(fields[3], 16, 64)
			if err == nil && (flags&0x1) != 0 && fields[0] != "" && fields[0] != "lo" {
				out[fields[0]] = true
			}
		}
	}
	return out
}

// IsVirtualOrNonWANInterface reports whether an interface name should be excluded from WAN traffic accounting.
func IsVirtualOrNonWANInterface(name string, hasRmnetData bool) bool {
	if name == "" || name == "lo" {
		return true
	}
	// Ignore Qualcomm hardware aggregation conduits when rmnet_data* virtual PDNs exist to prevent 2x counting
	if hasRmnetData && (strings.HasPrefix(name, "rmnet_ipa") ||
		strings.HasPrefix(name, "rmnet_usb") ||
		strings.HasPrefix(name, "rmnet_hsic") ||
		strings.HasPrefix(name, "rmnet_mhi")) {
		return true
	}
	for _, prefix := range []string{
		"dummy", "ifb", "sit", "ip6tnl", "tunl", "ip_vti", "ip6_vti",
		"gre", "erspan", "teql", "bond", "veth", "br-", "p2p", "r_rmnet",
		"clat", "ap", "swlan", "softap", "wifi-aware",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ParseProcNetDev reads procNetDevPath and selects active WAN counters weighted by default routes from routePath.
func ParseProcNetDev(path, routePath string) (map[string]NetIfCounters, []string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, false
	}

	raw := map[string]NetIfCounters{}
	hasRmnetData := false
	for _, line := range strings.Split(string(data), "\n") {
		colonIdx := strings.Index(line, ":")
		if colonIdx == -1 {
			continue
		}
		ifName := strings.TrimSpace(line[:colonIdx])
		fields := strings.Fields(line[colonIdx+1:])
		if ifName == "" || len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		if strings.HasPrefix(ifName, "rmnet_data") {
			hasRmnetData = true
		}
		raw[ifName] = NetIfCounters{Rx: rx, Tx: tx}
	}

	selected := map[string]NetIfCounters{}
	defaultIfs := ReadDefaultRouteInterfaces(routePath)
	if len(defaultIfs) > 0 {
		for ifName := range defaultIfs {
			if c, ok := raw[ifName]; ok && !IsVirtualOrNonWANInterface(ifName, hasRmnetData) {
				selected[ifName] = c
			}
		}
	}
	if len(selected) == 0 {
		for ifName, c := range raw {
			if !IsVirtualOrNonWANInterface(ifName, hasRmnetData) {
				selected[ifName] = c
			}
		}
	}

	var names []string
	for ifName, c := range selected {
		if c.Rx > 0 || c.Tx > 0 || len(selected) <= 2 || defaultIfs[ifName] {
			names = append(names, ifName)
		}
	}
	sort.Strings(names)
	return selected, names, true
}

// GetLiveTrafficStats samples procNetDevPath and procNetRoutePath and computes current RX/TX speeds and totals.
func (m *TrafficMonitor) GetLiveTrafficStats(procNetDevPath, procNetRoutePath string) domain.TrafficStats {
	currIfs, names, ok := ParseProcNetDev(procNetDevPath, procNetRoutePath)
	if !ok {
		return domain.TrafficStats{
			RxSpeedStr: "0 B/s",
			TxSpeedStr: "0 B/s",
			RxTotalStr: "0 B",
			TxTotalStr: "0 B",
			Interfaces: []string{},
			Available:  false,
		}
	}

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()

	var rxDelta, txDelta uint64
	var rxBps, txBps float64
	if m.prevValid {
		for ifName, curr := range currIfs {
			if prev, exists := m.prevIfs[ifName]; exists {
				if curr.Rx >= prev.Rx {
					rxDelta += curr.Rx - prev.Rx
				}
				if curr.Tx >= prev.Tx {
					txDelta += curr.Tx - prev.Tx
				}
			}
		}
		m.sessionTrafficRx += rxDelta
		m.sessionTrafficTx += txDelta

		elapsed := now.Sub(m.prevTime).Seconds()
		if elapsed > 0.05 && elapsed <= 60.0 {
			rxBps = float64(rxDelta) / elapsed
			txBps = float64(txDelta) / elapsed
		}
	}

	m.prevIfs = currIfs
	m.prevTime = now
	m.prevValid = true

	if names == nil {
		names = []string{}
	}
	return domain.TrafficStats{
		RxBps:      math.Round(rxBps*10) / 10,
		TxBps:      math.Round(txBps*10) / 10,
		RxSpeedStr: domain.FormatSpeedBytes(rxBps),
		TxSpeedStr: domain.FormatSpeedBytes(txBps),
		RxTotal:    m.sessionTrafficRx,
		TxTotal:    m.sessionTrafficTx,
		RxTotalStr: domain.FormatBytes(int64(m.sessionTrafficRx)),
		TxTotalStr: domain.FormatBytes(int64(m.sessionTrafficTx)),
		Interfaces: names,
		Available:  true,
	}
}

// ResetTrafficStats zeroes accumulated session counters and seeds baseline counters from procfs.
func (m *TrafficMonitor) ResetTrafficStats(procNetDevPath, procNetRoutePath string) {
	currIfs, _, ok := ParseProcNetDev(procNetDevPath, procNetRoutePath)
	m.mu.Lock()
	m.sessionTrafficRx = 0
	m.sessionTrafficTx = 0
	if ok {
		m.prevIfs = currIfs
		m.prevTime = time.Now()
		m.prevValid = true
	} else {
		m.prevIfs = nil
		m.prevTime = time.Time{}
		m.prevValid = false
	}
	m.mu.Unlock()
}

// ListInstalledApps parses Android's packages.list file for user applications (UID >= 10000).
func ListInstalledApps(packagesFile string) []domain.AndroidApp {
	data, err := os.ReadFile(packagesFile)
	if err != nil {
		return []domain.AndroidApp{}
	}
	seenUID := map[int]bool{}
	var apps []domain.AndroidApp
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		uid, err := strconv.Atoi(fields[1])
		if err != nil || uid < 10000 || seenUID[uid] {
			continue
		}
		seenUID[uid] = true
		apps = append(apps, domain.AndroidApp{
			Package: fields[0],
			UID:     uid,
		})
	}
	sort.Slice(apps, func(i, j int) bool {
		return apps[i].Package < apps[j].Package
	})
	return apps
}
