package sys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"passwall-droid/internal/domain"
)

// TetherCommandRunner executes an OS network inspection command with a bounded timeout.
type TetherCommandRunner func(timeout time.Duration, name string, args ...string) (string, error)

// TetherDiscoveryConfig specifies filesystem paths and command runner used to inspect tethered clients.
type TetherDiscoveryConfig struct {
	ProcNetDevPath    string
	ProcNetRoutePath  string
	ProcNetArpPath    string
	SysClassNetDir    string
	DHCPLeaseGlobs    []string
	HostapdDirs       []string
	HostapdBins       []string
	FlushedLeasesFile string
	CmdTimeout        time.Duration
	Now               func() time.Time
	RunCommand        TetherCommandRunner
}

// DefaultHostapdSocketDirs lists common Android 6-17+ hostapd control socket directories.
var DefaultHostapdSocketDirs = []string{
	"/data/vendor/wifi/hostapd/sockets",
	"/data/misc/wifi/hostapd",
	"/data/misc/apexdata/com.android.tethering/hostapd",
	"/var/run/hostapd",
}

// DefaultHostapdBinaries lists common locations of hostapd_cli across Android ROMs.
var DefaultHostapdBinaries = []string{
	"/system/bin/hostapd_cli",
	"/system/xbin/hostapd_cli",
	"/vendor/bin/hostapd_cli",
	"hostapd_cli",
}

// DefaultDHCPLeaseGlobs lists bounded DHCP lease paths across Android 6-17+ and Linux tethering.
var DefaultDHCPLeaseGlobs = []string{
	"/data/misc/dhcp/*lease*",
	"/data/misc/apexdata/com.android.tethering/misc/*lease*",
	"/data/misc/apexdata/com.android.tethering/*/*lease*",
	"/data/vendor/dhcp/*lease*",
	"/var/lib/misc/*lease*",
}

// TetherRawInputs holds collected kernel tables, DHCP leases, and command outputs for pure discovery merging.
type TetherRawInputs struct {
	Now           time.Time
	DefaultRoutes map[string]bool
	DevInterfaces map[string]NetIfCounters
	SysNetStates  map[string]SysNetInfo
	IPLinkOut     string
	IPAddrOut     string
	IPNeighOut    string
	ProcArpOut    string
	DHCPLeasesRaw []string
	IWDevOut      string
	HostapdSTAOut map[string]string // interface (or "" default) -> raw list_sta output
	FlushedLeases []domain.FlushedTetherLease
}

// SysNetInfo captures interface UP state read from /sys/class/net.
type SysNetInfo struct {
	Up bool
}

type ifaceNetMeta struct {
	Name    string
	Type    string
	Up      bool
	CIDR    string
	IPNet   *net.IPNet
	SelfIP  string
	IsAP    bool
	HasData bool
}

// ArpEntry represents a parsed row from /proc/net/arp.
type ArpEntry struct {
	IP       string
	Complete bool
	MAC      string
	Device   string
}

// NeighEntry represents a parsed row from `ip neigh show`.
type NeighEntry struct {
	IP       string
	IsIPv6   bool
	MAC      string
	Device   string
	State    string
	IsRouter bool
}

// DHCPLease represents a non-expired DHCP client lease record.
type DHCPLease struct {
	MAC          string
	IP           string
	Hostname     string
	LeaseExpires string
}

// RunCommandWithTimeout runs name args... with a context deadline and returns trimmed stdout.
func RunCommandWithTimeout(timeout time.Duration, name string, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	return string(out), err
}

func (c TetherDiscoveryConfig) withDefaults() TetherDiscoveryConfig {
	if c.ProcNetDevPath == "" {
		c.ProcNetDevPath = "/proc/net/dev"
	}
	if c.ProcNetRoutePath == "" {
		c.ProcNetRoutePath = "/proc/net/route"
	}
	if c.ProcNetArpPath == "" {
		c.ProcNetArpPath = "/proc/net/arp"
	}
	if c.SysClassNetDir == "" {
		c.SysClassNetDir = "/sys/class/net"
	}
	if len(c.DHCPLeaseGlobs) == 0 {
		c.DHCPLeaseGlobs = DefaultDHCPLeaseGlobs
	}
	if len(c.HostapdDirs) == 0 {
		c.HostapdDirs = DefaultHostapdSocketDirs
	}
	if len(c.HostapdBins) == 0 {
		c.HostapdBins = DefaultHostapdBinaries
	}
	if c.CmdTimeout <= 0 {
		c.CmdTimeout = 1500 * time.Millisecond
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.RunCommand == nil {
		c.RunCommand = RunCommandWithTimeout
	}
	return c
}

var (
	flushedLeasesMu sync.Mutex
	flushTetherMu   sync.Mutex
)

// DiscoverTetherClients inspects local Android/Linux network state to return active tethering interfaces and clients.
func DiscoverTetherClients(cfg TetherDiscoveryConfig) domain.TetherClientsSnapshot {
	c := cfg.withDefaults()
	inputs := collectTetherDiscoveryInputs(c)

	var flushed []domain.FlushedTetherLease
	var prunedChanged bool
	if c.FlushedLeasesFile != "" {
		flushed, prunedChanged = loadAndPruneFlushedLeases(c.FlushedLeasesFile, inputs.Now)
		inputs.FlushedLeases = flushed
	}

	snap := DiscoverTetherClientsFromRaw(inputs)

	if c.FlushedLeasesFile != "" && (prunedChanged || len(flushed) > 0) {
		remaining, reactivated := clearReactivatedFlushedLeases(flushed, snap.Clients)
		if prunedChanged || reactivated {
			_ = saveFlushedLeases(c.FlushedLeasesFile, remaining)
		}
	}
	return snap
}

func isPotentialTetherInterfaceName(name string) bool {
	if isIgnoredTetherInterface(name) {
		return false
	}
	return hasAnyPrefix(name, "ap", "swlan", "softap", "uap", "rndis", "usb", "ncm", "ecm", "eth", "wlan")
}

func sortTetherInterfaces(ifaceList []domain.TetherInterface) {
	sort.Slice(ifaceList, func(i, j int) bool {
		if ifaceList[i].Type != ifaceList[j].Type {
			return ifaceList[i].Type < ifaceList[j].Type
		}
		return ifaceList[i].Name < ifaceList[j].Name
	})
}

// DiscoverActiveTetherInterfaces inspects active Hotspot and USB tethering interfaces with minimal overhead.
// When no candidate tethering interface exists in /sys/class/net or /proc/net/dev (and RunCommand is default),
// it returns immediately without spawning external ip/iw subprocesses.
func DiscoverActiveTetherInterfaces(cfg TetherDiscoveryConfig) []domain.TetherInterface {
	c := cfg.withDefaults()
	defaultRoutes := ReadDefaultRouteInterfaces(c.ProcNetRoutePath)
	devIfs := readAllProcNetDev(c.ProcNetDevPath)
	sysIfs := readSysClassNet(c.SysClassNetDir)

	hasCandidate := cfg.RunCommand != nil
	hasWlanCandidate := cfg.RunCommand != nil
	checkCandidate := func(name string) {
		if !isPotentialTetherInterfaceName(name) || defaultRoutes[name] {
			return
		}
		hasCandidate = true
		if strings.HasPrefix(name, "wlan") {
			hasWlanCandidate = true
		}
	}
	for name := range sysIfs {
		checkCandidate(name)
	}
	for name := range devIfs {
		checkCandidate(name)
	}
	if !hasCandidate {
		return nil
	}

	inputs := TetherRawInputs{
		Now:           c.Now(),
		DefaultRoutes: defaultRoutes,
		DevInterfaces: devIfs,
		SysNetStates:  sysIfs,
	}
	if out, err := c.RunCommand(c.CmdTimeout, "ip", "-o", "link", "show"); err == nil {
		inputs.IPLinkOut = out
	}
	if out, err := c.RunCommand(c.CmdTimeout, "ip", "-o", "-4", "addr", "show"); err == nil {
		inputs.IPAddrOut = out
	}
	if hasWlanCandidate {
		if out, err := c.RunCommand(c.CmdTimeout, "iw", "dev"); err == nil && strings.TrimSpace(out) != "" {
			inputs.IWDevOut = out
		}
	}

	parsed := parseTetherDiscoveryInputs(inputs, inputs.Now)
	ifaces := resolveTetherInterfaces(inputs, parsed.apModes, parsed.linkUP, parsed.ipAddrs, nil, nil, nil)
	ifaceList := make([]domain.TetherInterface, 0, len(ifaces))
	for _, meta := range ifaces {
		ifaceList = append(ifaceList, domain.TetherInterface{
			Name: meta.Name,
			Type: meta.Type,
			IP:   meta.CIDR,
			Up:   meta.Up,
		})
	}
	sortTetherInterfaces(ifaceList)
	return ifaceList
}

// FlushDisconnectedTetherClients deletes kernel neighbor entries and suppresses stale DHCP leases for non-active clients.
func FlushDisconnectedTetherClients(cfg TetherDiscoveryConfig) domain.TetherFlushResult {
	flushTetherMu.Lock()
	defer flushTetherMu.Unlock()

	c := cfg.withDefaults()
	inputs := collectTetherDiscoveryInputs(c)
	if c.FlushedLeasesFile != "" {
		flushed, _ := loadAndPruneFlushedLeases(c.FlushedLeasesFile, inputs.Now)
		inputs.FlushedLeases = flushed
	}

	now := inputs.Now
	if now.IsZero() {
		now = time.Now()
	}

	parsed := parseTetherDiscoveryInputs(inputs, now)
	ifaces := resolveTetherInterfaces(inputs, parsed.apModes, parsed.linkUP, parsed.ipAddrs, parsed.arpEntries, parsed.neighEntries, parsed.leases)
	clients := mergeTetherClients(ifaces, parsed.arpEntries, parsed.neighEntries, parsed.leases, inputs.HostapdSTAOut, inputs.FlushedLeases)

	activeNeigh := map[string]bool{}
	var disconnected []domain.TetherClient
	res := domain.TetherFlushResult{}
	for _, cl := range clients {
		if cl.Status == "Active" {
			res.ActiveKept++
			if cl.IP != "" {
				activeNeigh[cl.Interface+"|"+cl.IP] = true
			}
			if cl.IPv6 != "" {
				activeNeigh[cl.Interface+"|"+cl.IPv6] = true
			}
		} else {
			disconnected = append(disconnected, cl)
		}
	}

	kernelHasNeigh := map[string]bool{}
	for _, a := range parsed.arpEntries {
		if a.Device != "" && a.IP != "" {
			kernelHasNeigh[a.Device+"|"+a.IP] = true
		}
	}
	for _, n := range parsed.neighEntries {
		if n.Device != "" && n.IP != "" {
			kernelHasNeigh[n.Device+"|"+n.IP] = true
		}
	}

	attemptedDel := map[string]bool{}
	errSeen := map[string]bool{}
	recordErr := func(msg string) {
		if msg != "" && !errSeen[msg] {
			errSeen[msg] = true
			res.Errors = append(res.Errors, msg)
		}
	}
	deleteNeighbor := func(iface, ip string) bool {
		if iface == "" || ip == "" {
			return false
		}
		key := iface + "|" + ip
		if activeNeigh[key] || attemptedDel[key] || !kernelHasNeigh[key] {
			return false
		}
		attemptedDel[key] = true
		out, err := c.RunCommand(c.CmdTimeout, "ip", "neigh", "del", ip, "dev", iface)
		if err != nil {
			if isBenignNeighDeleteError(out, err) {
				return true
			}
			recordErr(fmt.Sprintf("ip neigh del %s dev %s: %v", ip, iface, err))
			return false
		}
		res.FlushedNeighbors++
		return true
	}

	leaseIndex := map[string]domain.FlushedTetherLease{}
	for _, existing := range inputs.FlushedLeases {
		leaseIndex[flushedLeaseKey(existing.MAC, existing.IP, existing.LeaseExpires)] = existing
	}

	for _, cl := range disconnected {
		removed := false
		if deleteNeighbor(cl.Interface, cl.IP) {
			removed = true
		}
		if deleteNeighbor(cl.Interface, cl.IPv6) {
			removed = true
		}
		if cl.MAC != "" && cl.IP != "" && (cl.LeaseExpires != "" || sliceHasString(cl.Sources, "dhcp_lease")) {
			lKey := flushedLeaseKey(cl.MAC, cl.IP, cl.LeaseExpires)
			if _, exists := leaseIndex[lKey]; !exists {
				leaseIndex[lKey] = domain.FlushedTetherLease{
					MAC:          strings.ToLower(strings.TrimSpace(cl.MAC)),
					IP:           strings.TrimSpace(cl.IP),
					LeaseExpires: strings.TrimSpace(cl.LeaseExpires),
					FlushedAt:    now.Unix(),
				}
				res.FlushedLeases++
			}
			removed = true
		}
		if removed {
			res.RemovedCount++
		}
	}

	// Also purge raw FAILED/INCOMPLETE neighbor ghosts on active tethering interfaces that discovery already hid.
	for _, n := range parsed.neighEntries {
		meta, ok := ifaces[n.Device]
		if !ok || n.IP == meta.SelfIP || n.IsRouter {
			continue
		}
		if n.State == "FAILED" || n.State == "INCOMPLETE" {
			deleteNeighbor(n.Device, n.IP)
		}
	}
	for _, a := range parsed.arpEntries {
		meta, ok := ifaces[a.Device]
		if !ok || a.IP == meta.SelfIP {
			continue
		}
		if !a.Complete {
			deleteNeighbor(a.Device, a.IP)
		}
	}

	if c.FlushedLeasesFile != "" {
		mergedLeases := make([]domain.FlushedTetherLease, 0, len(leaseIndex))
		for _, fl := range leaseIndex {
			mergedLeases = append(mergedLeases, fl)
		}
		sort.Slice(mergedLeases, func(i, j int) bool {
			if mergedLeases[i].IP != mergedLeases[j].IP {
				return mergedLeases[i].IP < mergedLeases[j].IP
			}
			return mergedLeases[i].MAC < mergedLeases[j].MAC
		})
		if err := saveFlushedLeases(c.FlushedLeasesFile, mergedLeases); err != nil {
			recordErr(fmt.Sprintf("save flushed leases: %v", err))
		}
	}

	res.Snapshot = DiscoverTetherClients(cfg)
	return res
}

func collectTetherDiscoveryInputs(c TetherDiscoveryConfig) TetherRawInputs {
	inputs := TetherRawInputs{
		Now:           c.Now(),
		DefaultRoutes: ReadDefaultRouteInterfaces(c.ProcNetRoutePath),
		DevInterfaces: readAllProcNetDev(c.ProcNetDevPath),
		SysNetStates:  readSysClassNet(c.SysClassNetDir),
		HostapdSTAOut: map[string]string{},
	}

	if data, err := os.ReadFile(c.ProcNetArpPath); err == nil {
		inputs.ProcArpOut = string(data)
	}
	inputs.DHCPLeasesRaw = readMatchedDHCPLeases(c.DHCPLeaseGlobs)

	if out, err := c.RunCommand(c.CmdTimeout, "ip", "-o", "link", "show"); err == nil {
		inputs.IPLinkOut = out
	}
	if out, err := c.RunCommand(c.CmdTimeout, "ip", "-o", "-4", "addr", "show"); err == nil {
		inputs.IPAddrOut = out
	}
	if out, err := c.RunCommand(c.CmdTimeout, "ip", "neigh", "show"); err == nil {
		inputs.IPNeighOut = out
	}

	if out, err := c.RunCommand(c.CmdTimeout, "iw", "dev"); err == nil && strings.TrimSpace(out) != "" {
		inputs.IWDevOut = out
	}

	if hasAnyCandidateHotspot(inputs) {
		inputs.HostapdSTAOut = probeHostapdClients(c)
	}
	return inputs
}

func readAllProcNetDev(path string) map[string]NetIfCounters {
	out := map[string]NetIfCounters{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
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
		rx, _ := strconv.ParseUint(fields[0], 10, 64)
		tx, _ := strconv.ParseUint(fields[8], 10, 64)
		out[ifName] = NetIfCounters{Rx: rx, Tx: tx}
	}
	return out
}

func readSysClassNet(dir string) map[string]SysNetInfo {
	out := map[string]SysNetInfo{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "" || name == "lo" {
			continue
		}
		up := false
		if flagsData, err := os.ReadFile(filepath.Join(dir, name, "flags")); err == nil {
			flagsStr := strings.TrimPrefix(strings.TrimSpace(string(flagsData)), "0x")
			if flags, err := strconv.ParseUint(flagsStr, 16, 64); err == nil && (flags&0x1) != 0 {
				up = true
			}
		}
		if !up {
			if opData, err := os.ReadFile(filepath.Join(dir, name, "operstate")); err == nil {
				state := strings.ToLower(strings.TrimSpace(string(opData)))
				// Android ap0/rndis0 often report operstate "unknown" while carrying IP traffic cleanly.
				if state == "up" {
					up = true
				}
			}
		}
		out[name] = SysNetInfo{Up: up}
	}
	return out
}

func readMatchedDHCPLeases(globs []string) []string {
	seenPaths := map[string]bool{}
	var contents []string
	for _, pattern := range globs {
		if pattern == "" {
			continue
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			if info, statErr := os.Stat(pattern); statErr == nil && !info.IsDir() {
				matches = []string{pattern}
			} else {
				continue
			}
		}
		for _, path := range matches {
			if seenPaths[path] {
				continue
			}
			seenPaths[path] = true
			info, err := os.Stat(path)
			if err != nil || info.IsDir() || info.Size() > 512*1024 {
				continue
			}
			if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
				contents = append(contents, string(data))
			}
		}
	}
	return contents
}

func hasAnyCandidateHotspot(in TetherRawInputs) bool {
	check := func(name string) bool {
		return hasAnyPrefix(name, "ap", "swlan", "softap", "uap", "wlan")
	}
	for name := range in.SysNetStates {
		if check(name) {
			return true
		}
	}
	for name := range in.DevInterfaces {
		if check(name) {
			return true
		}
	}
	for _, haystack := range []string{in.IPLinkOut, in.IPAddrOut, in.ProcArpOut, in.IPNeighOut, in.IWDevOut} {
		for _, kw := range []string{"ap", "swlan", "softap", "uap", "wlan"} {
			if strings.Contains(haystack, kw) {
				return true
			}
		}
	}
	return false
}

func findHostapdBinary(candidates []string) string {
	for _, bin := range candidates {
		if bin == "" {
			continue
		}
		if strings.ContainsRune(bin, '/') || strings.ContainsRune(bin, filepath.Separator) {
			if info, err := os.Stat(bin); err == nil && !info.IsDir() {
				return bin
			}
			continue
		}
		if resolved, err := exec.LookPath(bin); err == nil {
			return resolved
		}
	}
	return ""
}

func probeHostapdClients(c TetherDiscoveryConfig) map[string]string {
	out := map[string]string{}
	bin := findHostapdBinary(c.HostapdBins)
	if bin == "" {
		return out
	}

	probedAnySocket := false
	for _, dir := range c.HostapdDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			ifName := entry.Name()
			if ifName == "" || strings.HasPrefix(ifName, ".") || strings.Contains(ifName, "wpa_ctrl") {
				continue
			}
			if res, err := c.RunCommand(c.CmdTimeout, bin, "-p", dir, "-i", ifName, "list_sta"); err == nil && strings.TrimSpace(res) != "" {
				out[ifName] = res
				probedAnySocket = true
			}
		}
	}
	if !probedAnySocket {
		if res, err := c.RunCommand(c.CmdTimeout, bin, "list_sta"); err == nil && strings.TrimSpace(res) != "" {
			out[""] = res
		}
	}
	return out
}

type parsedTetherInputs struct {
	apModes      map[string]bool
	linkUP       map[string]bool
	ipAddrs      map[string]ipAddrInfo
	arpEntries   []ArpEntry
	neighEntries []NeighEntry
	leases       []DHCPLease
}

func parseTetherDiscoveryInputs(in TetherRawInputs, now time.Time) parsedTetherInputs {
	apModes := ParseIWDevAP(in.IWDevOut)
	for ifName := range in.HostapdSTAOut {
		if ifName != "" {
			apModes[ifName] = true
		}
	}

	var leases []DHCPLease
	for _, rawLease := range in.DHCPLeasesRaw {
		leases = append(leases, ParseDHCPLeases(rawLease, now)...)
	}

	return parsedTetherInputs{
		apModes:      apModes,
		linkUP:       ParseIPLinkUp(in.IPLinkOut),
		ipAddrs:      ParseIPv4Addrs(in.IPAddrOut),
		arpEntries:   ParseProcNetArp(in.ProcArpOut),
		neighEntries: ParseIPNeigh(in.IPNeighOut),
		leases:       leases,
	}
}

// DiscoverTetherClientsFromRaw fuses raw interface, ARP, neighbor, DHCP, and hostapd outputs into sorted client telemetry.
func DiscoverTetherClientsFromRaw(in TetherRawInputs) domain.TetherClientsSnapshot {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}

	parsed := parseTetherDiscoveryInputs(in, now)
	ifaces := resolveTetherInterfaces(in, parsed.apModes, parsed.linkUP, parsed.ipAddrs, parsed.arpEntries, parsed.neighEntries, parsed.leases)
	clients := mergeTetherClients(ifaces, parsed.arpEntries, parsed.neighEntries, parsed.leases, in.HostapdSTAOut, in.FlushedLeases)

	ifaceList := make([]domain.TetherInterface, 0, len(ifaces))
	countsByIface := map[string]int{}
	hotspotCount := 0
	usbCount := 0
	for _, cl := range clients {
		countsByIface[cl.Interface]++
		if cl.Type == "usb" {
			usbCount++
		} else {
			hotspotCount++
		}
	}
	for _, meta := range ifaces {
		ifaceList = append(ifaceList, domain.TetherInterface{
			Name:        meta.Name,
			Type:        meta.Type,
			IP:          meta.CIDR,
			Up:          meta.Up,
			ClientCount: countsByIface[meta.Name],
		})
	}
	sortTetherInterfaces(ifaceList)

	return domain.TetherClientsSnapshot{
		Interfaces:   ifaceList,
		Clients:      clients,
		HotspotCount: hotspotCount,
		USBCount:     usbCount,
		TotalCount:   len(clients),
		ScannedAt:    now.Format("2006-01-02 15:04:05"),
	}
}

func resolveTetherInterfaces(
	in TetherRawInputs,
	apModes map[string]bool,
	linkUP map[string]bool,
	ipAddrs map[string]ipAddrInfo,
	arpEntries []ArpEntry,
	neighEntries []NeighEntry,
	leases []DHCPLease,
) map[string]ifaceNetMeta {
	candidates := map[string]bool{}
	for name := range in.SysNetStates {
		candidates[name] = true
	}
	for name := range in.DevInterfaces {
		candidates[name] = true
	}
	for name := range linkUP {
		candidates[name] = true
	}
	for name := range ipAddrs {
		candidates[name] = true
	}
	for _, a := range arpEntries {
		if a.Device != "" {
			candidates[a.Device] = true
		}
	}
	for _, n := range neighEntries {
		if n.Device != "" {
			candidates[n.Device] = true
		}
	}
	for name := range apModes {
		if name != "" {
			candidates[name] = true
		}
	}

	resolved := map[string]ifaceNetMeta{}
	for name := range candidates {
		if isIgnoredTetherInterface(name) {
			continue
		}
		addr := ipAddrs[name]
		sysInfo, hasSys := in.SysNetStates[name]
		isUp := linkUP[name] || (hasSys && sysInfo.Up) || addr.CIDR != ""

		kind := classifyCandidateInterface(name, isUp, in.DefaultRoutes[name], apModes[name], addr, leases, arpEntries, neighEntries)
		if kind == "" {
			continue
		}
		resolved[name] = ifaceNetMeta{
			Name:   name,
			Type:   kind,
			Up:     isUp,
			CIDR:   addr.CIDR,
			IPNet:  addr.Net,
			SelfIP: addr.SelfIP,
			IsAP:   apModes[name],
		}
	}
	// On Qualcomm Dual-Band / Bridged SoftAP (ap_br_wlan2 + slave wlan2), keep the bridge interface
	// and drop unaddressed slave entries so we don't render duplicate phantom hotspot badges.
	for name, meta := range resolved {
		if strings.HasPrefix(name, "ap_br_") {
			slave := strings.TrimPrefix(name, "ap_br_")
			if slaveMeta, hasSlave := resolved[slave]; hasSlave && slaveMeta.CIDR == "" && !hasDeviceNeighbor(slave, arpEntries, neighEntries) && meta.Type == "hotspot" {
				delete(resolved, slave)
			}
		}
	}
	return resolved
}

func classifyCandidateInterface(
	name string,
	isUp bool,
	isDefaultRoute bool,
	isAP bool,
	addr ipAddrInfo,
	leases []DHCPLease,
	arpEntries []ArpEntry,
	neighEntries []NeighEntry,
) string {
	if isDefaultRoute {
		return ""
	}
	hasEvidence := isUp || addr.CIDR != "" || isAP || hasDeviceNeighbor(name, arpEntries, neighEntries)
	if hasAnyPrefix(name, "ap", "swlan", "softap", "uap") {
		if hasEvidence {
			return "hotspot"
		}
		return ""
	}
	if hasAnyPrefix(name, "rndis", "usb", "ncm", "ecm") {
		if hasEvidence {
			return "usb"
		}
		return ""
	}
	if strings.HasPrefix(name, "wlan") {
		if isAP || (name != "wlan0" && isUp) {
			return "hotspot"
		}
		if addr.Net != nil && (leaseMatchesNet(leases, addr.Net) || isClassicAndroidSoftAPSubnet(addr.SelfIP)) {
			return "hotspot"
		}
		for _, a := range arpEntries {
			if a.Device == name && isClassicAndroidSoftAPSubnet(a.IP) {
				return "hotspot"
			}
		}
		for _, n := range neighEntries {
			if n.Device == name && isClassicAndroidSoftAPSubnet(n.IP) {
				return "hotspot"
			}
		}
		return ""
	}
	if strings.HasPrefix(name, "eth") {
		if isUp && (addr.CIDR != "" || hasDeviceNeighbor(name, arpEntries, neighEntries)) {
			return "usb"
		}
	}
	return ""
}

func isIgnoredTetherInterface(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	return hasAnyPrefix(
		name,
		"rmnet", "ccmni", "pdp", "dummy", "ifb", "tun", "tap", "wg",
		"p2p", "clat", "sit", "ip6tnl", "tunl", "ip_vti", "ip6_vti",
		"gre", "erspan", "teql", "bond", "veth", "br-", "r_rmnet", "wifi-aware",
	)
}

func hasAnyPrefix(name string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func isClassicAndroidSoftAPSubnet(ip string) bool {
	return strings.HasPrefix(ip, "192.168.43.") || strings.HasPrefix(ip, "192.168.137.")
}

func leaseMatchesNet(leases []DHCPLease, ipNet *net.IPNet) bool {
	if ipNet == nil {
		return false
	}
	for _, l := range leases {
		if ip := parseIPv4Strict(l.IP); ip != nil && ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

func hasDeviceNeighbor(ifName string, arp []ArpEntry, neigh []NeighEntry) bool {
	for _, a := range arp {
		if a.Device == ifName {
			return true
		}
	}
	for _, n := range neigh {
		if n.Device == ifName {
			return true
		}
	}
	return false
}

type ipAddrInfo struct {
	CIDR   string
	SelfIP string
	Net    *net.IPNet
}

// ParseIPLinkUp extracts interface names with UP or LOWER_UP flags from `ip -o link show`.
func ParseIPLinkUp(data string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(data, "\n") {
		colonIdx := strings.Index(line, ":")
		if colonIdx == -1 {
			continue
		}
		rest := line[colonIdx+1:]
		secondColon := strings.Index(rest, ":")
		if secondColon == -1 {
			continue
		}
		ifName := strings.TrimSpace(rest[:secondColon])
		if atIdx := strings.Index(ifName, "@"); atIdx != -1 {
			ifName = ifName[:atIdx]
		}
		if ifName == "" || ifName == "lo" {
			continue
		}
		if strings.Contains(rest, "state UP") || strings.Contains(rest, "<UP") || strings.Contains(rest, ",UP") {
			out[ifName] = true
		}
	}
	return out
}

// ParseIPv4Addrs parses interface CIDRs from `ip -o -4 addr show`.
func ParseIPv4Addrs(data string) map[string]ipAddrInfo {
	out := map[string]ipAddrInfo{}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		ifName := fields[1]
		if atIdx := strings.Index(ifName, "@"); atIdx != -1 {
			ifName = ifName[:atIdx]
		}
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "inet" {
				ip, ipNet, err := net.ParseCIDR(fields[i+1])
				if err == nil && ip.To4() != nil {
					if _, exists := out[ifName]; !exists {
						out[ifName] = ipAddrInfo{
							CIDR:   fields[i+1],
							SelfIP: ip.String(),
							Net:    ipNet,
						}
					}
				}
				break
			}
		}
	}
	return out
}

// ParseIWDevAP parses `iw dev` output to find interfaces operating in AP mode.
func ParseIWDevAP(data string) map[string]bool {
	out := map[string]bool{}
	curIface := ""
	for _, rawLine := range strings.Split(data, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) >= 2 && fields[0] == "Interface" {
			curIface = fields[1]
			continue
		}
		if curIface != "" && len(fields) >= 2 && fields[0] == "type" && strings.EqualFold(fields[1], "AP") {
			out[curIface] = true
		}
	}
	return out
}

// ParseProcNetArp parses Linux /proc/net/arp rows into structured ArpEntry records.
func ParseProcNetArp(data string) []ArpEntry {
	var out []ArpEntry
	lines := strings.Split(data, "\n")
	for idx, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if idx == 0 && strings.EqualFold(fields[0], "IP") {
			continue
		}
		ip := parseIPv4Strict(fields[0])
		if ip == nil {
			continue
		}
		flagsVal, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(fields[2]), "0x"), 16, 64)
		if err != nil {
			continue
		}
		mac := NormalizeMAC(fields[3])
		dev := fields[5]
		if dev == "" || dev == "*" || mac == "" {
			continue
		}
		out = append(out, ArpEntry{
			IP:       ip.String(),
			Complete: (flagsVal & 0x2) != 0,
			MAC:      mac,
			Device:   dev,
		})
	}
	return out
}

// ParseIPNeigh parses `ip neigh show` output into structured NeighEntry records.
func ParseIPNeigh(data string) []NeighEntry {
	var out []NeighEntry
	knownStates := map[string]bool{
		"REACHABLE": true, "STALE": true, "DELAY": true, "PROBE": true,
		"PERMANENT": true, "INCOMPLETE": true, "FAILED": true, "NOARP": true,
	}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		rawIP := fields[0]
		if pct := strings.Index(rawIP, "%"); pct != -1 {
			rawIP = rawIP[:pct]
		}
		ip := net.ParseIP(rawIP)
		if ip == nil || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		entry := NeighEntry{
			IP:     ip.String(),
			IsIPv6: ip.To4() == nil,
		}
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "dev":
				if i+1 < len(fields) {
					entry.Device = fields[i+1]
					i++
				}
			case "lladdr":
				if i+1 < len(fields) {
					entry.MAC = NormalizeMAC(fields[i+1])
					i++
				}
			case "router":
				entry.IsRouter = true
			default:
				up := strings.ToUpper(fields[i])
				if knownStates[up] {
					entry.State = up
				}
			}
		}
		if entry.Device != "" && (entry.MAC != "" || entry.State != "") {
			out = append(out, entry)
		}
	}
	return out
}

// ParseDHCPLeases parses dnsmasq-compatible lease lines while filtering expired records.
func ParseDHCPLeases(data string, now time.Time) []DHCPLease {
	var out []DHCPLease
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if expiry > 0 && expiry <= now.Unix() {
			continue
		}
		mac := NormalizeMAC(fields[1])
		ip := parseIPv4Strict(fields[2])
		if mac == "" || ip == nil {
			continue
		}
		host := strings.TrimSpace(fields[3])
		if host == "*" {
			host = ""
		}
		expStr := "Static"
		if expiry > 0 {
			expStr = time.Unix(expiry, 0).Local().Format("2006-01-02 15:04:05")
		}
		out = append(out, DHCPLease{
			MAC:          mac,
			IP:           ip.String(),
			Hostname:     host,
			LeaseExpires: expStr,
		})
	}
	return out
}

// NormalizeMAC returns lowercase colon-separated EUI-48 MAC, or empty string for invalid/zero/broadcast addresses.
func NormalizeMAC(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return ""
	}
	norm := strings.ToLower(hw.String())
	if norm == "00:00:00:00:00:00" || norm == "ff:ff:ff:ff:ff:ff" {
		return ""
	}
	return norm
}

func parseIPv4Strict(raw string) net.IP {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return nil
	}
	return ip.To4()
}

type clientRecord struct {
	client            domain.TetherClient
	hasSrc            map[string]bool
	priority          int
	suppressedOffline bool
}

func addSource(r *clientRecord, src string) {
	if !r.hasSrc[src] {
		r.hasSrc[src] = true
		r.client.Sources = append(r.client.Sources, src)
	}
}

func sliceHasString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func flushedLeaseKey(mac, ip, exp string) string {
	return strings.ToLower(strings.TrimSpace(mac)) + "|" + strings.TrimSpace(ip) + "|" + strings.TrimSpace(exp)
}

func isBenignNeighDeleteError(out string, err error) bool {
	msg := strings.ToLower(out + " " + err.Error())
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
		msg += " " + strings.ToLower(string(exitErr.Stderr))
	}
	return strings.Contains(msg, "no such file") || strings.Contains(msg, "no such process")
}

func loadAndPruneFlushedLeases(path string, now time.Time) ([]domain.FlushedTetherLease, bool) {
	if path == "" {
		return nil, false
	}
	flushedLeasesMu.Lock()
	defer flushedLeasesMu.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var loaded []domain.FlushedTetherLease
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, false
	}
	if now.IsZero() {
		now = time.Now()
	}
	kept := make([]domain.FlushedTetherLease, 0, len(loaded))
	changed := false
	seen := map[string]bool{}
	for _, fl := range loaded {
		fl.MAC = NormalizeMAC(fl.MAC)
		fl.IP = strings.TrimSpace(fl.IP)
		fl.LeaseExpires = strings.TrimSpace(fl.LeaseExpires)
		if fl.MAC == "" || fl.IP == "" {
			changed = true
			continue
		}
		expired := false
		if fl.LeaseExpires != "" && !strings.EqualFold(fl.LeaseExpires, "Static") {
			if expTime, err := time.ParseInLocation("2006-01-02 15:04:05", fl.LeaseExpires, now.Location()); err == nil {
				if !expTime.After(now) {
					expired = true
				}
			} else if fl.FlushedAt > 0 && now.Unix()-fl.FlushedAt > 24*3600 {
				expired = true
			}
		} else if fl.FlushedAt > 0 && now.Unix()-fl.FlushedAt > 24*3600 {
			expired = true
		}
		if expired {
			changed = true
			continue
		}
		key := flushedLeaseKey(fl.MAC, fl.IP, fl.LeaseExpires)
		if seen[key] {
			changed = true
			continue
		}
		seen[key] = true
		kept = append(kept, fl)
	}
	return kept, changed
}

func saveFlushedLeases(path string, leases []domain.FlushedTetherLease) error {
	if path == "" {
		return nil
	}
	flushedLeasesMu.Lock()
	defer flushedLeasesMu.Unlock()

	if len(leases) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(leases, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func clearReactivatedFlushedLeases(flushed []domain.FlushedTetherLease, clients []domain.TetherClient) ([]domain.FlushedTetherLease, bool) {
	if len(flushed) == 0 {
		return flushed, false
	}
	activeKeys := map[string]bool{}
	for _, cl := range clients {
		if cl.Status == "Active" && cl.MAC != "" && cl.IP != "" {
			activeKeys[flushedLeaseKey(cl.MAC, cl.IP, cl.LeaseExpires)] = true
			activeKeys[flushedLeaseKey(cl.MAC, cl.IP, "")] = true
		}
	}
	kept := make([]domain.FlushedTetherLease, 0, len(flushed))
	removed := false
	for _, fl := range flushed {
		if activeKeys[flushedLeaseKey(fl.MAC, fl.IP, fl.LeaseExpires)] || activeKeys[flushedLeaseKey(fl.MAC, fl.IP, "")] {
			removed = true
			continue
		}
		kept = append(kept, fl)
	}
	return kept, removed
}

func mergeTetherClients(
	ifaces map[string]ifaceNetMeta,
	arpEntries []ArpEntry,
	neighEntries []NeighEntry,
	leases []DHCPLease,
	hostapdSTAOut map[string]string,
	flushedLeases []domain.FlushedTetherLease,
) []domain.TetherClient {
	records := map[string]*clientRecord{}
	macToKeys := map[string][]string{}
	suppressed := map[string]bool{}
	for _, fl := range flushedLeases {
		suppressed[flushedLeaseKey(fl.MAC, fl.IP, fl.LeaseExpires)] = true
	}

	getOrCreate := func(iface, mac, ip string) *clientRecord {
		key := iface + "|"
		if mac != "" {
			key += "mac:" + mac
		} else {
			key += "ip:" + ip
		}
		if rec, ok := records[key]; ok {
			if rec.client.IP == "" && ip != "" {
				rec.client.IP = ip
			}
			if rec.client.MAC == "" && mac != "" {
				rec.client.MAC = mac
			}
			return rec
		}
		meta := ifaces[iface]
		rec := &clientRecord{
			client: domain.TetherClient{
				IP:        ip,
				MAC:       mac,
				Interface: iface,
				Type:      meta.Type,
				Sources:   []string{},
			},
			hasSrc: map[string]bool{},
		}
		records[key] = rec
		if mac != "" {
			macToKeys[mac] = append(macToKeys[mac], key)
		}
		return rec
	}

	applyState := func(rec *clientRecord, state, status string, prio int) {
		if prio > rec.priority {
			rec.priority = prio
			rec.client.State = state
			rec.client.Status = status
		}
	}
	forceState := func(rec *clientRecord, state, status string, prio int) {
		rec.priority = prio
		rec.client.State = state
		rec.client.Status = status
	}

	// 1. Ingest /proc/net/arp entries as baseline fallback (priority <= 2 so ip neigh refines REACHABLE vs STALE/FAILED).
	for _, a := range arpEntries {
		meta, ok := ifaces[a.Device]
		if !ok || a.IP == meta.SelfIP {
			continue
		}
		rec := getOrCreate(a.Device, a.MAC, a.IP)
		addSource(rec, "arp")
		if a.Complete {
			applyState(rec, "REACHABLE", "Active", 2)
		} else {
			applyState(rec, "INCOMPLETE", "Idle", 1)
		}
	}

	// 2. Ingest `ip neigh show` IPv4 first, then fold IPv6 link-local onto matching MACs.
	for _, passV6 := range []bool{false, true} {
		for _, n := range neighEntries {
			if n.IsIPv6 != passV6 {
				continue
			}
			meta, ok := ifaces[n.Device]
			if !ok || n.IP == meta.SelfIP {
				continue
			}
			if passV6 {
				if n.MAC != "" {
					if rec, exists := records[n.Device+"|mac:"+n.MAC]; exists {
						if rec.client.IPv6 == "" {
							rec.client.IPv6 = n.IP
						}
						addSource(rec, "ip_neigh")
						continue
					}
				}
				// Skip standalone link-local router/failed IPv6 rows when no MAC or when failed.
				if n.IsRouter || n.MAC == "" || n.State == "FAILED" || n.State == "INCOMPLETE" {
					continue
				}
			}

			var rec *clientRecord
			if n.IsIPv6 {
				rec = getOrCreate(n.Device, n.MAC, "")
				if rec.client.IPv6 == "" {
					rec.client.IPv6 = n.IP
				}
			} else {
				rec = getOrCreate(n.Device, n.MAC, n.IP)
			}
			addSource(rec, "ip_neigh")
			switch n.State {
			case "REACHABLE", "DELAY", "PROBE", "PERMANENT":
				applyState(rec, n.State, "Active", 5)
			case "STALE":
				applyState(rec, "STALE", "Idle", 3)
			case "FAILED", "INCOMPLETE":
				if rec.priority <= 2 {
					forceState(rec, n.State, "Offline", 2)
				}
			default:
				applyState(rec, n.State, "Idle", 3)
			}
		}
	}

	// 3. Ingest hostapd STA associations (detects quiet/sleeping Wi-Fi clients cleanly above STALE).
	var defaultHotspotIface string
	for name, meta := range ifaces {
		if meta.Type == "hotspot" && (defaultHotspotIface == "" || name < defaultHotspotIface) {
			defaultHotspotIface = name
		}
	}
	for ifName, rawOut := range hostapdSTAOut {
		targetIface := ifName
		if targetIface == "" {
			targetIface = defaultHotspotIface
		}
		if _, ok := ifaces[targetIface]; !ok {
			continue
		}
		for _, line := range strings.Split(rawOut, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			mac := NormalizeMAC(fields[0])
			if mac == "" {
				continue
			}
			rec := getOrCreate(targetIface, mac, "")
			addSource(rec, "hostapd")
			if rec.priority < 4 {
				applyState(rec, "ASSOCIATED", "Active", 4)
			}
		}
	}

	// 4. Merge non-expired DHCP leases and add active subnet-matched leases missing from ARP (excluding flushed ones).
	for _, l := range leases {
		matched := false
		lKey := flushedLeaseKey(l.MAC, l.IP, l.LeaseExpires)
		for _, key := range macToKeys[l.MAC] {
			rec := records[key]
			if rec.client.Hostname == "" && l.Hostname != "" {
				rec.client.Hostname = l.Hostname
			}
			if rec.client.LeaseExpires == "" {
				rec.client.LeaseExpires = l.LeaseExpires
			}
			if rec.client.IP == "" {
				rec.client.IP = l.IP
			}
			if rec.client.Status == "Offline" && !rec.hasSrc["hostapd"] && suppressed[lKey] {
				rec.suppressedOffline = true
			}
			addSource(rec, "dhcp_lease")
			matched = true
		}
		if matched {
			continue
		}
		if suppressed[lKey] {
			continue
		}
		leaseIP := parseIPv4Strict(l.IP)
		if leaseIP == nil {
			continue
		}
		for ifName, meta := range ifaces {
			if !meta.Up || meta.IPNet == nil || l.IP == meta.SelfIP {
				continue
			}
			if meta.IPNet.Contains(leaseIP) {
				rec := getOrCreate(ifName, l.MAC, l.IP)
				if rec.client.Hostname == "" {
					rec.client.Hostname = l.Hostname
				}
				rec.client.LeaseExpires = l.LeaseExpires
				addSource(rec, "dhcp_lease")
				applyState(rec, "LEASE", "Lease", 1)
				break
			}
		}
	}

	// Filter dead FAILED/INCOMPLETE neighbor ghosts unless confirmed by hostapd or non-flushed DHCP lease.
	out := make([]domain.TetherClient, 0, len(records))
	for _, rec := range records {
		if rec.suppressedOffline {
			continue
		}
		if rec.client.Status == "Offline" && !rec.hasSrc["hostapd"] && !rec.hasSrc["dhcp_lease"] {
			continue
		}
		if rec.client.Status == "" {
			rec.client.Status = "Idle"
		}
		if rec.client.State == "" {
			rec.client.State = "UNKNOWN"
		}
		sort.Strings(rec.client.Sources)
		out = append(out, rec.client)
	}

	statusRank := map[string]int{"Active": 0, "Idle": 1, "Lease": 2, "Offline": 3}
	sort.Slice(out, func(i, j int) bool {
		if statusRank[out[i].Status] != statusRank[out[j].Status] {
			return statusRank[out[i].Status] < statusRank[out[j].Status]
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].Interface != out[j].Interface {
			return out[i].Interface < out[j].Interface
		}
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}

// FormatTetherClientsSummary returns a human-readable CLI summary of connected tethering clients.
func FormatTetherClientsSummary(snap domain.TetherClientsSnapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Tethered Clients (%s): total=%d hotspot=%d usb=%d\n",
		snap.ScannedAt, snap.TotalCount, snap.HotspotCount, snap.USBCount)
	if len(snap.Interfaces) > 0 {
		b.WriteString("Interfaces:\n")
		for _, iface := range snap.Interfaces {
			state := "down"
			if iface.Up {
				state = "up"
			}
			addr := iface.IP
			if addr == "" {
				addr = "-"
			}
			fmt.Fprintf(&b, "  - %-8s %-7s %-18s (%s, %d clients)\n",
				iface.Name, iface.Type, addr, state, iface.ClientCount)
		}
	}
	if len(snap.Clients) == 0 {
		b.WriteString("No connected hotspot or USB tethering clients detected.\n")
		return b.String()
	}
	b.WriteString("Clients:\n")
	for _, cl := range snap.Clients {
		name := cl.Hostname
		if name == "" {
			name = "Unnamed"
		}
		ip := cl.IP
		if ip == "" {
			ip = cl.IPv6
		}
		if ip == "" {
			ip = "-"
		}
		mac := cl.MAC
		if mac == "" {
			mac = "-"
		}
		fmt.Fprintf(&b, "  - %-15s  %-17s  %-8s  %-7s  %-7s  %s [%s]\n",
			ip, mac, cl.Interface, cl.Type, cl.Status, name, strings.Join(cl.Sources, ","))
	}
	return b.String()
}
