package app

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/sys"
	"passwall-droid/internal/xray"
)

var (
	startupDelayMu        sync.Mutex
	startupDelayCancel    chan struct{}
	DefaultDelayScheduler = NewDelayScheduler()
	kernelTproxyDetected  bool
)

func resolveEffectiveTproxy(st PanelState) bool {
	switch st.Forwarding.EffectiveProxyMethod() {
	case "tproxy":
		return true
	case "redirect":
		return false
	default:
		return kernelTproxyDetected
	}
}

// NewDelayScheduler creates a scheduler tracker for Passwall auto stop/start/restart tasks.
func NewDelayScheduler() *DelayScheduler {
	return &DelayScheduler{
		lastSlot: map[string]string{},
	}
}

// DelayScheduler evaluates scheduled auto-stop, auto-start, and auto-restart triggers without duplicate firing.
type DelayScheduler struct {
	mu              sync.Mutex
	lastSlot        map[string]string
	lastLoopAt      time.Time
	lastLoopHours   int
	lastRestartMode string
}

// ResetBaseline clears cached slot markers and resets the loop interval anchor to now.
func (s *DelayScheduler) ResetBaseline(now time.Time) {
	s.mu.Lock()
	s.lastSlot = map[string]string{}
	s.lastLoopAt = now
	s.lastLoopHours = 0
	s.lastRestartMode = ""
	s.mu.Unlock()
}

// Evaluate returns due actions ("stop", "start", "restart") for cfg at timestamp now.
func (s *DelayScheduler) Evaluate(cfg domain.DelayConfig, now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.lastSlot == nil {
		s.lastSlot = map[string]string{}
	}

	var due []string
	slotNow := now.Format("2006-01-02 15:04")
	curWeek := strconv.Itoa(int(now.Weekday()))

	checkWeekSchedule := func(action, weekMode, timeMode string) {
		if weekMode == "" || weekMode == "8" {
			return
		}
		if weekMode != "7" && weekMode != curWeek {
			return
		}
		_, h, m, ok := domain.NormalizeScheduleTime(timeMode)
		if !ok || now.Hour() != h || now.Minute() != m {
			return
		}
		if s.lastSlot[action] != slotNow {
			s.lastSlot[action] = slotNow
			due = append(due, action)
		}
	}

	checkWeekSchedule("stop", cfg.StopWeekMode, cfg.StopTimeMode)
	checkWeekSchedule("start", cfg.StartWeekMode, cfg.StartTimeMode)
	checkWeekSchedule("restart", cfg.RestartWeekMode, cfg.RestartTimeMode)

	if cfg.RestartWeekMode == "8" {
		hrs := cfg.EffectiveRestartIntervalHours()
		if s.lastRestartMode != "8" || s.lastLoopHours != hrs || s.lastLoopAt.IsZero() {
			s.lastRestartMode = "8"
			s.lastLoopHours = hrs
			s.lastLoopAt = now
		} else if !now.Before(s.lastLoopAt.Add(time.Duration(hrs) * time.Hour)) {
			s.lastLoopAt = now
			due = append(due, "restart")
		}
	} else {
		s.lastRestartMode = cfg.RestartWeekMode
		s.lastLoopHours = 0
		s.lastLoopAt = time.Time{}
	}

	return due
}

func cancelStartupDelay() {
	startupDelayMu.Lock()
	if startupDelayCancel != nil {
		close(startupDelayCancel)
		startupDelayCancel = nil
	}
	startupDelayMu.Unlock()
}

// WaitStartupDelay waits seconds before initial boot start unless cancelled manually or interrupted by sigCh.
// Returns true if the delay elapsed normally and startup should proceed.
func WaitStartupDelay(seconds int, sigCh <-chan os.Signal) bool {
	if seconds <= 0 {
		return true
	}
	startupDelayMu.Lock()
	if startupDelayCancel != nil {
		close(startupDelayCancel)
	}
	cancelCh := make(chan struct{})
	startupDelayCancel = cancelCh
	startupDelayMu.Unlock()

	defer func() {
		startupDelayMu.Lock()
		if startupDelayCancel == cancelCh {
			startupDelayCancel = nil
		}
		startupDelayMu.Unlock()
	}()

	log.Printf("[passwall-droid] Delay Start active: waiting %ds before starting proxy engine...", seconds)
	timer := time.NewTimer(time.Duration(seconds) * time.Second)
	defer timer.Stop()

	select {
	case <-timer.C:
		return true
	case <-cancelCh:
		log.Println("[passwall-droid] Delay Start cancelled by manual control action")
		return false
	case <-sigCh:
		return false
	}
}

// DelaySchedulerLoop evaluates configured auto stop, auto start, and auto restart schedules every 15 seconds.
func DelaySchedulerLoop() {
	DefaultDelayScheduler.ResetBaseline(time.Now())
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		st := LoadState()
		actions := DefaultDelayScheduler.Evaluate(st.Delay, time.Now())
		for _, act := range actions {
			switch act {
			case "stop":
				log.Println("[passwall-droid] scheduler: stopping proxy engine (stop automatically)")
				StopProxyEngine()
			case "start":
				log.Println("[passwall-droid] scheduler: starting proxy engine (start automatically)")
				if err := StartProxyEngine(); err != nil {
					log.Printf("[passwall-droid] scheduler start error: %v", err)
				}
			case "restart":
				if active, _ := IsEngineActive(); active {
					log.Println("[passwall-droid] scheduler: restarting proxy engine (restart automatically)")
					if err := RestartEngineIfActive(); err != nil {
						log.Printf("[passwall-droid] scheduler restart error: %v", err)
					}
				}
			}
		}
	}
}

// PrepareRuntimeConfig builds the merged Xray runtime config from BaseConfig and PanelState and writes RuntimeConfig.
func PrepareRuntimeConfig(tproxySupported bool) error {
	raw, err := os.ReadFile(BaseConfig)
	if err != nil {
		raw, err = os.ReadFile(PersistBaseConfig)
	}
	if err != nil {
		return fmt.Errorf("read base config: %v", err)
	}
	finalBytes, err := xray.BuildRuntimeConfig(raw, LoadState(), tproxySupported)
	if err != nil {
		return err
	}
	return os.WriteFile(RuntimeConfig, finalBytes, 0644)
}

// DetectTproxy probes whether the Linux kernel and iptables support TPROXY mangle targets.
func DetectTproxy() bool {
	if data, err := os.ReadFile("/proc/net/ip_tables_targets"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "TPROXY" {
				return true
			}
		}
	}
	if err := sys.RunCmd("iptables", "-t", "mangle", "-N", "PW_PROBE"); err != nil {
		return false
	}
	defer func() {
		sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-F", "PW_PROBE")
		sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-X", "PW_PROBE")
	}()
	return sys.RunCmd("iptables", "-t", "mangle", "-A", "PW_PROBE",
		"-p", "tcp", "-j", "TPROXY", "--on-port", strconv.Itoa(domain.TproxyPort), "--on-ip", "127.0.0.1") == nil
}

func configureKernelAndTether(st PanelState) {
	sys.WriteSysctl("/proc/sys/net/ipv4/ip_forward", "1")
	sys.WriteSysctl("/proc/sys/net/ipv4/ip_nonlocal_bind", "1")
	sys.WriteSysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0")
	sys.WriteSysctl("/proc/sys/net/ipv4/conf/default/rp_filter", "0")
	for _, globAndVal := range []struct {
		pattern string
		val     string
	}{
		{"/proc/sys/net/ipv4/conf/*/rp_filter", "0"},
		{"/proc/sys/net/ipv4/conf/*/route_localnet", "1"},
		{"/proc/sys/net/ipv4/conf/*/send_redirects", "0"},
		{"/proc/sys/net/ipv4/conf/*/accept_redirects", "0"},
	} {
		if matches, err := filepath.Glob(globAndVal.pattern); err == nil {
			for _, m := range matches {
				sys.WriteSysctl(m, globAndVal.val)
			}
		}
	}
	sys.WriteSysctl("/proc/sys/net/ipv4/conf/all/route_localnet", "1")
	sys.WriteSysctl("/proc/sys/net/ipv4/conf/default/route_localnet", "1")

	if st.Forwarding.IsBlockIPv6() {
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6", "1")
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1")
		if matches, err := filepath.Glob("/proc/sys/net/ipv6/conf/*/disable_ipv6"); err == nil {
			for _, m := range matches {
				sys.WriteSysctl(m, "1")
			}
		}
		sys.RunCmdIgnoreErr("ip6tables", "-I", "FORWARD", "1", "-j", "DROP")
		sys.RunCmdIgnoreErr("ip6tables", "-I", "OUTPUT", "1", "-j", "REJECT")
	} else {
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/all/disable_ipv6", "0")
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "0")
		if matches, err := filepath.Glob("/proc/sys/net/ipv6/conf/*/disable_ipv6"); err == nil {
			for _, m := range matches {
				sys.WriteSysctl(m, "0")
			}
		}
		sys.WriteSysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1")
	}

	if st.Forwarding.IsDisableTetherOffload() {
		sys.RunCmdIgnoreErr("settings", "put", "global", "tether_offload_disabled", "1")
		sys.RunCmdIgnoreErr("ndc", "tether", "offload", "set", "false")
		sys.RunCmdIgnoreErr("cmd", "connectivity", "tether", "offload", "set", "false")
	} else {
		sys.RunCmdIgnoreErr("settings", "delete", "global", "tether_offload_disabled")
	}
}

func setupPolicyRouting() error {
	CleanupPolicyRouting()
	if err := sys.RunCmd("ip", "-4", "rule", "add",
		"fwmark", domain.FwMark+"/"+domain.FwMask,
		"lookup", strconv.Itoa(domain.RouteTable),
		"pref", strconv.Itoa(domain.RulePref)); err != nil {
		return err
	}
	return sys.RunCmd("ip", "-4", "route", "add",
		"local", "0.0.0.0/0", "dev", "lo",
		"table", strconv.Itoa(domain.RouteTable))
}

// CleanupPolicyRouting removes Passwall policy routing rules and table entries.
func CleanupPolicyRouting() {
	sys.RunCmdIgnoreErr("ip", "-4", "rule", "del", "fwmark", domain.FwMark+"/"+domain.FwMask, "lookup", strconv.Itoa(domain.RouteTable))
	sys.RunCmdIgnoreErr("ip", "-4", "route", "flush", "table", strconv.Itoa(domain.RouteTable))
}

func policyRoutingActive() bool {
	out, err := exec.Command("ip", "-4", "rule", "show").Output()
	if err != nil {
		return true
	}
	tableNeedle := "lookup " + strconv.Itoa(domain.RouteTable)
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, tableNeedle) {
			return true
		}
	}
	return false
}

func setupDoTBlockIptables(st PanelState) {
	if !st.DNS.IsDNSRedirect() || !st.Forwarding.IsBlockDoT() {
		return
	}
	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset")
	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-p", "udp", "--dport", "853", "-j", "REJECT")
	if st.LocalhostProxy {
		_ = sys.RunCmd("iptables", "-I", "OUTPUT", "1",
			"-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
			"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
			"-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset")
		_ = sys.RunCmd("iptables", "-I", "OUTPUT", "1",
			"-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
			"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
			"-p", "udp", "--dport", "853", "-j", "REJECT")
	}
}

func appendNoRedirPortRules(table, chain string, st PanelState) {
	for _, spec := range []struct {
		proto string
		raw   string
	}{
		{"tcp", st.Forwarding.TCPNoRedirPorts},
		{"udp", st.Forwarding.UDPNoRedirPorts},
	} {
		_, tokens, ok := domain.NormalizePortSpec(spec.raw, "disable")
		if !ok || len(tokens) == 0 {
			continue
		}
		for _, tok := range tokens {
			_ = sys.RunCmd("iptables", "-t", table, "-A", chain, "-p", spec.proto, "--dport", tok, "-j", "RETURN")
		}
	}
}

func setupProxyDropIptables(st PanelState, tproxy bool) {
	if st.ProxyMode == "direct" {
		return
	}
	_, tcpDrop, tcpOK := domain.NormalizePortSpec(st.Forwarding.TCPProxyDropPorts, "disable")
	defaultUDP := "disable"
	if domain.BlockQUIC {
		defaultUDP = "443"
	}
	_, udpDrop, udpOK := domain.NormalizePortSpec(st.Forwarding.UDPProxyDropPorts, defaultUDP)
	if (!tcpOK || len(tcpDrop) == 0) && (!udpOK || len(udpDrop) == 0) {
		return
	}

	if err := sys.RunCmd("iptables", "-N", "PASSWALL_DROP_FWD"); err != nil {
		return
	}
	hasOut := st.LocalhostProxy
	if hasOut {
		if err := sys.RunCmd("iptables", "-N", "PASSWALL_DROP_OUT"); err != nil {
			hasOut = false
		}
	}

	addProtoDrop := func(proto string, tokens []string) {
		for _, tok := range tokens {
			if err := sys.RunCmd("iptables", "-A", "PASSWALL_DROP_FWD", "-p", proto, "--dport", tok, "-j", "REJECT"); err != nil {
				_ = sys.RunCmd("iptables", "-A", "PASSWALL_DROP_FWD", "-p", proto, "--dport", tok, "-j", "DROP")
			}
			if !hasOut {
				continue
			}
			if tproxy {
				if err := sys.RunCmd("iptables", "-A", "PASSWALL_DROP_OUT",
					"-m", "mark", "--mark", domain.FwMark+"/"+domain.FwMask,
					"-p", proto, "--dport", tok, "-j", "REJECT"); err == nil {
					continue
				}
			}
			_ = sys.RunCmd("iptables", "-A", "PASSWALL_DROP_OUT",
				"-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
				"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
				"-p", proto, "--dport", tok, "-j", "REJECT")
		}
	}

	if tcpOK {
		addProtoDrop("tcp", tcpDrop)
	}
	if udpOK {
		addProtoDrop("udp", udpDrop)
	}

	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-j", "PASSWALL_DROP_FWD")
	if hasOut {
		_ = sys.RunCmd("iptables", "-I", "OUTPUT", "1", "-j", "PASSWALL_DROP_OUT")
	}
}

var tetherForwardIfaces = []string{
	"ap+", "wlan+", "swlan+", "softap+", "uap+",
	"rndis+", "usb+", "ncm+", "ecm+", "eth+",
}

func setupSharedInputForwardMasquerade(portStr string) {
	for _, proto := range []string{"tcp", "udp"} {
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", proto, "--dport", portStr, "-j", "ACCEPT")
		_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", proto, "--dport", "1053", "-j", "ACCEPT")
	}
	_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", "9090", "-j", "ACCEPT")

	_ = sys.RunCmd("iptables", "-I", "FORWARD", "1", "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	for i, iface := range tetherForwardIfaces {
		_ = sys.RunCmd("iptables", "-I", "FORWARD", strconv.Itoa(i+2), "-i", iface, "-j", "ACCEPT")
	}

	for _, cidr := range []string{"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8"} {
		_ = sys.RunCmd("iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-s", cidr, "-j", "MASQUERADE")
	}
}

func setupTproxyIptables() error {
	st := LoadState()
	dnsRedirect := st.DNS.IsDNSRedirect()
	tproxyTarget := strconv.Itoa(domain.TproxyPort)
	markSpec := domain.FwMark + "/" + domain.FwMask

	if err := sys.RunCmd("iptables", "-t", "mangle", "-N", "PASSWALL_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "mangle", "-N", "PASSWALL_OUT"); err != nil {
		return err
	}

	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_PRE",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")
	sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-A", "PASSWALL_PRE",
		"-p", "tcp", "-m", "socket", "-j", "ACCEPT")

	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT",
		"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
	_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")
	appendNoRedirPortRules("mangle", "PASSWALL_PRE", st)
	appendNoRedirPortRules("mangle", "PASSWALL_OUT", st)

	for _, proto := range []string{"tcp", "udp"} {
		if dnsRedirect {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_PRE",
				"-p", proto, "--dport", "53",
				"-j", "TPROXY", "--on-port", tproxyTarget, "--on-ip", "127.0.0.1", "--tproxy-mark", markSpec)
		} else {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_PRE",
				"-p", proto, "--dport", "53", "-j", "RETURN")
		}
	}

	sys.RunCmdIgnoreErr("iptables", "-t", "mangle", "-A", "PASSWALL_PRE",
		"-m", "mark", "!", "--mark", markSpec,
		"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN")

	for _, cidr := range domain.BypassCIDRsV4 {
		_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_PRE", "-d", cidr, "-j", "RETURN")
	}

	for _, proto := range []string{"tcp", "udp"} {
		if err := sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_PRE",
			"-p", proto,
			"-j", "TPROXY", "--on-port", tproxyTarget, "--on-ip", "127.0.0.1", "--tproxy-mark", markSpec); err != nil {
			return err
		}
	}

	if !st.LocalhostProxy {
		_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT", "-j", "RETURN")
	} else {
		for _, proto := range []string{"tcp", "udp"} {
			if dnsRedirect {
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT",
					"-p", proto, "--dport", "53",
					"-j", "MARK", "--set-xmark", markSpec)
			} else {
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT",
					"-p", proto, "--dport", "53", "-j", "RETURN")
			}
		}
		for _, cidr := range domain.BypassCIDRsV4 {
			_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT", "-d", cidr, "-j", "RETURN")
		}

		if st.AppFilterMode == "proxy" {
			for _, uid := range st.SelectedUIDs {
				uidStr := strconv.Itoa(uid)
				for _, proto := range []string{"tcp", "udp"} {
					_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT",
						"-m", "owner", "--uid-owner", uidStr,
						"-p", proto, "-j", "MARK", "--set-xmark", markSpec)
				}
			}
		} else {
			for _, uid := range st.SelectedUIDs {
				_ = sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
			}
			for _, proto := range []string{"tcp", "udp"} {
				if err := sys.RunCmd("iptables", "-t", "mangle", "-A", "PASSWALL_OUT",
					"-p", proto, "-j", "MARK", "--set-xmark", markSpec); err != nil {
					return err
				}
			}
		}
	}

	setupProxyDropIptables(st, true)
	setupDoTBlockIptables(st)

	if err := sys.RunCmd("iptables", "-t", "mangle", "-I", "PREROUTING", "1", "-j", "PASSWALL_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "mangle", "-I", "OUTPUT", "1", "-j", "PASSWALL_OUT"); err != nil {
		return err
	}

	_ = sys.RunCmd("iptables", "-I", "INPUT", "1", "-m", "mark", "--mark", markSpec, "-j", "ACCEPT")
	setupSharedInputForwardMasquerade(tproxyTarget)
	return nil
}

func setupRedirectIptables() error {
	st := LoadState()
	dnsRedirect := st.DNS.IsDNSRedirect()
	redirPort := strconv.Itoa(domain.TproxyPort)

	if err := sys.RunCmd("iptables", "-t", "nat", "-N", "PASSWALL_NAT_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "nat", "-N", "PASSWALL_NAT_OUT"); err != nil {
		return err
	}

	_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT",
		"-m", "owner", "--gid-owner", strconv.Itoa(domain.XrayGID), "-j", "RETURN")
	_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT",
		"-m", "mark", "--mark", domain.BypassHex+"/"+domain.BypassHex, "-j", "RETURN")
	appendNoRedirPortRules("nat", "PASSWALL_NAT_PRE", st)
	appendNoRedirPortRules("nat", "PASSWALL_NAT_OUT", st)

	for _, proto := range []string{"udp", "tcp"} {
		if dnsRedirect {
			_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_PRE",
				"-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", "1053")
		} else {
			_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_PRE",
				"-p", proto, "--dport", "53", "-j", "RETURN")
		}
	}

	for _, cidr := range domain.BypassCIDRsV4 {
		_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_PRE", "-d", cidr, "-j", "RETURN")
	}

	setupProxyDropIptables(st, false)
	setupDoTBlockIptables(st)

	if err := sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_PRE",
		"-p", "tcp", "-j", "REDIRECT", "--to-ports", redirPort); err != nil {
		return err
	}

	if !st.LocalhostProxy {
		_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT", "-j", "RETURN")
	} else {
		for _, proto := range []string{"udp", "tcp"} {
			if dnsRedirect {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT",
					"-p", proto, "--dport", "53", "-j", "REDIRECT", "--to-ports", "1053")
			} else {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT",
					"-p", proto, "--dport", "53", "-j", "RETURN")
			}
		}
		for _, cidr := range domain.BypassCIDRsV4 {
			_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT", "-d", cidr, "-j", "RETURN")
		}

		if st.AppFilterMode == "proxy" {
			for _, uid := range st.SelectedUIDs {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid),
					"-p", "tcp", "-j", "REDIRECT", "--to-ports", redirPort)
			}
		} else {
			for _, uid := range st.SelectedUIDs {
				_ = sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT",
					"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN")
			}
			if err := sys.RunCmd("iptables", "-t", "nat", "-A", "PASSWALL_NAT_OUT",
				"-p", "tcp", "-j", "REDIRECT", "--to-ports", redirPort); err != nil {
				return err
			}
		}
	}

	if err := sys.RunCmd("iptables", "-t", "nat", "-I", "PREROUTING", "1", "-j", "PASSWALL_NAT_PRE"); err != nil {
		return err
	}
	if err := sys.RunCmd("iptables", "-t", "nat", "-I", "OUTPUT", "1", "-j", "PASSWALL_NAT_OUT"); err != nil {
		return err
	}

	setupSharedInputForwardMasquerade(redirPort)
	return nil
}

// CleanupIptables removes all Passwall mangle, nat, filter, and ip6tables rules and chains.
func CleanupIptables() {
	tproxyTarget := strconv.Itoa(domain.TproxyPort)
	markSpec := domain.FwMark + "/" + domain.FwMask

	for _, tableSpec := range []struct {
		table  string
		chains [][2]string
	}{
		{"filter", [][2]string{{"FORWARD", "PASSWALL_DROP_FWD"}, {"OUTPUT", "PASSWALL_DROP_OUT"}}},
		{"mangle", [][2]string{{"PREROUTING", "PASSWALL_PRE"}, {"OUTPUT", "PASSWALL_OUT"}}},
		{"nat", [][2]string{{"PREROUTING", "PASSWALL_NAT_PRE"}, {"OUTPUT", "PASSWALL_NAT_OUT"}}},
	} {
		for _, pair := range tableSpec.chains {
			sys.RunCmdIgnoreErr("iptables", "-t", tableSpec.table, "-D", pair[0], "-j", pair[1])
		}
		for _, pair := range tableSpec.chains {
			sys.RunCmdIgnoreErr("iptables", "-t", tableSpec.table, "-F", pair[1])
			sys.RunCmdIgnoreErr("iptables", "-t", tableSpec.table, "-X", pair[1])
		}
	}

	for _, cidr := range []string{"192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8"} {
		sys.RunCmdIgnoreErr("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", cidr, "-j", "MASQUERADE")
	}

	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-m", "mark", "--mark", markSpec, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", tproxyTarget, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "udp", "--dport", tproxyTarget, "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", "1053", "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "udp", "--dport", "1053", "-j", "ACCEPT")
	sys.RunCmdIgnoreErr("iptables", "-D", "INPUT", "-p", "tcp", "--dport", "9090", "-j", "ACCEPT")

	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-p", "udp", "--dport", "443", "-j", "DROP")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-p", "udp", "--dport", "853", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	for _, iface := range tetherForwardIfaces {
		sys.RunCmdIgnoreErr("iptables", "-D", "FORWARD", "-i", iface, "-j", "ACCEPT")
	}

	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "mark", "--mark", markSpec,
		"-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
		"-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-p", "udp", "--dport", "443", "-j", "REJECT")
	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
		"-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "tcp-reset")
	sys.RunCmdIgnoreErr("iptables", "-D", "OUTPUT", "-m", "owner", "!", "--gid-owner", strconv.Itoa(domain.XrayGID),
		"-m", "mark", "!", "--mark", domain.BypassHex+"/"+domain.BypassHex,
		"-p", "udp", "--dport", "853", "-j", "REJECT")
	sys.RunCmdIgnoreErr("ip6tables", "-D", "FORWARD", "-j", "DROP")
	sys.RunCmdIgnoreErr("ip6tables", "-D", "OUTPUT", "-j", "REJECT")
}

// SuperviseXray starts and restarts the Xray core child process until stopCh is closed.
func SuperviseXray(stopCh <-chan struct{}, doneCh chan<- struct{}) {
	defer close(doneCh)
	sys.RaiseFileLimits()

	for {
		select {
		case <-stopCh:
			return
		default:
		}

		log.Println("[passwall-droid] starting xray-core...")
		assetDir := GetAssetDir()
		cmd := exec.Command(XrayBin, "run", "-c", RuntimeConfig)
		cmd.Dir = assetDir
		cmd.Env = append(os.Environ(),
			"XRAY_LOCATION_ASSET="+assetDir,
			"xray.location.asset="+assetDir,
			"V2RAY_LOCATION_ASSET="+assetDir,
			"v2ray.location.asset="+assetDir,
			"GOGC=80",
			"GOMEMLIMIT=128MiB",
		)
		cmd.Stdout = LogSink
		cmd.Stderr = LogSink

		sys.ConfigureProcessCredentials(cmd, 0, domain.XrayGID)

		if err := cmd.Start(); err != nil {
			log.Printf("[passwall-droid] xray start error: %v; retrying in 3s", err)
			time.Sleep(3 * time.Second)
			continue
		}
		SetXrayPID(cmd.Process.Pid)

		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
		}()

		select {
		case <-stopCh:
			log.Println("[passwall-droid] stopping xray-core...")
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-waitCh:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
			}
			SetXrayPID(0)
			return
		case err := <-waitCh:
			SetXrayPID(0)
			if !LoadState().Delay.IsStartDaemon() {
				log.Printf("[passwall-droid] Open and close Daemon disabled; xray exited (%v)", err)
				notifyAsync("xray_exit", 60*time.Second,
					"Xray Core Stopped",
					fmt.Sprintf("Xray exited (%v); auto-restart daemon disabled.", err),
					"error",
					"passwall-alert",
				)
				go StopProxyEngine()
				return
			}
			log.Printf("[passwall-droid] xray exited (%v); restarting in 2s...", err)
			notifyAsync("xray_restart", 60*time.Second,
				"Xray Core Restarting",
				fmt.Sprintf("Xray exited unexpectedly (%v); restarting.", err),
				"warning",
				"passwall-alert",
			)
			time.Sleep(2 * time.Second)
		}
	}
}

// FlushLogs truncates LogFile safely via LogSink to clear stale runtime log entries.
func FlushLogs() {
	if LogSink != nil && LogSink.Path() == LogFile {
		_ = LogSink.Reset()
		return
	}
	if strings.TrimSpace(LogFile) != "" {
		_ = os.WriteFile(LogFile, []byte(""), 0644)
	}
}

// StartProxyEngine configures kernel/iptables rules, writes runtime JSON, and launches SuperviseXray.
func StartProxyEngine() error {
	cancelStartupDelay()
	engineMu.Lock()
	defer engineMu.Unlock()

	if engineActive {
		return nil
	}

	FlushLogs()
	CleanupIptables()
	st := LoadState()
	useTproxy = resolveEffectiveTproxy(st)
	configureKernelAndTether(st)
	InvalidateXrayVersion()

	if err := PrepareRuntimeConfig(useTproxy); err != nil {
		return err
	}

	if useTproxy {
		if err := setupPolicyRouting(); err != nil {
			return err
		}
		if err := setupTproxyIptables(); err != nil {
			CleanupPolicyRouting()
			return err
		}
	} else {
		if err := setupRedirectIptables(); err != nil {
			return err
		}
	}

	xrayStopCh = make(chan struct{})
	xrayDoneCh = make(chan struct{})
	engineActive = true
	go SuperviseXray(xrayStopCh, xrayDoneCh)

	modeName := "REDIRECT (nat)"
	if useTproxy {
		modeName = "TPROXY (mangle)"
	}
	log.Printf("[passwall-droid] proxy engine active (%s)", modeName)
	notifyAsync("engine_start", 0,
		"Passwall Connected",
		fmt.Sprintf("Node: %s · Mode: %s (%s)", activeNodeLabel(st), strings.ToUpper(st.ProxyMode), modeName),
		"success",
		"passwall-status",
	)
	return nil
}

// StopProxyEngine stops Xray and tears down all iptables and policy routing rules.
func StopProxyEngine() {
	cancelStartupDelay()
	engineMu.Lock()
	defer engineMu.Unlock()

	if !engineActive {
		CleanupIptables()
		CleanupPolicyRouting()
		FlushLogs()
		return
	}

	close(xrayStopCh)
	<-xrayDoneCh
	SetXrayPID(0)
	CleanupIptables()
	CleanupPolicyRouting()
	engineActive = false
	FlushLogs()
	log.Println("[passwall-droid] proxy engine stopped")
	notifyAsync("engine_stop", 0,
		"Passwall Stopped",
		"Transparent proxy engine and Netfilter rules stopped.",
		"info",
		"passwall-status",
	)
}

// RestartProxyEngine stops the active proxy engine and starts it cleanly again.
func RestartProxyEngine() error {
	StopProxyEngine()
	time.Sleep(150 * time.Millisecond)
	return StartProxyEngine()
}

// IsEngineActive reports whether the proxy engine is running and whether TPROXY mode is active.
func IsEngineActive() (active, tproxy bool) {
	engineMu.Lock()
	active = engineActive
	tproxy = useTproxy
	engineMu.Unlock()
	return active, tproxy
}

// RestartEngineIfActive restarts the proxy engine only if it is currently running.
func RestartEngineIfActive() error {
	active, _ := IsEngineActive()
	if active {
		return RestartProxyEngine()
	}
	return nil
}

// WatchdogLoop periodically ensures ip_forward, rp_filter, and iptables hooks stay intact while running.
func WatchdogLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		if !LoadState().Delay.IsStartDaemon() {
			continue
		}
		active, tproxy := IsEngineActive()
		if !active {
			continue
		}

		sys.WriteSysctl("/proc/sys/net/ipv4/ip_forward", "1")
		for _, globAndVal := range []struct {
			pattern string
			val     string
		}{
			{"/proc/sys/net/ipv4/conf/*/rp_filter", "0"},
			{"/proc/sys/net/ipv4/conf/*/route_localnet", "1"},
		} {
			if matches, err := filepath.Glob(globAndVal.pattern); err == nil {
				for _, m := range matches {
					sys.WriteSysctl(m, globAndVal.val)
				}
			}
		}

		if tproxy {
			preErr := sys.RunCmd("iptables", "-t", "mangle", "-C", "PREROUTING", "-j", "PASSWALL_PRE")
			outErr := sys.RunCmd("iptables", "-t", "mangle", "-C", "OUTPUT", "-j", "PASSWALL_OUT")
			if preErr != nil || outErr != nil || !policyRoutingActive() {
				log.Println("[passwall-droid] watchdog: restoring flushed TPROXY/policy routing rules...")
				engineMu.Lock()
				CleanupIptables()
				_ = setupPolicyRouting()
				_ = setupTproxyIptables()
				engineMu.Unlock()
			}
		} else {
			preErr := sys.RunCmd("iptables", "-t", "nat", "-C", "PREROUTING", "-j", "PASSWALL_NAT_PRE")
			outErr := sys.RunCmd("iptables", "-t", "nat", "-C", "OUTPUT", "-j", "PASSWALL_NAT_OUT")
			if preErr != nil || outErr != nil {
				log.Println("[passwall-droid] watchdog: restoring flushed REDIRECT rules...")
				engineMu.Lock()
				CleanupIptables()
				_ = setupRedirectIptables()
				engineMu.Unlock()
			}
		}
	}
}
