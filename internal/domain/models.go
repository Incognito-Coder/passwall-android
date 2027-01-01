package domain

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DefaultGeoSource identifies the default built-in geo ruleset preset.
var DefaultGeoSource = "fdeghy"

// SubProfile describes a subscription feed configuration.
type SubProfile struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	URL             string `json:"url"`
	Insecure        bool   `json:"insecure"`
	AutoUpdateHours int    `json:"auto_update_hours"`
	LastUpdate      string `json:"last_update"`
	NodeCount       int    `json:"node_count"`
	Enabled         *bool  `json:"enabled,omitempty"`
}

// IsEnabled reports whether this subscription participates in auto and batch updates.
func (s SubProfile) IsEnabled() bool {
	if s.Enabled == nil {
		return true
	}
	return *s.Enabled
}

// NodeProfile represents a single parsed or manually authored proxy node.
type NodeProfile struct {
	ID        string                 `json:"id"`
	Name      string                 `json:"name"`
	Protocol  string                 `json:"protocol"`
	Address   string                 `json:"address"`
	Port      int                    `json:"port"`
	Group     string                 `json:"group"` // "sub" or "manual"
	SubID     string                 `json:"sub_id,omitempty"`
	LatencyMs int                    `json:"latency_ms"`
	Outbound  map[string]interface{} `json:"outbound"`
}

// DNSConfig stores Passwall DNS resolvers, per-side query strategies, and port-53 redirect policy.
type DNSConfig struct {
	RemoteDNS           string `json:"remote_dns"`                      // e.g. "tcp://1.1.1.1", "https://dns.google/dns-query"
	DirectDNS           string `json:"direct_dns"`                      // e.g. "1.1.1.1", "10.202.10.202", "77.88.8.8"
	QueryStrategy       string `json:"query_strategy"`                  // Legacy/combined strategy: "UseIPv4", "UseIP", "UseIPv6"
	DirectQueryStrategy string `json:"direct_query_strategy,omitempty"` // "UseIP", "UseIPv4", "UseIPv6"
	RemoteQueryStrategy string `json:"remote_query_strategy,omitempty"` // "UseIP", "UseIPv4", "UseIPv6"
	DNSRedirect         *bool  `json:"dns_redirect,omitempty"`          // Redirect port 53 DNS and reject DoT/DoQ port 853
}

// IsValidQueryStrategy reports whether s is a supported Xray DNS query strategy.
func IsValidQueryStrategy(s string) bool {
	switch strings.TrimSpace(s) {
	case "UseIP", "UseIPv4", "UseIPv6":
		return true
	}
	return false
}

// NormalizeQueryStrategy returns s if valid, otherwise fallback.
func NormalizeQueryStrategy(s, fallback string) string {
	trimmed := strings.TrimSpace(s)
	if IsValidQueryStrategy(trimmed) {
		return trimmed
	}
	return fallback
}

// EffectiveDirectQueryStrategy returns the normalized direct DNS query strategy,
// falling back to legacy QueryStrategy and then UseIPv4.
func (d DNSConfig) EffectiveDirectQueryStrategy() string {
	return NormalizeQueryStrategy(d.DirectQueryStrategy, NormalizeQueryStrategy(d.QueryStrategy, "UseIPv4"))
}

// EffectiveRemoteQueryStrategy returns the normalized remote DNS query strategy,
// falling back to legacy QueryStrategy and then UseIPv4.
func (d DNSConfig) EffectiveRemoteQueryStrategy() string {
	return NormalizeQueryStrategy(d.RemoteQueryStrategy, NormalizeQueryStrategy(d.QueryStrategy, "UseIPv4"))
}

// IsDNSRedirect reports whether port 53 DNS hijacking (and DoT/DoQ port 853 blocking) is enabled.
func (d DNSConfig) IsDNSRedirect() bool {
	if d.DNSRedirect == nil {
		return true
	}
	return *d.DNSRedirect
}

// CombinedTopLevelQueryStrategy computes Xray's top-level dns.queryStrategy from direct & remote strategies.
func CombinedTopLevelQueryStrategy(directQS, remoteQS string) string {
	d := NormalizeQueryStrategy(directQS, "UseIPv4")
	r := NormalizeQueryStrategy(remoteQS, "UseIPv4")
	if d == r {
		return d
	}
	// Xray intersects each server's queryStrategy with top-level dns.queryStrategy;
	// UseIP keeps both IPv4 and IPv6 permitted so per-server strategies never conflict.
	return "UseIP"
}

// GeoPreset identifies a bundled GeoIP/GeoSite ruleset repository preset.
type GeoPreset struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Repo       string `json:"repo"`
	GeoIPURL   string `json:"geoip_url"`
	GeoSiteURL string `json:"geosite_url"`
}

// BuiltinGeoPresets lists supported geo ruleset presets.
var BuiltinGeoPresets = []GeoPreset{
	{
		ID:         "chocolate4u",
		Label:      "Iran Rules (Chocolate4U)",
		Repo:       "Chocolate4U/Iran-v2ray-rules",
		GeoIPURL:   "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geoip.dat",
		GeoSiteURL: "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/download/geosite.dat",
	},
	{
		ID:         "fdeghy",
		Label:      "Iran Rules (FDeghy)",
		Repo:       "FDeghy/Iran-v2ray-rules",
		GeoIPURL:   "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/geoip.dat",
		GeoSiteURL: "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/geosite.dat",
	},
	{
		ID:         "loyalsoldier",
		Label:      "Global Rules (Loyalsoldier)",
		Repo:       "Loyalsoldier/v2ray-rules-dat",
		GeoIPURL:   "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
		GeoSiteURL: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
	},
}

// NormalizeGeoPresetID normalizes aliases to canonical preset IDs.
func NormalizeGeoPresetID(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "chocolate4u", "iran":
		return "chocolate4u"
	case "fdeghy":
		return "fdeghy"
	case "loyalsoldier", "v2fly":
		return "loyalsoldier"
	case "custom":
		return "custom"
	}
	return ""
}

// LookupGeoPreset returns the matching GeoPreset if id matches a built-in preset.
func LookupGeoPreset(id string) (GeoPreset, bool) {
	norm := NormalizeGeoPresetID(id)
	for _, p := range BuiltinGeoPresets {
		if p.ID == norm {
			return p, true
		}
	}
	return GeoPreset{}, false
}

// DefaultGeoPreset returns the active default GeoPreset for defaultSource (or FDeghy fallback).
func DefaultGeoPreset(defaultSource string) GeoPreset {
	if p, ok := LookupGeoPreset(defaultSource); ok {
		return p
	}
	if p, ok := LookupGeoPreset(DefaultGeoSource); ok {
		return p
	}
	if p, ok := LookupGeoPreset("fdeghy"); ok {
		return p
	}
	return BuiltinGeoPresets[0]
}

// DetectGeoSourceFromURLs infers the preset ID from GeoIP/GeoSite URLs.
func DetectGeoSourceFromURLs(geoIPURL, geoSiteURL string) string {
	ipTrim := strings.TrimSpace(geoIPURL)
	siteTrim := strings.TrimSpace(geoSiteURL)
	for _, p := range BuiltinGeoPresets {
		if ipTrim == p.GeoIPURL && siteTrim == p.GeoSiteURL {
			return p.ID
		}
	}
	return "custom"
}

// ResolveGeoTargets resolves the effective geo preset ID and download URLs from inputs and current state.
func ResolveGeoTargets(source, geoIPURL, geoSiteURL string, current GeoConfig, defaultSource string) (string, string, string, error) {
	rawSource := strings.TrimSpace(source)
	normSource := NormalizeGeoPresetID(rawSource)
	if rawSource != "" && normSource == "" {
		return "", "", "", fmt.Errorf("invalid geo_source %q (expected chocolate4u, fdeghy, loyalsoldier, or custom)", rawSource)
	}

	ipTrim := strings.TrimSpace(geoIPURL)
	siteTrim := strings.TrimSpace(geoSiteURL)
	def := DefaultGeoPreset(defaultSource)

	if ipTrim == "" && siteTrim == "" {
		if p, ok := LookupGeoPreset(normSource); ok {
			return p.ID, p.GeoIPURL, p.GeoSiteURL, nil
		}
		ipTrim = strings.TrimSpace(current.GeoIPURL)
		siteTrim = strings.TrimSpace(current.GeoSiteURL)
		if ipTrim == "" {
			ipTrim = def.GeoIPURL
		}
		if siteTrim == "" {
			siteTrim = def.GeoSiteURL
		}
		return DetectGeoSourceFromURLs(ipTrim, siteTrim), ipTrim, siteTrim, nil
	}

	if ipTrim == "" {
		if p, ok := LookupGeoPreset(normSource); ok {
			ipTrim = p.GeoIPURL
		} else if strings.TrimSpace(current.GeoIPURL) != "" {
			ipTrim = strings.TrimSpace(current.GeoIPURL)
		} else {
			ipTrim = def.GeoIPURL
		}
	}
	if siteTrim == "" {
		if p, ok := LookupGeoPreset(normSource); ok {
			siteTrim = p.GeoSiteURL
		} else if strings.TrimSpace(current.GeoSiteURL) != "" {
			siteTrim = strings.TrimSpace(current.GeoSiteURL)
		} else {
			siteTrim = def.GeoSiteURL
		}
	}
	return DetectGeoSourceFromURLs(ipTrim, siteTrim), ipTrim, siteTrim, nil
}

// GeoConfig stores geo routing policies, domain strategy/matcher, custom rule lists, and asset URLs.
type GeoConfig struct {
	BypassIran         *bool    `json:"bypass_iran,omitempty"`
	BypassCN           *bool    `json:"bypass_cn,omitempty"`
	BlockAds           *bool    `json:"block_ads,omitempty"`
	DomainStrategy     string   `json:"domain_strategy,omitempty"` // "AsIs", "IPIfNonMatch", "IPOnDemand"
	DomainMatcher      string   `json:"domain_matcher,omitempty"`  // "hybrid", "linear"
	DirectDomains      []string `json:"direct_domains"`
	DirectIPs          []string `json:"direct_ips"`
	ProxyDomains       []string `json:"proxy_domains"`
	ProxyIPs           []string `json:"proxy_ips"`
	BlockDomains       []string `json:"block_domains"`
	BlockIPs           []string `json:"block_ips"`
	GeoSource          string   `json:"geo_source,omitempty"`
	InstalledGeoSource string   `json:"installed_geo_source,omitempty"`
	GeoIPURL           string   `json:"geoip_url"`
	GeoSiteURL         string   `json:"geosite_url"`
	Insecure           bool     `json:"insecure,omitempty"`
	LastGeoUpdate      string   `json:"last_geo_update"`
}

// EffectiveGeoSource detects the configured preset ID from GeoIP/GeoSite URLs.
func (g GeoConfig) EffectiveGeoSource() string {
	return DetectGeoSourceFromURLs(g.GeoIPURL, g.GeoSiteURL)
}

// EffectiveInstalledGeoSource returns the currently installed geo ruleset source ID.
func (g GeoConfig) EffectiveInstalledGeoSource() string {
	return g.EffectiveInstalledGeoSourceFor(DefaultGeoSource)
}

// EffectiveInstalledGeoSourceFor returns the installed geo ruleset source ID using defaultSource fallback.
func (g GeoConfig) EffectiveInstalledGeoSourceFor(defaultSource string) string {
	if norm := NormalizeGeoPresetID(g.InstalledGeoSource); norm != "" {
		return norm
	}
	if strings.TrimSpace(g.LastGeoUpdate) != "" {
		return DetectGeoSourceFromURLs(g.GeoIPURL, g.GeoSiteURL)
	}
	if strings.TrimSpace(g.GeoIPURL) != "" && strings.TrimSpace(g.GeoSiteURL) != "" {
		if detected := DetectGeoSourceFromURLs(g.GeoIPURL, g.GeoSiteURL); detected != "custom" {
			return detected
		}
	}
	return DefaultGeoPreset(defaultSource).ID
}

// IsValidDomainStrategy reports whether s is a valid Xray routing domainStrategy.
func IsValidDomainStrategy(s string) bool {
	switch strings.TrimSpace(s) {
	case "AsIs", "IPIfNonMatch", "IPOnDemand":
		return true
	}
	return false
}

// NormalizeDomainStrategy returns s if valid, otherwise "IPIfNonMatch".
func NormalizeDomainStrategy(s string) string {
	trimmed := strings.TrimSpace(s)
	if IsValidDomainStrategy(trimmed) {
		return trimmed
	}
	return "IPIfNonMatch"
}

// IsValidDomainMatcher reports whether s is a valid Xray routing domainMatcher.
func IsValidDomainMatcher(s string) bool {
	switch strings.TrimSpace(s) {
	case "hybrid", "linear":
		return true
	}
	return false
}

// NormalizeDomainMatcher returns s if valid, otherwise "hybrid".
func NormalizeDomainMatcher(s string) string {
	trimmed := strings.TrimSpace(s)
	if IsValidDomainMatcher(trimmed) {
		return trimmed
	}
	return "hybrid"
}

// EffectiveDomainStrategy returns the routing domainStrategy ("AsIs", "IPIfNonMatch", or "IPOnDemand").
func (g GeoConfig) EffectiveDomainStrategy() string {
	return NormalizeDomainStrategy(g.DomainStrategy)
}

// EffectiveDomainMatcher returns the routing domainMatcher ("hybrid" or "linear").
func (g GeoConfig) EffectiveDomainMatcher() string {
	return NormalizeDomainMatcher(g.DomainMatcher)
}

// IsBypassIran reports whether Iranian domestic traffic bypass is enabled.
func (g GeoConfig) IsBypassIran() bool {
	if g.BypassIran == nil {
		return true
	}
	return *g.BypassIran
}

// IsBypassCN reports whether China mainland traffic bypass is enabled.
func (g GeoConfig) IsBypassCN() bool {
	if g.BypassCN == nil {
		return true
	}
	return *g.BypassCN
}

// IsBlockAds reports whether built-in geosite ad-blocking is enabled.
func (g GeoConfig) IsBlockAds() bool {
	if g.BlockAds == nil {
		return true
	}
	return *g.BlockAds
}

// GeoAssetFile describes metadata for an installed geo database file.
type GeoAssetFile struct {
	Name          string `json:"name"`
	Path          string `json:"path"`
	Exists        bool   `json:"exists"`
	SizeBytes     int64  `json:"size_bytes"`
	SizeFormatted string `json:"size_formatted"`
	ModTime       string `json:"mod_time"`
}

// GeoAssetsStatus describes geoip.dat and geosite.dat status in the asset directory.
type GeoAssetsStatus struct {
	AssetDir string       `json:"asset_dir"`
	GeoIP    GeoAssetFile `json:"geoip"`
	GeoSite  GeoAssetFile `json:"geosite"`
}

// DelayConfig configures daemon watchdog behavior, startup delay, and automatic stop/start/restart schedules.
type DelayConfig struct {
	StartDaemon         *bool  `json:"start_daemon,omitempty"`
	StartDelay          int    `json:"start_delay"`
	StopWeekMode        string `json:"stop_week_mode,omitempty"`
	StopTimeMode        string `json:"stop_time_mode,omitempty"`
	StartWeekMode       string `json:"start_week_mode,omitempty"`
	StartTimeMode       string `json:"start_time_mode,omitempty"`
	RestartWeekMode     string `json:"restart_week_mode,omitempty"`
	RestartTimeMode     string `json:"restart_time_mode,omitempty"`
	RestartIntervalHour int    `json:"restart_interval_mode,omitempty"`
}

// IsStartDaemon reports whether Open and close Daemon (watchdog / crash restart) is enabled (defaults to true).
func (d DelayConfig) IsStartDaemon() bool {
	if d.StartDaemon == nil {
		return true
	}
	return *d.StartDaemon
}

// EffectiveRestartIntervalHours returns the valid restart loop interval in hours (1..24, default 2).
func (d DelayConfig) EffectiveRestartIntervalHours() int {
	if d.RestartIntervalHour < 1 || d.RestartIntervalHour > 24 {
		return 2
	}
	return d.RestartIntervalHour
}

// NormalizeDelayWeekMode validates a schedule week mode ("", "0"-"7", and optionally "8" for loop mode).
func NormalizeDelayWeekMode(raw string, allowLoop bool) (string, bool) {
	v := strings.TrimSpace(raw)
	switch v {
	case "", "0", "1", "2", "3", "4", "5", "6", "7":
		return v, true
	case "8":
		if allowLoop {
			return v, true
		}
	}
	return "", false
}

// NormalizeScheduleTime validates and normalizes H:MM / HH:MM schedule clock strings (defaulting empty to "0:00").
func NormalizeScheduleTime(raw string) (string, int, int, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "0:00", 0, 0, true
	}
	parts := strings.Split(v, ":")
	if len(parts) != 2 {
		return "0:00", 0, 0, false
	}
	h, errH := parseBoundedInt(parts[0], 0, 23)
	m, errM := parseBoundedInt(parts[1], 0, 59)
	if !errH || !errM {
		return "0:00", 0, 0, false
	}
	return fmt.Sprintf("%d:%02d", h, m), h, m, true
}

func parseBoundedInt(s string, min, max int) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 6 {
		return 0, false
	}
	val := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		val = val*10 + int(s[i]-'0')
	}
	if val < min || val > max {
		return 0, false
	}
	return val, true
}

// SanitizeDelayConfig normalizes DelayConfig fields, applying Passwall-safe defaults where omitted or invalid.
func SanitizeDelayConfig(d *DelayConfig) {
	if d == nil {
		return
	}
	if d.StartDaemon == nil {
		bTrue := true
		d.StartDaemon = &bTrue
	}
	if d.StartDelay < 0 {
		d.StartDelay = 0
	} else if d.StartDelay > 86400 {
		d.StartDelay = 86400
	}
	if m, ok := NormalizeDelayWeekMode(d.StopWeekMode, false); ok {
		d.StopWeekMode = m
	} else {
		d.StopWeekMode = ""
	}
	if m, ok := NormalizeDelayWeekMode(d.StartWeekMode, false); ok {
		d.StartWeekMode = m
	} else {
		d.StartWeekMode = ""
	}
	if m, ok := NormalizeDelayWeekMode(d.RestartWeekMode, true); ok {
		d.RestartWeekMode = m
	} else {
		d.RestartWeekMode = ""
	}
	d.StopTimeMode, _, _, _ = NormalizeScheduleTime(d.StopTimeMode)
	d.StartTimeMode, _, _, _ = NormalizeScheduleTime(d.StartTimeMode)
	d.RestartTimeMode, _, _, _ = NormalizeScheduleTime(d.RestartTimeMode)
	d.RestartIntervalHour = d.EffectiveRestartIntervalHours()
}

// ForwardingConfig configures Netfilter interception mode, bypassed ports, dropped ports, and protocol toggles.
type ForwardingConfig struct {
	ProxyMethod          string `json:"proxy_method,omitempty"`           // "auto", "tproxy", "redirect"
	TCPNoRedirPorts      string `json:"tcp_no_redir_ports,omitempty"`     // "disable", "1:65535", or comma ports/ranges
	UDPNoRedirPorts      string `json:"udp_no_redir_ports,omitempty"`     // "disable", "1:65535", or comma ports/ranges
	TCPProxyDropPorts    string `json:"tcp_proxy_drop_ports,omitempty"`   // "disable", "1:65535", or comma ports/ranges
	UDPProxyDropPorts    string `json:"udp_proxy_drop_ports,omitempty"`   // "443" (QUIC default), "disable", or ports/ranges
	BlockIPv6            *bool  `json:"block_ipv6,omitempty"`             // default true
	BlockDoT             *bool  `json:"block_dot,omitempty"`              // default true
	DisableTetherOffload *bool  `json:"disable_tether_offload,omitempty"` // default true
}

// EffectiveProxyMethod returns normalized interception mode ("auto", "tproxy", or "redirect").
func (f ForwardingConfig) EffectiveProxyMethod() string {
	m, ok := NormalizeProxyMethod(f.ProxyMethod)
	if !ok {
		return "auto"
	}
	return m
}

// IsBlockIPv6 reports whether IPv6 leak blocking is enabled (defaults to true).
func (f ForwardingConfig) IsBlockIPv6() bool {
	if f.BlockIPv6 == nil {
		return DisableIPv6
	}
	return *f.BlockIPv6
}

// IsBlockDoT reports whether port 853 Private DNS (DoT) blocking is enabled when DNS Redirect is on (defaults to true).
func (f ForwardingConfig) IsBlockDoT() bool {
	if f.BlockDoT == nil {
		return true
	}
	return *f.BlockDoT
}

// IsDisableTetherOffload reports whether Android 12+ hardware tether offload bypass is enabled (defaults to true).
func (f ForwardingConfig) IsDisableTetherOffload() bool {
	if f.DisableTetherOffload == nil {
		return true
	}
	return *f.DisableTetherOffload
}

// NormalizeProxyMethod validates Netfilter interception mode ("auto", "tproxy", "redirect").
func NormalizeProxyMethod(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return "auto", true
	case "tproxy":
		return "tproxy", true
	case "redirect":
		return "redirect", true
	}
	return "auto", false
}

// NormalizePortSpec parses Passwall-style port/range expressions ("disable", "all", "1:65535", "22,500,1000:2000").
func NormalizePortSpec(raw, defaultSpec string) (string, []string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		if strings.TrimSpace(defaultSpec) == "" || strings.EqualFold(strings.TrimSpace(defaultSpec), "disable") {
			return "disable", nil, true
		}
		return NormalizePortSpec(defaultSpec, "disable")
	}
	switch s {
	case "disable", "off", "none":
		return "disable", nil, true
	case "all", "1:65535", "1-65535":
		return "1:65535", []string{"1:65535"}, true
	}

	parts := strings.Split(s, ",")
	seen := map[string]bool{}
	var tokens []string
	for _, p := range parts {
		tok := strings.TrimSpace(strings.ReplaceAll(p, "-", ":"))
		if tok == "" {
			continue
		}
		if strings.Contains(tok, ":") {
			bounds := strings.Split(tok, ":")
			if len(bounds) != 2 {
				return "", nil, false
			}
			a, okA := parseBoundedInt(bounds[0], 1, 65535)
			b, okB := parseBoundedInt(bounds[1], 1, 65535)
			if !okA || !okB || a > b {
				return "", nil, false
			}
			tok = fmt.Sprintf("%d:%d", a, b)
		} else {
			n, okN := parseBoundedInt(tok, 1, 65535)
			if !okN {
				return "", nil, false
			}
			tok = fmt.Sprintf("%d", n)
		}
		if !seen[tok] {
			seen[tok] = true
			tokens = append(tokens, tok)
			if len(tokens) > 32 {
				return "", nil, false
			}
		}
	}
	if len(tokens) == 0 {
		return "disable", nil, true
	}
	return strings.Join(tokens, ","), tokens, true
}

// SanitizeForwardingConfig normalizes ForwardingConfig fields and defaults.
func SanitizeForwardingConfig(f *ForwardingConfig) {
	if f == nil {
		return
	}
	if m, ok := NormalizeProxyMethod(f.ProxyMethod); ok {
		f.ProxyMethod = m
	} else {
		f.ProxyMethod = "auto"
	}
	if norm, _, ok := NormalizePortSpec(f.TCPNoRedirPorts, "disable"); ok {
		f.TCPNoRedirPorts = norm
	} else {
		f.TCPNoRedirPorts = "disable"
	}
	if norm, _, ok := NormalizePortSpec(f.UDPNoRedirPorts, "disable"); ok {
		f.UDPNoRedirPorts = norm
	} else {
		f.UDPNoRedirPorts = "disable"
	}
	if norm, _, ok := NormalizePortSpec(f.TCPProxyDropPorts, "disable"); ok {
		f.TCPProxyDropPorts = norm
	} else {
		f.TCPProxyDropPorts = "disable"
	}
	defaultUDP := "disable"
	if BlockQUIC {
		defaultUDP = "443"
	}
	if norm, _, ok := NormalizePortSpec(f.UDPProxyDropPorts, defaultUDP); ok {
		f.UDPProxyDropPorts = norm
	} else {
		f.UDPProxyDropPorts = defaultUDP
	}
	if f.BlockIPv6 == nil {
		v := DisableIPv6
		f.BlockIPv6 = &v
	}
	if f.BlockDoT == nil {
		v := true
		f.BlockDoT = &v
	}
	if f.DisableTetherOffload == nil {
		v := true
		f.DisableTetherOffload = &v
	}
}

// XraySettings configures Xray-core logging, sniffing, TLS fragment, and connection buffer size.
type XraySettings struct {
	LogLevel             string   `json:"log_level,omitempty"`              // "", "none", "error", "warning", "info", "debug"
	SniffingEnabled      *bool    `json:"sniffing_enabled,omitempty"`       // default true
	SniffingOverrideDest bool     `json:"sniffing_override_dest,omitempty"` // false => routeOnly: true
	ExcludedDomains      []string `json:"excluded_domains"`                 // omitted/excluded from sniffing dest override
	Fragment             bool     `json:"fragment,omitempty"`               // enable finalmask TLS fragment
	FragmentPackets      string   `json:"fragment_packets,omitempty"`       // "tlshello", "1-1", "1-2", "1-3", "1-5", or "A-B"
	FragmentLengths      string   `json:"fragment_lengths,omitempty"`       // e.g. "3-5,6-8,10-20"
	FragmentDelays       string   `json:"fragment_delays,omitempty"`        // e.g. "10-20"
	FragmentMaxSplit     string   `json:"fragment_max_split,omitempty"`     // e.g. "3-6"
	BufferSize           int      `json:"buffer_size,omitempty"`            // KiB per connection (0 = Xray default)
}

// IsSniffingEnabled reports whether protocol sniffing is enabled on inbounds (defaults to true).
func (x XraySettings) IsSniffingEnabled() bool {
	if x.SniffingEnabled == nil {
		return true
	}
	return *x.SniffingEnabled
}

// NormalizeXrayLogLevel validates Xray loglevel strings (empty means preserve base config).
func NormalizeXrayLogLevel(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "default":
		return "", true
	case "none", "error", "warning", "info", "debug":
		return strings.ToLower(strings.TrimSpace(raw)), true
	}
	return "", false
}

// IsValidRangeSpec checks whether s is an integer ("10") or inclusive range ("3-5") within [minVal, maxVal].
func IsValidRangeSpec(raw string, minVal, maxVal int) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return "", false
		}
		a, okA := parseRangeNumber(parts[0], minVal, maxVal)
		b, okB := parseRangeNumber(parts[1], minVal, maxVal)
		if !okA || !okB || a > b {
			return "", false
		}
		return fmt.Sprintf("%d-%d", a, b), true
	}
	n, okN := parseRangeNumber(s, minVal, maxVal)
	if !okN {
		return "", false
	}
	return fmt.Sprintf("%d", n), true
}

func parseRangeNumber(s string, minVal, maxVal int) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 6 {
		return 0, false
	}
	val := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		val = val*10 + int(s[i]-'0')
	}
	if val < minVal || val > maxVal {
		return 0, false
	}
	return val, true
}

// NormalizeFragmentPackets validates fragment packets mode ("tlshello" or N / A-B).
func NormalizeFragmentPackets(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "tlshello", true
	}
	if s == "tlshello" {
		return s, true
	}
	return IsValidRangeSpec(s, 1, 1000)
}

// NormalizeFragmentRangeList validates comma-separated integer/range lists like "3-5,6-8,10-20".
func NormalizeFragmentRangeList(raw, defaultVal string, minVal, maxVal int) ([]string, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		s = defaultVal
	}
	parts := strings.Split(s, ",")
	var clean []string
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			continue
		}
		tok, ok := IsValidRangeSpec(p, minVal, maxVal)
		if !ok {
			return nil, "", false
		}
		clean = append(clean, tok)
		if len(clean) > 16 {
			return nil, "", false
		}
	}
	if len(clean) == 0 {
		return NormalizeFragmentRangeList(defaultVal, defaultVal, minVal, maxVal)
	}
	return clean, strings.Join(clean, ","), true
}

// SanitizeXraySettings normalizes XraySettings fields and defaults.
func SanitizeXraySettings(x *XraySettings) {
	if x == nil {
		return
	}
	if lvl, ok := NormalizeXrayLogLevel(x.LogLevel); ok {
		x.LogLevel = lvl
	} else {
		x.LogLevel = ""
	}
	if x.SniffingEnabled == nil {
		v := true
		x.SniffingEnabled = &v
	}
	if x.ExcludedDomains == nil {
		x.ExcludedDomains = []string{}
	} else {
		clean := make([]string, 0, len(x.ExcludedDomains))
		seen := map[string]bool{}
		for _, dom := range x.ExcludedDomains {
			d := strings.TrimSpace(dom)
			if d != "" && !seen[d] {
				seen[d] = true
				clean = append(clean, d)
			}
		}
		x.ExcludedDomains = clean
	}
	if pkt, ok := NormalizeFragmentPackets(x.FragmentPackets); ok {
		x.FragmentPackets = pkt
	} else {
		x.FragmentPackets = "tlshello"
	}
	if _, joined, ok := NormalizeFragmentRangeList(x.FragmentLengths, "3-5,6-8,10-20", 1, 65535); ok {
		x.FragmentLengths = joined
	} else {
		x.FragmentLengths = "3-5,6-8,10-20"
	}
	if _, joined, ok := NormalizeFragmentRangeList(x.FragmentDelays, "10-20", 0, 60000); ok {
		x.FragmentDelays = joined
	} else {
		x.FragmentDelays = "10-20"
	}
	if ms, ok := IsValidRangeSpec(strings.TrimSpace(x.FragmentMaxSplit), 1, 1024); ok {
		x.FragmentMaxSplit = ms
	} else {
		x.FragmentMaxSplit = "3-6"
	}
	if x.BufferSize < 0 {
		x.BufferSize = 0
	} else if x.BufferSize > 65536 {
		x.BufferSize = 65536
	}
}

// PanelState holds all persisted daemon, routing, subscription, DNS, geo, and node state.
type PanelState struct {
	ServiceEnabled     *bool            `json:"service_enabled,omitempty"`
	Notifications      *bool            `json:"notifications,omitempty"`
	ProxyMode          string           `json:"proxy_mode"` // "rule", "global", "direct"
	ActiveNode         string           `json:"active_node"`
	SubURL             string           `json:"sub_url"`
	SubInsecure        bool             `json:"sub_insecure"`      // Ignore SSL/TLS cert errors
	AutoUpdateHours    int              `json:"auto_update_hours"` // 0 = disabled
	LastSubUpdate      string           `json:"last_sub_update"`
	Subscriptions      []SubProfile     `json:"subscriptions,omitempty"`
	AppFilterMode      string           `json:"app_filter_mode"` // "bypass" or "proxy"
	SelectedUIDs       []int            `json:"selected_uids"`
	LocalhostProxy     bool             `json:"localhost_proxy"`      // Proxy local device (default true)
	AllowInsecureVless bool             `json:"allow_insecure_vless"` // Ignore Xray VLESS without TLS/encryption error via local bridge
	DNS                DNSConfig        `json:"dns"`
	Geo                GeoConfig        `json:"geo"`
	Delay              DelayConfig      `json:"delay"`
	Forwarding         ForwardingConfig `json:"forwarding"`
	Xray               XraySettings     `json:"xray"`
	Nodes              []NodeProfile    `json:"nodes"`
}

// IsServiceEnabled reports whether Passwall should automatically start on device boot (defaults to true).
func (s PanelState) IsServiceEnabled() bool {
	if s.ServiceEnabled == nil {
		return true
	}
	return *s.ServiceEnabled
}

// IsNotificationsEnabled reports whether native Android notifications via Passwall Helper are enabled (defaults to true).
func (s PanelState) IsNotificationsEnabled() bool {
	if s.Notifications == nil {
		return true
	}
	return *s.Notifications
}

// BackupBundle represents a full JSON export of panel state and base Xray configuration.
type BackupBundle struct {
	Format        string          `json:"format"`
	Version       int             `json:"version"`
	CreatedAt     string          `json:"created_at"`
	ModuleVersion string          `json:"module_version,omitempty"`
	State         *PanelState     `json:"state,omitempty"`
	Config        json.RawMessage `json:"config,omitempty"`
}

// NodeEditRequest describes a node CRUD, URI import/export, or full-editor payload.
type NodeEditRequest struct {
	Action                string                 `json:"action"` // "import", "select", "delete", "edit", "update", "create", "add", "parse_uri", "export_uri"
	URI                   string                 `json:"uri"`
	ID                    string                 `json:"id"`
	Name                  string                 `json:"name"`
	Protocol              string                 `json:"protocol"`
	Address               string                 `json:"address"`
	Port                  int                    `json:"port"`
	UUID                  string                 `json:"uuid"`
	Flow                  string                 `json:"flow"`
	Encryption            string                 `json:"encryption"`
	AlterID               int                    `json:"alter_id"`
	VmessSecurity         string                 `json:"vmess_security"`
	Password              string                 `json:"password"`
	SSMethod              string                 `json:"ss_method"`
	Network               string                 `json:"network"`
	Host                  string                 `json:"host"`
	Path                  string                 `json:"path"`
	XhttpMode             string                 `json:"xhttp_mode"`
	ServiceName           string                 `json:"service_name"`
	GrpcMultiMode         bool                   `json:"grpc_multi_mode"`
	GrpcAuthority         string                 `json:"grpc_authority"`
	TcpHeaderType         string                 `json:"tcp_header_type"`
	KcpHeaderType         string                 `json:"kcp_header_type"`
	KcpSeed               string                 `json:"kcp_seed"`
	Security              string                 `json:"security"`
	SNI                   string                 `json:"sni"`
	Fingerprint           string                 `json:"fp"`
	ALPN                  string                 `json:"alpn"`
	AllowInsecure         *bool                  `json:"allow_insecure,omitempty"`
	PinnedSha256          string                 `json:"pinned_sha256"`
	RealityPBK            string                 `json:"pbk"`
	RealitySID            string                 `json:"sid"`
	RealitySPX            string                 `json:"spx"`
	HyUp                  string                 `json:"hy_up"`
	HyDown                string                 `json:"hy_down"`
	HyObfsType            string                 `json:"obfs_type"`
	HyObfsPass            string                 `json:"obfs_password"`
	WgSecretKey           string                 `json:"wg_secret_key"`
	WgPublicKey           string                 `json:"wg_public_key"`
	WgPreSharedKey        string                 `json:"wg_pre_shared_key"`
	WgLocalAddress        string                 `json:"wg_local_address"`
	WgAllowedIPs          string                 `json:"wg_allowed_ips"`
	WgReserved            string                 `json:"wg_reserved"`
	WgMTU                 int                    `json:"wg_mtu"`
	WgKeepAlive           int                    `json:"wg_keep_alive"`
	WgNoKernelTun         *bool                  `json:"wg_no_kernel_tun,omitempty"`
	SockoptDomainStrategy *string                `json:"sockopt_domain_strategy,omitempty"`
	Activate              bool                   `json:"activate"`
	FullEdit              bool                   `json:"full_edit"`
	Outbound              map[string]interface{} `json:"outbound,omitempty"`
}

// TargetStatus describes reachability and latency for a single probe endpoint.
type TargetStatus struct {
	Reachable bool   `json:"reachable"`
	LatencyMs int    `json:"latency_ms"`
	Status    string `json:"status,omitempty"`
}

// ConnectivityStatus reports live Google and GitHub direct/proxy probe status.
type ConnectivityStatus struct {
	Google TargetStatus `json:"google"`
	Github TargetStatus `json:"github"`
}

// AndroidApp represents an installed package name and Android UID.
type AndroidApp struct {
	Package string `json:"package"`
	UID     int    `json:"uid"`
}

// TrafficStats holds real-time WAN RX/TX speeds and cumulative session counters.
type TrafficStats struct {
	RxBps      float64  `json:"rx_bps"`
	TxBps      float64  `json:"tx_bps"`
	RxSpeedStr string   `json:"rx_speed_str"`
	TxSpeedStr string   `json:"tx_speed_str"`
	RxTotal    uint64   `json:"rx_total"`
	TxTotal    uint64   `json:"tx_total"`
	RxTotalStr string   `json:"rx_total_str"`
	TxTotalStr string   `json:"tx_total_str"`
	Interfaces []string `json:"interfaces"`
	Available  bool     `json:"available"`
}

// TetherInterface describes an active Wi-Fi hotspot or USB tethering network interface.
type TetherInterface struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // "hotspot" or "usb"
	IP          string `json:"ip,omitempty"`
	Up          bool   `json:"up"`
	ClientCount int    `json:"client_count"`
}

// TetherClient describes a single device connected via Wi-Fi hotspot or USB tethering.
type TetherClient struct {
	IP           string   `json:"ip"`
	IPv6         string   `json:"ipv6,omitempty"`
	MAC          string   `json:"mac,omitempty"`
	Hostname     string   `json:"hostname,omitempty"`
	Interface    string   `json:"interface"`
	Type         string   `json:"type"`   // "hotspot" or "usb"
	State        string   `json:"state"`  // Kernel/neighbor state (REACHABLE, STALE, ARP, LEASE, HOSTAPD)
	Status       string   `json:"status"` // Normalized status: "Active", "Idle", or "Lease"
	Sources      []string `json:"sources"`
	LeaseExpires string   `json:"lease_expires,omitempty"`
}

// TetherClientsSnapshot aggregates active tethering interfaces and discovered connected clients.
type TetherClientsSnapshot struct {
	Interfaces   []TetherInterface `json:"interfaces"`
	Clients      []TetherClient    `json:"clients"`
	HotspotCount int               `json:"hotspot_count"`
	USBCount     int               `json:"usb_count"`
	TotalCount   int               `json:"total_count"`
	ScannedAt    string            `json:"scanned_at"`
}

// FlushedTetherLease records a disconnected DHCP lease entry suppressed after a user flush until renewed or seen active.
type FlushedTetherLease struct {
	MAC          string `json:"mac"`
	IP           string `json:"ip"`
	LeaseExpires string `json:"lease_expires,omitempty"`
	FlushedAt    int64  `json:"flushed_at"`
}

// TetherFlushResult summarizes the outcome of flushing not-connected tethered clients.
type TetherFlushResult struct {
	FlushedNeighbors int                   `json:"flushed_neighbors"`
	FlushedLeases    int                   `json:"flushed_leases"`
	RemovedCount     int                   `json:"removed_count"`
	ActiveKept       int                   `json:"active_kept"`
	Errors           []string              `json:"errors,omitempty"`
	Snapshot         TetherClientsSnapshot `json:"snapshot"`
}
