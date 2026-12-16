package app

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/protocol"
	"passwall-droid/internal/sys"
)

var (
	cachedState        PanelState
	cachedStateValid   bool
	lastStateModTime   time.Time
	lastPersistModTime time.Time
	lastStatePath      string
	lastPersistPath    string
)

// WriteSyncedFile writes data atomically-styled via O_TRUNC and fsyncs the descriptor.
func WriteSyncedFile(path string, data []byte) error {
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// SyncPersistentConfigs synchronizes base config.json and state.json between the module dir and PersistDir.
func SyncPersistentConfigs() {
	_ = os.MkdirAll(PersistDir, 0755)
	_ = os.MkdirAll(filepath.Dir(BaseConfig), 0755)

	statBase, errBase := os.Stat(BaseConfig)
	statPersistBase, errPersistBase := os.Stat(PersistBaseConfig)
	if errBase != nil && errPersistBase == nil {
		if data, err := os.ReadFile(PersistBaseConfig); err == nil && len(data) > 0 {
			_ = WriteSyncedFile(BaseConfig, data)
		}
	} else if errBase == nil && errPersistBase != nil {
		if data, err := os.ReadFile(BaseConfig); err == nil && len(data) > 0 {
			_ = WriteSyncedFile(PersistBaseConfig, data)
		}
	} else if errBase == nil && errPersistBase == nil {
		if statPersistBase.ModTime().After(statBase.ModTime()) {
			if data, err := os.ReadFile(PersistBaseConfig); err == nil && len(data) > 0 {
				_ = WriteSyncedFile(BaseConfig, data)
			}
		} else if statBase.ModTime().After(statPersistBase.ModTime()) {
			if data, err := os.ReadFile(BaseConfig); err == nil && len(data) > 0 {
				_ = WriteSyncedFile(PersistBaseConfig, data)
			}
		}
	}

	statState, errState := os.Stat(StateFile)
	statPersistState, errPersistState := os.Stat(PersistStateFile)
	if errState != nil && errPersistState == nil {
		if data, err := os.ReadFile(PersistStateFile); err == nil && len(data) > 0 {
			_ = WriteSyncedFile(StateFile, data)
		}
	} else if errState == nil && errPersistState != nil {
		if data, err := os.ReadFile(StateFile); err == nil && len(data) > 0 {
			_ = WriteSyncedFile(PersistStateFile, data)
		}
	} else if errState == nil && errPersistState == nil {
		var stState, stPersist PanelState
		dataState, _ := os.ReadFile(StateFile)
		dataPersist, _ := os.ReadFile(PersistStateFile)
		_ = json.Unmarshal(dataState, &stState)
		_ = json.Unmarshal(dataPersist, &stPersist)

		if len(stPersist.Nodes) > 0 && len(stState.Nodes) == 0 {
			_ = WriteSyncedFile(StateFile, dataPersist)
		} else if len(stState.Nodes) > 0 && len(stPersist.Nodes) == 0 {
			_ = WriteSyncedFile(PersistStateFile, dataState)
		} else if statPersistState.ModTime().After(statState.ModTime()) {
			_ = WriteSyncedFile(StateFile, dataPersist)
		} else if statState.ModTime().After(statPersistState.ModTime()) {
			_ = WriteSyncedFile(PersistStateFile, dataState)
		}
	}
}

func applyBaseConfigBytes(pretty []byte) error {
	if err := WriteSyncedFile(BaseConfig, pretty); err != nil {
		return err
	}
	if errDir := os.MkdirAll(PersistDir, 0755); errDir == nil {
		_ = WriteSyncedFile(PersistBaseConfig, pretty)
	}
	st := LoadState()
	st.ActiveNode = ""
	return SaveState(st)
}

// ResetBaseConfig restores BaseConfig and PersistBaseConfig to domain.DefaultBaseConfigJSON and clears ActiveNode.
func ResetBaseConfig() error {
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, []byte(domain.DefaultBaseConfigJSON), "", "  "); err != nil {
		return err
	}
	if err := applyBaseConfigBytes(pretty.Bytes()); err != nil {
		return err
	}
	log.Println("[passwall-droid] base config.json reset to factory default")
	return nil
}

// InvalidateStateCache forces the next LoadState call to reload from disk.
func InvalidateStateCache() {
	stateMu.Lock()
	cachedStateValid = false
	stateMu.Unlock()
}

// SanitizePanelState normalizes defaults, slices, legacy fields, DNS strategies, and Geo presets on st.
func SanitizePanelState(st *PanelState) {
	domain.DefaultGeoSource = DefaultGeoSource

	if st.ProxyMode != "rule" && st.ProxyMode != "global" && st.ProxyMode != "direct" {
		st.ProxyMode = "rule"
	}
	if st.AppFilterMode != "bypass" && st.AppFilterMode != "proxy" {
		st.AppFilterMode = "bypass"
	}
	if st.SelectedUIDs == nil {
		st.SelectedUIDs = []int{}
	}
	if st.Nodes == nil {
		st.Nodes = []NodeProfile{}
	}
	if st.Subscriptions == nil {
		st.Subscriptions = []SubProfile{}
	}
	if len(st.Subscriptions) == 0 && strings.TrimSpace(st.SubURL) != "" {
		st.Subscriptions = []SubProfile{
			{
				ID:              "sub-default",
				Name:            protocol.DeriveSubName(st.SubURL, 1),
				URL:             strings.TrimSpace(st.SubURL),
				Insecure:        st.SubInsecure,
				AutoUpdateHours: st.AutoUpdateHours,
				LastUpdate:      st.LastSubUpdate,
			},
		}
	}
	seenSubID := map[string]bool{}
	var cleanSubs []SubProfile
	for i, s := range st.Subscriptions {
		s.URL = strings.TrimSpace(s.URL)
		if s.URL == "" {
			continue
		}
		s.ID = strings.TrimSpace(s.ID)
		if s.ID == "" || seenSubID[s.ID] {
			s.ID = fmt.Sprintf("sub-%d-%d", i+1, time.Now().UnixNano())
		}
		seenSubID[s.ID] = true
		s.Name = strings.TrimSpace(s.Name)
		if s.Name == "" {
			s.Name = protocol.DeriveSubName(s.URL, len(cleanSubs)+1)
		}
		if s.Enabled == nil {
			bTrue := true
			s.Enabled = &bTrue
		}
		s.NodeCount = 0
		cleanSubs = append(cleanSubs, s)
	}
	if cleanSubs == nil {
		cleanSubs = []SubProfile{}
	}
	st.Subscriptions = cleanSubs

	subCountMap := map[string]int{}
	for i := range st.Nodes {
		if strings.TrimSpace(st.Nodes[i].ID) == "" {
			st.Nodes[i].ID = protocol.NextNodeID("restored")
		}
		if st.Nodes[i].Group == "sub" && strings.TrimSpace(st.Nodes[i].SubID) == "" && len(st.Subscriptions) > 0 {
			st.Nodes[i].SubID = st.Subscriptions[0].ID
		}
		if st.Nodes[i].SubID != "" {
			subCountMap[st.Nodes[i].SubID]++
		}
		if st.Nodes[i].Outbound != nil {
			protocol.SyncNodeProfileFromOutbound(&st.Nodes[i])
		}
	}
	latestSubUpdate := ""
	for i := range st.Subscriptions {
		st.Subscriptions[i].NodeCount = subCountMap[st.Subscriptions[i].ID]
		if st.Subscriptions[i].LastUpdate > latestSubUpdate {
			latestSubUpdate = st.Subscriptions[i].LastUpdate
		}
	}
	if len(st.Subscriptions) > 0 {
		st.SubURL = st.Subscriptions[0].URL
		st.SubInsecure = st.Subscriptions[0].Insecure
		st.AutoUpdateHours = st.Subscriptions[0].AutoUpdateHours
		if latestSubUpdate != "" {
			st.LastSubUpdate = latestSubUpdate
		}
	} else {
		st.SubURL = ""
		st.SubInsecure = false
		st.AutoUpdateHours = 0
		st.LastSubUpdate = ""
	}

	if st.DNS.RemoteDNS == "" {
		st.DNS.RemoteDNS = "tcp://1.1.1.1"
	}
	if st.DNS.DirectDNS == "" {
		st.DNS.DirectDNS = "1.1.1.1"
	}
	baseQS := domain.NormalizeQueryStrategy(st.DNS.QueryStrategy, "UseIPv4")
	st.DNS.DirectQueryStrategy = domain.NormalizeQueryStrategy(st.DNS.DirectQueryStrategy, baseQS)
	st.DNS.RemoteQueryStrategy = domain.NormalizeQueryStrategy(st.DNS.RemoteQueryStrategy, baseQS)
	st.DNS.QueryStrategy = domain.CombinedTopLevelQueryStrategy(st.DNS.DirectQueryStrategy, st.DNS.RemoteQueryStrategy)

	ensureBoolPtrDefault := func(p **bool) {
		if *p == nil {
			*p = domain.BoolPtr(true)
		}
	}
	ensureBoolPtrDefault(&st.ServiceEnabled)
	ensureBoolPtrDefault(&st.Notifications)
	ensureBoolPtrDefault(&st.DNS.DNSRedirect)
	ensureBoolPtrDefault(&st.Geo.BypassIran)
	ensureBoolPtrDefault(&st.Geo.BypassCN)
	ensureBoolPtrDefault(&st.Geo.BlockAds)
	domain.SanitizeDelayConfig(&st.Delay)
	domain.SanitizeForwardingConfig(&st.Forwarding)
	domain.SanitizeXraySettings(&st.Xray)

	st.Geo.DomainStrategy = domain.NormalizeDomainStrategy(st.Geo.DomainStrategy)
	st.Geo.DomainMatcher = domain.NormalizeDomainMatcher(st.Geo.DomainMatcher)
	ensureEmptySlice := func(s *[]string) {
		if *s == nil {
			*s = []string{}
		}
	}
	ensureEmptySlice(&st.Geo.DirectDomains)
	ensureEmptySlice(&st.Geo.DirectIPs)
	ensureEmptySlice(&st.Geo.ProxyDomains)
	ensureEmptySlice(&st.Geo.ProxyIPs)
	ensureEmptySlice(&st.Geo.BlockDomains)
	ensureEmptySlice(&st.Geo.BlockIPs)

	defGeo := domain.DefaultGeoPreset(DefaultGeoSource)
	reqGeoSource := domain.NormalizeGeoPresetID(st.Geo.GeoSource)
	if strings.TrimSpace(st.Geo.GeoIPURL) == "" && strings.TrimSpace(st.Geo.GeoSiteURL) == "" {
		if p, ok := domain.LookupGeoPreset(reqGeoSource); ok {
			st.Geo.GeoSource = p.ID
			st.Geo.GeoIPURL = p.GeoIPURL
			st.Geo.GeoSiteURL = p.GeoSiteURL
		} else {
			st.Geo.GeoSource = defGeo.ID
			st.Geo.GeoIPURL = defGeo.GeoIPURL
			st.Geo.GeoSiteURL = defGeo.GeoSiteURL
		}
		return
	}
	if strings.TrimSpace(st.Geo.GeoIPURL) == "" {
		if p, ok := domain.LookupGeoPreset(reqGeoSource); ok {
			st.Geo.GeoIPURL = p.GeoIPURL
		} else {
			st.Geo.GeoIPURL = defGeo.GeoIPURL
		}
	}
	if strings.TrimSpace(st.Geo.GeoSiteURL) == "" {
		if p, ok := domain.LookupGeoPreset(reqGeoSource); ok {
			st.Geo.GeoSiteURL = p.GeoSiteURL
		} else {
			st.Geo.GeoSiteURL = defGeo.GeoSiteURL
		}
	}
	st.Geo.GeoSource = domain.DetectGeoSourceFromURLs(st.Geo.GeoIPURL, st.Geo.GeoSiteURL)
}

// ClonePanelState returns a deep copy of st safe for concurrent mutation.
func ClonePanelState(st PanelState) PanelState {
	out := st
	out.ServiceEnabled = domain.CloneBoolPtr(st.ServiceEnabled)
	out.Notifications = domain.CloneBoolPtr(st.Notifications)
	if st.Subscriptions != nil {
		out.Subscriptions = make([]SubProfile, len(st.Subscriptions))
		for i, s := range st.Subscriptions {
			s.Enabled = domain.CloneBoolPtr(s.Enabled)
			out.Subscriptions[i] = s
		}
	}
	if st.SelectedUIDs != nil {
		out.SelectedUIDs = make([]int, len(st.SelectedUIDs))
		copy(out.SelectedUIDs, st.SelectedUIDs)
	}
	out.DNS.DNSRedirect = domain.CloneBoolPtr(st.DNS.DNSRedirect)
	out.Delay.StartDaemon = domain.CloneBoolPtr(st.Delay.StartDaemon)
	out.Forwarding.BlockIPv6 = domain.CloneBoolPtr(st.Forwarding.BlockIPv6)
	out.Forwarding.BlockDoT = domain.CloneBoolPtr(st.Forwarding.BlockDoT)
	out.Forwarding.DisableTetherOffload = domain.CloneBoolPtr(st.Forwarding.DisableTetherOffload)
	out.Xray.SniffingEnabled = domain.CloneBoolPtr(st.Xray.SniffingEnabled)
	out.Xray.ExcludedDomains = domain.CloneStringSlice(st.Xray.ExcludedDomains)
	out.Geo.BypassIran = domain.CloneBoolPtr(st.Geo.BypassIran)
	out.Geo.BypassCN = domain.CloneBoolPtr(st.Geo.BypassCN)
	out.Geo.BlockAds = domain.CloneBoolPtr(st.Geo.BlockAds)
	out.Geo.DirectDomains = domain.CloneStringSlice(st.Geo.DirectDomains)
	out.Geo.DirectIPs = domain.CloneStringSlice(st.Geo.DirectIPs)
	out.Geo.ProxyDomains = domain.CloneStringSlice(st.Geo.ProxyDomains)
	out.Geo.ProxyIPs = domain.CloneStringSlice(st.Geo.ProxyIPs)
	out.Geo.BlockDomains = domain.CloneStringSlice(st.Geo.BlockDomains)
	out.Geo.BlockIPs = domain.CloneStringSlice(st.Geo.BlockIPs)
	if st.Nodes != nil {
		out.Nodes = make([]NodeProfile, len(st.Nodes))
		for i, n := range st.Nodes {
			if n.Outbound != nil {
				n.Outbound = domain.DeepCloneMap(n.Outbound)
			}
			out.Nodes[i] = n
		}
	}
	return out
}

func ensureValidActiveNode(st *PanelState) (changed bool) {
	if st.ActiveNode != "" {
		for _, n := range st.Nodes {
			if n.ID == st.ActiveNode {
				return false
			}
		}
	}
	if len(st.Nodes) > 0 {
		st.ActiveNode = st.Nodes[0].ID
		return true
	}
	st.ActiveNode = ""
	return false
}

// LoadState loads and sanitizes panel state with mtime caching across active and persistent files.
func LoadState() PanelState {
	stateMu.Lock()
	defer stateMu.Unlock()

	statState, errState := os.Stat(StateFile)
	statPersist, errPersist := os.Stat(PersistStateFile)

	if cachedStateValid && lastStatePath == StateFile && lastPersistPath == PersistStateFile {
		stateUnchanged := (errState != nil && lastStateModTime.IsZero()) || (errState == nil && statState.ModTime().Equal(lastStateModTime))
		persistUnchanged := (errPersist != nil && lastPersistModTime.IsZero()) || (errPersist == nil && statPersist.ModTime().Equal(lastPersistModTime))
		if stateUnchanged && persistUnchanged {
			return ClonePanelState(cachedState)
		}
	}

	st := PanelState{
		ProxyMode:      "rule",
		AppFilterMode:  "bypass",
		LocalhostProxy: true,
		SelectedUIDs:   []int{},
		Nodes:          []NodeProfile{},
	}
	var stFromState, stFromPersist PanelState
	var hasState, hasPersist bool

	if data, err := os.ReadFile(StateFile); err == nil && len(data) > 0 {
		if json.Unmarshal(data, &stFromState) == nil {
			hasState = true
		}
	}
	if data, err := os.ReadFile(PersistStateFile); err == nil && len(data) > 0 {
		if json.Unmarshal(data, &stFromPersist) == nil {
			hasPersist = true
		}
	}

	if hasState && hasPersist {
		if len(stFromPersist.Nodes) > 0 && len(stFromState.Nodes) == 0 {
			st = stFromPersist
		} else if len(stFromState.Nodes) > 0 && len(stFromPersist.Nodes) == 0 {
			st = stFromState
		} else if errState == nil && errPersist == nil && statPersist.ModTime().After(statState.ModTime()) {
			st = stFromPersist
		} else {
			st = stFromState
		}
	} else if hasState {
		st = stFromState
	} else if hasPersist {
		st = stFromPersist
		if data, err := os.ReadFile(PersistStateFile); err == nil && len(data) > 0 {
			_ = WriteSyncedFile(StateFile, data)
		}
	}

	SanitizePanelState(&st)

	if ensureValidActiveNode(&st) {
		if data, err := json.MarshalIndent(st, "", "  "); err == nil {
			_ = WriteSyncedFile(StateFile, data)
			_ = WriteSyncedFile(PersistStateFile, data)
		}
	}

	cachedState = ClonePanelState(st)
	cachedStateValid = true
	lastStatePath = StateFile
	lastPersistPath = PersistStateFile
	if errState == nil && statState != nil {
		lastStateModTime = statState.ModTime()
	} else {
		lastStateModTime = time.Time{}
	}
	if errPersist == nil && statPersist != nil {
		lastPersistModTime = statPersist.ModTime()
	} else {
		lastPersistModTime = time.Time{}
	}

	return ClonePanelState(st)
}

// SaveState persists st to both StateFile and PersistStateFile and updates the in-memory cache.
func SaveState(st PanelState) error {
	stateMu.Lock()
	defer stateMu.Unlock()

	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	err1 := WriteSyncedFile(StateFile, data)
	err2 := WriteSyncedFile(PersistStateFile, data)
	if err1 != nil && err2 != nil {
		return err1
	}

	cachedState = ClonePanelState(st)
	cachedStateValid = true
	lastStatePath = StateFile
	lastPersistPath = PersistStateFile
	if s, err := os.Stat(StateFile); err == nil {
		lastStateModTime = s.ModTime()
	} else {
		lastStateModTime = time.Time{}
	}
	if s, err := os.Stat(PersistStateFile); err == nil {
		lastPersistModTime = s.ModTime()
	} else {
		lastPersistModTime = time.Time{}
	}

	return nil
}

// SetServiceEnabled persists whether Passwall should automatically start on device boot.
func SetServiceEnabled(enabled bool) error {
	st := LoadState()
	st.ServiceEnabled = domain.BoolPtr(enabled)
	return SaveState(st)
}

// SetNotificationsEnabled persists whether Passwall should send native Android notifications via Passwall Helper.
func SetNotificationsEnabled(enabled bool) error {
	st := LoadState()
	st.Notifications = domain.BoolPtr(enabled)
	return SaveState(st)
}

// CreateBackupBundle serializes panel state and base config.json into a JSON backup bundle.
func CreateBackupBundle() ([]byte, error) {
	st := LoadState()

	rawCfg, err := os.ReadFile(BaseConfig)
	if err != nil || len(bytes.TrimSpace(rawCfg)) == 0 {
		rawCfg, err = os.ReadFile(PersistBaseConfig)
	}
	if err != nil || len(bytes.TrimSpace(rawCfg)) == 0 {
		rawCfg = []byte(domain.DefaultBaseConfigJSON)
	}

	var cfgObj map[string]interface{}
	if err := json.Unmarshal(rawCfg, &cfgObj); err != nil {
		return nil, fmt.Errorf("invalid base config.json: %w", err)
	}
	compactCfg, err := json.Marshal(cfgObj)
	if err != nil {
		return nil, err
	}

	bundle := BackupBundle{
		Format:        "passwall-android-backup",
		Version:       1,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		ModuleVersion: GetModuleVersion(),
		State:         &st,
		Config:        json.RawMessage(compactCfg),
	}
	return json.MarshalIndent(bundle, "", "  ")
}

// RestoreBackupBundle restores panel state and/or base config.json from raw JSON backup bytes.
func RestoreBackupBundle(raw []byte) (PanelState, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return PanelState{}, false, fmt.Errorf("backup file is empty")
	}

	var wrapper struct {
		BackupJSON string `json:"backup_json"`
	}
	if err := json.Unmarshal(trimmed, &wrapper); err == nil && strings.TrimSpace(wrapper.BackupJSON) != "" {
		trimmed = bytes.TrimSpace([]byte(wrapper.BackupJSON))
	}

	var topObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &topObj); err != nil || topObj == nil {
		return PanelState{}, false, fmt.Errorf("invalid backup JSON: %v", err)
	}

	var bundle BackupBundle
	if err := json.Unmarshal(trimmed, &bundle); err != nil {
		return PanelState{}, false, fmt.Errorf("malformed backup structure: %v", err)
	}
	if bundle.Format != "" && bundle.Format != "passwall-android-backup" {
		return PanelState{}, false, fmt.Errorf("unsupported backup format %q", bundle.Format)
	}
	if bundle.Version > 1 {
		return PanelState{}, false, fmt.Errorf("unsupported backup version %d", bundle.Version)
	}

	restoredState := PanelState{
		ProxyMode:      "rule",
		AppFilterMode:  "bypass",
		LocalhostProxy: true,
		SelectedUIDs:   []int{},
		Nodes:          []NodeProfile{},
	}

	var hasState bool
	if rawState, ok := topObj["state"]; ok && len(bytes.TrimSpace(rawState)) > 0 && string(bytes.TrimSpace(rawState)) != "null" {
		if err := json.Unmarshal(rawState, &restoredState); err != nil {
			return PanelState{}, false, fmt.Errorf("invalid backup state payload: %v", err)
		}
		hasState = true
	} else if _, hasNodes := topObj["nodes"]; hasNodes || topObj["proxy_mode"] != nil || topObj["dns"] != nil || topObj["geo"] != nil || topObj["delay"] != nil || topObj["forwarding"] != nil || topObj["xray"] != nil {
		if err := json.Unmarshal(trimmed, &restoredState); err != nil {
			return PanelState{}, false, fmt.Errorf("invalid state JSON: %v", err)
		}
		hasState = true
	}

	prettyConfig, hasConfig, err := extractBackupConfig(bundle.Config, topObj, trimmed, hasState)
	if err != nil {
		return PanelState{}, false, err
	}
	if !hasState && !hasConfig {
		return PanelState{}, false, fmt.Errorf("unrecognized backup file: missing state or config")
	}

	if hasConfig {
		if err := WriteSyncedFile(BaseConfig, prettyConfig); err != nil {
			return PanelState{}, false, fmt.Errorf("failed writing base config: %w", err)
		}
		if errDir := os.MkdirAll(PersistDir, 0755); errDir == nil {
			_ = WriteSyncedFile(PersistBaseConfig, prettyConfig)
		}
	}

	if hasState {
		SanitizePanelState(&restoredState)
		ensureValidActiveNode(&restoredState)
		if err := SaveState(restoredState); err != nil {
			return PanelState{}, hasConfig, fmt.Errorf("failed saving restored state: %w", err)
		}
	} else {
		restoredState = LoadState()
	}

	log.Printf("[passwall-droid] backup restored (state=%v, config=%v, nodes=%d)", hasState, hasConfig, len(restoredState.Nodes))
	return restoredState, hasConfig, nil
}

func extractBackupConfig(bundleCfg json.RawMessage, topObj map[string]json.RawMessage, trimmed []byte, hasState bool) ([]byte, bool, error) {
	var rawSource []byte
	var errLabel string
	if len(bytes.TrimSpace(bundleCfg)) > 0 && string(bytes.TrimSpace(bundleCfg)) != "null" {
		rawSource = bundleCfg
		errLabel = "invalid backup config.json payload"
	} else if !hasState && topObj["inbounds"] != nil && topObj["outbounds"] != nil {
		rawSource = trimmed
		errLabel = "invalid config.json payload"
	} else {
		return nil, false, nil
	}

	var cfgObj map[string]interface{}
	if err := json.Unmarshal(rawSource, &cfgObj); err != nil || cfgObj == nil {
		return nil, false, fmt.Errorf("%s", errLabel)
	}
	pretty, err := json.MarshalIndent(cfgObj, "", "  ")
	if err != nil {
		return nil, false, err
	}
	return pretty, true, nil
}

// GetGeoAssetInfo inspects geoip.dat and geosite.dat presence, size, and mtime in the resolved asset directory.
func GetGeoAssetInfo() GeoAssetsStatus {
	assetDir := GetAssetDir()
	fillAsset := func(name string) GeoAssetFile {
		f := GeoAssetFile{Name: name, Path: filepath.Join(assetDir, name)}
		if info, err := os.Stat(f.Path); err == nil {
			f.Exists = true
			f.SizeBytes = info.Size()
			f.SizeFormatted = domain.FormatBytes(info.Size())
			f.ModTime = info.ModTime().Format("2006-01-02 15:04:05")
		} else {
			f.SizeFormatted = "Not found"
		}
		return f
	}
	return GeoAssetsStatus{
		AssetDir: assetDir,
		GeoIP:    fillAsset("geoip.dat"),
		GeoSite:  fillAsset("geosite.dat"),
	}
}

// DownloadGeoFile downloads a geo database file over direct WAN with strict TLS verification.
func DownloadGeoFile(fileURL, targetPath string) (int64, error) {
	return DownloadGeoFileWithInsecure(fileURL, targetPath, false)
}

// DownloadGeoFileWithInsecure downloads a geo database file over direct WAN with optional TLS skip.
func DownloadGeoFileWithInsecure(fileURL, targetPath string, insecure bool) (int64, error) {
	tr := &http.Transport{
		DialContext: sys.DirectDialer(15 * time.Second).DialContext,
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{Timeout: 90 * time.Second, Transport: tr}
	req, err := http.NewRequest(http.MethodGet, fileURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "Passwall-Android/"+GetModuleVersion())

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("download error: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP error %s", resp.Status)
	}

	tmpPath := targetPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return 0, fmt.Errorf("create file error: %w", err)
	}
	n, err := io.Copy(f, resp.Body)
	_ = f.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return 0, fmt.Errorf("write error: %w", err)
	}
	if n < 1024 {
		_ = os.Remove(tmpPath)
		return 0, fmt.Errorf("downloaded file too small (%d bytes), likely an error page", n)
	}
	if err := ReplaceFileFromStage(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	return n, nil
}

// ReplaceFileFromStage atomically replaces targetPath with stagePath (falling back to copy across filesystems).
func ReplaceFileFromStage(stagePath, targetPath string) error {
	if err := os.Rename(stagePath, targetPath); err != nil {
		data, readErr := os.ReadFile(stagePath)
		if readErr != nil {
			return err
		}
		if writeErr := WriteSyncedFile(targetPath, data); writeErr != nil {
			return writeErr
		}
		_ = os.Remove(stagePath)
	}
	return nil
}

// UpdateGeoAssets downloads and installs geoip.dat and geosite.dat from explicit URLs.
func UpdateGeoAssets(geoIPURL, geoSiteURL string) error {
	return UpdateGeoAssetsWithSource("", geoIPURL, geoSiteURL)
}

// UpdateGeoAssetsWithSource downloads and installs geoip.dat and geosite.dat using a preset source or URL overrides.
func UpdateGeoAssetsWithSource(geoSource, geoIPURL, geoSiteURL string) error {
	return UpdateGeoAssetsWithOptions(geoSource, geoIPURL, geoSiteURL, nil)
}

// UpdateGeoAssetsWithOptions downloads, verifies, stages, and commits geoip.dat and geosite.dat updates.
func UpdateGeoAssetsWithOptions(geoSource, geoIPURL, geoSiteURL string, insecure *bool) error {
	st := LoadState()
	resolvedSource, resolvedIPURL, resolvedSiteURL, err := domain.ResolveGeoTargets(geoSource, geoIPURL, geoSiteURL, st.Geo, DefaultGeoSource)
	if err != nil {
		return err
	}
	useInsecure := st.Geo.Insecure
	if insecure != nil {
		useInsecure = *insecure
	}

	assetDir := GetAssetDir()
	_ = os.MkdirAll(assetDir, 0755)

	geoipTarget := filepath.Join(assetDir, "geoip.dat")
	geositeTarget := filepath.Join(assetDir, "geosite.dat")
	geoipStage := geoipTarget + ".new"
	geositeStage := geositeTarget + ".new"
	defer func() {
		_ = os.Remove(geoipStage)
		_ = os.Remove(geositeStage)
	}()

	log.Printf("[passwall-droid] downloading geoip (%s, insecure_tls=%v) from %s", resolvedSource, useInsecure, resolvedIPURL)
	nIP, err := DownloadGeoFileWithInsecure(resolvedIPURL, geoipStage, useInsecure)
	if err != nil {
		return fmt.Errorf("failed downloading geoip.dat: %w", err)
	}

	log.Printf("[passwall-droid] downloading geosite (%s, insecure_tls=%v) from %s", resolvedSource, useInsecure, resolvedSiteURL)
	nSite, err := DownloadGeoFileWithInsecure(resolvedSiteURL, geositeStage, useInsecure)
	if err != nil {
		return fmt.Errorf("failed downloading geosite.dat: %w", err)
	}

	if err := ReplaceFileFromStage(geoipStage, geoipTarget); err != nil {
		return fmt.Errorf("failed installing geoip.dat: %w", err)
	}
	if err := ReplaceFileFromStage(geositeStage, geositeTarget); err != nil {
		return fmt.Errorf("failed installing geosite.dat: %w", err)
	}

	log.Printf("[passwall-droid] geo assets updated successfully (source: %s, geoip: %d bytes, geosite: %d bytes)", resolvedSource, nIP, nSite)

	if _, err := os.Stat(PersistDir); err == nil {
		if data, err := os.ReadFile(geoipTarget); err == nil {
			_ = os.WriteFile(filepath.Join(PersistDir, "geoip.dat"), data, 0644)
		}
		if data, err := os.ReadFile(geositeTarget); err == nil {
			_ = os.WriteFile(filepath.Join(PersistDir, "geosite.dat"), data, 0644)
		}
	}

	st.Geo.GeoSource = resolvedSource
	st.Geo.InstalledGeoSource = resolvedSource
	st.Geo.GeoIPURL = resolvedIPURL
	st.Geo.GeoSiteURL = resolvedSiteURL
	st.Geo.Insecure = useInsecure
	st.Geo.LastGeoUpdate = time.Now().Format("2006-01-02 15:04:05")
	_ = SaveState(st)

	_ = RestartEngineIfActive()
	notifyAsync("geo_update", 0,
		"Geo Rulesets Updated",
		fmt.Sprintf("Updated geoip.dat & geosite.dat (%s).", resolvedSource),
		"success",
		"passwall-geo",
	)
	return nil
}
