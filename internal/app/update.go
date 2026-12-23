package app

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/sys"
)

// Default GitHub repository and release API settings (overridable in tests).
var (
	UpdateRepo     = "Incognito-Coder/passwall-android"
	UpdateAPIURL   = "https://api.github.com/repos/Incognito-Coder/passwall-android/releases/latest"
	UpdateCacheTTL = 30 * time.Minute

	updateMu           sync.Mutex
	cachedUpdate       UpdateStatus
	cachedUpdateValid  bool
	cachedUpdateAt     time.Time
	cachedUpdateAPIURL string
)

// UpdateAsset describes a downloadable release asset (ZIP or companion APK).
type UpdateAsset struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	URL  string `json:"url"`
}

// UpdateStatus reports the comparison between the installed module version and latest GitHub release.
type UpdateStatus struct {
	Repo            string        `json:"repo"`
	CurrentVersion  string        `json:"current_version"`
	LatestVersion   string        `json:"latest_version"`
	ReleaseName     string        `json:"release_name"`
	ReleaseURL      string        `json:"release_url"`
	PublishedAt     string        `json:"published_at"`
	ReleaseNotes    string        `json:"release_notes"`
	UpdateAvailable bool          `json:"update_available"`
	CheckedAt       string        `json:"checked_at"`
	Assets          []UpdateAsset `json:"assets"`
	Error           string        `json:"error,omitempty"`
	Source          string        `json:"source,omitempty"`
	Cached          bool          `json:"cached,omitempty"`
}

type githubReleaseResponse struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
	Assets      []struct {
		Name               string `json:"name"`
		Size               int64  `json:"size"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// InvalidateUpdateCache clears the cached GitHub release check result.
func InvalidateUpdateCache() {
	updateMu.Lock()
	cachedUpdateValid = false
	cachedUpdateAt = time.Time{}
	cachedUpdateAPIURL = ""
	updateMu.Unlock()
}

func cloneUpdateStatus(in UpdateStatus) UpdateStatus {
	out := in
	if in.Assets != nil {
		out.Assets = make([]UpdateAsset, len(in.Assets))
		copy(out.Assets, in.Assets)
	}
	return out
}

// GetCachedUpdateStatus returns the most recent successful update check if still fresh, or nil.
func GetCachedUpdateStatus() *UpdateStatus {
	curVer := GetModuleVersion()
	updateMu.Lock()
	defer updateMu.Unlock()
	if !cachedUpdateValid || cachedUpdateAPIURL != UpdateAPIURL || cachedUpdate.Repo != UpdateRepo || cachedUpdate.CurrentVersion != curVer {
		return nil
	}
	if time.Since(cachedUpdateAt) >= UpdateCacheTTL {
		return nil
	}
	cp := cloneUpdateStatus(cachedUpdate)
	cp.Cached = true
	return &cp
}

func parseVersionParts(raw string) ([]int, bool) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	if s == "" || s[0] < '0' || s[0] > '9' {
		return nil, false
	}
	if idx := strings.IndexAny(s, "-+ "); idx != -1 {
		s = s[:idx]
	}
	segments := strings.Split(s, ".")
	parts := make([]int, 0, len(segments))
	for _, seg := range segments {
		if seg == "" {
			return nil, false
		}
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 {
			return nil, false
		}
		parts = append(parts, n)
	}
	if len(parts) == 0 {
		return nil, false
	}
	return parts, true
}

// CompareVersions compares two semantic versions (ignoring leading 'v' and suffixes like '-v26.12.22').
// Returns -1 if current < latest, 0 if equal or non-semver, and 1 if current > latest.
func CompareVersions(current, latest string) int {
	a, okA := parseVersionParts(current)
	b, okB := parseVersionParts(latest)
	if !okA || !okB {
		return 0
	}
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func isSafeHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func fetchGitHubLatestRelease(currentVersion string, useProxy bool) (*githubReleaseResponse, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	if useProxy {
		proxyURL, err := url.Parse("socks5://127.0.0.1:10808")
		if err != nil {
			return nil, err
		}
		tr.Proxy = http.ProxyURL(proxyURL)
	} else {
		tr.DialContext = sys.DirectDialer(8 * time.Second).DialContext
	}

	client := &http.Client{
		Timeout:   12 * time.Second,
		Transport: tr,
	}

	req, err := http.NewRequest(http.MethodGet, UpdateAPIURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Passwall-Android/"+strings.TrimSpace(currentVersion))

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
	if err != nil {
		return nil, err
	}

	var rel githubReleaseResponse
	if err := json.Unmarshal(raw, &rel); err != nil {
		return nil, fmt.Errorf("invalid GitHub release response: %v", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, fmt.Errorf("GitHub release response missing tag_name")
	}
	return &rel, nil
}

// CheckForUpdate queries the GitHub repository's latest release, using direct WAN first
// and falling back to the local SOCKS5 proxy when active. Results are cached for UpdateCacheTTL.
func CheckForUpdate(force bool) UpdateStatus {
	curVer := GetModuleVersion()
	if !force {
		if cached := GetCachedUpdateStatus(); cached != nil {
			return *cached
		}
	}

	nowStr := time.Now().Format("2006-01-02 15:04:05")
	defaultReleaseURL := "https://github.com/" + UpdateRepo + "/releases/latest"

	source := "direct"
	rel, err := fetchGitHubLatestRelease(curVer, false)
	if err != nil {
		if active, _ := IsEngineActive(); active {
			if proxyRel, proxyErr := fetchGitHubLatestRelease(curVer, true); proxyErr == nil {
				rel = proxyRel
				err = nil
				source = "proxy"
			} else {
				err = fmt.Errorf("direct: %v; proxy: %v", err, proxyErr)
			}
		}
	}
	if err != nil {
		return UpdateStatus{
			Repo:           UpdateRepo,
			CurrentVersion: curVer,
			ReleaseURL:     defaultReleaseURL,
			CheckedAt:      nowStr,
			Assets:         []UpdateAsset{},
			Error:          err.Error(),
		}
	}

	latestTag := strings.TrimSpace(rel.TagName)
	relURL := strings.TrimSpace(rel.HTMLURL)
	if !isSafeHTTPURL(relURL) {
		relURL = defaultReleaseURL
	}

	published := strings.TrimSpace(rel.PublishedAt)
	if parsed, parseErr := time.Parse(time.RFC3339, published); parseErr == nil {
		published = parsed.Local().Format("2006-01-02 15:04")
	}

	notes := strings.TrimSpace(rel.Body)
	if len(notes) > 4096 {
		notes = notes[:4096] + "\n..."
	}

	assets := make([]UpdateAsset, 0, len(rel.Assets))
	for _, a := range rel.Assets {
		name := strings.TrimSpace(a.Name)
		dlURL := strings.TrimSpace(a.BrowserDownloadURL)
		if name == "" || !isSafeHTTPURL(dlURL) {
			continue
		}
		lowerName := strings.ToLower(name)
		if strings.HasSuffix(lowerName, ".sha256") {
			continue
		}
		if strings.HasSuffix(lowerName, ".zip") || strings.HasSuffix(lowerName, ".apk") {
			assets = append(assets, UpdateAsset{
				Name: name,
				Size: a.Size,
				URL:  dlURL,
			})
		}
	}

	status := UpdateStatus{
		Repo:            UpdateRepo,
		CurrentVersion:  curVer,
		LatestVersion:   latestTag,
		ReleaseName:     strings.TrimSpace(rel.Name),
		ReleaseURL:      relURL,
		PublishedAt:     published,
		ReleaseNotes:    notes,
		UpdateAvailable: !rel.Draft && !rel.Prerelease && CompareVersions(curVer, latestTag) < 0,
		CheckedAt:       nowStr,
		Assets:          assets,
		Source:          source,
	}

	updateMu.Lock()
	cachedUpdate = cloneUpdateStatus(status)
	cachedUpdateValid = true
	cachedUpdateAt = time.Now()
	cachedUpdateAPIURL = UpdateAPIURL
	updateMu.Unlock()

	return status
}

// FormatUpdateStatus formats an UpdateStatus for CLI display.
func FormatUpdateStatus(res UpdateStatus) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Repository:      %s\n", res.Repo)
	fmt.Fprintf(&b, "Current Version: %s\n", res.CurrentVersion)
	if res.Error != "" {
		fmt.Fprintf(&b, "Status:          Check failed (%s)\n", res.Error)
		if res.ReleaseURL != "" {
			fmt.Fprintf(&b, "Releases URL:    %s\n", res.ReleaseURL)
		}
		return b.String()
	}
	fmt.Fprintf(&b, "Latest Version:  %s\n", res.LatestVersion)
	if res.PublishedAt != "" {
		fmt.Fprintf(&b, "Published:       %s\n", res.PublishedAt)
	}
	if res.UpdateAvailable {
		fmt.Fprintf(&b, "Status:          UPDATE AVAILABLE (%s -> %s)\n", res.CurrentVersion, res.LatestVersion)
	} else {
		fmt.Fprintf(&b, "Status:          Up to date\n")
	}
	if res.ReleaseURL != "" {
		fmt.Fprintf(&b, "Release URL:     %s\n", res.ReleaseURL)
	}
	if len(res.Assets) > 0 {
		fmt.Fprintf(&b, "Assets:\n")
		for _, a := range res.Assets {
			fmt.Fprintf(&b, "  - %s (%s): %s\n", a.Name, domain.FormatBytes(a.Size), a.URL)
		}
	}
	return b.String()
}
