package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"passwall-droid/internal/app"
	"passwall-droid/web"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        int
	}{
		{"v1.3.1", "v1.3.2", -1},
		{"v1.3.1", "v1.4.0", -1},
		{"v1.3.1", "v2.0.0", -1},
		{"v1.3.1", "v1.3.1", 0},
		{"1.3.1", "v1.3.1", 0},
		{"v1.3.2", "v1.3.1", 1},
		{"v1.3.1-v26.12.22", "v1.3.2", -1},
		{"v1.3.1-v26.12.22", "v1.3.1", 0},
		{"v1.3", "v1.3.0", 0},
		{"v1.3", "v1.3.1", -1},
		{"v1.3.1", "xray-v26.12.22", 0},
		{"v1.3.1", "nightly", 0},
	}
	for _, tc := range cases {
		if got := app.CompareVersions(tc.cur, tc.latest); got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.cur, tc.latest, got, tc.want)
		}
	}
}

func TestCheckForUpdateAPIAndCaching(t *testing.T) {
	setupIsolatedTestEnv(t)

	origURL := app.UpdateAPIURL
	origVer := app.AppVersion
	t.Cleanup(func() {
		app.UpdateAPIURL = origURL
		app.AppVersion = origVer
		app.InvalidateUpdateCache()
	})
	app.AppVersion = "v1.3.1"
	app.InvalidateUpdateCache()

	hits := 0
	mockTag := "v1.4.0"
	mockStatus := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if ua := r.Header.Get("User-Agent"); !strings.HasPrefix(ua, "Passwall-Android/") {
			t.Errorf("expected Passwall-Android User-Agent, got %q", ua)
		}
		if mockStatus != http.StatusOK {
			w.WriteHeader(mockStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"tag_name":     mockTag,
			"name":         "Passwall Android " + mockTag,
			"html_url":     "https://github.com/Incognito-Coder/passwall-android/releases/tag/" + mockTag,
			"published_at": "2026-12-24T10:00:00Z",
			"body":         "### Changes\n- Added built-in update checker",
			"assets": []map[string]interface{}{
				{"name": "passwall-android-" + mockTag + "-universal.zip", "size": 12345678, "browser_download_url": "https://github.com/Incognito-Coder/passwall-android/releases/download/" + mockTag + "/universal.zip"},
				{"name": "passwall-android-" + mockTag + "-universal.zip.sha256", "size": 90, "browser_download_url": "https://github.com/Incognito-Coder/passwall-android/releases/download/" + mockTag + "/universal.zip.sha256"},
				{"name": "passwall-helper-" + mockTag + ".apk", "size": 54321, "browser_download_url": "https://github.com/Incognito-Coder/passwall-android/releases/download/" + mockTag + "/helper.apk"},
			},
		})
	}))
	defer srv.Close()
	app.UpdateAPIURL = srv.URL

	mux := app.BuildWebMux()

	// 1. Initial GET populates cache and detects newer release, excluding .sha256 assets.
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, httptest.NewRequest(http.MethodGet, "/api/update", nil))
	if rr1.Code != http.StatusOK {
		t.Fatalf("GET /api/update failed: %d %s", rr1.Code, rr1.Body.String())
	}
	var res1 app.UpdateStatus
	if err := json.Unmarshal(rr1.Body.Bytes(), &res1); err != nil {
		t.Fatalf("decode update response failed: %v", err)
	}
	if !res1.UpdateAvailable || res1.LatestVersion != "v1.4.0" || res1.Cached || hits != 1 {
		t.Fatalf("unexpected first update response (hits=%d): %+v", hits, res1)
	}
	if len(res1.Assets) != 2 {
		t.Fatalf("expected 2 non-checksum assets (.zip and .apk), got %+v", res1.Assets)
	}

	// 2. Subsequent GET returns cached result without hitting GitHub again.
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, httptest.NewRequest(http.MethodGet, "/api/update", nil))
	var res2 app.UpdateStatus
	_ = json.Unmarshal(rr2.Body.Bytes(), &res2)
	if !res2.Cached || hits != 1 {
		t.Fatalf("expected cached response with hits=1, got cached=%v hits=%d", res2.Cached, hits)
	}

	// 3. Forced refresh hits server again and detects up-to-date release.
	mockTag = "v1.3.1"
	rr3 := httptest.NewRecorder()
	mux.ServeHTTP(rr3, httptest.NewRequest(http.MethodGet, "/api/update?refresh=1", nil))
	if rr3.Code != http.StatusOK {
		t.Fatalf("refresh GET /api/update failed: %d", rr3.Code)
	}
	var res3 app.UpdateStatus
	_ = json.Unmarshal(rr3.Body.Bytes(), &res3)
	if res3.UpdateAvailable || res3.Cached || hits != 2 {
		t.Fatalf("expected fresh up-to-date response with hits=2, got hits=%d %+v", hits, res3)
	}

	// 4. Upstream error returns 502 with error field and preserves valid prior cache.
	mockStatus = http.StatusForbidden
	rrErr := httptest.NewRecorder()
	mux.ServeHTTP(rrErr, httptest.NewRequest(http.MethodGet, "/api/update?refresh=1", nil))
	if rrErr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on GitHub API 403, got %d", rrErr.Code)
	}
	var resErr app.UpdateStatus
	_ = json.Unmarshal(rrErr.Body.Bytes(), &resErr)
	if !strings.Contains(resErr.Error, "HTTP 403") {
		t.Errorf("expected HTTP 403 error message, got %+v", resErr)
	}
	if cached := app.GetCachedUpdateStatus(); cached == nil || cached.LatestVersion != "v1.3.1" {
		t.Errorf("expected prior valid cache preserved on error, got %+v", cached)
	}

	// 5. Verify UI elements and JS handlers exist.
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="updateAvailBadge"`,
		`id="updateCheckSection"`,
		`id="updateStatusBadge"`,
		`id="updateMeta"`,
		`id="btnCheckUpdate"`,
		`id="updateReleaseLink"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`function checkForUpdates(force)`,
		`function applyUpdateUI(d)`,
		`function renderMarkdown(src)`,
		`function renderMarkdownInline(text)`,
		`notesEl.innerHTML = renderMarkdown(d.release_notes)`,
		`/api/update`,
	})
	assertContainsAll(t, "web.DashboardCSS", web.DashboardCSS, []string{
		`.update-notes h1`,
		`.update-notes ul`,
		`.update-notes code`,
		`.update-notes pre`,
	})
}

func TestCheckForUpdateSkipsTLSVerification(t *testing.T) {
	setupIsolatedTestEnv(t)

	origURL := app.UpdateAPIURL
	origVer := app.AppVersion
	t.Cleanup(func() {
		app.UpdateAPIURL = origURL
		app.AppVersion = origVer
		app.InvalidateUpdateCache()
	})
	app.AppVersion = "v1.3.1"
	app.InvalidateUpdateCache()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"tag_name":     "v1.4.0",
			"name":         "Passwall Android v1.4.0",
			"html_url":     "https://github.com/Incognito-Coder/passwall-android/releases/tag/v1.4.0",
			"published_at": "2026-12-24T10:00:00Z",
		})
	}))
	defer srv.Close()
	app.UpdateAPIURL = srv.URL

	res := app.CheckForUpdate(true)
	if res.Error != "" {
		t.Fatalf("expected self-signed TLS update check to succeed, got error: %s", res.Error)
	}
	if !res.UpdateAvailable || res.LatestVersion != "v1.4.0" {
		t.Fatalf("unexpected update result: %+v", res)
	}
}
