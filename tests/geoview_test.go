package tests

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"passwall-droid/internal/app"
	"passwall-droid/internal/geoview"
	"passwall-droid/web"
)

func pbAppendVarint(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}

func pbAppendTag(buf []byte, fieldNum uint64, wireType uint8) []byte {
	return pbAppendVarint(buf, (fieldNum<<3)|uint64(wireType))
}

func pbAppendBytes(buf []byte, fieldNum uint64, data []byte) []byte {
	buf = pbAppendTag(buf, fieldNum, 2)
	buf = pbAppendVarint(buf, uint64(len(data)))
	return append(buf, data...)
}

func pbAppendString(buf []byte, fieldNum uint64, s string) []byte {
	return pbAppendBytes(buf, fieldNum, []byte(s))
}

func pbAppendBool(buf []byte, fieldNum uint64, b bool) []byte {
	if !b {
		return buf
	}
	buf = pbAppendTag(buf, fieldNum, 0)
	return pbAppendVarint(buf, 1)
}

func buildTestGeoIPDat(t *testing.T, dir string) string {
	t.Helper()
	encodeCIDR := func(cidr string) []byte {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("bad test CIDR %q: %v", cidr, err)
		}
		rawIP := ip.To4()
		if rawIP == nil {
			rawIP = ip.To16()
		}
		ones, _ := ipNet.Mask.Size()
		var msg []byte
		msg = pbAppendBytes(msg, 1, rawIP)
		if ones > 0 {
			msg = pbAppendTag(msg, 2, 0)
			msg = pbAppendVarint(msg, uint64(ones))
		}
		return msg
	}
	encodeEntry := func(code string, inverse bool, cidrs ...string) []byte {
		var entry []byte
		entry = pbAppendString(entry, 1, code)
		for _, c := range cidrs {
			entry = pbAppendBytes(entry, 2, encodeCIDR(c))
		}
		entry = pbAppendBool(entry, 3, inverse)
		return entry
	}

	var list []byte
	list = pbAppendBytes(list, 1, encodeEntry("IR", false, "185.143.232.0/22", "2a00:1450::/32"))
	list = pbAppendBytes(list, 1, encodeEntry("TELEGRAM", false, "91.108.4.0/22", "2001:67c:4e8::/48"))
	list = pbAppendBytes(list, 1, encodeEntry("NOTCN", true, "1.2.3.0/24"))

	path := filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(path, list, 0644); err != nil {
		t.Fatalf("write geoip.dat failed: %v", err)
	}
	return path
}

func buildTestGeoSiteDat(t *testing.T, dir string) string {
	t.Helper()
	type domSpec struct {
		dt    geoview.DomainType
		val   string
		attrs []string
	}
	encodeDomain := func(spec domSpec) []byte {
		var d []byte
		if spec.dt != 0 {
			d = pbAppendTag(d, 1, 0)
			d = pbAppendVarint(d, uint64(spec.dt))
		}
		d = pbAppendString(d, 2, spec.val)
		for _, a := range spec.attrs {
			var attrMsg []byte
			attrMsg = pbAppendString(attrMsg, 1, a)
			attrMsg = pbAppendBool(attrMsg, 2, true)
			d = pbAppendBytes(d, 3, attrMsg)
		}
		return d
	}
	encodeSite := func(code string, items ...domSpec) []byte {
		var entry []byte
		entry = pbAppendString(entry, 1, code)
		for _, it := range items {
			entry = pbAppendBytes(entry, 2, encodeDomain(it))
		}
		return entry
	}

	var list []byte
	list = pbAppendBytes(list, 1, encodeSite("google",
		domSpec{dt: geoview.DomainRoot, val: "google.com", attrs: []string{"cn"}},
		domSpec{dt: geoview.DomainFull, val: "dl.google.com", attrs: []string{"cn"}},
		domSpec{dt: geoview.DomainPlain, val: "googleapis", attrs: nil},
		domSpec{dt: geoview.DomainRegex, val: `^mtalk[0-9]*\.google\.com$`, attrs: nil},
	))
	list = pbAppendBytes(list, 1, encodeSite("instagram",
		domSpec{dt: geoview.DomainRoot, val: "instagram.com", attrs: nil},
		domSpec{dt: geoview.DomainRoot, val: "cdninstagram.com", attrs: nil},
	))
	list = pbAppendBytes(list, 1, encodeSite("ir",
		domSpec{dt: geoview.DomainRoot, val: "ir", attrs: nil},
		domSpec{dt: geoview.DomainRoot, val: "digikala.com", attrs: []string{"ads"}},
	))

	path := filepath.Join(dir, "geosite.dat")
	if err := os.WriteFile(path, list, 0644); err != nil {
		t.Fatalf("write geosite.dat failed: %v", err)
	}
	return path
}

func TestGeoviewSyntheticGeoIPAndGeoSite(t *testing.T) {
	tmpDir := t.TempDir()
	geoipPath := buildTestGeoIPDat(t, tmpDir)
	geositePath := buildTestGeoSiteDat(t, tmpDir)

	// ListTags on geosite.dat
	gsTags, err := geoview.ListTags(geositePath, geoview.FileGeoSite, "")
	if err != nil {
		t.Fatalf("ListTags geosite failed: %v", err)
	}
	if !gsTags.Exists || gsTags.TagCount != 3 || gsTags.TotalRules != 8 {
		t.Fatalf("unexpected geosite ListTags summary: %+v", gsTags)
	}

	// @attr filter on ListTags
	attrTags, err := geoview.ListTags(geositePath, geoview.FileGeoSite, "@ads")
	if err != nil {
		t.Fatalf("ListTags @ads failed: %v", err)
	}
	if attrTags.TagCount != 1 || attrTags.Tags[0].Tag != "ir" {
		t.Fatalf("expected only tag 'ir' matching @ads, got %+v", attrTags.Tags)
	}

	// Missing .dat returns Exists: false without error
	missingRes, err := geoview.ListTags(filepath.Join(tmpDir, "missing.dat"), geoview.FileGeoIP, "")
	if err != nil || missingRes.Exists {
		t.Fatalf("expected Exists=false and nil err on missing file, got exists=%v err=%v", missingRes.Exists, err)
	}

	// BrowseTag with geosite: prefix, inline @attr, pagination, and negated attribute !cn
	b1, err := geoview.BrowseTag(geositePath, geoview.FileGeoSite, "geosite:google@cn", "", "", 0, 1)
	if err != nil {
		t.Fatalf("BrowseTag google@cn failed: %v", err)
	}
	if b1.RuleTag != "geosite:google@cn" || b1.Total != 4 || b1.Filtered != 2 || len(b1.Items) != 1 || !b1.HasMore {
		t.Fatalf("unexpected google@cn page 1: %+v", b1)
	}
	bNeg, err := geoview.BrowseTag(geositePath, geoview.FileGeoSite, "google", "!cn", "", 0, 10)
	if err != nil {
		t.Fatalf("BrowseTag google @!cn failed: %v", err)
	}
	if bNeg.Filtered != 2 {
		t.Fatalf("expected 2 entries without @cn, got %d", bNeg.Filtered)
	}

	// BrowseTag geoip with IPv4 and IPv6
	ipBrowse, err := geoview.BrowseTag(geoipPath, geoview.FileGeoIP, "geoip:telegram", "", "", 0, 10)
	if err != nil {
		t.Fatalf("BrowseTag geoip:telegram failed: %v", err)
	}
	if ipBrowse.Filtered != 2 || ipBrowse.Items[0].Family != "ipv4" || ipBrowse.Items[1].Family != "ipv6" {
		t.Fatalf("unexpected geoip browse items: %+v", ipBrowse.Items)
	}

	// Unknown tag returns ErrTagNotFound
	if _, err := geoview.BrowseTag(geositePath, geoview.FileGeoSite, "doesnotexist", "", "", 0, 10); !errors.Is(err, geoview.ErrTagNotFound) {
		t.Fatalf("expected ErrTagNotFound, got %v", err)
	}

	// IPv4 / IPv6 / CIDR / Domain / URL / Search lookups
	ipHit, err := geoview.Lookup(geoipPath, geositePath, "all", "auto", "91.108.4.5", 20)
	if err != nil || ipHit.Kind != "ip" || ipHit.TotalMatches != 1 || ipHit.Matches[0].RuleTag != "geoip:telegram" {
		t.Fatalf("unexpected IPv4 lookup result: %+v err=%v", ipHit, err)
	}
	ip6Hit, err := geoview.Lookup(geoipPath, geositePath, "all", "auto", "2001:67c:4e8::1", 20)
	if err != nil || ip6Hit.Kind != "ip" || ip6Hit.TotalMatches != 1 || ip6Hit.Matches[0].RuleTag != "geoip:telegram" {
		t.Fatalf("unexpected IPv6 lookup result: %+v err=%v", ip6Hit, err)
	}
	domHit, err := geoview.Lookup(geoipPath, geositePath, "all", "auto", "https://dl.google.com/android/sdk.zip", 20)
	if err != nil || domHit.Kind != "domain" || domHit.TotalMatches != 1 || domHit.Matches[0].RuleTag != "geosite:google" || domHit.Matches[0].TotalMatched != 2 {
		t.Fatalf("unexpected domain/URL lookup result: %+v err=%v", domHit, err)
	}
	searchHit, err := geoview.Lookup(geoipPath, geositePath, "all", "search", "instagram", 20)
	if err != nil || searchHit.Kind != "search" || searchHit.TotalMatches != 1 || searchHit.Matches[0].RuleTag != "geosite:instagram" {
		t.Fatalf("unexpected keyword search result: %+v err=%v", searchHit, err)
	}
}

func TestGeoviewMalformedProtobufSafety(t *testing.T) {
	tmpDir := t.TempDir()
	badPath := filepath.Join(tmpDir, "bad.dat")

	// Truncated varint / bogus wire length should error cleanly without panic.
	for _, payload := range [][]byte{
		{0x0a, 0xff, 0xff, 0xff, 0x0f, 0x01, 0x02}, // absurd length prefix
		{0x08},             // truncated varint
		{0x0b, 0x00, 0x00}, // deprecated group wire type
	} {
		if err := os.WriteFile(badPath, payload, 0644); err != nil {
			t.Fatalf("write bad.dat failed: %v", err)
		}
		if _, err := geoview.ListTags(badPath, geoview.FileGeoSite, ""); !errors.Is(err, geoview.ErrInvalidProtobuf) {
			t.Errorf("expected ErrInvalidProtobuf for %x, got %v", payload, err)
		}
	}
}

func TestGeoviewRESTEndpointsAndUI(t *testing.T) {
	setupIsolatedTestEnv(t)
	buildTestGeoIPDat(t, app.AssetDir)
	buildTestGeoSiteDat(t, app.AssetDir)

	mux := app.BuildWebMux()

	// 1. Tags endpoint
	rrTags := httptest.NewRecorder()
	mux.ServeHTTP(rrTags, httptest.NewRequest(http.MethodGet, "/api/geo/view/tags?file=geosite", nil))
	if rrTags.Code != http.StatusOK {
		t.Fatalf("GET /api/geo/view/tags failed: %d %s", rrTags.Code, rrTags.Body.String())
	}
	var tagsResp geoview.TagsResponse
	if err := json.Unmarshal(rrTags.Body.Bytes(), &tagsResp); err != nil {
		t.Fatalf("decode tags response failed: %v", err)
	}
	if tagsResp.TagCount != 3 {
		t.Fatalf("expected 3 tags, got %d", tagsResp.TagCount)
	}

	rrBadFile := httptest.NewRecorder()
	mux.ServeHTTP(rrBadFile, httptest.NewRequest(http.MethodGet, "/api/geo/view/tags?file=unknown", nil))
	if rrBadFile.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid file param, got %d", rrBadFile.Code)
	}

	// 2. Entries endpoint
	rrEntries := httptest.NewRecorder()
	mux.ServeHTTP(rrEntries, httptest.NewRequest(http.MethodGet, "/api/geo/view/entries?file=geosite&tag=ir", nil))
	if rrEntries.Code != http.StatusOK {
		t.Fatalf("GET /api/geo/view/entries failed: %d %s", rrEntries.Code, rrEntries.Body.String())
	}
	var browseResp geoview.BrowseResponse
	if err := json.Unmarshal(rrEntries.Body.Bytes(), &browseResp); err != nil {
		t.Fatalf("decode entries response failed: %v", err)
	}
	if browseResp.Filtered != 2 || len(browseResp.Items) != 2 {
		t.Fatalf("expected 2 entries in ir, got %+v", browseResp)
	}

	rrNotFound := httptest.NewRecorder()
	mux.ServeHTTP(rrNotFound, httptest.NewRequest(http.MethodGet, "/api/geo/view/entries?file=geosite&tag=missingtag", nil))
	if rrNotFound.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown tag, got %d", rrNotFound.Code)
	}

	// 3. Lookup endpoint
	rrLookup := httptest.NewRecorder()
	mux.ServeHTTP(rrLookup, httptest.NewRequest(http.MethodGet, "/api/geo/view/lookup?q=instagram.com", nil))
	if rrLookup.Code != http.StatusOK {
		t.Fatalf("GET /api/geo/view/lookup failed: %d %s", rrLookup.Code, rrLookup.Body.String())
	}
	var lookupResp geoview.LookupResponse
	if err := json.Unmarshal(rrLookup.Body.Bytes(), &lookupResp); err != nil {
		t.Fatalf("decode lookup response failed: %v", err)
	}
	if lookupResp.TotalMatches != 1 || lookupResp.Matches[0].RuleTag != "geosite:instagram" {
		t.Fatalf("unexpected lookup response: %+v", lookupResp)
	}

	// 4. Embedded UI markers
	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="geoviewSection"`,
		`id="btnBrowseGeoip"`,
		`id="btnBrowseGeosite"`,
		`id="geoviewLookupInput"`,
		`id="geoviewTagList"`,
		`id="geoviewEntryList"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`/api/geo/view/tags`,
		`/api/geo/view/entries`,
		`/api/geo/view/lookup`,
		`openGeoview`,
		`addGeoviewRule`,
	})
	assertContainsAll(t, "web.DashboardCSS", compactCSSForTest(web.DashboardCSS), []string{
		`.geoview-grid`,
		`.geoview-tag-row`,
		`.geoview-entry-row`,
	})
}

func TestGeoviewRealDatFilesIfPresent(t *testing.T) {
	candidates := [][2]string{
		{repoPath("dist", "common", "bin", "geoip.dat"), repoPath("dist", "common", "bin", "geosite.dat")},
		{repoPath(".cache", "downloads", "geo", "fdeghy", "geoip.dat"), repoPath(".cache", "downloads", "geo", "fdeghy", "geosite.dat")},
		{repoPath(".cache", "downloads", "geo", "chocolate4u", "geoip.dat"), repoPath(".cache", "downloads", "geo", "chocolate4u", "geosite.dat")},
	}
	var geoipPath, geositePath string
	for _, pair := range candidates {
		_, err1 := os.Stat(pair[0])
		_, err2 := os.Stat(pair[1])
		if err1 == nil && err2 == nil {
			geoipPath, geositePath = pair[0], pair[1]
			break
		}
	}
	if geoipPath == "" {
		t.Skip("real geoip.dat / geosite.dat not present in dist or .cache")
	}

	ipTags, err := geoview.ListTags(geoipPath, geoview.FileGeoIP, "")
	if err != nil {
		t.Fatalf("real geoip.dat ListTags failed: %v", err)
	}
	siteTags, err := geoview.ListTags(geositePath, geoview.FileGeoSite, "")
	if err != nil {
		t.Fatalf("real geosite.dat ListTags failed: %v", err)
	}
	if ipTags.TagCount == 0 || siteTags.TagCount == 0 {
		t.Fatalf("expected non-empty tags in real .dat files: ip=%d site=%d", ipTags.TagCount, siteTags.TagCount)
	}

	irSite, err := geoview.BrowseTag(geositePath, geoview.FileGeoSite, "ir", "", "", 0, 25)
	if err != nil || irSite.Total == 0 {
		t.Fatalf("expected non-empty geosite:ir in real geosite.dat, got total=%d err=%v", irSite.Total, err)
	}

	lk, err := geoview.Lookup(geoipPath, geositePath, "all", "auto", "instagram.com", 20)
	if err != nil || lk.TotalMatches == 0 {
		t.Fatalf("expected real geosite.dat to match instagram.com, got matches=%d err=%v", lk.TotalMatches, err)
	}

	ipLk, err := geoview.Lookup(geoipPath, geositePath, "all", "auto", "8.8.8.8", 20)
	if err != nil || ipLk.Kind != "ip" {
		t.Fatalf("real geoip.dat lookup for 8.8.8.8 failed: %v", err)
	}

	if !strings.Contains(ipTags.Path, "geoip.dat") || !strings.Contains(siteTags.Path, "geosite.dat") {
		t.Errorf("unexpected paths: %s / %s", ipTags.Path, siteTags.Path)
	}
	t.Logf("Real .dat verified: geoip=%d tags (%d rules), geosite=%d tags (%d rules), instagram.com matches=%d",
		ipTags.TagCount, ipTags.TotalRules, siteTags.TagCount, siteTags.TotalRules, lk.TotalMatches)
}
