package app

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"passwall-droid/internal/domain"
	"passwall-droid/internal/geoview"
)

// ResolveGeoDatPath finds the active geoip.dat or geosite.dat path across AssetDir and persistent storage.
func ResolveGeoDatPath(kind geoview.FileKind) string {
	filename := "geosite.dat"
	if kind == geoview.FileGeoIP {
		filename = "geoip.dat"
	}
	assetDir := GetAssetDir()
	candidates := []string{
		filepath.Join(assetDir, filename),
		filepath.Join(AssetDir, filename),
		filepath.Join(BaseDir, "bin", filename),
		filepath.Join(BaseDir, "config", filename),
		filepath.Join(BaseDir, filename),
		filepath.Join(PersistDir, filename),
	}
	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return filepath.Join(assetDir, filename)
}

func resolveGeoviewFile(raw string) (geoview.FileKind, error) {
	if strings.TrimSpace(raw) == "" {
		return geoview.FileGeoSite, nil
	}
	kind, ok := geoview.NormalizeFileKind(raw)
	if !ok {
		return "", geoview.ErrInvalidFile
	}
	return kind, nil
}

// GeoviewListTags lists tags and rule counts from the requested .dat database.
func GeoviewListTags(fileParam, query string) (geoview.TagsResponse, error) {
	kind, err := resolveGeoviewFile(fileParam)
	if err != nil {
		return geoview.TagsResponse{}, err
	}
	return geoview.ListTags(ResolveGeoDatPath(kind), kind, query)
}

// GeoviewBrowseTag lists filtered, paginated rules inside a selected .dat tag.
func GeoviewBrowseTag(fileParam, tag, attr, query string, offset, limit int) (geoview.BrowseResponse, error) {
	if fileParam == "" {
		lower := strings.ToLower(strings.TrimSpace(tag))
		switch {
		case strings.HasPrefix(lower, "geoip:"):
			fileParam = "geoip"
		case strings.HasPrefix(lower, "geosite:"):
			fileParam = "geosite"
		}
	}
	kind, err := resolveGeoviewFile(fileParam)
	if err != nil {
		return geoview.BrowseResponse{}, err
	}
	return geoview.BrowseTag(ResolveGeoDatPath(kind), kind, tag, attr, query, offset, limit)
}

// GeoviewLookup checks an IP, CIDR, domain, or keyword across installed .dat files.
func GeoviewLookup(fileFilter, mode, query string, limit int) (geoview.LookupResponse, error) {
	return geoview.Lookup(
		ResolveGeoDatPath(geoview.FileGeoIP),
		ResolveGeoDatPath(geoview.FileGeoSite),
		fileFilter,
		mode,
		query,
		limit,
	)
}

// FormatGeoviewListSummary renders a human-readable CLI summary of .dat tags.
func FormatGeoviewListSummary(res geoview.TagsResponse) string {
	var b strings.Builder
	if !res.Exists {
		fmt.Fprintf(&b, "%s.dat not found at %s\n", res.File, res.Path)
		return b.String()
	}
	fmt.Fprintf(&b, "=== %s.dat (%s, %d tags, %d total rules) ===\n",
		res.File, domain.FormatBytes(res.SizeBytes), res.TagCount, res.TotalRules)
	for _, t := range res.Tags {
		extra := ""
		if t.InverseMatch {
			extra += " [inverse]"
		}
		if len(t.Attributes) > 0 {
			extra += " @" + strings.Join(t.Attributes, ",@")
		}
		fmt.Fprintf(&b, "  %-28s %6d rules%s\n", t.RuleTag, t.Count, extra)
	}
	return b.String()
}

// FormatGeoviewBrowseSummary renders a human-readable CLI view of a tag's rules.
func FormatGeoviewBrowseSummary(res geoview.BrowseResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== %s (%d matching of %d total, showing %d..%d) ===\n",
		res.RuleTag, res.Filtered, res.Total, res.Offset, res.Offset+len(res.Items))
	if len(res.Attributes) > 0 {
		keys := make([]string, 0, len(res.Attributes))
		for k := range res.Attributes {
			keys = append(keys, fmt.Sprintf("@%s(%d)", k, res.Attributes[k]))
		}
		sort.Strings(keys)
		fmt.Fprintf(&b, "Attributes: %s\n", strings.Join(keys, " "))
	}
	for _, item := range res.Items {
		attrSuffix := ""
		if len(item.Attributes) > 0 {
			attrSuffix = " [@" + strings.Join(item.Attributes, ",@") + "]"
		}
		fmt.Fprintf(&b, "  %s%s\n", item.Rule, attrSuffix)
	}
	return b.String()
}

// FormatGeoviewLookupSummary renders a human-readable CLI lookup report.
func FormatGeoviewLookupSummary(res geoview.LookupResponse) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== Geoview Lookup (%s): %q ===\n", res.Kind, res.Query)
	if len(res.Matches) == 0 {
		b.WriteString("No matching tags or rules found.\n")
		return b.String()
	}
	for _, m := range res.Matches {
		attrSuffix := ""
		if len(m.Attributes) > 0 {
			attrSuffix = " [@" + strings.Join(m.Attributes, ",@") + "]"
		}
		fmt.Fprintf(&b, "  %-28s -> %s (%d match)%s\n", m.RuleTag, m.MatchedRule, maxInt(1, m.TotalMatched), attrSuffix)
	}
	return b.String()
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
