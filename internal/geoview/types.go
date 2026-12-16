package geoview

import (
	"errors"
	"strings"
)

// FileKind identifies one of the Xray/V2Ray binary geo database files.
type FileKind string

const (
	FileGeoSite FileKind = "geosite"
	FileGeoIP   FileKind = "geoip"
)

var (
	// ErrInvalidFile indicates an unrecognized geo file selector (expected "geosite" or "geoip").
	ErrInvalidFile = errors.New("invalid geo file type (expected geosite or geoip)")
	// ErrTagNotFound indicates the requested category/country tag does not exist in the .dat file.
	ErrTagNotFound = errors.New("tag not found in geo database")
	// ErrInvalidProtobuf indicates malformed or truncated binary protobuf wire data.
	ErrInvalidProtobuf = errors.New("invalid protobuf wire format")
)

// NormalizeFileKind canonicalizes user input ("geosite", "geosite.dat", "geoip", "geoip.dat").
func NormalizeFileKind(raw string) (FileKind, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "geosite", "geosite.dat", "site":
		return FileGeoSite, true
	case "geoip", "geoip.dat", "ip":
		return FileGeoIP, true
	default:
		return "", false
	}
}

// DomainType mirrors V2Ray/Xray routercommon.Domain_Type wire enum values.
type DomainType int

const (
	DomainPlain DomainType = 0
	DomainRegex DomainType = 1
	DomainRoot  DomainType = 2
	DomainFull  DomainType = 3
)

// String returns the Xray routing rule prefix for d ("keyword", "regexp", "domain", or "full").
func (d DomainType) String() string {
	switch d {
	case DomainRegex:
		return "regexp"
	case DomainRoot:
		return "domain"
	case DomainFull:
		return "full"
	default:
		return "keyword"
	}
}

// TagSummary describes a single tag/category inside geoip.dat or geosite.dat.
type TagSummary struct {
	Tag          string   `json:"tag"`
	RuleTag      string   `json:"rule_tag"`
	Count        int      `json:"count"`
	InverseMatch bool     `json:"inverse_match,omitempty"`
	Attributes   []string `json:"attributes,omitempty"`
}

// TagsResponse summarizes all discovered categories/tags in a .dat file.
type TagsResponse struct {
	File       FileKind     `json:"file"`
	Path       string       `json:"path"`
	Exists     bool         `json:"exists"`
	SizeBytes  int64        `json:"size_bytes"`
	TagCount   int          `json:"tag_count"`
	TotalRules int          `json:"total_rules"`
	Tags       []TagSummary `json:"tags"`
}

// RuleEntry represents a single decoded CIDR or Domain rule within a tag.
type RuleEntry struct {
	Type       string   `json:"type"`
	Value      string   `json:"value"`
	Rule       string   `json:"rule"`
	Attributes []string `json:"attributes,omitempty"`
	Family     string   `json:"family,omitempty"`
}

// BrowseResponse returns filtered and paginated entries for a selected tag.
type BrowseResponse struct {
	File         FileKind       `json:"file"`
	Tag          string         `json:"tag"`
	RuleTag      string         `json:"rule_tag"`
	Attr         string         `json:"attr,omitempty"`
	Query        string         `json:"query,omitempty"`
	InverseMatch bool           `json:"inverse_match,omitempty"`
	Attributes   map[string]int `json:"attributes,omitempty"`
	Total        int            `json:"total"`
	Filtered     int            `json:"filtered"`
	Offset       int            `json:"offset"`
	Limit        int            `json:"limit"`
	HasMore      bool           `json:"has_more"`
	Items        []RuleEntry    `json:"items"`
}

// LookupMatch describes one matching tag found while testing an IP, CIDR, domain, or keyword.
type LookupMatch struct {
	File         FileKind `json:"file"`
	Tag          string   `json:"tag"`
	RuleTag      string   `json:"rule_tag"`
	InverseMatch bool     `json:"inverse_match,omitempty"`
	MatchedRule  string   `json:"matched_rule"`
	MatchType    string   `json:"match_type"`
	Attributes   []string `json:"attributes,omitempty"`
	TotalMatched int      `json:"total_matched"`
}

// LookupResponse aggregates lookup results across one or both geo .dat databases.
type LookupResponse struct {
	Query        string        `json:"query"`
	Kind         string        `json:"kind"` // "ip", "cidr", "domain", "search"
	Matches      []LookupMatch `json:"matches"`
	TotalMatches int           `json:"total_matches"`
	ScannedFiles []string      `json:"scanned_files"`
}
