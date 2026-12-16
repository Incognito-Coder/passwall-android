package domain

import (
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var dotlessPrivateDomainRe = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// DeepCloneValue recursively copies JSON-like slices and maps.
func DeepCloneValue(v interface{}) interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		return DeepCloneMap(val)
	case []interface{}:
		out := make([]interface{}, len(val))
		for i, item := range val {
			out[i] = DeepCloneValue(item)
		}
		return out
	case []string:
		out := make([]string, len(val))
		copy(out, val)
		return out
	default:
		return val
	}
}

// DeepCloneMap recursively copies a JSON-style map.
func DeepCloneMap(m map[string]interface{}) map[string]interface{} {
	if m == nil {
		return nil
	}
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = DeepCloneValue(v)
	}
	return out
}

// JSONIntValue converts int/int64/float64/string JSON values to an int.
func JSONIntValue(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		p, _ := strconv.Atoi(strings.TrimSpace(n))
		return p
	default:
		return 0
	}
}

// SanitizeStringList trims items, drops empty entries, and deduplicates preserving order.
func SanitizeStringList(list []string) []string {
	seen := map[string]bool{}
	var result []string
	for _, item := range list {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			result = append(result, trimmed)
		}
	}
	if result == nil {
		return []string{}
	}
	return result
}

// BoolPtr returns a pointer to b.
func BoolPtr(b bool) *bool {
	return &b
}

// CloneBoolPtr creates an independent copy of an optional boolean pointer.
func CloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// CloneStringSlice creates an independent copy of a string slice.
func CloneStringSlice(src []string) []string {
	if src == nil {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// DecodeBase64Flexible decodes standard or URL-safe Base64 with or without padding.
func DecodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.StdEncoding.DecodeString(s)
}

// ParseCommaSeparatedList splits comma, semicolon, or newline-delimited tokens uniquely.
func ParseCommaSeparatedList(raw string) []string {
	var out []string
	seen := map[string]bool{}
	normalized := strings.NewReplacer(";", ",", "\r", ",", "\n", ",").Replace(raw)
	for _, part := range strings.Split(normalized, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	return out
}

// IsPrivateOrLocalAddress mirrors Xray-core's requiresTransportSecurity check:
// returns true if addr is a private/loopback/link-local IP or recognized local domain.
func IsPrivateOrLocalAddress(addr string) bool {
	clean := strings.TrimSpace(addr)
	clean = strings.TrimPrefix(clean, "[")
	clean = strings.TrimSuffix(clean, "]")
	if clean == "" {
		return false
	}
	if ip := net.ParseIP(clean); ip != nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
	}
	domainName := strings.TrimSuffix(strings.ToLower(clean), ".")
	if domainName == "" {
		return false
	}
	privateSuffixes := []string{
		"lan", "localdomain", "example", "invalid",
		"localhost", "test", "local", "home.arpa", "internal",
	}
	for _, s := range privateSuffixes {
		if domainName == s || strings.HasSuffix(domainName, "."+s) {
			return true
		}
	}
	if !strings.Contains(domainName, ".") && dotlessPrivateDomainRe.MatchString(domainName) {
		return true
	}
	return false
}

// ExtractHost extracts the hostname/IP from a DNS server string or URL.
func ExtractHost(target string) string {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		return h
	}
	return t
}

// FormatBytes formats a byte count into human-readable units.
func FormatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// FormatSpeedBytes formats a bytes-per-second rate into human-readable units.
func FormatSpeedBytes(bps float64) string {
	if bps < 0 || math.IsNaN(bps) || math.IsInf(bps, 0) {
		bps = 0
	}
	return FormatBytes(int64(math.Round(bps))) + "/s"
}
