package geoview

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	defaultBrowseLimit = 100
	maxBrowseLimit     = 500
	defaultLookupLimit = 60
	maxLookupLimit     = 200
)

func formatRuleTag(kind FileKind, tag, attr string) string {
	prefix := string(kind)
	if attr != "" {
		return prefix + ":" + tag + "@" + attr
	}
	return prefix + ":" + tag
}

func parseTagAndAttr(rawTag, explicitAttr string) (tag, attr string) {
	clean := strings.TrimSpace(rawTag)
	lower := strings.ToLower(clean)
	switch {
	case strings.HasPrefix(lower, "geosite:"):
		clean = clean[len("geosite:"):]
	case strings.HasPrefix(lower, "geoip:"):
		clean = clean[len("geoip:"):]
	}
	clean = strings.TrimSpace(clean)
	attrClean := strings.ToLower(strings.TrimSpace(explicitAttr))
	attrClean = strings.TrimPrefix(attrClean, "@")

	if idx := strings.IndexByte(clean, '@'); idx >= 0 {
		inlineAttr := strings.ToLower(strings.TrimSpace(clean[idx+1:]))
		clean = strings.TrimSpace(clean[:idx])
		if attrClean == "" {
			attrClean = inlineAttr
		}
	}
	return strings.ToLower(clean), attrClean
}

func decodeEntryCode(entry []byte) (string, error) {
	var primary, fallback string
	pos := 0
	for pos < len(entry) {
		fieldNum, wireType, nextPos, err := nextTag(entry, pos)
		if err != nil {
			return "", err
		}
		if fieldNum == 1 && wireType == wireBytes {
			val, endPos, bErr := consumeBytes(entry, nextPos)
			if bErr != nil {
				return "", bErr
			}
			primary = string(val)
			pos = endPos
			continue
		}
		if (fieldNum == 4 || fieldNum == 5) && wireType == wireBytes && fallback == "" {
			val, endPos, bErr := consumeBytes(entry, nextPos)
			if bErr != nil {
				return "", bErr
			}
			fallback = string(val)
			pos = endPos
			continue
		}
		nextPos, err = skipField(entry, nextPos, wireType)
		if err != nil {
			return "", err
		}
		pos = nextPos
	}
	if primary != "" {
		return strings.ToLower(strings.TrimSpace(primary)), nil
	}
	return strings.ToLower(strings.TrimSpace(fallback)), nil
}

func decodeDomainAttrs(rawDomain []byte, collect func(key string)) error {
	pos := 0
	for pos < len(rawDomain) {
		fieldNum, wireType, nextPos, err := nextTag(rawDomain, pos)
		if err != nil {
			return err
		}
		if fieldNum == 3 && wireType == wireBytes {
			attrBytes, endPos, bErr := consumeBytes(rawDomain, nextPos)
			if bErr != nil {
				return bErr
			}
			aPos := 0
			for aPos < len(attrBytes) {
				afn, awt, aNext, aErr := nextTag(attrBytes, aPos)
				if aErr != nil {
					return aErr
				}
				if afn == 1 && awt == wireBytes {
					kBytes, kEnd, kErr := consumeBytes(attrBytes, aNext)
					if kErr != nil {
						return kErr
					}
					if len(kBytes) > 0 {
						collect(string(kBytes))
					}
					aPos = kEnd
					continue
				}
				aPos, err = skipField(attrBytes, aNext, awt)
				if err != nil {
					return err
				}
			}
			pos = endPos
			continue
		}
		pos, err = skipField(rawDomain, nextPos, wireType)
		if err != nil {
			return err
		}
	}
	return nil
}

func summarizeEntry(entry []byte, kind FileKind) (code string, count int, inverse bool, attrs []string, err error) {
	var primary, fallback string
	var attrMap map[string]struct{}

	pos := 0
	for pos < len(entry) {
		fieldNum, wireType, nextPos, tagErr := nextTag(entry, pos)
		if tagErr != nil {
			return "", 0, false, nil, tagErr
		}
		switch {
		case fieldNum == 1 && wireType == wireBytes:
			b, endPos, bErr := consumeBytes(entry, nextPos)
			if bErr != nil {
				return "", 0, false, nil, bErr
			}
			primary = string(b)
			pos = endPos
		case fieldNum == 2 && wireType == wireBytes:
			itemBytes, endPos, bErr := consumeBytes(entry, nextPos)
			if bErr != nil {
				return "", 0, false, nil, bErr
			}
			count++
			if kind == FileGeoSite {
				if attrErr := decodeDomainAttrs(itemBytes, func(key string) {
					if attrMap == nil {
						attrMap = map[string]struct{}{}
					}
					lk := strings.ToLower(key)
					if _, exists := attrMap[lk]; !exists {
						attrMap[lk] = struct{}{}
					}
				}); attrErr != nil {
					return "", 0, false, nil, attrErr
				}
			}
			pos = endPos
		case kind == FileGeoIP && fieldNum == 3 && wireType == wireVarint:
			v, endPos, vErr := consumeVarint(entry, nextPos)
			if vErr != nil {
				return "", 0, false, nil, vErr
			}
			inverse = v != 0
			pos = endPos
		case (fieldNum == 4 || fieldNum == 5) && wireType == wireBytes && fallback == "":
			b, endPos, bErr := consumeBytes(entry, nextPos)
			if bErr != nil {
				return "", 0, false, nil, bErr
			}
			fallback = string(b)
			pos = endPos
		default:
			pos, err = skipField(entry, nextPos, wireType)
			if err != nil {
				return "", 0, false, nil, err
			}
		}
	}

	code = strings.ToLower(strings.TrimSpace(primary))
	if code == "" {
		code = strings.ToLower(strings.TrimSpace(fallback))
	}
	if len(attrMap) > 0 {
		attrs = make([]string, 0, len(attrMap))
		for k := range attrMap {
			attrs = append(attrs, k)
		}
		sort.Strings(attrs)
	}
	return code, count, inverse, attrs, nil
}

// ListTags indexes all categories/country tags inside a geoip.dat or geosite.dat file without holding all rules in RAM.
func ListTags(path string, kind FileKind, query string) (TagsResponse, error) {
	resp := TagsResponse{
		File: kind,
		Path: path,
		Tags: []TagSummary{},
	}
	if kind != FileGeoIP && kind != FileGeoSite {
		return resp, ErrInvalidFile
	}

	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return resp, nil
		}
		return resp, err
	}
	resp.Exists = true
	resp.SizeBytes = info.Size()

	type aggTag struct {
		count   int
		inverse bool
		attrs   map[string]struct{}
	}
	byTag := map[string]*aggTag{}

	if err := streamEntryMessages(path, func(entryBytes []byte) (bool, error) {
		code, count, inverse, attrs, parseErr := summarizeEntry(entryBytes, kind)
		if parseErr != nil {
			return false, parseErr
		}
		if code == "" {
			return false, nil
		}
		cur, ok := byTag[code]
		if !ok {
			cur = &aggTag{}
			byTag[code] = cur
		}
		cur.count += count
		if inverse {
			cur.inverse = true
		}
		for _, a := range attrs {
			if cur.attrs == nil {
				cur.attrs = map[string]struct{}{}
			}
			cur.attrs[a] = struct{}{}
		}
		resp.TotalRules += count
		return false, nil
	}); err != nil {
		return resp, err
	}

	needle := strings.ToLower(strings.TrimSpace(query))
	needleNoAt := strings.TrimPrefix(needle, "@")
	var tags []TagSummary
	for tag, agg := range byTag {
		var attrList []string
		attrHit := false
		if len(agg.attrs) > 0 {
			attrList = make([]string, 0, len(agg.attrs))
			for a := range agg.attrs {
				attrList = append(attrList, a)
				if needleNoAt != "" && strings.Contains(a, needleNoAt) {
					attrHit = true
				}
			}
			sort.Strings(attrList)
		}
		if needle != "" {
			if strings.HasPrefix(needle, "@") {
				if !attrHit {
					continue
				}
			} else if !strings.Contains(tag, needle) && !attrHit {
				continue
			}
		}
		tags = append(tags, TagSummary{
			Tag:          tag,
			RuleTag:      formatRuleTag(kind, tag, ""),
			Count:        agg.count,
			InverseMatch: agg.inverse,
			Attributes:   attrList,
		})
	}
	sort.Slice(tags, func(i, j int) bool {
		return tags[i].Tag < tags[j].Tag
	})
	resp.Tags = tags
	resp.TagCount = len(tags)
	return resp, nil
}

func decodeCIDR(raw []byte) (ipBytes []byte, prefix uint32, entry RuleEntry, ok bool, err error) {
	ipBytes, prefix, formatCIDR, ok, err := decodeCIDRRaw(raw)
	if err != nil || !ok {
		return ipBytes, prefix, RuleEntry{}, ok, err
	}
	family := "ipv6"
	if len(ipBytes) == net.IPv4len {
		family = "ipv4"
	}
	cidrStr := formatCIDR()
	return ipBytes, prefix, RuleEntry{
		Type:   "cidr",
		Value:  cidrStr,
		Rule:   cidrStr,
		Family: family,
	}, true, nil
}

func decodeDomain(raw []byte) (domType DomainType, value string, attrs []string, ok bool, err error) {
	pos := 0
	for pos < len(raw) {
		fieldNum, wireType, nextPos, tagErr := nextTag(raw, pos)
		if tagErr != nil {
			return 0, "", nil, false, tagErr
		}
		switch {
		case fieldNum == 1 && wireType == wireVarint:
			v, endPos, vErr := consumeVarint(raw, nextPos)
			if vErr != nil {
				return 0, "", nil, false, vErr
			}
			domType = DomainType(v)
			pos = endPos
		case fieldNum == 2 && wireType == wireBytes:
			b, endPos, bErr := consumeBytes(raw, nextPos)
			if bErr != nil {
				return 0, "", nil, false, bErr
			}
			value = string(b)
			pos = endPos
		case fieldNum == 3 && wireType == wireBytes:
			attrBytes, endPos, bErr := consumeBytes(raw, nextPos)
			if bErr != nil {
				return 0, "", nil, false, bErr
			}
			aPos := 0
			for aPos < len(attrBytes) {
				afn, awt, aNext, aErr := nextTag(attrBytes, aPos)
				if aErr != nil {
					return 0, "", nil, false, aErr
				}
				if afn == 1 && awt == wireBytes {
					kb, kEnd, kErr := consumeBytes(attrBytes, aNext)
					if kErr != nil {
						return 0, "", nil, false, kErr
					}
					if len(kb) > 0 {
						attrs = append(attrs, strings.ToLower(string(kb)))
					}
					aPos = kEnd
					continue
				}
				aPos, err = skipField(attrBytes, aNext, awt)
				if err != nil {
					return 0, "", nil, false, err
				}
			}
			pos = endPos
		default:
			pos, err = skipField(raw, nextPos, wireType)
			if err != nil {
				return 0, "", nil, false, err
			}
		}
	}
	if strings.TrimSpace(value) == "" {
		return 0, "", nil, false, nil
	}
	return domType, value, attrs, true, nil
}

func hasAttribute(attrs []string, attrFilter string) bool {
	if attrFilter == "" {
		return true
	}
	negated := strings.HasPrefix(attrFilter, "!")
	target := strings.TrimPrefix(attrFilter, "!")
	if target == "" {
		return true
	}
	present := false
	for _, a := range attrs {
		if a == target {
			present = true
			break
		}
	}
	if negated {
		return !present
	}
	return present
}

func matchesEntryQuery(item RuleEntry, needle string) bool {
	if needle == "" {
		return true
	}
	if strings.Contains(strings.ToLower(item.Rule), needle) ||
		strings.Contains(strings.ToLower(item.Value), needle) ||
		strings.Contains(strings.ToLower(item.Type), needle) ||
		strings.Contains(strings.ToLower(item.Family), needle) {
		return true
	}
	for _, a := range item.Attributes {
		if strings.Contains(a, strings.TrimPrefix(needle, "@")) {
			return true
		}
	}
	return false
}

// BrowseTag decodes and paginates entries belonging to a single category/country tag in a .dat file.
func BrowseTag(path string, kind FileKind, rawTag, explicitAttr, query string, offset, limit int) (BrowseResponse, error) {
	if kind != FileGeoIP && kind != FileGeoSite {
		return BrowseResponse{}, ErrInvalidFile
	}
	tag, attr := parseTagAndAttr(rawTag, explicitAttr)
	if tag == "" {
		return BrowseResponse{}, fmt.Errorf("missing tag name")
	}

	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = defaultBrowseLimit
	}
	if limit > maxBrowseLimit {
		limit = maxBrowseLimit
	}

	resp := BrowseResponse{
		File:    kind,
		Tag:     tag,
		RuleTag: formatRuleTag(kind, tag, attr),
		Attr:    attr,
		Query:   strings.TrimSpace(query),
		Offset:  offset,
		Limit:   limit,
		Items:   []RuleEntry{},
	}

	if _, err := os.Stat(path); err != nil {
		return resp, err
	}

	found := false
	var allItems []RuleEntry
	attrCounts := map[string]int{}

	if err := streamEntryMessages(path, func(entryBytes []byte) (bool, error) {
		code, err := decodeEntryCode(entryBytes)
		if err != nil {
			return false, err
		}
		if code != tag {
			return false, nil
		}
		found = true

		pos := 0
		for pos < len(entryBytes) {
			fieldNum, wireType, nextPos, tagErr := nextTag(entryBytes, pos)
			if tagErr != nil {
				return false, tagErr
			}
			switch {
			case fieldNum == 2 && wireType == wireBytes:
				rawItem, endPos, bErr := consumeBytes(entryBytes, nextPos)
				if bErr != nil {
					return false, bErr
				}
				if kind == FileGeoIP {
					_, _, item, ok, cErr := decodeCIDR(rawItem)
					if cErr != nil {
						return false, cErr
					}
					if ok {
						allItems = append(allItems, item)
					}
				} else {
					dt, val, attrs, ok, dErr := decodeDomain(rawItem)
					if dErr != nil {
						return false, dErr
					}
					if ok {
						for _, a := range attrs {
							attrCounts[a]++
						}
						allItems = append(allItems, RuleEntry{
							Type:       dt.String(),
							Value:      val,
							Rule:       dt.String() + ":" + val,
							Attributes: attrs,
						})
					}
				}
				pos = endPos
			case kind == FileGeoIP && fieldNum == 3 && wireType == wireVarint:
				v, endPos, vErr := consumeVarint(entryBytes, nextPos)
				if vErr != nil {
					return false, vErr
				}
				if v != 0 {
					resp.InverseMatch = true
				}
				pos = endPos
			default:
				pos, err = skipField(entryBytes, nextPos, wireType)
				if err != nil {
					return false, err
				}
			}
		}
		return false, nil
	}); err != nil {
		return resp, err
	}

	if !found {
		return resp, fmt.Errorf("%w: %s", ErrTagNotFound, formatRuleTag(kind, tag, ""))
	}

	if len(attrCounts) > 0 {
		resp.Attributes = attrCounts
	}
	resp.Total = len(allItems)

	needle := strings.ToLower(strings.TrimSpace(query))
	filtered := make([]RuleEntry, 0, minInt(len(allItems), limit))
	totalFiltered := 0
	for _, item := range allItems {
		if kind == FileGeoSite && !hasAttribute(item.Attributes, attr) {
			continue
		}
		if !matchesEntryQuery(item, needle) {
			continue
		}
		if totalFiltered >= offset && len(filtered) < limit {
			filtered = append(filtered, item)
		}
		totalFiltered++
	}

	resp.Filtered = totalFiltered
	resp.Items = filtered
	resp.HasMore = offset+len(filtered) < totalFiltered
	return resp, nil
}

func extractLookupDomain(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, p := range []string{"domain:", "full:", "keyword:", "regexp:"} {
		if strings.HasPrefix(lower, p) {
			s = strings.TrimSpace(s[len(p):])
			break
		}
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		s = host
	}
	s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), "[]")
	s = strings.TrimSuffix(s, ".")
	if s == "" || strings.ContainsAny(s, " \t\n\r") {
		return ""
	}
	return s
}

func cidrContainsTargetBytes(cidrBytes []byte, prefix uint32, target4, target16 []byte) bool {
	var target []byte
	switch len(cidrBytes) {
	case net.IPv4len:
		if target4 == nil {
			return false
		}
		target = target4
		if prefix > 32 {
			prefix = 32
		}
	case net.IPv6len:
		target = target16
		if prefix > 128 {
			prefix = 128
		}
	default:
		return false
	}
	if len(target) != len(cidrBytes) {
		return false
	}

	fullBytes := int(prefix / 8)
	for i := 0; i < fullBytes; i++ {
		if cidrBytes[i] != target[i] {
			return false
		}
	}
	remBits := prefix % 8
	if remBits > 0 {
		mask := byte(0xFF << (8 - remBits))
		if (cidrBytes[fullBytes] & mask) != (target[fullBytes] & mask) {
			return false
		}
	}
	return true
}

func matchDomainRule(host string, dt DomainType, rawVal string) bool {
	val := strings.ToLower(strings.TrimSpace(rawVal))
	if val == "" {
		return false
	}
	switch dt {
	case DomainFull:
		return host == val
	case DomainRoot:
		val = strings.TrimPrefix(val, ".")
		if host == val {
			return true
		}
		if len(host) > len(val) && strings.HasSuffix(host, val) && host[len(host)-len(val)-1] == '.' {
			return true
		}
		return false
	case DomainPlain:
		return strings.Contains(host, val)
	case DomainRegex:
		re, err := regexp.Compile(rawVal)
		if err != nil {
			return false
		}
		return re.MatchString(host)
	default:
		return false
	}
}

func resolveLookupKindAndFiles(fileFilter, mode, q string) (kind string, targetIP net.IP, targetNet *net.IPNet, targetDomain string, scanGeoIP, scanGeoSite bool) {
	cleanFilter := strings.ToLower(strings.TrimSpace(fileFilter))
	scanGeoIP = cleanFilter == "" || cleanFilter == "all" || cleanFilter == "geoip"
	scanGeoSite = cleanFilter == "" || cleanFilter == "all" || cleanFilter == "geosite"

	cleanMode := strings.ToLower(strings.TrimSpace(mode))
	if cleanMode == "search" {
		return "search", nil, nil, "", scanGeoIP, scanGeoSite
	}

	if ip := net.ParseIP(q); ip != nil {
		return "ip", ip, nil, "", scanGeoIP, false
	}
	if _, ipNet, err := net.ParseCIDR(q); err == nil {
		return "cidr", nil, ipNet, "", scanGeoIP, false
	}

	dom := extractLookupDomain(q)
	if dom != "" && (strings.Contains(dom, ".") || cleanMode == "match") {
		if ip := net.ParseIP(dom); ip != nil {
			return "ip", ip, nil, "", scanGeoIP, false
		}
		return "domain", nil, nil, dom, false, scanGeoSite
	}

	return "search", nil, nil, "", scanGeoIP, scanGeoSite
}

// Lookup matches an IP, CIDR, or domain against installed rulesets, or searches across tags and rules.
func Lookup(geoipPath, geositePath, fileFilter, mode, rawQuery string, maxMatches int) (LookupResponse, error) {
	q := strings.TrimSpace(rawQuery)
	if q == "" {
		return LookupResponse{}, fmt.Errorf("empty lookup query")
	}
	if maxMatches <= 0 {
		maxMatches = defaultLookupLimit
	}
	if maxMatches > maxLookupLimit {
		maxMatches = maxLookupLimit
	}

	kind, targetIP, targetNet, targetDomain, scanGeoIP, scanGeoSite := resolveLookupKindAndFiles(fileFilter, mode, q)
	resp := LookupResponse{
		Query:        q,
		Kind:         kind,
		Matches:      []LookupMatch{},
		ScannedFiles: []string{},
	}

	var targetIP4, targetIP16 []byte
	if targetIP != nil {
		targetIP4 = targetIP.To4()
		targetIP16 = targetIP.To16()
	}
	var targetNetIP4, targetNetIP16 []byte
	var targetNetOnes int
	if targetNet != nil {
		targetNetIP4 = targetNet.IP.To4()
		targetNetIP16 = targetNet.IP.To16()
		targetNetOnes, _ = targetNet.Mask.Size()
	}

	if scanGeoSite && geositePath != "" {
		if _, err := os.Stat(geositePath); err == nil {
			resp.ScannedFiles = append(resp.ScannedFiles, "geosite.dat")
			needle := strings.ToLower(q)
			if err := streamEntryMessages(geositePath, func(entryBytes []byte) (bool, error) {
				code, err := decodeEntryCode(entryBytes)
				if err != nil || code == "" {
					return false, err
				}
				tagMatched := kind == "search" && strings.Contains(code, needle)
				matchCount := 0
				firstRule := ""
				firstType := ""
				var firstAttrs []string

				pos := 0
				for pos < len(entryBytes) {
					fieldNum, wireType, nextPos, tagErr := nextTag(entryBytes, pos)
					if tagErr != nil {
						return false, tagErr
					}
					if fieldNum == 2 && wireType == wireBytes {
						rawDom, endPos, bErr := consumeBytes(entryBytes, nextPos)
						if bErr != nil {
							return false, bErr
						}
						dt, val, attrs, ok, dErr := decodeDomain(rawDom)
						if dErr != nil {
							return false, dErr
						}
						if ok {
							hit := false
							if kind == "domain" {
								hit = matchDomainRule(targetDomain, dt, val)
							} else {
								hit = strings.Contains(strings.ToLower(val), needle)
							}
							if hit {
								if matchCount == 0 {
									firstRule = dt.String() + ":" + val
									firstType = dt.String()
									firstAttrs = attrs
								}
								matchCount++
							}
						}
						pos = endPos
						continue
					}
					pos, err = skipField(entryBytes, nextPos, wireType)
					if err != nil {
						return false, err
					}
				}

				if matchCount > 0 || tagMatched {
					if firstRule == "" {
						firstRule = formatRuleTag(FileGeoSite, code, "")
						firstType = "tag"
					}
					resp.Matches = append(resp.Matches, LookupMatch{
						File:         FileGeoSite,
						Tag:          code,
						RuleTag:      formatRuleTag(FileGeoSite, code, ""),
						MatchedRule:  firstRule,
						MatchType:    firstType,
						Attributes:   firstAttrs,
						TotalMatched: matchCount,
					})
				}
				return false, nil
			}); err != nil {
				return resp, err
			}
		}
	}

	if scanGeoIP && geoipPath != "" {
		if _, err := os.Stat(geoipPath); err == nil {
			resp.ScannedFiles = append(resp.ScannedFiles, "geoip.dat")
			needle := strings.ToLower(q)
			if err := streamEntryMessages(geoipPath, func(entryBytes []byte) (bool, error) {
				code, err := decodeEntryCode(entryBytes)
				if err != nil || code == "" {
					return false, err
				}
				tagMatched := kind == "search" && strings.Contains(code, needle)
				matchCount := 0
				firstRule := ""
				firstType := ""
				inverse := false

				pos := 0
				for pos < len(entryBytes) {
					fieldNum, wireType, nextPos, tagErr := nextTag(entryBytes, pos)
					if tagErr != nil {
						return false, tagErr
					}
					switch {
					case fieldNum == 3 && wireType == wireVarint:
						v, endPos, vErr := consumeVarint(entryBytes, nextPos)
						if vErr != nil {
							return false, vErr
						}
						inverse = v != 0
						pos = endPos
					case fieldNum == 2 && wireType == wireBytes:
						rawCIDR, endPos, bErr := consumeBytes(entryBytes, nextPos)
						if bErr != nil {
							return false, bErr
						}
						// Fast byte-level decode for IP/CIDR without formatting non-matching entries.
						ipBytes, prefix, entryItem, ok, cErr := decodeCIDRRaw(rawCIDR)
						if cErr != nil {
							return false, cErr
						}
						if ok {
							hit := false
							switch kind {
							case "ip":
								hit = cidrContainsTargetBytes(ipBytes, prefix, targetIP4, targetIP16)
							case "cidr":
								// Match if either CIDR contains the other network's base address (same IP family).
								var ip4, ip16 []byte
								if len(ipBytes) == net.IPv4len {
									ip4 = ipBytes
								} else {
									ip16 = ipBytes
								}
								hit = cidrContainsTargetBytes(ipBytes, prefix, targetNetIP4, targetNetIP16) ||
									(uint32(targetNetOnes) <= prefix && cidrContainsTargetBytes(targetNet.IP, uint32(targetNetOnes), ip4, ip16))
							case "search":
								hit = strings.Contains(strings.ToLower(entryItem()), needle)
							}
							if hit {
								if matchCount == 0 {
									firstRule = entryItem()
									firstType = "cidr"
								}
								matchCount++
							}
						}
						pos = endPos
					default:
						pos, err = skipField(entryBytes, nextPos, wireType)
						if err != nil {
							return false, err
						}
					}
				}

				if matchCount > 0 || tagMatched {
					if firstRule == "" {
						firstRule = formatRuleTag(FileGeoIP, code, "")
						firstType = "tag"
					}
					resp.Matches = append(resp.Matches, LookupMatch{
						File:         FileGeoIP,
						Tag:          code,
						RuleTag:      formatRuleTag(FileGeoIP, code, ""),
						InverseMatch: inverse,
						MatchedRule:  firstRule,
						MatchType:    firstType,
						TotalMatched: matchCount,
					})
				}
				return false, nil
			}); err != nil {
				return resp, err
			}
		}
	}

	// Prioritize exact rule matches & exact tag name hits before partial substring matches.
	sort.SliceStable(resp.Matches, func(i, j int) bool {
		a, b := resp.Matches[i], resp.Matches[j]
		if (a.TotalMatched > 0) != (b.TotalMatched > 0) {
			return a.TotalMatched > 0
		}
		if (a.Tag == strings.ToLower(q)) != (b.Tag == strings.ToLower(q)) {
			return a.Tag == strings.ToLower(q)
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Tag < b.Tag
	})

	resp.TotalMatches = len(resp.Matches)
	if len(resp.Matches) > maxMatches {
		resp.Matches = resp.Matches[:maxMatches]
	}
	return resp, nil
}

// decodeCIDRRaw extracts IP bytes, prefix length, and a lazy CIDR formatter so IP lookups avoid allocating strings for non-matching CIDRs.
func decodeCIDRRaw(raw []byte) (ipBytes []byte, prefix uint32, formatCIDR func() string, ok bool, err error) {
	pos := 0
	for pos < len(raw) {
		fieldNum, wireType, nextPos, tagErr := nextTag(raw, pos)
		if tagErr != nil {
			return nil, 0, nil, false, tagErr
		}
		switch {
		case fieldNum == 1 && wireType == wireBytes:
			b, endPos, bErr := consumeBytes(raw, nextPos)
			if bErr != nil {
				return nil, 0, nil, false, bErr
			}
			ipBytes = b
			pos = endPos
		case fieldNum == 2 && wireType == wireVarint:
			v, endPos, vErr := consumeVarint(raw, nextPos)
			if vErr != nil {
				return nil, 0, nil, false, vErr
			}
			prefix = uint32(v)
			pos = endPos
		default:
			pos, err = skipField(raw, nextPos, wireType)
			if err != nil {
				return nil, 0, nil, false, err
			}
		}
	}

	switch len(ipBytes) {
	case net.IPv4len:
		if prefix > 32 {
			prefix = 32
		}
	case net.IPv6len:
		if prefix > 128 {
			prefix = 128
		}
	default:
		return nil, 0, nil, false, nil
	}

	formatCIDR = func() string {
		return fmt.Sprintf("%s/%d", net.IP(ipBytes).String(), prefix)
	}
	return ipBytes, prefix, formatCIDR, true, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
