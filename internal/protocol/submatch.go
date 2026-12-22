package protocol

import "passwall-droid/internal/domain"

// NodeCredentialFingerprint extracts a protocol-specific credential signature for subscription matching.
func NodeCredentialFingerprint(n domain.NodeProfile) string {
	if n.Outbound == nil {
		return ""
	}
	settings, _ := n.Outbound["settings"].(map[string]interface{})
	ss, _ := n.Outbound["streamSettings"].(map[string]interface{})
	if settings == nil {
		return ""
	}
	switch NormalizeNodeProtocol(n.Protocol) {
	case "vless", "vmess":
		id, _ := settings["id"].(string)
		if _, _, uObj := firstVnextUser(settings); uObj != nil && id == "" {
			id, _ = uObj["id"].(string)
		}
		if id != "" {
			netType := ""
			if ss != nil {
				netType, _ = ss["network"].(string)
			}
			return id + "|" + netType
		}
	case "trojan", "shadowsocks":
		pw, _ := settings["password"].(string)
		method, _ := settings["method"].(string)
		if _, _, sObj := firstServerEntry(settings); sObj != nil {
			if pw == "" {
				pw, _ = sObj["password"].(string)
			}
			if method == "" {
				method, _ = sObj["method"].(string)
			}
		}
		if pw != "" || method != "" {
			return method + "|" + pw
		}
	case "hysteria2":
		if ss != nil {
			if hySet, ok := ss["hysteriaSettings"].(map[string]interface{}); ok {
				auth, _ := hySet["auth"].(string)
				return auth
			}
		}
	case "wireguard":
		sec, _ := settings["secretKey"].(string)
		pub := ""
		if peers, ok := settings["peers"].([]interface{}); ok && len(peers) > 0 {
			if p0, ok := peers[0].(map[string]interface{}); ok {
				pub, _ = p0["publicKey"].(string)
			}
		}
		return sec + "|" + pub
	}
	return ""
}

// MatchUpdatedSubNodes preserves node IDs and cached latencies across subscription refreshes.
func MatchUpdatedSubNodes(oldSubNodes, newNodes []domain.NodeProfile) []domain.NodeProfile {
	if len(oldSubNodes) == 0 || len(newNodes) == 0 {
		return newNodes
	}
	matchedNew := make([]bool, len(newNodes))
	usedOld := make([]bool, len(oldSubNodes))
	oldFPs := make([]string, len(oldSubNodes))
	newFPs := make([]string, len(newNodes))
	for i := range oldSubNodes {
		oldFPs[i] = NodeCredentialFingerprint(oldSubNodes[i])
	}
	for i := range newNodes {
		newFPs[i] = NodeCredentialFingerprint(newNodes[i])
	}

	assignMatch := func(newIdx, oldIdx int) {
		matchedNew[newIdx] = true
		usedOld[oldIdx] = true
		newNodes[newIdx].ID = oldSubNodes[oldIdx].ID
		if newNodes[newIdx].Protocol == oldSubNodes[oldIdx].Protocol &&
			newNodes[newIdx].Address == oldSubNodes[oldIdx].Address &&
			newNodes[newIdx].Port == oldSubNodes[oldIdx].Port {
			newNodes[newIdx].LatencyMs = oldSubNodes[oldIdx].LatencyMs
		}
	}

	matchPass := func(pred func(i, j int) bool) {
		for i := range newNodes {
			if matchedNew[i] {
				continue
			}
			for j := range oldSubNodes {
				if usedOld[j] {
					continue
				}
				if pred(i, j) {
					assignMatch(i, j)
					break
				}
			}
		}
	}

	// Pass 1: exact match on Name + Protocol + Address + Port + Credential
	matchPass(func(i, j int) bool {
		return newNodes[i].Name == oldSubNodes[j].Name &&
			newNodes[i].Protocol == oldSubNodes[j].Protocol &&
			newNodes[i].Address == oldSubNodes[j].Address &&
			newNodes[i].Port == oldSubNodes[j].Port &&
			newFPs[i] == oldFPs[j]
	})
	// Pass 2: exact match on Protocol + Address + Port + Credential (handles renamed remarks)
	matchPass(func(i, j int) bool {
		return newFPs[i] != "" &&
			newNodes[i].Protocol == oldSubNodes[j].Protocol &&
			newNodes[i].Address == oldSubNodes[j].Address &&
			newNodes[i].Port == oldSubNodes[j].Port &&
			newFPs[i] == oldFPs[j]
	})
	// Pass 3: match on Name + Protocol + Address + Port (handles credential rotation)
	matchPass(func(i, j int) bool {
		return newNodes[i].Name == oldSubNodes[j].Name &&
			newNodes[i].Protocol == oldSubNodes[j].Protocol &&
			newNodes[i].Address == oldSubNodes[j].Address &&
			newNodes[i].Port == oldSubNodes[j].Port
	})
	// Pass 4: match on Name + Protocol (handles endpoint IP migration under same name)
	matchPass(func(i, j int) bool {
		return newNodes[i].Name == oldSubNodes[j].Name &&
			newNodes[i].Protocol == oldSubNodes[j].Protocol
	})
	return newNodes
}

// ApplySubscriptionNodes replaces nodes belonging to subID while preserving order, IDs, and ActiveNode when still present.
func ApplySubscriptionNodes(st *domain.PanelState, subID string, parsedNodes []domain.NodeProfile) {
	var oldSubNodes []domain.NodeProfile
	var kept []domain.NodeProfile
	insertIdx := -1
	for _, existing := range st.Nodes {
		belongsToSub := (existing.SubID == subID) || (existing.Group == "sub" && existing.SubID == "" && len(st.Subscriptions) > 0 && st.Subscriptions[0].ID == subID)
		if belongsToSub {
			if insertIdx == -1 {
				insertIdx = len(kept)
			}
			oldSubNodes = append(oldSubNodes, existing)
		} else {
			kept = append(kept, existing)
		}
	}

	matchedNodes := MatchUpdatedSubNodes(oldSubNodes, parsedNodes)
	if insertIdx == -1 || insertIdx >= len(kept) {
		kept = append(kept, matchedNodes...)
	} else {
		updated := make([]domain.NodeProfile, 0, len(kept)+len(matchedNodes))
		updated = append(updated, kept[:insertIdx]...)
		updated = append(updated, matchedNodes...)
		updated = append(updated, kept[insertIdx:]...)
		kept = updated
	}
	st.Nodes = kept

	activeStillExists := false
	if st.ActiveNode != "" {
		for _, n := range st.Nodes {
			if n.ID == st.ActiveNode {
				activeStillExists = true
				break
			}
		}
	}
	if !activeStillExists {
		if len(st.Nodes) > 0 {
			st.ActiveNode = st.Nodes[0].ID
		} else {
			st.ActiveNode = ""
		}
	}
}
