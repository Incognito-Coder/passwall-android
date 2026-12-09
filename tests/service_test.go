package tests

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"passwall-droid/internal/app"
	"passwall-droid/internal/domain"
	"passwall-droid/web"
)

func TestUpdateSubscriptionWithInsecureSSL(t *testing.T) {
	setupIsolatedTestEnv(t)

	payload := "vless://uuid@1.2.3.4:443?security=none#Node1\nhy2://pass@5.6.7.8:443#Node2\n"
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(payload))
	}))
	defer ts.Close()

	if _, err := app.UpdateSubscription(ts.URL, false); err == nil {
		t.Fatal("expected SSL verification error when insecure=false, but got nil")
	}

	count, err := app.UpdateSubscription(ts.URL, true)
	if err != nil {
		t.Fatalf("unexpected error with insecure=true: %v", err)
	}
	if count != 2 {
		t.Errorf("expected 2 imported nodes, got %d", count)
	}
}

func TestCheckTargetConnectivity(t *testing.T) {
	mock204 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer mock204.Close()

	client := mock204.Client()
	status204 := app.CheckTargetConnectivity(client, mock204.URL)
	if !status204.Reachable {
		t.Errorf("expected 204 target to be reachable, got false (status: %s)", status204.Status)
	}
	if status204.LatencyMs <= 0 {
		t.Errorf("expected positive latency, got %d", status204.LatencyMs)
	}

	mock200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer mock200.Close()

	if status200 := app.CheckTargetConnectivity(client, mock200.URL); !status200.Reachable {
		t.Errorf("expected 200 target to be reachable, got false")
	}

	mock500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer mock500.Close()

	if status500 := app.CheckTargetConnectivity(client, mock500.URL); status500.Reachable {
		t.Errorf("expected 500 target to NOT be reachable, got reachable: true")
	}

	if statusErr := app.CheckTargetConnectivity(client, "http://127.0.0.1:54321/unreachable"); statusErr.Reachable {
		t.Errorf("expected unreachable target to return reachable: false")
	}
}

func TestMultiSubscriptionAndActiveNodePreservation(t *testing.T) {
	setupIsolatedTestEnv(t)

	legacyState := domain.PanelState{
		ProxyMode:       "rule",
		SubURL:          "https://legacy.example.com/sub",
		SubInsecure:     true,
		AutoUpdateHours: 12,
		ActiveNode:      "legacy-n2",
		Nodes: []domain.NodeProfile{
			{ID: "legacy-n1", Name: "Legacy-1", Group: "sub", Protocol: "vless", Address: "l1.example.com", Port: 443},
			{ID: "legacy-n2", Name: "Legacy-2", Group: "sub", Protocol: "vless", Address: "l2.example.com", Port: 443},
		},
	}
	if err := app.SaveState(legacyState); err != nil {
		t.Fatalf("SaveState legacy failed: %v", err)
	}
	app.InvalidateStateCache()
	migrated := app.LoadState()
	if len(migrated.Subscriptions) != 1 || migrated.Subscriptions[0].URL != "https://legacy.example.com/sub" || !migrated.Subscriptions[0].Insecure || migrated.Subscriptions[0].AutoUpdateHours != 12 {
		t.Fatalf("legacy sub migration failed: %+v", migrated.Subscriptions)
	}
	if migrated.Nodes[0].SubID != migrated.Subscriptions[0].ID || migrated.Subscriptions[0].NodeCount != 2 {
		t.Fatalf("expected legacy sub nodes backfilled with SubID and NodeCount=2, got node0=%+v sub0=%+v", migrated.Nodes[0], migrated.Subscriptions[0])
	}

	_ = app.SaveState(domain.PanelState{ProxyMode: "rule"})

	subABody := "vless://11111111-1111-1111-1111-111111111111@sub-a1.example.com:443?type=ws#SubA-One\n" +
		"vless://22222222-2222-2222-2222-222222222222@sub-a2.example.com:443?type=ws#SubA-Two\n" +
		"wireguard://privKeySubA%3D@wg-a.example.com:51820?address=172.16.0.2/32&publickey=pubKeySubA%3D#SubA-WG"
	subBBody := "trojan://secretpass@sub-b1.example.org:443#SubB-One"
	subBFetches := 0

	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(subABody))))
	}))
	defer srvA.Close()

	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subBFetches++
		_, _ = w.Write([]byte(subBBody))
	}))
	defer srvB.Close()

	mux := app.BuildWebMux()
	addSub := func(name, urlStr string) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]interface{}{
			"action": "add", "name": name, "url": urlStr, "fetch_now": true,
		})
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/sub", bytes.NewReader(payload)))
		if rr.Code != http.StatusOK {
			t.Fatalf("addSub %s failed: %d %s", name, rr.Code, rr.Body.String())
		}
		var resp map[string]interface{}
		_ = json.Unmarshal(rr.Body.Bytes(), &resp)
		id, _ := resp["id"].(string)
		if id == "" {
			t.Fatalf("expected non-empty sub id, got %s", rr.Body.String())
		}
		return id
	}

	subAID := addSub("Provider-A", srvA.URL+"/feed-a")
	subBID := addSub("Provider-B", srvB.URL+"/feed-b")

	rrMan := httptest.NewRecorder()
	mux.ServeHTTP(rrMan, httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(`{"action":"import","uri":"vless://99999999-9999-9999-9999-999999999999@manual.example.net:443?type=tcp#Manual-Pin"}`)))
	if rrMan.Code != http.StatusOK {
		t.Fatalf("import manual node failed: %d %s", rrMan.Code, rrMan.Body.String())
	}

	rrGetSub := httptest.NewRecorder()
	mux.ServeHTTP(rrGetSub, httptest.NewRequest(http.MethodGet, "/api/sub", nil))
	if rrGetSub.Code != http.StatusOK {
		t.Fatalf("GET /api/sub failed: %d", rrGetSub.Code)
	}
	var getSubResp struct {
		Subscriptions []domain.SubProfile `json:"subscriptions"`
	}
	_ = json.Unmarshal(rrGetSub.Body.Bytes(), &getSubResp)
	if len(getSubResp.Subscriptions) != 2 || getSubResp.Subscriptions[0].NodeCount != 3 || getSubResp.Subscriptions[1].NodeCount != 1 {
		t.Fatalf("unexpected GET /api/sub counts: %+v", getSubResp.Subscriptions)
	}

	stNow := app.LoadState()
	stNow.Subscriptions = append(stNow.Subscriptions, domain.SubProfile{ID: "extra-domain", Name: "DomainSub", URL: "https://sub-host-a.example.com/list"})
	stNow.Subscriptions = append(stNow.Subscriptions, domain.SubProfile{ID: "extra-domain-b", Name: "DomainSubB", URL: "https://sub-host-b.example.org/list"})
	_ = app.SaveState(stNow)
	if err := app.PrepareRuntimeConfig(false); err != nil {
		t.Fatalf("PrepareRuntimeConfig multi-sub failed: %v", err)
	}
	rtRaw, _ := os.ReadFile(app.RuntimeConfig)
	if !strings.Contains(string(rtRaw), "sub-host-a.example.com") || !strings.Contains(string(rtRaw), "sub-host-b.example.org") {
		t.Fatalf("expected all subscription hostnames in runtime direct bypass rules")
	}

	st := app.LoadState()
	var subA2ID, subB1ID, manualID string
	for i := range st.Nodes {
		switch st.Nodes[i].Name {
		case "SubA-Two":
			subA2ID = st.Nodes[i].ID
			st.Nodes[i].LatencyMs = 42
		case "SubB-One":
			subB1ID = st.Nodes[i].ID
		case "Manual-Pin":
			manualID = st.Nodes[i].ID
		}
	}
	st.ActiveNode = subA2ID
	_ = app.SaveState(st)

	subABody = "vless://33333333-3333-3333-3333-333333333333@sub-a0.example.com:443?type=ws#SubA-Zero\n" +
		"vless://11111111-1111-1111-1111-111111111111@sub-a1.example.com:443?type=ws#SubA-One\n" +
		"vless://22222222-2222-2222-2222-222222222222@sub-a2.example.com:443?type=ws#SubA-Two-Renamed\n" +
		"wireguard://privKeySubA%3D@wg-a.example.com:51820?address=172.16.0.2/32&publickey=pubKeySubA%3D#SubA-WG"

	rrFetchA := httptest.NewRecorder()
	fetchAPayload, _ := json.Marshal(map[string]string{"action": "fetch", "id": subAID})
	mux.ServeHTTP(rrFetchA, httptest.NewRequest(http.MethodPost, "/api/sub", bytes.NewReader(fetchAPayload)))
	if rrFetchA.Code != http.StatusOK {
		t.Fatalf("POST /api/sub fetch A failed: %d %s", rrFetchA.Code, rrFetchA.Body.String())
	}
	stAfterA := app.LoadState()
	if stAfterA.ActiveNode != subA2ID || len(stAfterA.Nodes) == 0 || stAfterA.Nodes[0].ID == subA2ID {
		t.Fatalf("ActiveNode preservation failure: want=%s got=%s", subA2ID, stAfterA.ActiveNode)
	}
	foundRenamed := false
	for _, n := range stAfterA.Nodes {
		if n.ID == subA2ID {
			foundRenamed = true
			if n.Name != "SubA-Two-Renamed" || n.LatencyMs != 42 {
				t.Fatalf("expected matched node to update name & keep LatencyMs=42, got %+v", n)
			}
		}
	}
	if !foundRenamed {
		t.Fatalf("active node %s disappeared after update", subA2ID)
	}

	stAfterA.ActiveNode = subB1ID
	_ = app.SaveState(stAfterA)
	rrFetchA2 := httptest.NewRecorder()
	mux.ServeHTTP(rrFetchA2, httptest.NewRequest(http.MethodPost, "/api/sub", bytes.NewReader(fetchAPayload)))
	if rrFetchA2.Code != http.StatusOK {
		t.Fatalf("second fetch A failed: %d", rrFetchA2.Code)
	}
	if stKeepB := app.LoadState(); stKeepB.ActiveNode != subB1ID {
		t.Fatalf("updating Sub A changed ActiveNode from %s to %s", subB1ID, stKeepB.ActiveNode)
	}

	stKeepB := app.LoadState()
	stKeepB.ActiveNode = manualID
	_ = app.SaveState(stKeepB)

	fetchesBefore := subBFetches
	togglePayload, _ := json.Marshal(map[string]string{"action": "toggle", "id": subBID})
	rrToggle := httptest.NewRecorder()
	mux.ServeHTTP(rrToggle, httptest.NewRequest(http.MethodPost, "/api/sub", bytes.NewReader(togglePayload)))
	if rrToggle.Code != http.StatusOK {
		t.Fatalf("toggle Sub B failed: %d %s", rrToggle.Code, rrToggle.Body.String())
	}

	rrFetchAll := httptest.NewRecorder()
	mux.ServeHTTP(rrFetchAll, httptest.NewRequest(http.MethodPost, "/api/sub", strings.NewReader(`{"action":"fetch","id":""}`)))
	if rrFetchAll.Code != http.StatusOK {
		t.Fatalf("fetch all enabled subs failed: %d %s", rrFetchAll.Code, rrFetchAll.Body.String())
	}
	if subBFetches != fetchesBefore {
		t.Fatalf("expected disabled Sub B skipped during Update All")
	}
	if stKeepManual := app.LoadState(); stKeepManual.ActiveNode != manualID {
		t.Fatalf("updating all subs changed ActiveNode from %s to %s", manualID, stKeepManual.ActiveNode)
	}

	delPayload, _ := json.Marshal(map[string]string{"action": "delete", "id": subBID})
	rrDel := httptest.NewRecorder()
	mux.ServeHTTP(rrDel, httptest.NewRequest(http.MethodPost, "/api/sub", bytes.NewReader(delPayload)))
	if rrDel.Code != http.StatusOK {
		t.Fatalf("delete Sub B failed: %d %s", rrDel.Code, rrDel.Body.String())
	}
	stAfterDel := app.LoadState()
	for _, n := range stAfterDel.Nodes {
		if n.SubID == subBID {
			t.Fatalf("expected nodes of deleted Sub B removed, still found %+v", n)
		}
	}

	for _, s := range stAfterDel.Subscriptions {
		delAllPayload, _ := json.Marshal(map[string]string{"action": "delete", "id": s.ID})
		rrDelItem := httptest.NewRecorder()
		mux.ServeHTTP(rrDelItem, httptest.NewRequest(http.MethodPost, "/api/sub", bytes.NewReader(delAllPayload)))
		if rrDelItem.Code != http.StatusOK {
			t.Fatalf("delete sub %s failed: %d %s", s.ID, rrDelItem.Code, rrDelItem.Body.String())
		}
	}
	app.InvalidateStateCache()
	stZeroSubs := app.LoadState()
	if len(stZeroSubs.Subscriptions) != 0 || stZeroSubs.SubURL != "" {
		t.Fatalf("expected 0 subscriptions and cleared SubURL, got subs=%+v sub_url=%q", stZeroSubs.Subscriptions, stZeroSubs.SubURL)
	}
	if len(stZeroSubs.Nodes) != 1 || stZeroSubs.Nodes[0].ID != manualID || stZeroSubs.ActiveNode != manualID {
		t.Fatalf("expected only Manual-Pin kept and active, got nodes=%+v active=%q", stZeroSubs.Nodes, stZeroSubs.ActiveNode)
	}

	rrMultiImport := httptest.NewRecorder()
	multiImportBody, _ := json.Marshal(map[string]string{
		"action": "import",
		"uri":    "wireguard://privM1%3D@wg-m1.example.com:51820?address=10.0.0.2/32&publickey=pubM1%3D#Multi-WG-1\nvless://aaaaaaa1-1111-1111-1111-111111111111@v-m2.example.com:443?type=tcp#Multi-VL-2",
	})
	mux.ServeHTTP(rrMultiImport, httptest.NewRequest(http.MethodPost, "/api/nodes", bytes.NewReader(multiImportBody)))
	if rrMultiImport.Code != http.StatusOK {
		t.Fatalf("multi-line manual import failed: %d %s", rrMultiImport.Code, rrMultiImport.Body.String())
	}
	if stAfterMulti := app.LoadState(); len(stAfterMulti.Nodes) != 3 {
		t.Fatalf("expected 3 nodes after multi-line import, got %d", len(stAfterMulti.Nodes))
	}

	if app.AppVersion != "v1.2.8" {
		t.Fatalf("expected AppVersion v1.2.8, got %q", app.AppVersion)
	}

	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="subList"`,
		`id="subNameInput"`,
		`id="btnUpdateAllSubs"`,
		`id="editAuthWgRow"`,
		`id="editNodeWgSecretKey"`,
		`id="editNodeWgPublicKey"`,
		`id="editNodeWgNoKernelTun"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`function updateAllSubs()`,
	})
}
