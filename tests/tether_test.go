package tests

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"passwall-droid/internal/app"
	"passwall-droid/internal/domain"
	"passwall-droid/internal/sys"
	"passwall-droid/web"
)

func TestParseDHCPLeasesCrossVersion(t *testing.T) {
	now := time.Unix(1765000000, 0)
	raw := strings.Join([]string{
		"1765003600 aa:bb:cc:dd:ee:01 192.168.43.112 Pixel-8 01:aa:bb:cc:dd:ee:01",
		"1764990000 aa:bb:cc:dd:ee:02 192.168.43.113 ExpiredPhone *",
		"0 02:11:22:33:44:55 192.168.42.44 * 01:02:11:22:33:44:55",
		"corrupt-binary-line",
	}, "\n")

	leases := sys.ParseDHCPLeases(raw, now)
	if len(leases) != 2 {
		t.Fatalf("expected 2 non-expired leases, got %d: %+v", len(leases), leases)
	}
	if leases[0].MAC != "aa:bb:cc:dd:ee:01" || leases[0].Hostname != "Pixel-8" || leases[0].IP != "192.168.43.112" {
		t.Errorf("unexpected first lease: %+v", leases[0])
	}
	if leases[1].MAC != "02:11:22:33:44:55" || leases[1].Hostname != "" || leases[1].LeaseExpires != "Static" {
		t.Errorf("expected static lease with empty normalized '*' hostname, got %+v", leases[1])
	}
}

func TestDiscoverTetherClientsCrossVersionFusionAndExclusions(t *testing.T) {
	now := time.Unix(1765000000, 0)
	raw := sys.TetherRawInputs{
		Now: now,
		DefaultRoutes: map[string]bool{
			"wlan0": true, // Upstream home Wi-Fi STA must NEVER appear as tethered client
		},
		SysNetStates: map[string]sys.SysNetInfo{
			"wlan0":  {Up: true},
			"ap0":    {Up: true},
			"swlan0": {Up: true},
			"rndis0": {Up: true},
			"ncm0":   {Up: true},
			"tun0":   {Up: true},
		},
		IPLinkOut: strings.Join([]string{
			"2: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
			"14: ap0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
			"15: swlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
			"16: rndis0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UNKNOWN",
			"17: ncm0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
		}, "\n"),
		IPAddrOut: strings.Join([]string{
			"2: wlan0    inet 192.168.1.45/24 brd 192.168.1.255 scope global wlan0",
			"14: ap0     inet 192.168.43.1/24 brd 192.168.43.255 scope global ap0",
			"15: swlan0  inet 192.168.199.1/24 brd 192.168.199.255 scope global swlan0",
			"16: rndis0  inet 192.168.42.129/24 brd 192.168.42.255 scope global rndis0",
			"17: ncm0    inet 192.168.49.1/24 brd 192.168.49.255 scope global ncm0",
		}, "\n"),
		ProcArpOut: strings.Join([]string{
			"IP address       HW type     Flags       HW address            Mask     Device",
			"192.168.1.1      0x1         0x2         aa:aa:aa:aa:aa:01     *        wlan0",
			"192.168.43.112   0x1         0x2         10:20:30:40:50:01     *        ap0",
			"192.168.43.250   0x1         0x0         00:00:00:00:00:00     *        ap0",
			"192.168.42.44    0x1         0x2         10:20:30:40:50:02     *        rndis0",
		}, "\n"),
		IPNeighOut: strings.Join([]string{
			"192.168.1.1 dev wlan0 lladdr aa:aa:aa:aa:aa:01 STALE",
			"192.168.43.112 dev ap0 lladdr 10:20:30:40:50:01 REACHABLE",
			"fe80::1220:30ff:fe40:5001 dev ap0 lladdr 10:20:30:40:50:01 STALE",
			"192.168.43.199 dev ap0 lladdr 10:20:30:40:50:99 FAILED",
			"192.168.199.22 dev swlan0 lladdr 10:20:30:40:50:03 STALE",
			"192.168.49.10 dev ncm0 lladdr 10:20:30:40:50:04 REACHABLE",
		}, "\n"),
		DHCPLeasesRaw: []string{
			strings.Join([]string{
				"1765003600 10:20:30:40:50:01 192.168.43.112 MacBook-Pro *",
				"1765003600 10:20:30:40:50:02 192.168.42.44 WorkStation-Linux *",
				"1765003600 10:20:30:40:50:05 192.168.199.88 Quiet-iPad *",
			}, "\n"),
		},
		HostapdSTAOut: map[string]string{
			"ap0": "10:20:30:40:50:01\n10:20:30:40:50:06\n",
		},
	}

	snap := sys.DiscoverTetherClientsFromRaw(raw)

	// Expect ap0 client (IPv4+IPv6 folded), ncm0 USB client, rndis0 USB client,
	// swlan0 STALE client, swlan0 DHCP lease-only Quiet-iPad, and hostapd-only STA ..:06.
	// Expect wlan0 router (192.168.1.1) and FAILED ghost (192.168.43.199) excluded.
	if snap.TotalCount != 6 {
		t.Fatalf("expected 6 discovered clients, got %d: %+v", snap.TotalCount, snap.Clients)
	}
	if snap.HotspotCount != 4 || snap.USBCount != 2 {
		t.Fatalf("expected hotspot=4 usb=2, got hotspot=%d usb=%d", snap.HotspotCount, snap.USBCount)
	}

	byKey := map[string]domain.TetherClient{}
	for _, cl := range snap.Clients {
		if cl.Interface == "wlan0" || cl.IP == "192.168.1.1" {
			t.Errorf("upstream default-route wlan0 leaked into tethered clients: %+v", cl)
		}
		if cl.IP == "192.168.43.199" {
			t.Errorf("dead FAILED neighbor should have been pruned: %+v", cl)
		}
		byKey[cl.Interface+"|"+cl.MAC] = cl
	}

	macbook, ok := byKey["ap0|10:20:30:40:50:01"]
	if !ok {
		t.Fatalf("missing merged ap0 MacBook-Pro client")
	}
	if macbook.Hostname != "MacBook-Pro" || macbook.Status != "Active" || macbook.State != "REACHABLE" {
		t.Errorf("unexpected MacBook-Pro state: %+v", macbook)
	}
	if macbook.IPv6 != "fe80::1220:30ff:fe40:5001" {
		t.Errorf("expected link-local IPv6 folded onto MacBook-Pro, got %q", macbook.IPv6)
	}
	if len(macbook.Sources) != 4 {
		t.Errorf("expected all 4 sources on MacBook-Pro, got %v", macbook.Sources)
	}

	usbLinux, ok := byKey["rndis0|10:20:30:40:50:02"]
	if !ok || usbLinux.Type != "usb" || usbLinux.Hostname != "WorkStation-Linux" {
		t.Errorf("unexpected rndis0 USB client: %+v", usbLinux)
	}

	ncmUSB, ok := byKey["ncm0|10:20:30:40:50:04"]
	if !ok || ncmUSB.Type != "usb" || ncmUSB.Status != "Active" {
		t.Errorf("unexpected ncm0 USB client: %+v", ncmUSB)
	}

	leaseOnly, ok := byKey["swlan0|10:20:30:40:50:05"]
	if !ok || leaseOnly.Hostname != "Quiet-iPad" || leaseOnly.Status != "Lease" {
		t.Errorf("expected subnet-matched lease-only client on swlan0, got %+v", leaseOnly)
	}

	hostapdOnly, ok := byKey["ap0|10:20:30:40:50:06"]
	if !ok || hostapdOnly.Status != "Active" || hostapdOnly.State != "ASSOCIATED" {
		t.Errorf("expected hostapd-only STA client on ap0, got %+v", hostapdOnly)
	}
}

func TestApiTetherClientsEndpointAndUI(t *testing.T) {
	tmpDir := setupIsolatedTestEnv(t)

	// Populate isolated procfs, sysfs, lease file, and command mock for /api/clients
	_ = os.MkdirAll(filepath.Join(app.SysClassNetDir, "ap0"), 0755)
	_ = os.WriteFile(filepath.Join(app.SysClassNetDir, "ap0", "flags"), []byte("0x1003\n"), 0644)
	_ = os.MkdirAll(filepath.Join(app.SysClassNetDir, "rndis0"), 0755)
	_ = os.WriteFile(filepath.Join(app.SysClassNetDir, "rndis0", "operstate"), []byte("unknown\n"), 0644)
	_ = os.WriteFile(filepath.Join(app.SysClassNetDir, "rndis0", "flags"), []byte("0x1003\n"), 0644)

	_ = os.WriteFile(app.ProcNetRoutePath, []byte("Iface\tDestination\tGateway\tFlags\nrmnet_data0\t00000000\t0100000A\t0003\n"), 0644)
	_ = os.WriteFile(app.ProcNetArpPath, []byte(
		"IP address       HW type     Flags       HW address            Mask     Device\n"+
			"192.168.43.10    0x1         0x2         aa:bb:cc:11:22:33     *        ap0\n"+
			"192.168.42.20    0x1         0x2         aa:bb:cc:44:55:66     *        rndis0\n",
	), 0644)

	leaseDir := filepath.Join(tmpDir, "leases")
	_ = os.MkdirAll(leaseDir, 0755)
	_ = os.WriteFile(filepath.Join(leaseDir, "dnsmasq.leases"), []byte(
		"0 aa:bb:cc:11:22:33 192.168.43.10 MyLaptop *\n"+
			"4102444800 aa:bb:cc:44:55:66 192.168.42.20 ThinkPad-USB *\n",
	), 0644)

	app.TetherCmdRunner = func(timeout time.Duration, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "ip -o link show":
			return "10: ap0: <BROADCAST,MULTICAST,UP,LOWER_UP> state UP\n11: rndis0: <BROADCAST,MULTICAST,UP,LOWER_UP> state UNKNOWN\n", nil
		case "ip -o -4 addr show":
			return "10: ap0    inet 192.168.43.1/24 brd 192.168.43.255 scope global ap0\n11: rndis0 inet 192.168.42.129/24 brd 192.168.42.255 scope global rndis0\n", nil
		case "ip neigh show":
			return "192.168.43.10 dev ap0 lladdr aa:bb:cc:11:22:33 REACHABLE\n192.168.42.20 dev rndis0 lladdr aa:bb:cc:44:55:66 REACHABLE\n", nil
		}
		return "", nil
	}

	mux := app.BuildWebMux()

	rrPost := httptest.NewRecorder()
	mux.ServeHTTP(rrPost, httptest.NewRequest(http.MethodPost, "/api/clients", nil))
	if rrPost.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for POST /api/clients, got %d", rrPost.Code)
	}

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/clients", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 from GET /api/clients, got %d: %s", rr.Code, rr.Body.String())
	}

	var snap domain.TetherClientsSnapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal /api/clients failed: %v", err)
	}
	if snap.TotalCount != 2 || snap.HotspotCount != 1 || snap.USBCount != 1 {
		t.Fatalf("unexpected client counts: %+v", snap)
	}
	if len(snap.Interfaces) != 2 {
		t.Fatalf("expected 2 tethering interfaces, got %+v", snap.Interfaces)
	}

	summary := sys.FormatTetherClientsSummary(snap)
	assertContainsAll(t, "FormatTetherClientsSummary", summary, []string{
		"MyLaptop", "ThinkPad-USB", "192.168.43.10", "192.168.42.20", "hotspot", "usb",
	})

	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="t-clients" onclick="showTab('clients')">Clients</div>`,
		`id="p-clients" class="card hidden"`,
		`id="clientsTotalCount"`,
		`id="clientsHotspotCount"`,
		`id="clientsUsbCount"`,
		`id="clientsList"`,
		`id="clientFilter-all"`,
		`id="clientFilter-hotspot"`,
		`id="clientFilter-usb"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`function loadClients()`,
		`function renderClients()`,
		`function setClientFilter(`,
		`/api/clients`,
		`name === "clients"`,
	})
}

func TestTetherDiscoveryEdgeCasesInactiveBridgedAndIPv6Only(t *testing.T) {
	now := time.Unix(1765000000, 0)
	raw := sys.TetherRawInputs{
		Now: now,
		DefaultRoutes: map[string]bool{
			"usb0": true, // Upstream USB reverse-tether WAN must not appear as downstream tether
		},
		SysNetStates: map[string]sys.SysNetInfo{
			"ap0":         {Up: false}, // Inactive leftover interface (hotspot off)
			"rndis0":      {Up: false}, // Inactive leftover USB interface (USB tethering off)
			"usb0":        {Up: true},  // Default route upstream WAN
			"ap_br_wlan2": {Up: true},  // Qualcomm bridged SoftAP
			"wlan2":       {Up: true},  // Slave under ap_br_wlan2 without its own IP/neighbors
			"ncm0":        {Up: true},  // Active IPv6-only USB tether
		},
		IPAddrOut: strings.Join([]string{
			"10: usb0        inet 192.168.77.2/24 brd 192.168.77.255 scope global usb0",
			"14: ap_br_wlan2 inet 192.168.43.1/24 brd 192.168.43.255 scope global ap_br_wlan2",
			"17: ncm0        inet 192.168.49.1/24 brd 192.168.49.255 scope global ncm0",
		}, "\n"),
		IPNeighOut: strings.Join([]string{
			"192.168.77.1 dev usb0 lladdr aa:00:00:00:00:01 REACHABLE",
			"fe80::22:33ff:fe44:5566 dev ncm0 lladdr 02:22:33:44:55:66 REACHABLE",
		}, "\n"),
	}

	snap := sys.DiscoverTetherClientsFromRaw(raw)

	// Expect only ap_br_wlan2 and ncm0 as interfaces (inactive ap0/rndis0, upstream usb0, and slave wlan2 excluded).
	if len(snap.Interfaces) != 2 {
		t.Fatalf("expected 2 active tethering interfaces, got %d: %+v", len(snap.Interfaces), snap.Interfaces)
	}
	for _, inf := range snap.Interfaces {
		if inf.Name != "ap_br_wlan2" && inf.Name != "ncm0" {
			t.Errorf("unexpected interface included: %+v", inf)
		}
	}

	// Expect IPv6-only neighbor on ncm0 placed into IPv6 (with IP == ""), never IP.
	if len(snap.Clients) != 1 {
		t.Fatalf("expected 1 IPv6-only ncm0 client, got %d: %+v", len(snap.Clients), snap.Clients)
	}
	cl := snap.Clients[0]
	if cl.Interface != "ncm0" || cl.IP != "" || cl.IPv6 != "fe80::22:33ff:fe44:5566" {
		t.Fatalf("expected IPv6-only client stored cleanly in IPv6 field, got %+v", cl)
	}
}
