package tests

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"passwall-droid/internal/app"
	"passwall-droid/internal/sys"
	"passwall-droid/web"
)

func TestNotifyStateDefaultsAndPersistence(t *testing.T) {
	setupIsolatedTestEnv(t)

	st := app.LoadState()
	if !st.IsNotificationsEnabled() {
		t.Fatalf("expected default IsNotificationsEnabled=true, got false")
	}

	cloned := app.ClonePanelState(st)
	*cloned.Notifications = false
	if !st.IsNotificationsEnabled() {
		t.Fatalf("mutating cloned Notifications mutated original state")
	}

	if err := app.SetNotificationsEnabled(false); err != nil {
		t.Fatalf("SetNotificationsEnabled(false) failed: %v", err)
	}
	if got := app.LoadState(); got.IsNotificationsEnabled() {
		t.Fatalf("expected persisted IsNotificationsEnabled=false, got true")
	}
}

func TestSysNotificationBroadcastAndHelperCheck(t *testing.T) {
	origRunner := sys.NotifyCmdRunner
	t.Cleanup(func() {
		sys.NotifyCmdRunner = origRunner
		sys.InvalidateNotifyCache()
	})
	sys.InvalidateNotifyCache()

	type cmdCall struct {
		name string
		args []string
	}
	var calls []cmdCall
	installed := false

	sys.NotifyCmdRunner = func(name string, args ...string) ([]byte, error) {
		calls = append(calls, cmdCall{name: name, args: append([]string(nil), args...)})
		if name == "pm" {
			if installed {
				return []byte("package:/data/app/com.incognito.notificationhelper/base.apk\n"), nil
			}
			return []byte(""), errors.New("not installed")
		}
		return []byte("Broadcasting: Intent { ... }\nBroadcast completed: result=0\n"), nil
	}

	if sys.IsNotifyHelperInstalled(false) {
		t.Fatalf("expected helper not installed before pm reports package")
	}
	if err := sys.SendNotification("Test", "Hello", "info", ""); !errors.Is(err, sys.ErrNotifyHelperNotInstalled) {
		t.Fatalf("expected ErrNotifyHelperNotInstalled, got %v", err)
	}

	installed = true
	calls = nil
	if err := sys.SendNotification("Passwall Connected", "Node Tokyo · RULE", "WARN", "passwall-status"); err != nil {
		t.Fatalf("expected SendNotification to succeed when helper installed, got %v", err)
	}

	if len(calls) != 2 || calls[0].name != "pm" || calls[1].name != "am" {
		t.Fatalf("expected pm + am calls, got %+v", calls)
	}
	joined := strings.Join(calls[1].args, " ")
	for _, want := range []string{
		"broadcast --user 0",
		sys.NotifyHelperReceiver,
		sys.NotifyHelperAction,
		"--es title Passwall Connected",
		"--es message Node Tokyo · RULE",
		"--es type warning",
		"--es tag passwall-status",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("am args missing %q: %s", want, joined)
		}
	}
}

func TestNotificationCooldownAndPreferenceSuppression(t *testing.T) {
	setupIsolatedTestEnv(t)
	app.ResetNotificationCooldowns()

	origRunner := sys.NotifyCmdRunner
	t.Cleanup(func() {
		sys.NotifyCmdRunner = origRunner
		sys.InvalidateNotifyCache()
		app.ResetNotificationCooldowns()
	})

	sentCount := 0
	sys.NotifyCmdRunner = func(name string, args ...string) ([]byte, error) {
		if name == "pm" {
			return []byte("package:/data/app/com.incognito.notificationhelper/base.apk\n"), nil
		}
		if name == "am" {
			sentCount++
		}
		return []byte("ok"), nil
	}

	// Enabled + cooldown: first fires, second within cooldown is skipped.
	if err := app.SendModuleNotification("xray_restart", time.Minute, "Xray", "Restarting", "warning", "passwall-alert"); err != nil {
		t.Fatalf("first notification failed: %v", err)
	}
	if err := app.SendModuleNotification("xray_restart", time.Minute, "Xray", "Restarting again", "warning", "passwall-alert"); err != nil {
		t.Fatalf("second notification failed: %v", err)
	}
	if sentCount != 1 {
		t.Fatalf("expected 1 broadcast due to cooldown, got %d", sentCount)
	}

	// Disabled preference suppresses lifecycle alerts completely.
	_ = app.SetNotificationsEnabled(false)
	app.ResetNotificationCooldowns()
	if err := app.SendModuleNotification("engine_start", 0, "Passwall", "Connected", "success", "passwall-status"); err != nil {
		t.Fatalf("suppressed notification returned error: %v", err)
	}
	if sentCount != 1 {
		t.Fatalf("expected notifications disabled to suppress broadcast, got sentCount=%d", sentCount)
	}
}

func TestAPINotifyEndpointsAndModuleFiles(t *testing.T) {
	setupIsolatedTestEnv(t)
	origRunner := sys.NotifyCmdRunner
	t.Cleanup(func() {
		sys.NotifyCmdRunner = origRunner
		sys.InvalidateNotifyCache()
	})

	installed := true
	broadcasts := 0
	sys.NotifyCmdRunner = func(name string, args ...string) ([]byte, error) {
		if name == "pm" {
			if installed {
				return []byte("package:/data/app/helper/base.apk\n"), nil
			}
			return nil, errors.New("missing")
		}
		broadcasts++
		return []byte("Broadcast completed: result=0"), nil
	}

	mux := app.BuildWebMux()

	// GET /api/settings/notify
	rrGet := httptest.NewRecorder()
	mux.ServeHTTP(rrGet, httptest.NewRequest(http.MethodGet, "/api/settings/notify?refresh=1", nil))
	if rrGet.Code != http.StatusOK {
		t.Fatalf("GET /api/settings/notify returned %d", rrGet.Code)
	}
	var notifyRes app.NotifyStatus
	if err := json.Unmarshal(rrGet.Body.Bytes(), &notifyRes); err != nil {
		t.Fatalf("decode notify status failed: %v", err)
	}
	if !notifyRes.HelperInstalled || !notifyRes.Enabled || notifyRes.HelperPackage != sys.NotifyHelperPackage {
		t.Fatalf("unexpected notify status: %+v", notifyRes)
	}

	// POST /api/settings/notify toggles enabled state
	rrPost := httptest.NewRecorder()
	mux.ServeHTTP(rrPost, httptest.NewRequest(http.MethodPost, "/api/settings/notify", bytes.NewBufferString(`{"enabled":false}`)))
	if rrPost.Code != http.StatusOK {
		t.Fatalf("POST /api/settings/notify returned %d", rrPost.Code)
	}
	if app.LoadState().IsNotificationsEnabled() {
		t.Fatalf("expected notifications disabled after POST")
	}

	// GET /api/status exposes notifications_enabled
	rrStatus := httptest.NewRecorder()
	mux.ServeHTTP(rrStatus, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var statusBody map[string]interface{}
	_ = json.Unmarshal(rrStatus.Body.Bytes(), &statusBody)
	if v, ok := statusBody["notifications_enabled"].(bool); !ok || v {
		t.Fatalf("expected status notifications_enabled=false, got %#v", statusBody["notifications_enabled"])
	}

	// POST /api/notify/test sends when installed and returns 400 when missing
	rrTest := httptest.NewRecorder()
	mux.ServeHTTP(rrTest, httptest.NewRequest(http.MethodPost, "/api/notify/test", bytes.NewBufferString(`{"title":"Hi","message":"Test","type":"success"}`)))
	if rrTest.Code != http.StatusOK || broadcasts != 1 {
		t.Fatalf("expected test notification 200 & 1 broadcast, got code=%d broadcasts=%d body=%s", rrTest.Code, broadcasts, rrTest.Body.String())
	}

	installed = false
	rrMissing := httptest.NewRecorder()
	mux.ServeHTTP(rrMissing, httptest.NewRequest(http.MethodPost, "/api/notify/test", bytes.NewBufferString(`{}`)))
	if rrMissing.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when helper APK not installed, got %d", rrMissing.Code)
	}

	// Verify integrated Magisk notify script, customize.sh permissions, Android manifest & receiver, and UI markers
	notifyScript, err := os.ReadFile(repoPath("module", "system", "bin", "notify"))
	if err != nil {
		t.Fatalf("read module/system/bin/notify failed: %v", err)
	}
	assertContainsAll(t, "module/system/bin/notify", string(notifyScript), []string{
		`PKG="com.incognito.notificationhelper"`,
		`COMP="$PKG/.NotificationReceiver"`,
		`ACTION="$PKG.SHOW"`,
	})

	customSh, err := os.ReadFile(repoPath("module", "customize.sh"))
	if err != nil {
		t.Fatalf("read module/customize.sh failed: %v", err)
	}
	assertContainsAll(t, "module/customize.sh", string(customSh), []string{
		`set_perm "$MODPATH/system/bin/notify" 0 0 0755`,
		`set_perm "$MODPATH/helper/install.sh" 0 0 0755`,
		`PasswallHelper.apk`,
		`helper/install.sh`,
	})

	installSh, err := os.ReadFile(repoPath("module", "helper", "install.sh"))
	if err != nil {
		t.Fatalf("read module/helper/install.sh failed: %v", err)
	}
	assertContainsAll(t, "module/helper/install.sh", string(installSh), []string{
		`com.incognito.notificationhelper`,
		`install -r -S`,
		`/data/local/tmp/`,
		`.helper_installed`,
		`INSTALL_FAILED_UPDATE_INCOMPATIBLE`,
		`uninstall "$PKG"`,
		`POST_NOTIFICATIONS`,
	})

	serviceSh, err := os.ReadFile(repoPath("module", "service.sh"))
	if err != nil {
		t.Fatalf("read module/service.sh failed: %v", err)
	}
	assertContainsAll(t, "module/service.sh", string(serviceSh), []string{
		`PasswallHelper.apk`,
		`helper/install.sh`,
		`"$MODDIR/bin/passwall-droid" boot`,
	})
	if strings.Contains(string(serviceSh), `touch "$MODDIR/.helper_installed"`) {
		t.Errorf("module/service.sh should let install.sh create .helper_installed only on success")
	}

	appGradle, err := os.ReadFile(repoPath("android", "app", "build.gradle"))
	if err != nil {
		t.Fatalf("read android/app/build.gradle failed: %v", err)
	}
	assertContainsAll(t, "android/app/build.gradle", string(appGradle), []string{
		`../module/module.prop`,
		`versionCode resolvedVersionCode`,
		`versionName resolvedVersionName`,
		`PASSWALL_KEYSTORE_FILE`,
	})

	manifest, err := os.ReadFile(repoPath("android", "app", "src", "main", "AndroidManifest.xml"))
	if err != nil {
		t.Fatalf("read AndroidManifest.xml failed: %v", err)
	}
	assertContainsAll(t, "AndroidManifest.xml", string(manifest), []string{
		"POST_NOTIFICATIONS",
		"com.incognito.notificationhelper.SHOW",
		".NotificationReceiver",
	})

	assertContainsAll(t, "web.DashboardHTML", web.DashboardHTML, []string{
		`id="notifySettingsSection"`,
		`id="notifyEnabledChk"`,
		`id="notifyHelperBadge"`,
		`id="btnSendTestNotify"`,
	})
	assertContainsAll(t, "web.DashboardJS", web.DashboardJS, []string{
		`/api/settings/notify`,
		`/api/notify/test`,
		`loadNotifySettings(true)`,
		`sendTestNotification`,
	})
}

func TestAndroidCommandEnvAndPackagesListDetection(t *testing.T) {
	setupIsolatedTestEnv(t)

	initRC := []byte("# Android init environ\nexport BOOTCLASSPATH /apex/com.android.art/javalib/core-oj.jar:/system/framework/framework.jar\nexport SYSTEMSERVERCLASSPATH /system/framework/services.jar\nexport ANDROID_DATA /data\n")
	baseEnv := []string{"PATH=/sbin:/data/adb/ksu/bin", "ANDROID_DATA=/custom/data"}
	built := sys.BuildAndroidCommandEnv(baseEnv, initRC)

	envMap := map[string]string{}
	for _, entry := range built {
		idx := strings.IndexByte(entry, '=')
		if idx > 0 {
			envMap[entry[:idx]] = entry[idx+1:]
		}
	}
	if !strings.Contains(envMap["PATH"], "/system/bin") || !strings.Contains(envMap["PATH"], "/data/adb/ksu/bin") {
		t.Fatalf("expected PATH to preserve existing entries and add /system/bin, got %q", envMap["PATH"])
	}
	if envMap["BOOTCLASSPATH"] == "" || envMap["SYSTEMSERVERCLASSPATH"] == "" {
		t.Fatalf("expected BOOTCLASSPATH and SYSTEMSERVERCLASSPATH from init.environ.rc, got %+v", envMap)
	}
	if envMap["ANDROID_DATA"] != "/custom/data" {
		t.Fatalf("expected existing ANDROID_DATA not to be overwritten, got %q", envMap["ANDROID_DATA"])
	}

	// Verify packages.list fallback detects com.incognito.notificationhelper reliably.
	if sys.IsPackageInPackagesList(app.PackagesFile, sys.NotifyHelperPackage) {
		t.Fatalf("expected missing packages.list to return false")
	}
	pkgContent := "com.android.chrome 10123 0 /data/user/0/com.android.chrome\n" +
		sys.NotifyHelperPackage + " 10248 0 /data/user/0/" + sys.NotifyHelperPackage + "\n"
	if err := os.WriteFile(app.PackagesFile, []byte(pkgContent), 0644); err != nil {
		t.Fatalf("write packages.list failed: %v", err)
	}
	if !sys.IsPackageInPackagesList(app.PackagesFile, sys.NotifyHelperPackage) {
		t.Fatalf("expected IsPackageInPackagesList to find %s", sys.NotifyHelperPackage)
	}
}

func TestTetherInterfaceIPNotifications(t *testing.T) {
	setupIsolatedTestEnv(t)
	app.ResetTetherNotifyState()

	origNotifyRunner := sys.NotifyCmdRunner
	origTetherRunner := app.TetherCmdRunner
	t.Cleanup(func() {
		sys.NotifyCmdRunner = origNotifyRunner
		app.TetherCmdRunner = origTetherRunner
		sys.InvalidateNotifyCache()
		app.ResetTetherNotifyState()
	})

	type sentMsg struct {
		title string
		msg   string
		tag   string
	}
	var sent []sentMsg
	sys.NotifyCmdRunner = func(name string, args ...string) ([]byte, error) {
		if name == "pm" {
			return []byte("package:/data/app/helper/base.apk\n"), nil
		}
		if name == "am" {
			var title, msg, tag string
			for i := 0; i < len(args)-1; i++ {
				switch args[i] {
				case "--es":
					if i+2 < len(args) {
						switch args[i+1] {
						case "title":
							title = args[i+2]
						case "message":
							msg = args[i+2]
						case "tag":
							tag = args[i+2]
						}
					}
				}
			}
			sent = append(sent, sentMsg{title: title, msg: msg, tag: tag})
			return []byte("Broadcast completed: result=0"), nil
		}
		return nil, nil
	}

	// Simulate Hotspot (ap0) active first
	ipLinkOut := "1: lo: <LOOPBACK,UP> mtu 65536\n10: ap0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
	ipAddrOut := "10: ap0    inet 192.168.43.1/24 brd 192.168.43.255 scope global ap0\n"
	app.TetherCmdRunner = func(timeout time.Duration, name string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "link show"):
			return ipLinkOut, nil
		case strings.Contains(joined, "addr show"):
			return ipAddrOut, nil
		default:
			return "", nil
		}
	}

	if err := app.CheckAndNotifyTetherInterfaces(); err != nil {
		t.Fatalf("first CheckAndNotifyTetherInterfaces failed: %v", err)
	}
	if len(sent) != 1 || sent[0].title != "Wi-Fi Hotspot Active" || !strings.Contains(sent[0].msg, "Interface ap0 IP: 192.168.43.1/24") || !strings.Contains(sent[0].msg, "http://192.168.43.1:9090") || sent[0].tag != "passwall-tether" {
		t.Fatalf("unexpected hotspot notification: %+v", sent)
	}

	// Repeated check with same IP should not re-notify
	if err := app.CheckAndNotifyTetherInterfaces(); err != nil {
		t.Fatalf("repeat CheckAndNotifyTetherInterfaces failed: %v", err)
	}
	if len(sent) != 1 {
		t.Fatalf("expected no duplicate notification when tether IP unchanged, got %d", len(sent))
	}

	// Enable USB tether alongside Hotspot -> new notification includes both interfaces & IPs
	ipLinkOut += "11: rndis0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
	ipAddrOut += "11: rndis0    inet 192.168.42.129/24 brd 192.168.42.255 scope global rndis0\n"
	if err := app.CheckAndNotifyTetherInterfaces(); err != nil {
		t.Fatalf("usb+hotspot CheckAndNotifyTetherInterfaces failed: %v", err)
	}
	if len(sent) != 2 || sent[1].title != "Hotspot & USB Tether Active" || !strings.Contains(sent[1].msg, "USB rndis0: 192.168.42.129/24") {
		t.Fatalf("unexpected hotspot+usb notification: %+v", sent)
	}

	// Turn off Hotspot leaving only USB Tether -> notifies updated active USB interface IP
	ipLinkOut = "1: lo: <LOOPBACK,UP> mtu 65536\n11: rndis0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
	ipAddrOut = "11: rndis0    inet 192.168.42.129/24 brd 192.168.42.255 scope global rndis0\n"
	if err := app.CheckAndNotifyTetherInterfaces(); err != nil {
		t.Fatalf("usb-only CheckAndNotifyTetherInterfaces failed: %v", err)
	}
	if len(sent) != 3 || sent[2].title != "USB Tethering Active" || !strings.Contains(sent[2].msg, "Interface rndis0 IP: 192.168.42.129/24") {
		t.Fatalf("unexpected usb-only notification: %+v", sent)
	}

	// Turn off all tethering, then turn USB back on -> clears tracked state and re-notifies cleanly
	ipLinkOut = "1: lo: <LOOPBACK,UP> mtu 65536\n"
	ipAddrOut = ""
	if err := app.CheckAndNotifyTetherInterfaces(); err != nil {
		t.Fatalf("tether-off check failed: %v", err)
	}
	if len(sent) != 3 {
		t.Fatalf("expected no notification when tethering turned off, got %d", len(sent))
	}
	ipLinkOut = "1: lo: <LOOPBACK,UP> mtu 65536\n11: usb0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
	ipAddrOut = "11: usb0    inet 10.42.0.1/24 brd 10.42.0.255 scope global usb0\n"
	if err := app.CheckAndNotifyTetherInterfaces(); err != nil {
		t.Fatalf("tether-re-enabled check failed: %v", err)
	}
	if len(sent) != 4 || sent[3].title != "USB Tethering Active" || !strings.Contains(sent[3].msg, "Interface usb0 IP: 10.42.0.1/24") {
		t.Fatalf("expected re-notification after tether re-enabled, got %+v", sent)
	}
}

func TestAndroidNotificationReceiverManifestAndPopupDefaults(t *testing.T) {
	manifest, err := os.ReadFile(repoPath("android", "app", "src", "main", "AndroidManifest.xml"))
	if err != nil {
		t.Fatalf("read AndroidManifest.xml failed: %v", err)
	}
	assertContainsAll(t, "AndroidManifest.xml", string(manifest), []string{
		"android.permission.VIBRATE",
		"android.permission.POST_NOTIFICATIONS",
	})

	receiver, err := os.ReadFile(repoPath("android", "app", "src", "main", "java", "com", "incognito", "notificationhelper", "NotificationReceiver.java"))
	if err != nil {
		t.Fatalf("read NotificationReceiver.java failed: %v", err)
	}
	assertContainsAll(t, "NotificationReceiver.java", string(receiver), []string{
		"passwall_alerts_v2",
		"IMPORTANCE_HIGH",
		"enableVibration(true)",
		"setVibrationPattern",
		"DEFAULT_SOUND",
		"DEFAULT_VIBRATE",
		"PRIORITY_HIGH",
		"VISIBILITY_PUBLIC",
	})
}
