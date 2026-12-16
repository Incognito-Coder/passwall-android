package sys

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	// NotifyHelperPackage is the Android applicationId of the Passwall Helper companion APK.
	NotifyHelperPackage = "com.incognito.notificationhelper"
	// NotifyHelperReceiver is the exported BroadcastReceiver component handling notification broadcasts.
	NotifyHelperReceiver = "com.incognito.notificationhelper/.NotificationReceiver"
	// NotifyHelperAction is the explicit broadcast action handled by NotificationReceiver.
	NotifyHelperAction = "com.incognito.notificationhelper.SHOW"
)

// ErrNotifyHelperNotInstalled indicates the Passwall Helper APK is not present on the Android device.
var ErrNotifyHelperNotInstalled = errors.New("Passwall Helper APK is not installed (" + NotifyHelperPackage + ")")

// NotifyCommandRunner allows tests to intercept Android pm/am/cmd command invocations cleanly.
type NotifyCommandRunner func(name string, args ...string) ([]byte, error)

// NotifyCmdRunner optionally overrides Android notification shell command execution in tests.
var NotifyCmdRunner NotifyCommandRunner

// PackagesListPath defaults to Android's package registry file and can be overridden in tests.
var PackagesListPath = "/data/system/packages.list"

// InitEnvironPaths defaults to Android's boot environment definition scripts read when daemon env lacks ART vars.
var InitEnvironPaths = []string{
	"/init.environ.rc",
	"/system/etc/init/hw/init.environ.rc",
}

var (
	notifyCacheMu    sync.Mutex
	notifyCachedOK   bool
	notifyCachedTime time.Time
)

// InvalidateNotifyCache clears the cached Passwall Helper installation check result.
func InvalidateNotifyCache() {
	notifyCacheMu.Lock()
	notifyCachedOK = false
	notifyCachedTime = time.Time{}
	notifyCacheMu.Unlock()
}

// NormalizeNotifyType maps notification levels to info, success, warning, or error.
func NormalizeNotifyType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "success", "ok":
		return "success"
	case "warning", "warn":
		return "warning"
	case "error", "err", "fail":
		return "error"
	default:
		return "info"
	}
}

func resolveAndroidBinary(name string) string {
	for _, dir := range []string{"/system/bin", "/system/xbin", "/product/bin"} {
		candidate := dir + "/" + name
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return name
}

func hasAndroidCmdBinary() bool {
	_, err := os.Stat("/system/bin/cmd")
	return err == nil
}

// ParseInitEnvironExports extracts `export KEY VALUE` entries from Android's /init.environ.rc.
func ParseInitEnvironExports(raw []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[0] == "export" {
			val := strings.TrimSpace(strings.Join(fields[2:], " "))
			val = strings.Trim(val, `"'`)
			if val != "" {
				out[fields[1]] = val
			}
		}
	}
	return out
}

// BuildAndroidCommandEnv guarantees Android system PATH directories and init.environ.rc exports
// are present when running pm, am, or cmd from stripped Magisk/KernelSU service.sh daemons.
func BuildAndroidCommandEnv(baseEnv []string, initEnvironData []byte) []string {
	envMap := map[string]string{}
	order := make([]string, 0, len(baseEnv)+8)
	for _, entry := range baseEnv {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		k := entry[:idx]
		v := entry[idx+1:]
		if _, exists := envMap[k]; !exists {
			order = append(order, k)
		}
		envMap[k] = v
	}

	ensureKey := func(k, v string) {
		if strings.TrimSpace(envMap[k]) == "" && v != "" {
			if _, exists := envMap[k]; !exists {
				order = append(order, k)
			}
			envMap[k] = v
		}
	}

	if len(initEnvironData) > 0 {
		for k, v := range ParseInitEnvironExports(initEnvironData) {
			ensureKey(k, v)
		}
	}
	ensureKey("ANDROID_ROOT", "/system")
	ensureKey("ANDROID_DATA", "/data")
	ensureKey("ANDROID_STORAGE", "/storage")

	requiredPaths := []string{
		"/system/bin",
		"/system/xbin",
		"/product/bin",
		"/apex/com.android.art/bin",
		"/vendor/bin",
	}
	curPath := envMap["PATH"]
	parts := []string{}
	seenPath := map[string]bool{}
	for _, p := range strings.Split(curPath, ":") {
		p = strings.TrimSpace(p)
		if p != "" && !seenPath[p] {
			seenPath[p] = true
			parts = append(parts, p)
		}
	}
	for _, rp := range requiredPaths {
		if !seenPath[rp] {
			seenPath[rp] = true
			parts = append(parts, rp)
		}
	}
	if _, exists := envMap["PATH"]; !exists {
		order = append(order, "PATH")
	}
	envMap["PATH"] = strings.Join(parts, ":")

	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+envMap[k])
	}
	return out
}

func readInitEnvironData() []byte {
	for _, p := range InitEnvironPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			return data
		}
	}
	return nil
}

func runNotifyCommand(name string, args ...string) ([]byte, error) {
	if NotifyCmdRunner != nil {
		return NotifyCmdRunner(name, args...)
	}
	if runtime.GOOS != "linux" {
		return nil, ErrNotifyHelperNotInstalled
	}
	initData := readInitEnvironData()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, resolveAndroidBinary(name), args...)
	cmd.Env = BuildAndroidCommandEnv(os.Environ(), initData)
	return cmd.CombinedOutput()
}

// IsPackageInPackagesList checks whether pkg appears in Android's packages.list registry file.
func IsPackageInPackagesList(packagesFile, pkg string) bool {
	if strings.TrimSpace(packagesFile) == "" || strings.TrimSpace(pkg) == "" {
		return false
	}
	data, err := os.ReadFile(packagesFile)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 1 && fields[0] == pkg {
			return true
		}
	}
	return false
}

// IsNotifyHelperInstalled checks whether the Passwall Helper companion APK is installed
// across Android packages.list, native `cmd package path`, and `pm path`.
func IsNotifyHelperInstalled(useCache bool) bool {
	if NotifyCmdRunner == nil {
		if runtime.GOOS != "linux" {
			return false
		}
		if useCache {
			notifyCacheMu.Lock()
			if notifyCachedOK && !notifyCachedTime.IsZero() && time.Since(notifyCachedTime) < 60*time.Second {
				notifyCacheMu.Unlock()
				return true
			}
			notifyCacheMu.Unlock()
		}
		if IsPackageInPackagesList(PackagesListPath, NotifyHelperPackage) {
			notifyCacheMu.Lock()
			notifyCachedOK = true
			notifyCachedTime = time.Now()
			notifyCacheMu.Unlock()
			return true
		}
		if hasAndroidCmdBinary() {
			if out, err := runNotifyCommand("cmd", "package", "path", NotifyHelperPackage); err == nil && strings.Contains(string(out), "package:") {
				notifyCacheMu.Lock()
				notifyCachedOK = true
				notifyCachedTime = time.Now()
				notifyCacheMu.Unlock()
				return true
			}
		}
	}

	out, err := runNotifyCommand("pm", "path", NotifyHelperPackage)
	installed := err == nil && strings.Contains(string(out), "package:")
	if !installed && NotifyCmdRunner == nil && err != nil {
		log.Printf("[passwall-droid] helper check (%s): err=%v out=%q", PackagesListPath, err, strings.TrimSpace(string(out)))
	}

	if NotifyCmdRunner == nil {
		notifyCacheMu.Lock()
		notifyCachedOK = installed
		notifyCachedTime = time.Now()
		notifyCacheMu.Unlock()
	}
	return installed
}

func isBroadcastOutputError(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "exception") ||
		strings.Contains(s, "error:") ||
		strings.Contains(s, "not found") ||
		strings.Contains(s, "permission denial")
}

// SendNotification dispatches an Android notification broadcast to Passwall Helper's NotificationReceiver.
func SendNotification(title, message, level, tag string) error {
	cleanTitle := strings.TrimSpace(title)
	if cleanTitle == "" {
		cleanTitle = "Passwall Android"
	}
	cleanMsg := strings.TrimSpace(message)
	if cleanMsg == "" {
		return fmt.Errorf("notification message is empty")
	}
	cleanType := NormalizeNotifyType(level)

	if !IsNotifyHelperInstalled(true) {
		return ErrNotifyHelperNotInstalled
	}

	broadcastArgs := []string{
		"broadcast", "--user", "0",
		"-n", NotifyHelperReceiver,
		"-a", NotifyHelperAction,
		"--es", "title", cleanTitle,
		"--es", "message", cleanMsg,
		"--es", "type", cleanType,
	}
	if cleanTag := strings.TrimSpace(tag); cleanTag != "" {
		broadcastArgs = append(broadcastArgs, "--es", "tag", cleanTag)
	}

	if NotifyCmdRunner == nil && hasAndroidCmdBinary() {
		cmdArgs := append([]string{"activity"}, broadcastArgs...)
		if out, err := runNotifyCommand("cmd", cmdArgs...); err == nil && !isBroadcastOutputError(out) {
			return nil
		}
	}

	out, err := runNotifyCommand("am", broadcastArgs...)
	if err == nil && !isBroadcastOutputError(out) {
		return nil
	}

	// Final fallback: invoke the installed Magisk /system/bin/notify overlay script inside /system/bin/sh
	// with full Android environment when direct cmd/am invocation fails under custom Magisk/ROM SELinux policies.
	if NotifyCmdRunner == nil {
		if _, statErr := os.Stat("/system/bin/notify"); statErr == nil {
			shArgs := []string{"/system/bin/notify", cleanTitle, cleanMsg, cleanType}
			if cleanTag := strings.TrimSpace(tag); cleanTag != "" {
				shArgs = append(shArgs, cleanTag)
			}
			if shOut, shErr := runNotifyCommand("/system/bin/sh", shArgs...); shErr == nil && !isBroadcastOutputError(shOut) {
				return nil
			} else {
				log.Printf("[passwall-droid] /system/bin/notify fallback failed: err=%v out=%q", shErr, strings.TrimSpace(string(shOut)))
			}
		}
	}

	trimmed := strings.TrimSpace(string(out))
	if NotifyCmdRunner == nil {
		log.Printf("[passwall-droid] am broadcast failed: err=%v out=%q", err, trimmed)
	}
	if err != nil {
		return fmt.Errorf("am broadcast failed: %w (%s)", err, trimmed)
	}
	return fmt.Errorf("am broadcast failed: %s", trimmed)
}
