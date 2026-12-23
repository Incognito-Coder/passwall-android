#!/system/bin/sh
# Install or upgrade the bundled Passwall Helper companion APK using Android PackageManager.
MODDIR="${1:-${0%/*}/..}"
APK="$MODDIR/helper/PasswallHelper.apk"
STAMP="$MODDIR/.helper_installed"
PKG="com.incognito.notificationhelper"

if [ ! -f "$APK" ]; then
    echo "Helper APK not present at $APK" >&2
    exit 1
fi

PM_BIN="$(command -v pm 2>/dev/null || true)"
if [ -z "$PM_BIN" ] || [ ! -x "$PM_BIN" ]; then
    PM_BIN="/system/bin/pm"
fi
if [ ! -x "$PM_BIN" ]; then
    echo "Android pm command not available" >&2
    exit 1
fi

is_install_ok() {
    case "$1" in
        *Failure*|*failure*|*Exception*|*Error:*) return 1 ;;
        *Success*|*success*) return 0 ;;
    esac
    "$PM_BIN" path "$PKG" >/dev/null 2>&1
}

OUT=""
RC=1
APK_SIZE="$(wc -c < "$APK" 2>/dev/null | tr -d '[:space:]')"

do_install() {
    OUT=""
    RC=1
    # Prefer streaming over stdin so installd does not require SELinux access to /data/adb/modules*.
    if [ -n "$APK_SIZE" ] && [ "$APK_SIZE" -gt 0 ] 2>/dev/null; then
        OUT="$("$PM_BIN" install -r -S "$APK_SIZE" < "$APK" 2>&1)"
        RC=$?
    fi

    if [ "$RC" -ne 0 ] || ! echo "$OUT" | grep -qi "Success"; then
        TMP_APK="/data/local/tmp/passwall-helper-$$.apk"
        if cp -f "$APK" "$TMP_APK" 2>/dev/null; then
            chmod 0644 "$TMP_APK" 2>/dev/null || true
            OUT="$("$PM_BIN" install -r "$TMP_APK" 2>&1)"
            RC=$?
            rm -f "$TMP_APK"
        fi
    fi
}

do_install

# Handle signature mismatch (e.g. upgrades between ephemeral debug-signed CI builds).
if echo "$OUT" | grep -qiE "INSTALL_FAILED_UPDATE_INCOMPATIBLE|signatures do not match"; then
    NOTIF_WAS_GRANTED=0
    if "$PM_BIN" dump "$PKG" 2>/dev/null | grep -q "android.permission.POST_NOTIFICATIONS: granted=true"; then
        NOTIF_WAS_GRANTED=1
    fi
    "$PM_BIN" uninstall "$PKG" >/dev/null 2>&1 || true
    do_install
    if [ "$RC" -eq 0 ] && is_install_ok "$OUT" && [ "$NOTIF_WAS_GRANTED" -eq 1 ]; then
        "$PM_BIN" grant "$PKG" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
    fi
fi

if [ "$RC" -eq 0 ] && is_install_ok "$OUT"; then
    touch "$STAMP" 2>/dev/null || true
    exit 0
fi

echo "$OUT" >&2
exit 1
