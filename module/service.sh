#!/system/bin/sh
MODDIR=${0%/*}

until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 2
done
sleep 5

if [ -f "$MODDIR/helper/PasswallHelper.apk" ] && [ ! -f "$MODDIR/.helper_installed" ]; then
    sh "$MODDIR/helper/install.sh" "$MODDIR" >/dev/null 2>&1 || true
    touch "$MODDIR/.helper_installed" 2>/dev/null || true
fi

"$MODDIR/bin/passwall-droid" boot &
