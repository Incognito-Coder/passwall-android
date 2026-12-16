package com.incognito.notificationhelper;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.media.AudioAttributes;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;
import android.text.TextUtils;

public class NotificationReceiver extends BroadcastReceiver {
    public static final String ACTION_SHOW = "com.incognito.notificationhelper.SHOW";
    private static final String LEGACY_CHANNEL_ID = "passwall_module_notifications";
    private static final String CHANNEL_ID = "passwall_alerts_v2";
    private static final long[] VIBRATION_PATTERN = new long[]{0L, 180L, 90L, 180L};

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !ACTION_SHOW.equals(intent.getAction())) return;

        if (Build.VERSION.SDK_INT >= 33) {
            if (context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                return;
            }
        }

        String title = intent.getStringExtra("title");
        String message = intent.getStringExtra("message");
        String type = intent.getStringExtra("type");
        String tag = intent.getStringExtra("tag");

        if (TextUtils.isEmpty(title)) title = "Passwall Module";
        if (TextUtils.isEmpty(message)) message = "Notification";
        if (TextUtils.isEmpty(type)) type = "info";

        NotificationManager manager =
            (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;

        Uri soundUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            // Remove older silent channel so reinstalled/upgraded APKs adopt sound & vibration settings.
            try {
                manager.deleteNotificationChannel(LEGACY_CHANNEL_ID);
            } catch (Exception ignored) {
            }

            NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "Passwall Alerts", NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription("High-priority Passwall alerts with heads-up popup and vibration");
            channel.enableVibration(true);
            channel.setVibrationPattern(VIBRATION_PATTERN);
            channel.enableLights(true);
            channel.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
            AudioAttributes audioAttrs = new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build();
            channel.setSound(soundUri, audioAttrs);
            manager.createNotificationChannel(channel);
        }

        int accentColor = 0xFF3B82F6;
        if ("success".equalsIgnoreCase(type)) {
            accentColor = 0xFF22C55E;
        } else if ("warning".equalsIgnoreCase(type)) {
            accentColor = 0xFFF59E0B;
        } else if ("error".equalsIgnoreCase(type)) {
            accentColor = 0xFFEF4444;
        }

        Intent launchIntent = new Intent(context, MainActivity.class);
        launchIntent.addFlags(
            Intent.FLAG_ACTIVITY_NEW_TASK |
            Intent.FLAG_ACTIVITY_CLEAR_TOP |
            Intent.FLAG_ACTIVITY_SINGLE_TOP
        );
        PendingIntent contentIntent = PendingIntent.getActivity(
            context,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ? new Notification.Builder(context, CHANNEL_ID)
            : new Notification.Builder(context);

        builder
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(accentColor)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(new Notification.BigTextStyle().bigText(message))
            .setContentIntent(contentIntent)
            .setPriority(Notification.PRIORITY_HIGH)
            .setDefaults(Notification.DEFAULT_SOUND | Notification.DEFAULT_VIBRATE | Notification.DEFAULT_LIGHTS)
            .setVibrate(VIBRATION_PATTERN)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOnlyAlertOnce(false)
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_STATUS);

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O && soundUri != null) {
            builder.setSound(soundUri);
        }

        Notification notification = builder.build();

        if (!TextUtils.isEmpty(tag)) {
            // Canceling existing tagged notification ensures OEM SystemUIs re-trigger heads-up & vibration.
            manager.cancel(tag, 1);
            manager.notify(tag, 1, notification);
        } else {
            manager.notify((int) (System.currentTimeMillis() & 0x7fffffff), notification);
        }
    }
}
