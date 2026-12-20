package com.bridgecontrol.app;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

/**
 * Brings explicitly enabled listeners back after reboot/update:
 * Telegram only when its toggle/config are still valid, Board only
 * when Board itself was explicitly left on.
 */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent intent) {
        String act=intent==null?null:intent.getAction();
        if(!Intent.ACTION_BOOT_COMPLETED.equals(act)&&!Intent.ACTION_MY_PACKAGE_REPLACED.equals(act))return;
        try {
            boolean board = "1".equals(Store.get(c, "board_on", "0"));
            if (!board && !Store.telegramEligible(c)) return;
            Intent svc = new Intent(c, PollService.class);
            if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(svc);
            else c.startService(svc);
        } catch (Throwable e) {
            Log.w("BridgeControl", "BootReceiver could not start PollService", e);
            try {
                Store.addLog(c, "BootReceiver: ما قدرش يشغّل PollService بعد الإقلاع — "
                        + e.getClass().getSimpleName());
            } catch (Throwable ignored) {
            }
        }
    }
}
