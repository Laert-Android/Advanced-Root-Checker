package com.laert.rootchecker;

import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Debug;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.os.SystemClock;

public class HeapProbeService extends Service {

    static final int MSG_DUMP = 1;
    static final int MSG_PROBE = 2;

    private final Handler handler = new Handler(Looper.getMainLooper()) {
        @Override
        public void handleMessage(Message msg) {
            if (msg.what == MSG_PROBE) {
                handleProbe(msg);
                return;
            }
            if (msg.what != MSG_DUMP) return;
            Messenger reply = msg.replyTo;
            Bundle out = new Bundle();
            ParcelFileDescriptor pfd = null;
            try {
                Bundle in = msg.getData();
                in.setClassLoader(ParcelFileDescriptor.class.getClassLoader());
                pfd = in.getParcelable("fd");
                if (pfd == null) throw new IllegalStateException("No pipe received");

                if (Build.VERSION.SDK_INT >= 24) {
                    out.putLong("ageMs", SystemClock.uptimeMillis() - Process.getStartUptimeMillis());
                }
                try {
                    if (Build.VERSION.SDK_INT >= 23) {
                        String gc = Debug.getRuntimeStat("art.gc.gc-count");
                        if (gc != null) out.putInt("gc", Integer.parseInt(gc.trim()));
                    }
                } catch (Exception ignored) {}

                long t0 = SystemClock.elapsedRealtime();
                Debug.dumpHprofData("/proc/self/fd/" + pfd.getFd());
                out.putLong("ms", SystemClock.elapsedRealtime() - t0);
            } catch (Throwable t) {
                out.putString("error", t.getClass().getSimpleName()
                        + (t.getMessage() != null ? ": " + t.getMessage() : ""));
            } finally {
                if (pfd != null) {
                    try { pfd.close(); } catch (Exception ignored) {}
                }
            }
            if (reply != null) {
                try {
                    Message m = Message.obtain(null, MSG_DUMP);
                    m.setData(out);
                    reply.send(m);
                } catch (Exception ignored) {}
            }
        }
    };

    private void handleProbe(Message msg) {
        Messenger reply = msg.replyTo;
        Bundle out = new Bundle();
        try {
            Bundle in = msg.getData();
            String[] paths = in.getStringArray("paths");
            String[] markers = in.getStringArray("markers");
            out.putInt("uid", Process.myUid());
            java.util.ArrayList<String> files = new java.util.ArrayList<String>();
            if (Build.VERSION.SDK_INT >= 21 && paths != null) {
                for (int i = 0; i < paths.length; i++) {
                    files.add(FsProbe.encode(FsProbe.probe(paths[i])));
                }
                if (markers != null) {
                    String[] first = new String[1];
                    int[] mi = FsProbe.scanMounts("/proc/self/mountinfo", markers, first);
                    out.putInt("miLines", mi[0]);
                    out.putInt("miHits", mi[1]);
                    out.putString("miFirst", first[0]);
                    int[] mt = FsProbe.scanMounts("/proc/mounts", markers, null);
                    out.putInt("mLines", mt[0]);
                    out.putInt("mHits", mt[1]);
                }
            }
            out.putStringArrayList("files", files);
        } catch (Throwable t) {
            out.putString("error", t.getClass().getSimpleName()
                    + (t.getMessage() != null ? ": " + t.getMessage() : ""));
        }
        if (reply != null) {
            try {
                Message m = Message.obtain(null, MSG_PROBE);
                m.setData(out);
                reply.send(m);
            } catch (Exception ignored) {}
        }
    }

    private final Messenger messenger = new Messenger(handler);

    @Override
    public IBinder onBind(Intent intent) {
        return messenger.getBinder();
    }
}
