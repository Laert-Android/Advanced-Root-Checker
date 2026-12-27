package com.laert.rootchecker;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Message;
import android.os.Messenger;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

final class IsolatedProbe {

    static final class Result {
        boolean ok = false;
        String error = null;
        int uid = -1;
        List<int[]> files = new ArrayList<int[]>();
        int miLines = -1;
        int miHits = 0;
        String miFirst = null;
        int mLines = -1;
        int mHits = 0;
    }

    private static final long TIMEOUT_MS = 30000;

    private IsolatedProbe() {}

    static Result run(Context ctx, String[] paths, String[] markers) {
        Result res = new Result();
        ServiceConnection conn = null;
        boolean bound = false;
        HandlerThread replyThread = null;
        try {
            final CountDownLatch connected = new CountDownLatch(1);
            final Messenger[] service = new Messenger[1];
            conn = new ServiceConnection() {
                @Override
                public void onServiceConnected(ComponentName name, IBinder binder) {
                    service[0] = new Messenger(binder);
                    connected.countDown();
                }

                @Override
                public void onServiceDisconnected(ComponentName name) {}
            };
            bound = ctx.bindService(new Intent(ctx, HeapProbeService.class), conn,
                    Context.BIND_AUTO_CREATE);
            if (!bound) {
                res.error = "Could not start the isolated process";
                return res;
            }
            if (!connected.await(TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                res.error = "The isolated process did not start in time";
                return res;
            }

            replyThread = new HandlerThread("isolatedprobe-reply");
            replyThread.start();
            final CountDownLatch replied = new CountDownLatch(1);
            final Bundle[] reply = new Bundle[1];
            Handler h = new Handler(replyThread.getLooper()) {
                @Override
                public void handleMessage(Message m) {
                    reply[0] = m.getData();
                    replied.countDown();
                }
            };
            Message msg = Message.obtain(null, HeapProbeService.MSG_PROBE);
            Bundle b = new Bundle();
            b.putStringArray("paths", paths);
            b.putStringArray("markers", markers);
            msg.setData(b);
            msg.replyTo = new Messenger(h);
            service[0].send(msg);

            if (!replied.await(TIMEOUT_MS, TimeUnit.MILLISECONDS) || reply[0] == null) {
                res.error = "No reply from the isolated process";
                return res;
            }
            Bundle r = reply[0];
            if (r.containsKey("error")) {
                res.error = r.getString("error");
                return res;
            }
            res.uid = r.getInt("uid", -1);
            ArrayList<String> files = r.getStringArrayList("files");
            if (files != null) {
                for (int i = 0; i < files.size(); i++) res.files.add(FsProbe.decode(files.get(i)));
            }
            res.miLines = r.getInt("miLines", -1);
            res.miHits = r.getInt("miHits", 0);
            res.miFirst = r.getString("miFirst");
            res.mLines = r.getInt("mLines", -1);
            res.mHits = r.getInt("mHits", 0);
            res.ok = res.files.size() == paths.length;
            if (!res.ok) res.error = "The isolated process returned incomplete data";
        } catch (Throwable t) {
            res.error = t.getClass().getSimpleName()
                    + (t.getMessage() != null ? ": " + t.getMessage() : "");
        } finally {
            if (replyThread != null) replyThread.quit();
            if (bound && conn != null) {
                try { ctx.unbindService(conn); } catch (Exception ignored) {}
            }
        }
        return res;
    }
}
