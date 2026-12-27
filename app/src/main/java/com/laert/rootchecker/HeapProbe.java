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
import android.os.ParcelFileDescriptor;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

final class HeapProbe {

    static final class Result {
        boolean ok = false;
        String error = null;
        long bytes = 0;
        long dumpMs = -1;
        int gcCount = -1;
        long ageMs = -1;
        List<String> hits = new ArrayList<String>();
    }

    private static final long TIMEOUT_MS = 30000;
    private static final long MAX_BYTES = 200L * 1024 * 1024;

    private HeapProbe() {}

    static Result run(Context ctx, final List<String> targets) {
        final Result res = new Result();
        ParcelFileDescriptor[] pipe = null;
        ServiceConnection conn = null;
        boolean bound = false;
        HandlerThread replyThread = null;
        ExecutorService exec = null;
        try {
            pipe = ParcelFileDescriptor.createPipe();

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

            replyThread = new HandlerThread("heapprobe-reply");
            replyThread.start();
            final CountDownLatch replied = new CountDownLatch(1);
            final Bundle[] reply = new Bundle[1];
            Handler replyHandler = new Handler(replyThread.getLooper()) {
                @Override
                public void handleMessage(Message m) {
                    reply[0] = m.getData();
                    replied.countDown();
                }
            };

            Message msg = Message.obtain(null, HeapProbeService.MSG_DUMP);
            Bundle b = new Bundle();
            b.putParcelable("fd", pipe[1]);
            msg.setData(b);
            msg.replyTo = new Messenger(replyHandler);
            service[0].send(msg);
            pipe[1].close();

            final InputStream in = new ParcelFileDescriptor.AutoCloseInputStream(pipe[0]);
            final Matcher matcher = new Matcher(targets);
            exec = Executors.newSingleThreadExecutor();
            Future<long[]> scan = exec.submit(new Callable<long[]>() {
                @Override
                public long[] call() throws Exception {
                    byte[] buf = new byte[65536];
                    long total = 0;
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        total += n;
                        matcher.feed(buf, n);
                        if (total > MAX_BYTES) break;
                    }
                    return new long[]{total};
                }
            });
            try {
                res.bytes = scan.get(TIMEOUT_MS, TimeUnit.MILLISECONDS)[0];
            } catch (Exception e) {
                scan.cancel(true);
                res.error = "The snapshot did not finish in time";
            }

            if (replied.await(10000, TimeUnit.MILLISECONDS) && reply[0] != null) {
                Bundle r = reply[0];
                if (r.containsKey("error")) res.error = r.getString("error");
                res.dumpMs = r.getLong("ms", -1);
                res.gcCount = r.getInt("gc", -1);
                res.ageMs = r.getLong("ageMs", -1);
            } else if (res.error == null) {
                res.error = "No reply from the isolated process";
            }

            if (res.error == null && res.bytes < 1024) {
                res.error = "The snapshot was empty (blocked by policy?)";
            }
            res.hits = matcher.hits();
            res.ok = (res.error == null);
        } catch (Throwable t) {
            res.error = t.getClass().getSimpleName()
                    + (t.getMessage() != null ? ": " + t.getMessage() : "");
        } finally {
            if (exec != null) exec.shutdownNow();
            if (replyThread != null) replyThread.quit();
            if (bound && conn != null) {
                try { ctx.unbindService(conn); } catch (Exception ignored) {}
            }
            if (pipe != null) {
                try { pipe[0].close(); } catch (Exception ignored) {}
                try { pipe[1].close(); } catch (Exception ignored) {}
            }
        }
        return res;
    }

    private static final class Matcher {
        private final int[][] go;
        private final int[] fail;
        private final int[] out;
        private final int[] link;
        private final boolean[] found;
        private final List<String> names;
        private int state = 0;

        Matcher(List<String> targets) {
            names = targets;
            found = new boolean[targets.size()];
            int max = 1;
            for (int i = 0; i < targets.size(); i++) {
                max += targets.get(i).length() * 3 + 2;
            }
            go = new int[max][256];
            for (int i = 0; i < max; i++) java.util.Arrays.fill(go[i], -1);
            fail = new int[max];
            out = new int[max];
            link = new int[max];
            int states = 1;
            for (int t = 0; t < targets.size(); t++) {
                String s = targets.get(t);
                for (int enc = 0; enc < 2; enc++) {
                    int cur = 0;
                    for (int k = 0; k < s.length(); k++) {
                        int c = s.charAt(k) & 0xff;
                        if (enc == 1) {
                            if (go[cur][0] == -1) go[cur][0] = states++;
                            cur = go[cur][0];
                        }
                        if (go[cur][c] == -1) go[cur][c] = states++;
                        cur = go[cur][c];
                    }
                    out[cur] = t + 1;
                }
            }

            int[] queue = new int[states];
            int head = 0, tail = 0;
            for (int c = 0; c < 256; c++) {
                int nx = go[0][c];
                if (nx == -1) {
                    go[0][c] = 0;
                } else {
                    fail[nx] = 0;
                    queue[tail++] = nx;
                }
            }
            while (head < tail) {
                int r = queue[head++];
                link[r] = out[fail[r]] != 0 ? fail[r] : link[fail[r]];
                for (int c = 0; c < 256; c++) {
                    int nx = go[r][c];
                    if (nx == -1) {
                        go[r][c] = go[fail[r]][c];
                    } else {
                        fail[nx] = go[fail[r]][c];
                        queue[tail++] = nx;
                    }
                }
            }
        }

        void feed(byte[] buf, int n) {
            int s = state;
            for (int i = 0; i < n; i++) {
                s = go[s][buf[i] & 0xff];
                int o = s;
                while (o != 0) {
                    if (out[o] != 0) found[out[o] - 1] = true;
                    o = link[o];
                }
            }
            state = s;
        }

        List<String> hits() {
            List<String> h = new ArrayList<String>();
            for (int i = 0; i < found.length; i++) {
                if (found[i]) h.add(names.get(i));
            }
            return h;
        }
    }
}
