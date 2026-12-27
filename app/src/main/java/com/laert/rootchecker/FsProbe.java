package com.laert.rootchecker;

import android.annotation.TargetApi;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import java.io.BufferedReader;
import java.io.FileDescriptor;
import java.io.FileReader;

@TargetApi(21)
final class FsProbe {

    static final int FOUND = 0;
    static final int NOT_OBSERVED = 1;
    static final int BLOCKED = 2;
    static final int UNKNOWN = 3;

    private FsProbe() {}

    static int[] probe(String path) {
        int[] r = new int[3];
        r[0] = errnoOf(0, path);
        r[1] = errnoOf(1, path);
        r[2] = errnoOf(2, path);
        return r;
    }

    private static int errnoOf(int call, String path) {
        try {
            if (call == 0) {
                Os.stat(path);
            } else if (call == 1) {
                Os.lstat(path);
            } else {
                FileDescriptor fd = Os.open(path, OsConstants.O_RDONLY, 0);
                Os.close(fd);
            }
            return 0;
        } catch (ErrnoException e) {
            return e.errno;
        } catch (Throwable t) {
            return -1;
        }
    }

    static int classify(int[] r) {
        if (r[0] == 0 || r[1] == 0) return FOUND;
        if (r[0] == OsConstants.ENOENT || r[0] == OsConstants.ENOTDIR) return NOT_OBSERVED;
        if (r[0] == OsConstants.EACCES || r[0] == OsConstants.EPERM) return BLOCKED;
        return UNKNOWN;
    }

    static String describe(int[] r) {
        return "stat=" + r[0] + " lstat=" + r[1] + " open=" + r[2];
    }

    static String encode(int[] r) {
        return r[0] + "," + r[1] + "," + r[2];
    }

    static int[] decode(String s) {
        int[] r = {-1, -1, -1};
        try {
            String[] p = s.split(",");
            for (int i = 0; i < 3 && i < p.length; i++) r[i] = Integer.parseInt(p[i].trim());
        } catch (Exception ignored) {}
        return r;
    }

    static int[] scanMounts(String file, String[] markers, String[] firstHit) {
        int lines = 0;
        int hits = 0;
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader(file));
            String line;
            while ((line = br.readLine()) != null) {
                lines++;
                for (int i = 0; i < markers.length; i++) {
                    if (line.contains(markers[i])) {
                        hits++;
                        if (firstHit != null && firstHit[0] == null) {
                            firstHit[0] = line.length() > 90 ? line.substring(0, 90) + "..." : line;
                        }
                        break;
                    }
                }
            }
        } catch (Exception ignored) {
            return new int[]{-1, 0};
        } finally {
            try { if (br != null) br.close(); } catch (Exception ignored) {}
        }
        return new int[]{lines, hits};
    }
}
