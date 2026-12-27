package com.laert.rootchecker;

import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.InputStreamReader;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class RootDetector {

    private final Context context;

    public RootDetector() {
        this.context = null;
    }

    public RootDetector(Context context) {
        this.context = context == null ? null : context.getApplicationContext();
    }

    private boolean isPackageInstalled(String packageName) {
        if (context == null) return false;
        try {
            context.getPackageManager().getPackageInfo(packageName, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private String getPropValue(String prop) {
        Process proc = null;
        BufferedReader reader = null;
        try {
            proc = Runtime.getRuntime().exec(new String[]{"/system/bin/getprop", prop});
            reader = new BufferedReader(new InputStreamReader(proc.getInputStream()));
            String line = reader.readLine();
            proc.waitFor();
            return line == null ? "" : line.trim();
        } catch (Exception e) {
            return null;
        } finally {
            try { if (reader != null) reader.close(); } catch (Exception ignored) {}
            if (proc != null) proc.destroy();
        }
    }

    public static class CheckResult {
        public final String name;
        public final String detail;
        public final String explanation;
        public final boolean detected;
        public final int weight;
        public final Severity severity;
        public final List<Row> rows;

        public static class Row {
            public static final int NEUTRAL = -1;
            public static final int OK = 0;
            public static final int WARN = 1;
            public static final int FAIL = 2;
            public final String label;
            public final String value;
            public final int status;

            public Row(String label, String value, int status) {
                this.label = label;
                this.value = value;
                this.status = status;
            }
        }

        public CheckResult(String name, String detail, String explanation, boolean detected, int weight) {
            this(name, detail, explanation, detected, weight, null);
        }

        public CheckResult(String name, String detail, String explanation, boolean detected,
                           int weight, List<Row> rows) {
            this.rows = rows == null ? new ArrayList<Row>() : rows;
            this.name = name;
            this.detail = detail;
            this.explanation = explanation;
            this.detected = detected;
            this.weight = weight;
            if (!detected) {
                this.severity = Severity.INFO;
            } else if (weight <= 0) {
                this.severity = Severity.INFO;
            } else if (weight <= 4) {
                this.severity = Severity.LOW;
            } else if (weight <= 7) {
                this.severity = Severity.MEDIUM;
            } else {
                this.severity = Severity.HIGH;
            }
        }
    }

    public CheckResult[] runAllChecks() {
        startHeapProbe();
        List results = new ArrayList();
        results.add(checkSuBinary());
        results.add(checkSuInPath());
        results.add(checkSystemPaths());
        results.add(checkBusybox());
        results.add(checkSuperuserApk());
        results.add(checkMagisk());
        results.add(checkZygisk());
        results.add(checkMagiskModules());
        results.add(checkKnownRootApps());
        results.add(checkPotentiallyDangerousApps());
        results.add(checkRootCloakingApps());
        results.add(checkBuildTags());
        results.add(checkTestKeys());
        results.add(checkDangerousProps());
        results.add(checkRWSystem());
        results.add(checkSelinuxEnforcing());
        results.add(checkRootNativeTest());
        results.add(checkWritableSystem());
        results.add(checkHiddenSuBinaries());
        results.add(checkXposed());
        results.add(checkPlayIntegrity());
        results.add(checkEmulator());
        results.add(checkAdbEnabled());
        results.add(checkAdbRuntime());
        results.add(checkDeveloperOptions());
        results.add(checkOTADisabled());
        results.add(checkMagiskDenyList());
        results.add(checkZygiskModules());
        results.add(checkKernelSU());
        results.add(checkAPatch());
        results.add(checkVerifiedBoot());
        results.add(checkKnox());
        results.add(checkAntiRollback());
        results.add(checkTreble());
        results.add(checkNativeRoot());
        results.add(checkKernelFreshness());
        results.add(checkKeyAttestation());
        results.add(checkSystemProperties());
        results.add(checkKernelString());
        results.add(checkProcessContext());
        results.add(checkBuildSpoofing());
        results.add(checkXposedModules());
        results.add(checkSui());
        results.add(checkCustomRom());
        results.add(awaitHeapProbe());
        return (CheckResult[]) results.toArray(new CheckResult[results.size()]);
    }

    private CheckResult checkKernelFreshness() {
        String explanation = "Compares the kernel build date against the claimed security patch "
                + "level. A large gap can indicate a re-flashed or custom kernel, but isn't "
                + "conclusive on its own - some OEMs legitimately keep older kernel builds.";
        try {
            BufferedReader br = new BufferedReader(new FileReader("/proc/version"));
            String versionLine = br.readLine();
            br.close();
            if (versionLine == null) {
                return new CheckResult("Kernel Freshness", "Could not read /proc/version",
                        explanation, false, 0);
            }
            Matcher m = Pattern.compile("\\b(19|20)\\d{2}\\b").matcher(versionLine);
            int kernelYear = -1;
            while (m.find()) {
                kernelYear = Integer.parseInt(m.group());
            }
            if (kernelYear < 0) {
                return new CheckResult("Kernel Freshness", "No date found in /proc/version",
                        explanation, false, 0);
            }
            String patch = Build.VERSION.SECURITY_PATCH;
            int patchYear = -1;
            try {
                if (patch != null && patch.length() >= 4) {
                    patchYear = Integer.parseInt(patch.substring(0, 4));
                }
            } catch (Exception ignored) {}
            if (patchYear < 0) {
                return new CheckResult("Kernel Freshness", "Kernel build year " + kernelYear
                        + ", security patch date unavailable", explanation, false, 0);
            }
            if ((patchYear - kernelYear) >= 2) {
                return new CheckResult("Kernel Freshness",
                        "Kernel build year " + kernelYear + " vs security patch year " + patchYear,
                        explanation, true, 3);
            }
            return new CheckResult("Kernel Freshness",
                    "Kernel build year " + kernelYear + " consistent with patch year " + patchYear,
                    explanation, false, 3);
        } catch (Exception e) {
            return new CheckResult("Kernel Freshness", "Could not determine", explanation, false, 0);
        }
    }

    private CheckResult checkKeyAttestation() {
        String explanation = "Generates a test key in the Android Keystore and checks whether the "
                + "OS actually placed it in secure hardware (TEE/StrongBox). A software-only key "
                + "on a device that should have hardware security is a strong tamper signal.";
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return new CheckResult("Hardware Key Attestation", "Requires Android 6.0+",
                    explanation, false, 0);
        }
        final String alias = "rootchecker_attest_test_key";
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                    alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .build();
            kpg.initialize(spec);
            KeyPair kp = kpg.generateKeyPair();

            KeyFactory factory = KeyFactory.getInstance(
                    kp.getPrivate().getAlgorithm(), "AndroidKeyStore");
            KeyInfo keyInfo = factory.getKeySpec(kp.getPrivate(), KeyInfo.class);
            boolean hardwareBacked = keyInfo.isInsideSecureHardware();

            try {
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                ks.deleteEntry(alias);
            } catch (Exception ignored) {}

            if (!hardwareBacked) {
                return new CheckResult("Hardware Key Attestation",
                        "Keys are NOT hardware-backed (software emulated)",
                        explanation, true, 8);
            }
            return new CheckResult("Hardware Key Attestation",
                    "Keys are hardware-backed (TEE/StrongBox)",
                    explanation, false, 8);
        } catch (Exception e) {
            return new CheckResult("Hardware Key Attestation",
                    "Could not determine (" + e.getClass().getSimpleName() + ")",
                    explanation, false, 0);
        }
    }

    private String readFirstLine(String path) {
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader(path));
            String line = br.readLine();
            return line == null ? null : line.replace("\u0000", "").trim();
        } catch (Exception e) {
            return null;
        } finally {
            try { if (br != null) br.close(); } catch (Exception ignored) {}
        }
    }

    private String execLine(String... cmd) {
        Process proc = null;
        BufferedReader reader = null;
        try {
            proc = Runtime.getRuntime().exec(cmd);
            reader = new BufferedReader(new InputStreamReader(proc.getInputStream()));
            String line = reader.readLine();
            proc.waitFor();
            return line == null ? null : line.trim();
        } catch (Exception e) {
            return null;
        } finally {
            try { if (reader != null) reader.close(); } catch (Exception ignored) {}
            if (proc != null) proc.destroy();
        }
    }

    private boolean procMountsContains(String needle) {
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/mounts"));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.contains(needle)) return true;
            }
        } catch (Exception ignored) {
        } finally {
            try { if (br != null) br.close(); } catch (Exception ignored) {}
        }
        return false;
    }

    private CheckResult checkSystemProperties() {
        String expl = "These properties describe how locked down the build is. A production phone normally has ro.secure=1, ro.debuggable=0, a user build with release-keys and a locked, verified bootloader.";
        String[][] spec = {
            {"ro.secure", "1"}, {"ro.debuggable", "0"}, {"ro.build.type", "user"},
            {"ro.build.tags", "release-keys"}, {"ro.boot.verifiedbootstate", "green"},
            {"ro.boot.flash.locked", "1"}, {"ro.crypto.state", "encrypted"},
            {"ro.boot.vbmeta.device_state", "locked"}};
        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
        int bad = 0;
        int readable = 0;
        for (int i = 0; i < spec.length; i++) {
            String v = getPropValue(spec[i][0]);
            if (v == null || v.isEmpty()) {
                rows.add(new CheckResult.Row(spec[i][0], "-", CheckResult.Row.NEUTRAL));
                continue;
            }
            readable++;
            boolean ok = spec[i][1].equals(v);
            if (!ok) bad++;
            rows.add(new CheckResult.Row(spec[i][0], v,
                ok ? CheckResult.Row.OK : CheckResult.Row.FAIL));
        }
        String avb = getPropValue("ro.boot.avb_version");
        if (avb != null && !avb.isEmpty()) {
            rows.add(new CheckResult.Row("ro.boot.avb_version", avb, CheckResult.Row.NEUTRAL));
        }
        int warnings = 0;
        String usb = getPropValue("persist.sys.usb.config");
        if (usb != null && usb.contains("adb")) {
            warnings++;
            rows.add(new CheckResult.Row("persist.sys.usb.config", usb, CheckResult.Row.WARN));
        }
        String oem = getPropValue("sys.oem_unlock_allowed");
        if ("1".equals(oem)) {
            warnings++;
            rows.add(new CheckResult.Row("sys.oem_unlock_allowed", oem, CheckResult.Row.WARN));
        }
        if (readable == 0) {
            return new CheckResult("System Properties",
                "Could not determine (restricted on this Android version)", expl, false, 0, rows);
        }
        String detail = bad > 0
            ? bad + " property(ies) differ from a production build"
            : "All security properties look like a production build";
        if (warnings > 0) detail += " | " + warnings + " warning(s)";
        return new CheckResult("System Properties", detail, expl, bad > 0, 3, rows);
    }

    private String kernelString() {
        String line = execLine("uname", "-a");
        if (line == null || line.isEmpty()) line = readFirstLine("/proc/version");
        return line;
    }

    private CheckResult checkKernelString() {
        String expl = "Custom kernels sometimes carry emoji, Chinese text, Telegram links, @mentions or root-solution names in their version string. A stock kernel string has none of these.";
        String line = kernelString();
        if (line == null || line.isEmpty()) {
            return new CheckResult("Kernel String Check", "Could not read the kernel version string",
                expl, false, 0);
        }
        boolean emoji = false;
        boolean cjk = false;
        for (int i = 0; i < line.length(); ) {
            int cp = line.codePointAt(i);
            i += Character.charCount(cp);
            if ((cp >= 0x1F300 && cp <= 0x1FAFF) || (cp >= 0x2600 && cp <= 0x27BF)) emoji = true;
            if ((cp >= 0x4E00 && cp <= 0x9FFF) || (cp >= 0x3400 && cp <= 0x4DBF)) cjk = true;
        }
        String low = line.toLowerCase(Locale.US);
        boolean tg = low.contains("t.me/") || low.contains("telegram");
        boolean mention = Pattern.compile("(^|\\s)@[A-Za-z0-9_]{3,}").matcher(line).find();
        boolean rootStr = low.contains("kernelsu") || low.contains("-ksu") || low.contains("apatch")
            || low.contains("kernelpatch") || low.contains("magisk");

        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
        rows.add(new CheckResult.Row("Emoji Scan", emoji ? "Found" : "Clean",
            emoji ? CheckResult.Row.FAIL : CheckResult.Row.OK));
        rows.add(new CheckResult.Row("Chinese Characters", cjk ? "Found" : "Clean",
            cjk ? CheckResult.Row.FAIL : CheckResult.Row.OK));
        rows.add(new CheckResult.Row("TG Reference", tg ? "Found" : "Clean",
            tg ? CheckResult.Row.FAIL : CheckResult.Row.OK));
        rows.add(new CheckResult.Row("@ Mentions", mention ? "Found" : "Clean",
            mention ? CheckResult.Row.FAIL : CheckResult.Row.OK));
        rows.add(new CheckResult.Row("Root-related names", rootStr ? "Found" : "Clean",
            rootStr ? CheckResult.Row.FAIL : CheckResult.Row.OK));

        boolean detected = emoji || cjk || tg || mention || rootStr;
        String shown = line.length() > 150 ? line.substring(0, 150) + "..." : line;
        return new CheckResult("Kernel String Check",
            (detected ? "Suspicious content: " : "Looks normal: ") + shown,
            expl, detected, rootStr ? 8 : 4, rows);
    }

    private CheckResult checkProcessContext() {
        String expl = "Every process runs in an SELinux domain. A normal app runs in an untrusted_app domain. A different domain, for example one belonging to su or Magisk, means the app is running with elevated rights.";
        String ctx = readFirstLine("/proc/self/attr/current");
        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
        if (ctx == null || ctx.isEmpty()) {
            return new CheckResult("Process Context", "Could not read the process context",
                expl, false, 0, rows);
        }
        String[] parts = ctx.split(":");
        String domain = parts.length > 2 ? parts[2] : ctx;
        String[] allowed = {"untrusted_app", "platform_app", "priv_app", "system_app",
            "isolated_app", "ephemeral_app"};
        boolean ok = false;
        for (int i = 0; i < allowed.length; i++) {
            if (domain.startsWith(allowed[i])) ok = true;
        }
        rows.add(new CheckResult.Row("Context", ctx, CheckResult.Row.NEUTRAL));
        rows.add(new CheckResult.Row("Domain", domain,
            ok ? CheckResult.Row.OK : CheckResult.Row.FAIL));
        return new CheckResult("Process Context", ctx, expl, !ok, 6, rows);
    }

    private CheckResult checkBuildSpoofing() {
        String expl = "Some tools change the values that android.os.Build reports to an app, for example to hide a modified device. The real system properties stay unchanged, so a difference between the two is a strong sign of spoofing.";
        String[][] pairs = {
            {"ro.build.fingerprint", Build.FINGERPRINT},
            {"ro.product.model", Build.MODEL},
            {"ro.product.manufacturer", Build.MANUFACTURER},
            {"ro.build.version.release", Build.VERSION.RELEASE},
            {"ro.build.version.security_patch", Build.VERSION.SECURITY_PATCH}};
        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
        int compared = 0;
        String firstDiff = null;
        for (int i = 0; i < pairs.length; i++) {
            String prop = getPropValue(pairs[i][0]);
            if (prop == null || prop.isEmpty()) {
                rows.add(new CheckResult.Row(pairs[i][0], "Unavailable", CheckResult.Row.NEUTRAL));
                continue;
            }
            compared++;
            boolean same = prop.equals(pairs[i][1]);
            if (!same && firstDiff == null) firstDiff = pairs[i][0];
            rows.add(new CheckResult.Row(pairs[i][0], same ? "Match" : "Differs",
                same ? CheckResult.Row.OK : CheckResult.Row.FAIL));
        }
        if (compared == 0) {
            return new CheckResult("Build Spoofing",
                "Could not determine (restricted on this Android version)", expl, false, 0, rows);
        }
        if (firstDiff != null) {
            return new CheckResult("Build Spoofing", "Differs from system property: " + firstDiff,
                expl, true, 7, rows);
        }
        return new CheckResult("Build Spoofing",
            "Build values match the system properties", expl, false, 7, rows);
    }

    private CheckResult checkXposedModules() {
        String expl = "Xposed and LSPosed modules declare themselves in their app metadata. Installed modules mean the Xposed ecosystem is used on this device, even if the framework itself is hidden. An app patched with LSPatch carries an lspatch entry.";
        if (context == null) {
            return new CheckResult("Xposed Modules", "Could not determine (no context)",
                expl, false, 0);
        }
        try {
            PackageManager pm = context.getPackageManager();
            List<ApplicationInfo> apps = pm.getInstalledApplications(PackageManager.GET_META_DATA);
            List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
            int modules = 0;
            int patched = 0;
            for (int i = 0; i < apps.size(); i++) {
                ApplicationInfo ai = apps.get(i);
                if (ai == null || context.getPackageName().equals(ai.packageName)) continue;
                Bundle md = ai.metaData;
                if (md == null) continue;
                boolean isModule = md.containsKey("xposedmodule");
                boolean isPatched = md.containsKey("lspatch");
                if (isModule) modules++;
                if (isPatched) patched++;
                if ((isModule || isPatched) && rows.size() < 15) {
                    rows.add(new CheckResult.Row("Package Metadata",
                        (isModule ? "Xposed module: " : "LSPatch app: ") + ai.packageName,
                        CheckResult.Row.FAIL));
                }
            }
            rows.add(new CheckResult.Row("Apps scanned", String.valueOf(apps.size()),
                CheckResult.Row.NEUTRAL));
            if (modules + patched > 0) {
                return new CheckResult("Xposed Modules",
                    modules + " Xposed module(s) and " + patched + " LSPatch app(s) found",
                    expl, true, 6, rows);
            }
            return new CheckResult("Xposed Modules",
                "No Xposed modules or LSPatch metadata found (" + apps.size() + " apps scanned)",
                expl, false, 6, rows);
        } catch (Exception e) {
            return new CheckResult("Xposed Modules",
                "Could not determine (" + e.getClass().getSimpleName() + ")", expl, false, 0);
        }
    }

    private FutureTask<CheckResult> heapTask;

    private void startHeapProbe() {
        heapTask = null;
        if (context == null || Build.VERSION.SDK_INT < 26) return;
        heapTask = new FutureTask<CheckResult>(new Callable<CheckResult>() {
            @Override
            public CheckResult call() {
                return runHeapProbe();
            }
        });
        Thread t = new Thread(heapTask, "heap-probe");
        t.setDaemon(true);
        t.start();
    }

    private static final String HEAP_EXPLANATION = "Strings from one snapshot are correlated evidence. Names can be spoofed; origin and launch time are unverified. Neither a match nor a negative snapshot establishes current installation or compromise.";

    private CheckResult awaitHeapProbe() {
        if (heapTask == null) {
            return new CheckResult("Zygote Heap Residue", "Requires Android 8.0+",
                HEAP_EXPLANATION, false, 0);
        }
        try {
            return heapTask.get(45, TimeUnit.SECONDS);
        } catch (Exception e) {
            heapTask.cancel(true);
            return new CheckResult("Zygote Heap Residue",
                "Could not capture a heap snapshot (timeout)", HEAP_EXPLANATION, false, 0);
        }
    }

    private CheckResult runHeapProbe() {
        String[] names = {
            "com.topjohnwu.magisk", "eu.chainfire.supersu", "me.weishu.kernelsu",
            "me.bmax.apatch", "com.dergoogler.mmrl", "com.rifsxd.ksunext",
            "org.lsposed.manager", "org.lsposed.lspatch", "de.robv.android.xposed.installer",
            "org.meowcat.edxposed.manager", "com.solohsu.android.edxp.manager",
            "com.devadvance.rootcloak", "com.devadvance.rootcloakplus", "com.amphoras.hidemyroot",
            "com.formyhm.hideroot", "com.kingroot.kinguser", "com.kingo.root",
            "com.smedialink.oneclickroot", "com.alephzain.framaroot",
            "com.koushikdutta.superuser", "com.noshufou.android.su",
            "com.chelpus.lackypatch", "com.chelpus.luckypatcher",
            "com.dimonvideo.luckypatcher", "com.gameguardian.android"};
        List<String> targets = new ArrayList<String>();
        for (int i = 0; i < names.length; i++) targets.add(names[i]);

        HeapProbe.Result r = HeapProbe.run(context, targets);
        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
        if (!r.ok) {
            rows.add(new CheckResult.Row("Coverage", "Unknown", CheckResult.Row.NEUTRAL));
            return new CheckResult("Zygote Heap Residue",
                "Could not capture a heap snapshot (" + r.error + ")",
                HEAP_EXPLANATION, false, 0, rows);
        }
        rows.add(new CheckResult.Row("Traces", String.valueOf(r.hits.size()),
            r.hits.isEmpty() ? CheckResult.Row.OK : CheckResult.Row.FAIL));
        for (int i = 0; i < r.hits.size(); i++) {
            rows.add(new CheckResult.Row("Trace", r.hits.get(i), CheckResult.Row.FAIL));
        }
        rows.add(new CheckResult.Row("Snapshot", r.bytes + " bytes", CheckResult.Row.NEUTRAL));
        rows.add(new CheckResult.Row("Coverage", "Unknown", CheckResult.Row.NEUTRAL));
        if (r.ageMs >= 0) {
            rows.add(new CheckResult.Row("Process age", r.ageMs + " ms", CheckResult.Row.NEUTRAL));
        }
        if (r.dumpMs >= 0) {
            rows.add(new CheckResult.Row("Dump duration", r.dumpMs + " ms", CheckResult.Row.NEUTRAL));
        }
        if (r.gcCount >= 0) {
            rows.add(new CheckResult.Row("GC count before dump", String.valueOf(r.gcCount),
                CheckResult.Row.NEUTRAL));
        }
        if (!r.hits.isEmpty()) {
            return new CheckResult("Zygote Heap Residue",
                r.hits.size() + " target trace(s) observed", HEAP_EXPLANATION, true, 4, rows);
        }
        return new CheckResult("Zygote Heap Residue",
            "No target trace observed (low confidence)", HEAP_EXPLANATION, false, 0, rows);
    }

    private static final String[] ROM_KEYWORDS = {
        "lineage", "cyanogen", "crdroid", "pixelexperience", "pixel_experience",
        "evolution_x", "evolutionx", "havoc", "aospa", "paranoid", "derpfest",
        "cherish", "grapheneos", "calyxos", "divestos", "statix", "syberia", "dotos"};

    private static final String[] ROM_PACKAGE_PREFIXES = {
        "org.lineageos.", "lineageos.", "org.cyanogenmod.", "com.cyanogenmod.",
        "org.pixelexperience.", "com.crdroid.", "org.crdroid.", "org.evolution.",
        "org.evolutionx.", "org.aospa.", "co.aospa.", "com.havoc.", "org.havoc.",
        "org.derpfest.", "app.grapheneos.", "org.calyxos.", "foundation.e.",
        "com.potato.", "org.paranoid.", "org.omnirom.", "com.cherish.", "org.voltage."};

    private static String romKeywordIn(String text) {
        if (text == null) return null;
        String low = text.toLowerCase(Locale.US);
        for (int i = 0; i < ROM_KEYWORDS.length; i++) {
            if (low.contains(ROM_KEYWORDS[i])) return ROM_KEYWORDS[i];
        }
        return null;
    }

    private List<String> execAllLines(String... cmd) {
        List<String> lines = new ArrayList<String>();
        Process proc = null;
        BufferedReader reader = null;
        try {
            proc = Runtime.getRuntime().exec(cmd);
            reader = new BufferedReader(new InputStreamReader(proc.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null && lines.size() < 4000) {
                lines.add(line);
            }
            proc.waitFor();
        } catch (Exception ignored) {
        } finally {
            try { if (reader != null) reader.close(); } catch (Exception ignored) {}
            if (proc != null) proc.destroy();
        }
        return lines;
    }

    private CheckResult checkCustomRom() {
        String expl = "Aftermarket firmware (LineageOS, GrapheneOS, crDroid and others) leaves traces in system properties, build fields, system packages, framework files and overlays. A custom ROM is not root by itself, but it usually means the bootloader was unlocked. A determined ROM can remove obvious signatures, so absence is not proof of stock firmware.";
        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
        List<String> found = new ArrayList<String>();
        List<String> props = execAllLines("getprop");
        String propHit = null;
        for (int i = 0; i < props.size() && propHit == null; i++) {
            String line = props.get(i);
            int end = line.indexOf("]:");
            String name = end > 1 ? line.substring(1, end) : line;
            String kw = romKeywordIn(name);
            if (kw == null && (name.equals("ro.build.display.id") || name.equals("ro.build.flavor")
                    || name.equals("ro.build.description"))) {
                kw = romKeywordIn(line);
            }
            if (kw != null) propHit = name;
        }
        addRomRow(rows, found, "Property scan", propHit, props.isEmpty());

        String[] fields = {Build.DISPLAY, Build.FINGERPRINT, Build.HOST};
        String fieldHit = null;
        for (int i = 0; i < fields.length && fieldHit == null; i++) {
            String kw = romKeywordIn(fields[i]);
            if (kw != null) fieldHit = kw;
        }
        addRomRow(rows, found, "Build-field scan", fieldHit, false);

        String pkgHit = null;
        int systemApps = 0;
        int allApps = 0;
        if (context != null) {
            try {
                List<ApplicationInfo> apps = context.getPackageManager().getInstalledApplications(0);
                allApps = apps.size();
                for (int i = 0; i < apps.size(); i++) {
                    ApplicationInfo ai = apps.get(i);
                    if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) == 0) continue;
                    systemApps++;
                    if (pkgHit != null) continue;
                    for (int k = 0; k < ROM_PACKAGE_PREFIXES.length; k++) {
                        if (ai.packageName.startsWith(ROM_PACKAGE_PREFIXES[k])) {
                            pkgHit = ai.packageName;
                            break;
                        }
                    }
                }
            } catch (Exception ignored) {}
        }
        addRomRow(rows, found, "Package scan", pkgHit, context == null);

        String[] classes = {"lineageos.os.Build", "lineageos.providers.LineageSettings",
            "cyanogenmod.os.Build", "cyanogenmod.providers.CMSettings"};
        String classHit = null;
        for (int i = 0; i < classes.length && classHit == null; i++) {
            try {
                Class.forName(classes[i]);
                classHit = classes[i];
            } catch (Throwable ignored) {}
        }
        addRomRow(rows, found, "Reflection scan", classHit, false);

        String[] files = {"/system/framework/org.lineageos.platform.jar",
            "/system/framework/lineageos.platform.jar",
            "/system/etc/permissions/org.lineageos.platform.xml",
            "/system/etc/permissions/lineageos.platform.xml",
            "/system/framework/org.cyanogenmod.platform.jar",
            "/system/framework/cyanogenmod.platform.jar"};
        String fileHit = null;
        for (int i = 0; i < files.length && fileHit == null; i++) {
            if (new File(files[i]).exists()) fileHit = files[i];
        }
        addRomRow(rows, found, "Platform files", fileHit, false);

        String scriptHit = new File("/system/addon.d").exists() ? "/system/addon.d" : null;
        addRomRow(rows, found, "Recovery scripts", scriptHit, false);

        String[] dirs = {"/product/overlay", "/system/product/overlay", "/vendor/overlay",
            "/system_ext/overlay", "/system/overlay"};
        String overlayHit = null;
        for (int i = 0; i < dirs.length && overlayHit == null; i++) {
            String[] names = new File(dirs[i]).list();
            if (names == null) continue;
            for (int k = 0; k < names.length && overlayHit == null; k++) {
                if (romKeywordIn(names[k]) != null) overlayHit = dirs[i] + "/" + names[k];
            }
        }
        addRomRow(rows, found, "Product overlays", overlayHit, false);

        rows.add(new CheckResult.Row("Properties checked", String.valueOf(props.size()),
            CheckResult.Row.NEUTRAL));
        rows.add(new CheckResult.Row("Build fields checked", String.valueOf(fields.length),
            CheckResult.Row.NEUTRAL));
        rows.add(new CheckResult.Row("Packages checked", String.valueOf(systemApps),
            CheckResult.Row.NEUTRAL));
        rows.add(new CheckResult.Row("Package visibility", allApps >= 50 ? "Full" : "Limited",
            allApps >= 50 ? CheckResult.Row.OK : CheckResult.Row.WARN));

        if (!found.isEmpty()) {
            return new CheckResult("Custom ROM", "Custom ROM traces found: " + found.get(0)
                + (found.size() > 1 ? " (+" + (found.size() - 1) + ")" : ""),
                expl, true, 5, rows);
        }
        return new CheckResult("Custom ROM", "No common aftermarket firmware traces found",
            expl, false, 5, rows);
    }

    private void addRomRow(List<CheckResult.Row> rows, List<String> found, String label,
                           String hit, boolean unavailable) {
        if (hit != null) {
            found.add(label + ": " + hit);
            rows.add(new CheckResult.Row(label, "Found: " + hit, CheckResult.Row.FAIL));
        } else if (unavailable) {
            rows.add(new CheckResult.Row(label, "Unavailable", CheckResult.Row.NEUTRAL));
        } else {
            rows.add(new CheckResult.Row(label, "Clean", CheckResult.Row.OK));
        }
    }

    private static final String[] SUI_PATHS = {
        "/data/system/sui/sui.apk", "/data/system/sui/sui.dex", "/data/system/sui",
        "/apex/com.android.adbd/bin/adbd_real",
        "/apex/com.android.adbd/lib64/libsui_adbd_preload.so",
        "/apex/com.android.adbd/lib/libsui_adbd_preload.so"};
    private static final String[] SUI_MARKERS = {
        "libsui_adbd_preload", "/data/system/sui", "sui_adbd"};

    private static String suiValue(int[] r) {
        int c = FsProbe.classify(r);
        String d = " (" + FsProbe.describe(r) + ")";
        if (c == FsProbe.FOUND) return "Found" + d;
        if (c == FsProbe.BLOCKED) return "Blocked" + d;
        return "Not observed" + d;
    }

    private static int suiStatus(int[] r) {
        int c = FsProbe.classify(r);
        if (c == FsProbe.FOUND) return CheckResult.Row.FAIL;
        if (c == FsProbe.NOT_OBSERVED) return CheckResult.Row.OK;
        return CheckResult.Row.NEUTRAL;
    }

    private CheckResult checkSui() {
        String expl = "Sui is a Zygisk module that gives root apps the Shizuku API, so it needs root. It leaves files under /data/system/sui, a renamed adbd and a preload library in the adbd APEX, and mount entries. This check looks for them from the app process and from an isolated process, because a module can hide from one and not from the other. It cannot see other processes or measure kernel timing, so a clean result is not proof.";
        if (Build.VERSION.SDK_INT < 21) {
            return new CheckResult("Sui", "Requires Android 5.0+", expl, false, 0);
        }
        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
        boolean found = false;
        String foundWhat = null;

        IsolatedProbe.Result iso = null;
        if (context != null && Build.VERSION.SDK_INT >= 26) {
            iso = IsolatedProbe.run(context, SUI_PATHS, SUI_MARKERS);
        }
        if (iso != null && iso.ok) {
            String uid = "uid=" + iso.uid + "; ";
            boolean miHit = iso.miHits > 0;
            rows.add(new CheckResult.Row("Isolated: Mountinfo",
                miHit ? "Found: " + iso.miFirst : "Not observed (" + uid + iso.miLines + " lines)",
                miHit ? CheckResult.Row.FAIL : CheckResult.Row.OK));
            boolean mHit = iso.mHits > 0;
            rows.add(new CheckResult.Row("Isolated: Mount table",
                "mountsLines=" + iso.mLines + " hits=" + iso.mHits,
                mHit ? CheckResult.Row.FAIL : CheckResult.Row.OK));
            if (miHit || mHit) { found = true; foundWhat = "mount (isolated)"; }
            for (int i = 0; i < SUI_PATHS.length; i++) {
                int[] r = iso.files.get(i);
                rows.add(new CheckResult.Row("Isolated: " + SUI_PATHS[i], suiValue(r), suiStatus(r)));
                if (FsProbe.classify(r) == FsProbe.FOUND) { found = true; foundWhat = SUI_PATHS[i] + " (isolated)"; }
            }
        } else {
            rows.add(new CheckResult.Row("Isolated probe",
                iso == null ? "Requires Android 8.0+" : "Unavailable (" + iso.error + ")",
                CheckResult.Row.NEUTRAL));
        }

        String[] first = new String[1];
        int[] mi = FsProbe.scanMounts("/proc/self/mountinfo", SUI_MARKERS, first);
        boolean miHit = mi[1] > 0;
        rows.add(new CheckResult.Row("Mountinfo",
            miHit ? "Found: " + first[0] : (mi[0] < 0 ? "Unavailable" : "Not observed (" + mi[0] + " lines)"),
            miHit ? CheckResult.Row.FAIL : (mi[0] < 0 ? CheckResult.Row.NEUTRAL : CheckResult.Row.OK)));
        int[] mt = FsProbe.scanMounts("/proc/mounts", SUI_MARKERS, null);
        rows.add(new CheckResult.Row("Mount table",
            mt[0] < 0 ? "Unavailable" : "mountsLines=" + mt[0] + " hits=" + mt[1],
            mt[1] > 0 ? CheckResult.Row.FAIL : (mt[0] < 0 ? CheckResult.Row.NEUTRAL : CheckResult.Row.OK)));
        if (miHit || mt[1] > 0) { found = true; foundWhat = "mount"; }
        for (int i = 0; i < SUI_PATHS.length; i++) {
            int[] r = FsProbe.probe(SUI_PATHS[i]);
            rows.add(new CheckResult.Row(SUI_PATHS[i], suiValue(r), suiStatus(r)));
            if (FsProbe.classify(r) == FsProbe.FOUND) { found = true; foundWhat = SUI_PATHS[i]; }
        }
        rows.add(new CheckResult.Row("Coverage", "Partial", CheckResult.Row.NEUTRAL));

        if (found) {
            return new CheckResult("Sui", "Sui traces found: " + foundWhat, expl, true, 9, rows);
        }
        return new CheckResult("Sui", "No Sui traces observed (partial coverage)", expl, false, 6, rows);
    }

    private boolean tcpOpen(int port, int timeoutMs) {
        java.net.Socket sock = new java.net.Socket();
        try {
            sock.connect(new java.net.InetSocketAddress("127.0.0.1", port), timeoutMs);
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            try { sock.close(); } catch (Exception ignored) {}
        }
    }

    private boolean jdwpConnected() {
        android.net.LocalSocket sock = new android.net.LocalSocket();
        try {
            sock.connect(new android.net.LocalSocketAddress("jdwp-control",
                android.net.LocalSocketAddress.Namespace.ABSTRACT));
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            try { sock.close(); } catch (Exception ignored) {}
        }
    }

    private CheckResult checkAdbRuntime() {
        String expl = "ADB lets a computer control the phone. This check compares several independent sources (the settings, the adbd service, its sockets and the USB state) and counts the ones that disagree with each other. A normal user can turn ADB on, and it does not give root by itself.";
        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();
        int contradictions = 0;
        boolean active = false;

        rows.add(new CheckResult.Row("Platform API", String.valueOf(Build.VERSION.SDK_INT),
            CheckResult.Row.NEUTRAL));

        int usb = globalSetting(Settings.Global.ADB_ENABLED);
        int wifi = Build.VERSION.SDK_INT >= 30 ? globalSetting("adb_wifi_enabled") : -1;
        int dev = globalSetting(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED);
        rows.add(settingRow("USB debugging setting", usb));
        rows.add(settingRow("Wireless debugging setting", wifi));
        rows.add(settingRow("Developer options setting", dev));
        if (usb == 1 || wifi == 1) active = true;

        String svc = getPropValue("init.svc.adbd");
        boolean running = "running".equals(svc);
        rows.add(new CheckResult.Row("init.svc.adbd", svc == null || svc.isEmpty() ? "Unavailable" : svc,
            running ? CheckResult.Row.WARN
                : (svc == null || svc.isEmpty() ? CheckResult.Row.NEUTRAL : CheckResult.Row.OK)));
        if (running) active = true;

        if (Build.VERSION.SDK_INT >= 21) {
            String name = "/dev/socket/adbd";
            int[] r = FsProbe.probe(name);
            int[] control = FsProbe.probe("/dev/socket/rootchecker_missing_" + System.nanoTime());
            String value;
            int status;
            if (r[0] == 0) {
                value = "Present";
                status = CheckResult.Row.WARN;
            } else if ((r[0] == 13 || r[0] == 1) && control[0] == 2) {
                value = "Present (label denied)";
                status = CheckResult.Row.WARN;
            } else if (r[0] == 2) {
                value = "Not observed";
                status = CheckResult.Row.OK;
            } else {
                value = "Unavailable (" + FsProbe.describe(r) + ")";
                status = CheckResult.Row.NEUTRAL;
            }
            if (status == CheckResult.Row.WARN) active = true;
            rows.add(new CheckResult.Row("init socket", value, status));
        }

        boolean jdwp = jdwpConnected();
        rows.add(new CheckResult.Row("JDWP control socket",
            jdwp ? "Present (abstract @jdwp-control: connected)" : "Not observed",
            jdwp ? CheckResult.Row.WARN : CheckResult.Row.OK));
        if (jdwp) active = true;

        String functions = "";
        String flags = "";
        boolean usbKnown = false;
        if (context != null) {
            try {
                Intent usbIntent = context.registerReceiver(null,
                    new IntentFilter("android.hardware.usb.action.USB_STATE"));
                if (usbIntent != null && usbIntent.getExtras() != null) {
                    usbKnown = true;
                    Bundle ex = usbIntent.getExtras();
                    StringBuilder fn = new StringBuilder();
                    for (String key : ex.keySet()) {
                        Object v = ex.get(key);
                        if (key.equals("connected") || key.equals("configured")
                            || key.equals("host_connected") || key.equals("unlocked")) continue;
                        if (Boolean.TRUE.equals(v)) {
                            if (fn.length() > 0) fn.append(',');
                            fn.append(key);
                        }
                    }
                    functions = fn.toString();
                    flags = "connected=" + ex.getBoolean("connected")
                        + ", configured=" + ex.getBoolean("configured");
                }
            } catch (Exception ignored) {}
        }
        boolean usbAdb = functions.contains("adb");
        if (usbKnown) {
            rows.add(new CheckResult.Row("USB runtime",
                (functions.isEmpty() ? "none" : functions) + " (" + flags + ")",
                usbAdb ? CheckResult.Row.WARN : CheckResult.Row.OK));
        } else {
            rows.add(new CheckResult.Row("USB runtime", "Unavailable", CheckResult.Row.NEUTRAL));
        }
        if (usbAdb) active = true;

        String usbState = getPropValue("sys.usb.state");
        if (usbState != null && !usbState.isEmpty()) {
            rows.add(new CheckResult.Row("sys.usb.state", usbState,
                usbState.contains("adb") ? CheckResult.Row.WARN : CheckResult.Row.OK));
            if (usbState.contains("adb")) active = true;
        }

        boolean tcp = tcpOpen(5555, 300);
        rows.add(new CheckResult.Row("ADB TCP port 5555", tcp ? "Open" : "Not observed",
            tcp ? CheckResult.Row.WARN : CheckResult.Row.OK));
        if (tcp) active = true;

        boolean anySetting = usb == 1 || wifi == 1;
        if (!anySetting && usb != -1 && running) contradictions++;
        if ("stopped".equals(svc) && (jdwp || tcp)) contradictions++;
        rows.add(new CheckResult.Row("Contradictions", String.valueOf(contradictions),
            contradictions > 0 ? CheckResult.Row.WARN : CheckResult.Row.NEUTRAL));

        String detail = active ? "ADB is active" : "ADB is not active";
        if (contradictions > 0) detail += " | " + contradictions + " contradiction(s)";
        return new CheckResult("ADB Runtime", detail, expl, active, 4, rows);
    }

    private CheckResult.Row settingRow(String label, int v) {
        if (v == 1) return new CheckResult.Row(label, "Enabled", CheckResult.Row.WARN);
        if (v == 0) return new CheckResult.Row(label, "Disabled", CheckResult.Row.OK);
        return new CheckResult.Row(label, "Unavailable", CheckResult.Row.NEUTRAL);
    }

    public int calculateRiskScore(CheckResult[] checks) {
        int totalWeight = 0;
        int detectedWeight = 0;
        for (int i = 0; i < checks.length; i++) {
            totalWeight += checks[i].weight;
            if (checks[i].detected) {
                detectedWeight += checks[i].weight;
            }
        }
        if (totalWeight == 0) return 100;
        int score = 100 - (int)((float)detectedWeight / totalWeight * 100);
        return score;
    }

    private CheckResult checkSuBinary() {
        String[] paths = {"/system/bin/su","/system/xbin/su","/sbin/su",
            "/data/local/xbin/su","/data/local/bin/su",
            "/data/local/su","/su/bin/su","/magisk/.core/bin/su"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("SuperUser Binary",
                    "Found at: "+paths[i],
                    "The 'su' binary grants superuser access. Its presence strongly indicates root.",
                    true, 10);
        }
        return new CheckResult("SuperUser Binary","Not found in common paths",
            "The 'su' binary grants superuser access. Its presence strongly indicates root.",
            false, 10);
    }

    private CheckResult checkSuInPath() {
        String path = System.getenv("PATH");
        if (path != null) {
            String[] dirs = path.split(":");
            for (int i = 0; i < dirs.length; i++) {
                if (new File(dirs[i],"su").exists())
                    return new CheckResult("su in PATH","Found in: "+dirs[i],
                        "If 'su' is in PATH, any app can easily request root access.",
                        true, 8);
            }
        }
        return new CheckResult("su in PATH","Not found in PATH",
            "If 'su' is in PATH, any app can easily request root access.",
            false, 8);
    }

    private CheckResult checkSystemPaths() {
        String[] paths = {
                // su binaries
                "/system/bin/su",
                "/system/xbin/su",
                "/system/sbin/su",
                "/sbin/su",
                "/vendor/bin/su",
                "/su/bin/su",
                "/magisk/.core/bin/su",
                "/data/local/su",
                "/data/local/bin/su",
                "/data/local/xbin/su",
                "/system/bin/.ext/.su",
                "/system/usr/we-need-root/su-backup",
                "/system/xbin/mu",

                // Magisk
                "/sbin/.magisk",
                "/sbin/.core/mirror",
                "/sbin/.core/img",
                "/sbin/.core/db-0/magisk.db",
                "/data/adb/magisk",
                "/data/adb/magisk.db",
                "/data/adb/magisk.img",
                "/data/adb/modules",
                "/data/adb/post-fs-data.d",
                "/data/adb/service.d",
                "/cache/.disable_magisk",
                "/dev/magisk",
                "/magisk",
                "/magisk/.core/bin",

                // KernelSU
                "/data/adb/ksud",
                "/data/adb/ksu",
                "/data/adb/ksu/bin",
                "/system/bin/ksud",
                "/data/adb/modules/.ksu",

                // APatch
                "/data/adb/ap",
                "/data/adb/apatch",
                "/data/adb/apatch/apatchd",
                "/data/adb/apatch/bin",

                // SuperSU
                "/system/app/SuperSU.apk",
                "/system/app/SuperSU/SuperSU.apk",
                "/system/priv-app/SuperSU.apk",
                "/system/priv-app/SuperSU/SuperSU.apk",
                "/system/app/Superuser.apk",
                "/system/priv-app/Superuser.apk",
                "/system/xbin/daemonsu",
                "/system/etc/init.d/99SuperSUDaemon",
                "/system/bin/.ext",
                "/system/etc/.installed_su_daemon",

                // BusyBox
                "/system/bin/busybox",
                "/system/xbin/busybox",
                "/sbin/busybox",
                "/su/xbin/busybox",
                "/vendor/bin/busybox",
                "/data/local/busybox",

                // Xposed
                "/system/framework/XposedBridge.jar",
                "/system/lib/libxposed_art.so",
                "/system/lib64/libxposed_art.so",
                "/system/xposed.prop",
                "/data/data/de.robv.android.xposed.installer",
                "/data/app/de.robv.android.xposed.installer",

                // LSPosed
                "/data/adb/modules/lsposed",
                "/data/adb/modules/riru-lsposed",
                "/data/adb/modules/zygisk_lsposed",
                "/data/data/org.lsposed.manager",

                // Riru
                "/data/adb/modules/riru-core",
                "/system/lib/librirud.so",
                "/system/lib64/librirud.so",

                // Root cloaking
                "/data/adb/modules/shamiko",
                "/data/adb/modules/zygisk_shamiko",
                "/data/adb/modules/MagiskHide",
                "/data/adb/modules/MagiskHidePropsConf",

                // Zygisk
                "/data/adb/modules/.zygisk",
                "/dev/.magisk/zygisk",

                // Root apps data
                "/data/data/com.topjohnwu.magisk",
                "/data/data/eu.chainfire.supersu",
                "/data/data/com.noshufou.android.su",
                "/data/data/com.koushikdutta.superuser",
                "/data/data/me.phh.superuser",
                "/data/data/com.kingroot.kinguser",
                "/data/data/com.kingo.root",
                "/data/data/com.alephzain.framaroot",

                // Dangerous apps
                "/data/data/com.chelpus.luckypatcher",
                "/data/data/com.dimonvideo.luckypatcher",
                "/data/data/com.gameguardian.android",

                // Custom recovery
                "/cache/recovery",
                "/cache/recovery/command",
                "/etc/recovery.fstab",
                "/system/bin/recovery",

                // Other root indicators
                "/proc/sys/fs/selinux",
                "/system/etc/superuser.conf",
                "/system/etc/su.conf",
                "/data/property/persist.sys.root_access",
                "/system/bin/rootfs"
        };

        List found = new ArrayList();
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists()) {
                found.add(paths[i]);
            }
        }

        if (found.size() > 0) {
            String first = (String) found.get(0);
            return new CheckResult(
                    "System Path Scan",
                    found.size() + " suspicious path(s) found. First: " +
                            first.substring(0, Math.min(45, first.length())),
                    "Scans 90+ system paths for root artifacts including " +
                            "su binaries, Magisk, KernelSU, APatch, Xposed and more.",
                    true, 10);
        }
        return new CheckResult(
                "System Path Scan",
                "No suspicious paths found (90+ paths checked)",
                "Scans 90+ system paths for root artifacts including " +
                        "su binaries, Magisk, KernelSU, APatch, Xposed and more.",
                false, 10);
    }

    private CheckResult checkBusybox() {
        String[] paths = {"/system/bin/busybox","/system/xbin/busybox",
            "/sbin/busybox","/su/xbin/busybox"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("BusyBox Binary","Found at: "+paths[i],
                    "BusyBox provides Unix tools often installed alongside root. Indicates root access.",
                    true, 6);
        }
        return new CheckResult("BusyBox Binary","Not present",
            "BusyBox provides Unix tools often installed alongside root. Indicates root access.",
            false, 6);
    }

    private CheckResult checkSuperuserApk() {
        String[] paths = {"/system/app/Superuser.apk","/system/app/SuperSU/SuperSU.apk",
            "/system/app/SuperSU.apk","/system/priv-app/Superuser.apk"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("SuperUser Exists","Found: "+paths[i],
                    "SuperUser/SuperSU APK in system partition confirms the device is rooted.",
                    true, 10);
        }
        return new CheckResult("SuperUser Exists","Not in system",
            "SuperUser/SuperSU APK in system partition confirms the device is rooted.",
            false, 10);
    }

    private CheckResult checkMagisk() {
        String[] paths = {"/sbin/.magisk","/sbin/.core/mirror",
            "/sbin/.core/img","/data/adb/magisk",
            "/data/adb/magisk.db","/magisk",
            "/data/adb/magisk/busybox"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("Magisk","Detected: "+paths[i],
                    "Magisk is the most popular root solution. It provides systemless root and module support.",
                    true, 10);
        }
        return new CheckResult("Magisk","No Magisk artifacts found",
            "Magisk is the most popular root solution. It provides systemless root and module support.",
            false, 10);
    }

    private CheckResult checkZygisk() {
        String[] paths = {"/data/adb/modules/.zygisk",
            "/dev/.magisk/zygisk",
            "/system/lib/libzygisk.so",
            "/system/lib64/libzygisk.so"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("Zygisk","Detected: "+paths[i],
                    "Zygisk runs code in every app process. Used for advanced root hiding and modules.",
                    true, 8);
        }
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"/system/bin/getprop","persist.sys.zygisk"});
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String val = br.readLine(); br.close(); p.destroy();
            if ("true".equals(val != null ? val.trim() : ""))
                return new CheckResult("Zygisk","persist.sys.zygisk=true",
                    "Zygisk runs code in every app process. Used for advanced root hiding and modules.",
                    true, 8);
        } catch (Exception e) {}
        return new CheckResult("Zygisk","Not detected",
            "Zygisk runs code in every app process. Used for advanced root hiding and modules.",
            false, 8);
    }

    private CheckResult checkMagiskModules() {
        File modulesDir = new File("/data/adb/modules");
        if (modulesDir.exists() && modulesDir.isDirectory()) {
            String[] modules = modulesDir.list();
            if (modules != null && modules.length > 0)
                return new CheckResult("Magisk Modules",
                    modules.length+" module(s) installed",
                    "Magisk modules modify system behavior. Their presence confirms Magisk is installed.",
                    true, 5);
        }
        return new CheckResult("Magisk Modules","No modules found",
            "Magisk modules modify system behavior. Their presence confirms Magisk is installed.",
            false, 5);
    }

    private CheckResult checkKnownRootApps() {
        String[] packages = {
            "com.noshufou.android.su","eu.chainfire.supersu",
            "com.koushikdutta.superuser","com.thirdparty.superuser",
            "com.topjohnwu.magisk","com.kingroot.kinguser",
            "com.kingo.root","com.smedialink.oneclickroot",
            "com.alephzain.framaroot"};
        for (int i = 0; i < packages.length; i++) {
            if (isPackageInstalled(packages[i]) || new File("/data/data/"+packages[i]).exists())
                return new CheckResult("Root Management Apps","Detected: "+packages[i],
                    "Root management apps control which apps get root access on your device.",
                    true, 9);
        }
        return new CheckResult("Root Management Apps","None detected",
            "Root management apps control which apps get root access on your device.",
            false, 9);
    }

    private CheckResult checkPotentiallyDangerousApps() {
        String[] packages = {
            "com.chelpus.lackypatch","com.dimonvideo.luckypatcher",
            "com.forpda.lp","com.chelpus.luckypatcher",
            "com.gameguardian.android","catch_.me_.if_.you_.can_",
            "com.android.vending.billing.InAppBillingService.LUCK",
            "com.android.vending.billing.InAppBillingService.LOCK"};
        for (int i = 0; i < packages.length; i++) {
            if (isPackageInstalled(packages[i]) || new File("/data/data/"+packages[i]).exists())
                return new CheckResult("Potentially Dangerous Apps","Detected: "+packages[i],
                    "Apps like Lucky Patcher can bypass in-app purchases and modify other apps.",
                    true, 7);
        }
        return new CheckResult("Potentially Dangerous Apps","None detected",
            "Apps like Lucky Patcher can bypass in-app purchases and modify other apps.",
            false, 7);
    }

    private CheckResult checkRootCloakingApps() {
        String[] packages = {
            "com.devadvance.rootcloak","com.devadvance.rootcloakplus",
            "de.robv.android.xposed.installer","com.saurik.substrate",
            "com.amphoras.hidemyroot","com.formyhm.hideroot","me.phh.superuser",
            "org.lsposed.manager","org.lsposed.lspatch",
            "org.meowcat.edxposed.manager","com.solohsu.android.edxp.manager"};
        for (int i = 0; i < packages.length; i++) {
            if (isPackageInstalled(packages[i]) || new File("/data/data/"+packages[i]).exists())
                return new CheckResult("Root Cloaking Apps","Detected: "+packages[i],
                    "Root cloaking apps hide root from other apps like banking apps and game anti-cheat.",
                    true, 8);
        }
        String[] paths = {"/data/adb/modules/shamiko",
            "/data/adb/modules/MagiskHide","/data/adb/modules/zygisk_shamiko"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("Root Cloaking Apps","Shamiko/MagiskHide detected",
                    "Root cloaking apps hide root from other apps like banking apps and game anti-cheat.",
                    true, 8);
        }
        return new CheckResult("Root Cloaking Apps","None detected",
            "Root cloaking apps hide root from other apps like banking apps and game anti-cheat.",
            false, 8);
    }

    private CheckResult checkBuildTags() {
        String tags = Build.TAGS;
        if (tags != null && tags.contains("test-keys"))
            return new CheckResult("Test Keys","Signed with test-keys: "+tags,
                "Official Android builds use release-keys. Test-keys indicate a custom or rooted build.",
                true, 7);
        return new CheckResult("Test Keys","Tags: "+(tags!=null?tags:"null"),
            "Official Android builds use release-keys. Test-keys indicate a custom or rooted build.",
            false, 7);
    }

    private CheckResult checkTestKeys() {
        String fp = Build.FINGERPRINT;
        boolean suspect = false;
        if (fp != null) {
            String fpl = fp.toLowerCase();
            if (fpl.contains("generic")||fpl.contains("test-keys")||fpl.contains("debug")) suspect = true;
        }
        String display = fp!=null?fp.substring(0,Math.min(60,fp.length())):"null";
        return new CheckResult("Fingerprint Check",display,
            "The build fingerprint identifies the exact software on your device. Anomalies suggest modification.",
            suspect, 6);
    }

    private CheckResult checkDangerousProps() {
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"/system/bin/getprop"});
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line; String found = null;
            while ((line=br.readLine())!=null) {
                if ((line.contains("ro.debuggable")&&line.contains("[1]"))
                    ||(line.contains("ro.secure")&&line.contains("[0]"))
                    ||(line.contains("service.adb.root")&&line.contains("[1]"))) {
                    found=line.trim(); break;
                }
            }
            br.close(); p.destroy();
            if (found!=null)
                return new CheckResult("Dangerous Props",found,
                    "System properties like ro.debuggable=1 indicate a debug build that is easier to exploit.",
                    true, 8);
        } catch (Exception e) {
            return new CheckResult("Dangerous Props","Could not determine (restricted on this Android version)",
                "System properties like ro.debuggable=1 indicate a debug build that is easier to exploit.",
                false, 0);
        }
        return new CheckResult("Dangerous Props","No dangerous system properties",
            "System properties like ro.debuggable=1 indicate a debug build that is easier to exploit.",
            false, 8);
    }

    private CheckResult checkRWSystem() {
        try {
            BufferedReader br = new BufferedReader(new FileReader("/proc/mounts"));
            String line;
            while ((line=br.readLine())!=null) {
                String[] parts = line.split(" ");
                if (parts.length>=4&&parts[1].equals("/system")) {
                    String opts = parts[3]; br.close();
                    boolean rw = opts.startsWith("rw");
                    return new CheckResult("Read/Write Paths","Mounted as: "+opts.split(",")[0],
                        "The /system partition should be read-only. If writable, system files can be modified.",
                        rw, 9);
                }
            }
            br.close();
        } catch (Exception e) {}
        return new CheckResult("Read/Write Paths","Could not determine (likely read-only)",
            "The /system partition should be read-only. If writable, system files can be modified.",
            false, 9);
    }

    private CheckResult checkSelinuxEnforcing() {
        String expl = "SELinux enforces security policies. Permissive mode disables these protections.";
        List<CheckResult.Row> rows = new ArrayList<CheckResult.Row>();

        String enforce = readFirstLine("/sys/fs/selinux/enforce");
        String getenf = execLine("getenforce");
        String ctx = readFirstLine("/proc/self/attr/current");
        boolean mounted = procMountsContains("selinuxfs");

        rows.add(new CheckResult.Row("SELinux filesystem",
            mounted ? "Active" : "Not found",
            mounted ? CheckResult.Row.OK : CheckResult.Row.WARN));
        if (enforce != null) {
            rows.add(new CheckResult.Row("sysfs enforce file",
                "0".equals(enforce) ? "PERMISSIVE" : "Enforcing",
                "0".equals(enforce) ? CheckResult.Row.FAIL : CheckResult.Row.OK));
        } else {
            rows.add(new CheckResult.Row("sysfs enforce file", "Blocked by policy", CheckResult.Row.NEUTRAL));
        }
        rows.add(new CheckResult.Row("getenforce command",
            (getenf != null && !getenf.isEmpty()) ? getenf : "Unavailable",
            CheckResult.Row.NEUTRAL));
        rows.add(new CheckResult.Row("/proc/self/attr/current",
            (ctx != null && !ctx.isEmpty()) ? ctx : "Unavailable", CheckResult.Row.NEUTRAL));

        boolean permissive = "0".equals(enforce)
            || (getenf != null && getenf.equalsIgnoreCase("Permissive"));
        boolean enforcing = "1".equals(enforce)
            || (getenf != null && getenf.equalsIgnoreCase("Enforcing"));
        boolean confined = ctx != null && ctx.startsWith("u:r:untrusted_app");

        if (permissive) {
            return new CheckResult("SELinux Status", "PERMISSIVE", expl, true, 8, rows);
        }
        if (enforcing) {
            return new CheckResult("SELinux Status", "Enforcing", expl, false, 8, rows);
        }
        if (confined) {
            return new CheckResult("SELinux Status",
                "Enforcing (inferred: this app is confined by the policy)", expl, false, 8, rows);
        }
        return new CheckResult("SELinux Status", "Could not read enforce file", expl, false, 8, rows);
    }

    private CheckResult checkRootNativeTest() {
        try {
            Process proc = Runtime.getRuntime().exec(new String[]{"su","-c","id"});
            BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()));
            String output = br.readLine(); br.close(); proc.destroy();
            if (output!=null&&output.contains("uid=0"))
                return new CheckResult("Root Native Test",
                    output.substring(0,Math.min(50,output.length())),
                    "This test actually executes su to check if root commands work on this device. On a device with Magisk or similar, this may show a one-time root grant prompt.",
                    true, 10);
        } catch (Exception e) {}
        return new CheckResult("Root Native Test","su command failed or denied",
            "This test actually executes su to check if root commands work on this device. On a device with Magisk or similar, this may show a one-time root grant prompt.",
            false, 10);
    }

    private CheckResult checkWritableSystem() {
        File testFile = new File("/system/.rootcheck_test");
        try {
            boolean created = testFile.createNewFile();
            if (created) { testFile.delete();
                return new CheckResult("Writable /system","/system is writable",
                    "Being able to write to /system means system files can be permanently modified.",
                    true, 10); }
        } catch (Exception e) {}
        return new CheckResult("Writable /system","/system is not writable",
            "Being able to write to /system means system files can be permanently modified.",
            false, 10);
    }

    private CheckResult checkHiddenSuBinaries() {
        String[] paths = {"/system/bin/.ext/.su",
            "/system/usr/we-need-root/su-backup","/system/xbin/mu"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("Hidden su Binaries","Found: "+paths[i],
                    "Some root methods hide su in unusual locations to avoid detection.",
                    true, 7);
        }
        return new CheckResult("Hidden su Binaries","None found",
            "Some root methods hide su in unusual locations to avoid detection.",
            false, 7);
    }

    private CheckResult checkXposed() {
        String[] paths = {"/system/framework/XposedBridge.jar",
            "/system/lib/libxposed_art.so",
            "/data/data/de.robv.android.xposed.installer"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("Xposed Framework","Detected: "+paths[i],
                    "Xposed can hook and modify any app. It requires root and significantly reduces security.",
                    true, 9);
        }
        try {
            throw new Exception("probe");
        } catch (Exception e) {
            StackTraceElement[] stack = e.getStackTrace();
            for (int i = 0; i < stack.length; i++) {
                if (stack[i].getClassName().contains("XposedBridge"))
                    return new CheckResult("Xposed Framework","Found in stack trace",
                        "Xposed can hook and modify any app. It requires root and significantly reduces security.",
                        true, 9);
            }
        }
        return new CheckResult("Xposed Framework","Not detected",
            "Xposed can hook and modify any app. It requires root and significantly reduces security.",
            false, 9);
    }

    private CheckResult checkPlayIntegrity() {
        String tags = Build.TAGS;
        String fp = Build.FINGERPRINT;
        String type = Build.TYPE;
        boolean fail = false; String reason = "";
        if (tags != null && tags.contains("test-keys")) {
            fail = true; reason = "test-keys build";
        } else if ("eng".equals(type) || "userdebug".equals(type)) {
            fail = true; reason = "Build type: " + type;
        } else if (fp != null && (fp.contains("generic") || fp.contains("unknown"))) {
            fail = true; reason = "Generic fingerprint";
        } else if (new File("/data/adb/magisk").exists()) {
            fail = true; reason = "Magisk detected";
        }
        return new CheckResult("Play Integrity Heuristics (Offline)",
                fail ? "Local signals suggest FAIL: " + reason : "No local red flags found",
                "This is NOT a real Play Integrity API verdict. The real Play Integrity API requires " +
                        "an internet connection to verify with Google's servers, which this app intentionally " +
                        "does not use. This check only approximates the result using local build signals " +
                        "(test-keys, build type, fingerprint, Magisk presence) and can be wrong in either direction.",
                fail, 7);
    }

    private CheckResult checkEmulator() {
        boolean isEmulator = false; String reason = "Real device detected";
        if (Build.FINGERPRINT != null && Build.FINGERPRINT.contains("generic")) {
            isEmulator = true; reason = "Generic fingerprint";
        } else if ("goldfish".equals(Build.HARDWARE) || "ranchu".equals(Build.HARDWARE)) {
            isEmulator = true; reason = "Hardware: " + Build.HARDWARE;
        } else if (Build.MODEL.contains("Emulator") || Build.MODEL.contains("Android SDK")) {
            isEmulator = true; reason = "Model: " + Build.MODEL;
        } else if (new File("/dev/socket/qemud").exists()) {
            isEmulator = true; reason = "QEMU socket found";
        }
        return new CheckResult("Emulator Detection",reason,
            "Running on an emulator may indicate automated testing or analysis of your device.",
            isEmulator, 5);
    }

    private int globalSetting(String key) {
        if (context == null) return -1;
        try {
            ContentResolver cr = context.getContentResolver();
            return Settings.Global.getInt(cr, key, -1);
        } catch (Exception e) {
            return -1;
        }
    }

    private CheckResult checkAdbEnabled() {
        String expl = "ADB allows full device access from a computer. Should be disabled for security.";
        int setting = globalSetting(Settings.Global.ADB_ENABLED);
        if (setting == 1) {
            return new CheckResult("ADB Status", "ADB is enabled (USB debugging setting)", expl, true, 4);
        }
        String val = getPropValue("persist.service.adb.enable");
        if ("1".equals(val)) {
            return new CheckResult("ADB Status", "ADB is enabled", expl, true, 4);
        }
        if (setting == 0) {
            return new CheckResult("ADB Status", "USB debugging is off", expl, false, 4);
        }
        if (val == null) {
            return new CheckResult("ADB Status",
                "Could not determine (restricted on this Android version)", expl, false, 0);
        }
        return new CheckResult("ADB Status", "ADB not enabled via prop", expl, false, 4);
    }

    private CheckResult checkDeveloperOptions() {
        String expl = "Developer options enable debugging features that can be used to access device data.";
        int setting = globalSetting(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED);
        String val = getPropValue("persist.sys.usb.config");
        if (setting == 1) {
            return new CheckResult("Developer Options", "Developer options are on", expl, true, 4);
        }
        if (val != null && val.contains("adb")) {
            return new CheckResult("Developer Options", "USB config: " + val, expl, true, 4);
        }
        if (setting == 0) {
            return new CheckResult("Developer Options", "Developer options are off", expl, false, 4);
        }
        if (val == null) {
            return new CheckResult("Developer Options",
                "Could not determine (restricted on this Android version)", expl, false, 0);
        }
        return new CheckResult("Developer Options", "ADB not in USB config", expl, false, 4);
    }

    private CheckResult checkOTADisabled() {
        String val = getPropValue("ro.ota.disable");
        if (val == null)
            return new CheckResult("OTA Updates","Could not determine (restricted on this Android version)",
                "OTA updates deliver important security patches. Keeping them enabled is recommended.",
                false, 0);
        if ("1".equals(val) || "true".equals(val))
            return new CheckResult("OTA Updates","OTA updates disabled",
                "Disabled OTA updates means the device cannot receive security patches automatically.",
                true, 5);
        return new CheckResult("OTA Updates","OTA updates enabled",
            "OTA updates deliver important security patches. Keeping them enabled is recommended.",
            false, 5);
    }

    private CheckResult checkMagiskDenyList() {
        if (new File("/data/adb/magisk/deny").exists() ||
            new File("/data/adb/magisk/denylist.db").exists())
            return new CheckResult("Magisk DenyList","DenyList enabled",
                "DenyList hides root from specific apps. Indicates active root hiding attempts.",
                true, 6);
        return new CheckResult("Magisk DenyList","Not detected",
            "DenyList hides root from specific apps. Indicates active root hiding attempts.",
            false, 6);
    }

    private CheckResult checkZygiskModules() {
        File zygiskDir = new File("/data/adb/modules");
        if (zygiskDir.exists() && zygiskDir.isDirectory()) {
            File[] modules = zygiskDir.listFiles();
            if (modules != null) {
                for (int i = 0; i < modules.length; i++) {
                    if (new File(modules[i], "zygisk").exists())
                        return new CheckResult("Zygisk Modules",
                            "Zygisk module: "+modules[i].getName(),
                            "Zygisk modules inject code into apps and can bypass security checks.",
                            true, 7);
                }
            }
        }
        return new CheckResult("Zygisk Modules","No Zygisk modules found",
            "Zygisk modules inject code into apps and can bypass security checks.",
            false, 7);
    }

    private CheckResult checkKernelSU() {
        String[] paths = {"/data/adb/ksud","/data/adb/ksu","/system/bin/ksud"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("KernelSU","Detected: "+paths[i],
                    "KernelSU provides root at the kernel level, making it harder to detect than Magisk.",
                    true, 10);
        }
        return new CheckResult("KernelSU","Not detected",
            "KernelSU provides root at the kernel level, making it harder to detect than Magisk.",
            false, 10);
    }

    private CheckResult checkAPatch() {
        String[] paths = {"/data/adb/ap","/data/adb/apatch","/data/adb/apatch/apatchd"};
        for (int i = 0; i < paths.length; i++) {
            if (new File(paths[i]).exists())
                return new CheckResult("APatch","Detected: "+paths[i],
                    "APatch is a kernel-based root solution similar to KernelSU.",
                    true, 10);
        }
        return new CheckResult("APatch","Not detected",
            "APatch is a kernel-based root solution similar to KernelSU.",
            false, 10);
    }

    private CheckResult checkVerifiedBoot() {
        String val = getPropValue("ro.boot.verifiedbootstate");
        if (val == null || val.isEmpty())
            return new CheckResult("Verified Boot","Could not determine (restricted on this Android version)",
                "Verified Boot ensures the OS hasn't been tampered with. Orange/Red means modified.",
                false, 0);
        boolean warn = "orange".equals(val) || "red".equals(val) || "yellow".equals(val);
        return new CheckResult("Verified Boot","State: "+val,
            "Verified Boot ensures the OS hasn't been tampered with. Orange/Red means modified.",
            warn, 9);
    }

    private CheckResult checkKnox() {
        String warranty = getPropValue("ro.boot.warranty_bit");
        if (warranty != null && ("0x1".equals(warranty) || "1".equals(warranty)))
            return new CheckResult("Knox Status","Knox warranty void: "+warranty,
                "Samsung Knox warranty bit is tripped when root is attempted. Cannot be reset.",
                true, 8);
        String fuse = getPropValue("ro.knox.fuse_status");
        if (fuse != null && !fuse.isEmpty() && !"0".equals(fuse))
            return new CheckResult("Knox Status","Knox fuse: "+fuse,
                "Samsung Knox warranty bit is tripped when root is attempted. Cannot be reset.",
                true, 8);
        if (warranty == null && fuse == null)
            return new CheckResult("Knox Status","Could not determine (restricted on this Android version)",
                "Samsung Knox warranty bit is tripped when root is attempted. Cannot be reset.",
                false, 0);
        return new CheckResult("Knox Status","Knox not tripped or not Samsung",
            "Samsung Knox warranty bit is tripped when root is attempted. Cannot be reset.",
            false, 8);
    }

    private CheckResult checkAntiRollback() {
        String val = getPropValue("ro.boot.avb_version");
        if (val == null)
            return new CheckResult("Anti-Rollback Protection","Could not determine (restricted on this Android version)",
                "Anti-rollback protection prevents downgrading to vulnerable older OS versions.",
                false, 0);
        boolean hasArp = !val.isEmpty();
        return new CheckResult("Anti-Rollback Protection",
            hasArp ? "AVB version: "+val : "Not detected",
            "Anti-rollback protection prevents downgrading to vulnerable older OS versions.",
            !hasArp, 5);
    }

    private CheckResult checkTreble() {
        String val = getPropValue("ro.treble.enabled");
        if (val == null)
            return new CheckResult("Treble Support","Could not determine (restricted on this Android version)",
                "Project Treble separates vendor implementation from Android OS for faster updates.",
                false, 0);
        boolean treble = "true".equals(val);
        return new CheckResult("Treble Support",
            treble ? "Project Treble enabled" : "Treble not enabled",
            "Project Treble separates vendor implementation from Android OS for faster updates.",
            !treble, 3);
    }

    private CheckResult checkNativeRoot() {
        try {
            Process proc = Runtime.getRuntime().exec(
                new String[]{"/system/bin/sh","-c","cat /proc/self/status | grep CapEff"});
            BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()));
            String line = br.readLine(); br.close(); proc.destroy();
            if (line != null && line.contains("CapEff")) {
                String hex = line.replaceAll("[^0-9a-fA-F]","").trim();
                if (!hex.isEmpty()) {
                    long caps = Long.parseLong(hex, 16);
                    boolean hasRoot = (caps & 0x1) != 0;
                    return new CheckResult("Native Capability Check",
                        "CapEff: "+hex,
                        "Checks Linux capabilities directly. CAP_CHOWN set indicates root-level privileges.",
                        hasRoot, 10);
                }
            }
        } catch (Exception e) {}
        return new CheckResult("Native Capability Check","Could not read capabilities",
            "Checks Linux capabilities directly. CAP_CHOWN set indicates root-level privileges.",
            false, 10);
    }
}
