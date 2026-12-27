package com.laert.rootchecker;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.os.Build;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

final class ReportBuilder {

    private static final String LINE = "------------------------------------------------------------";

    private ReportBuilder() {}

    private static String t(String s) {
        return Lang.t(s);
    }

    static String build(Context ctx, RootDetector.CheckResult[] checks,
                        AntiTamper.TamperResult[] tamper, DeviceInfo.InfoItem[] device,
                        AttestationInfo att) {
        StringBuilder sb = new StringBuilder();

        String version = "";
        int code = 0;
        try {
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(ctx.getPackageName(), 0);
            version = pi.versionName;
            code = pi.versionCode;
        } catch (Exception ignored) {}

        sb.append(t("Advanced Root Checker report")).append('\n');
        sb.append(LINE).append('\n');
        sb.append(t("Version")).append(": ").append(version).append(" (").append(code).append(")\n");
        sb.append(t("Generated")).append(": ")
            .append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date())).append('\n');
        sb.append(t("Language")).append(": ").append(Lang.isSq() ? "Shqip" : "English").append('\n');
        sb.append(t("Device")).append(": ").append(Build.MANUFACTURER).append(' ')
            .append(Build.MODEL).append('\n');
        sb.append(t("Android Version")).append(": ").append(Build.VERSION.RELEASE)
            .append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        sb.append(t("Security Patch")).append(": ").append(Build.VERSION.SECURITY_PATCH).append('\n');

        int detected = 0;
        for (int i = 0; i < checks.length; i++) {
            if (checks[i].detected) detected++;
        }
        int score = new RootDetector().calculateRiskScore(checks);
        sb.append('\n').append(t("Summary")).append(": ")
            .append(Lang.f("%d of %d checks flagged", detected, checks.length)).append('\n');
        sb.append(t("Score")).append(": ").append(score).append("/100\n");

        sb.append('\n').append(t("ROOT CHECKS")).append('\n').append(LINE).append('\n');
        for (int i = 0; i < checks.length; i++) {
            RootDetector.CheckResult c = checks[i];
            sb.append('\n');
            appendHeader(sb, c.name, c.detected, c.severity);
            sb.append("    ").append(t("Result")).append(": ").append(t(c.detail)).append('\n');
            appendHow(sb, c.name);
            if (c.explanation != null) {
                sb.append("    ").append(t("What this means")).append(": ")
                    .append(t(c.explanation)).append('\n');
            }
            if (c.rows != null && !c.rows.isEmpty()) {
                sb.append("    ").append(t("Details")).append(":\n");
                for (int k = 0; k < c.rows.size(); k++) {
                    RootDetector.CheckResult.Row r = c.rows.get(k);
                    sb.append("      ").append(rowTag(r.status)).append(t(r.label)).append(": ")
                        .append(t(r.value)).append('\n');
                }
            }
        }

        if (tamper != null && tamper.length > 0) {
            sb.append('\n').append(t("ANTI-TAMPER CHECKS")).append('\n').append(LINE).append('\n');
            for (int i = 0; i < tamper.length; i++) {
                AntiTamper.TamperResult r = tamper[i];
                sb.append('\n');
                appendHeader(sb, r.name, r.detected, r.severity);
                sb.append("    ").append(t("Result")).append(": ").append(t(r.detail)).append('\n');
                appendHow(sb, r.name);
            }
        }

        sb.append('\n').append(t("TEE & BOOTLOADER (KEY ATTESTATION)")).append('\n')
            .append(LINE).append('\n');
        if (att == null || att.error != null) {
            sb.append(t("Key attestation was not available on this device"));
            if (att != null && att.error != null) sb.append(" (").append(t(att.error)).append(')');
            sb.append('\n');
        } else {
            line(sb, t("Hardware Security Level"), level(att.attestationSecurityLevel));
            line(sb, t("Attestation Version"), String.valueOf(att.attestationVersion));
            line(sb, t("KeyMaster/KeyMint Version"), String.valueOf(att.keymasterVersion));
            line(sb, t("KeyMaster Security Level"), level(att.keymasterSecurityLevel));
            if (att.hasRootOfTrust) {
                line(sb, t("Device Locked"), att.deviceLocked ? t("Yes") : t("No"));
                line(sb, t("Verified Boot State"), bootState(att.verifiedBootState));
                line(sb, t("Boot Key"), AttestationInfo.hex(att.verifiedBootKey));
                line(sb, t("VBMeta Hash"), AttestationInfo.hex(att.verifiedBootHash));
            } else {
                line(sb, t("Root of Trust"), t("Not reported"));
            }
            line(sb, t("Android Version"), att.osVersion > 0
                ? (att.osVersion / 10000) + "." + ((att.osVersion / 100) % 100) : "-");
            line(sb, t("Security Patch"), att.osPatchLevel > 0 ? String.valueOf(att.osPatchLevel) : "-");
            line(sb, t("Vendor Patch"), att.vendorPatchLevel > 0 ? String.valueOf(att.vendorPatchLevel) : "-");
            line(sb, t("Key Origin"), String.valueOf(att.origin));
            line(sb, t("Protected key storage"), att.hardwareBacked ? t("Yes") : t("No"));
            line(sb, t("Certificate Chain"),
                att.chainSignaturesValid ? t("Signatures verified") : t("Signatures invalid"));
            List<AttestationInfo.CertInfo> chain = att.chain;
            for (int i = 0; i < chain.size(); i++) {
                AttestationInfo.CertInfo c = chain.get(i);
                sb.append("    #").append(i + 1).append("  ").append(t("Subject")).append(": ")
                    .append(c.subject).append('\n');
                sb.append("        ").append(t("Issuer")).append(": ").append(c.issuer).append('\n');
                sb.append("        ").append(t("Valid")).append(": ").append(c.validFrom)
                    .append(" -> ").append(c.validTo).append('\n');
                sb.append("        SHA-256: ").append(c.sha256).append('\n');
            }
        }

        if (device != null && device.length > 0) {
            sb.append('\n').append(t("DEVICE SECURITY INFO")).append('\n').append(LINE).append('\n');
            for (int i = 0; i < device.length; i++) {
                if (device[i].label.equalsIgnoreCase("Android ID")) continue;
                line(sb, t(device[i].label), t(device[i].value));
            }
        }

        sb.append('\n').append(LINE).append('\n');
        sb.append(t("This report was created on your device and nothing was sent anywhere. The Android ID is not included."))
            .append('\n');
        return sb.toString();
    }

    private static void appendHeader(StringBuilder sb, String name, boolean detected, Severity sev) {
        sb.append('[').append(t(detected ? "DETECTED" : "NOT DETECTED")).append("] ");
        if (detected && sev != Severity.INFO) sb.append('[').append(t(sev.name())).append("] ");
        sb.append(t(name)).append('\n');
    }

    private static void appendHow(StringBuilder sb, String name) {
        String how = CheckDocs.howItWorks(name);
        if (how != null) {
            sb.append("    ").append(t("How it was checked")).append(": ").append(t(how)).append('\n');
        }
    }

    private static String rowTag(int status) {
        switch (status) {
            case RootDetector.CheckResult.Row.OK: return "[OK] ";
            case RootDetector.CheckResult.Row.WARN: return "[!] ";
            case RootDetector.CheckResult.Row.FAIL: return "[X] ";
            default: return "- ";
        }
    }

    private static void line(StringBuilder sb, String label, String value) {
        sb.append("  ").append(label).append(": ").append(value).append('\n');
    }

    private static String level(int l) {
        switch (l) {
            case 0: return "SOFTWARE";
            case 1: return "TRUSTED_ENVIRONMENT";
            case 2: return "STRONGBOX";
            default: return t("Unknown");
        }
    }

    private static String bootState(int s) {
        switch (s) {
            case 0: return "VERIFIED";
            case 1: return "SELF_SIGNED";
            case 2: return "UNVERIFIED";
            case 3: return "FAILED";
            default: return t("Unknown");
        }
    }
}
