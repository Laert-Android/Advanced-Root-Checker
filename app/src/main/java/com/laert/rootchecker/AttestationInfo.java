package com.laert.rootchecker;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class AttestationInfo {

    public static final int LEVEL_SOFTWARE = 0;
    public static final int LEVEL_TEE = 1;
    public static final int LEVEL_STRONGBOX = 2;

    public static final int BOOT_VERIFIED = 0;
    public static final int BOOT_SELF_SIGNED = 1;
    public static final int BOOT_UNVERIFIED = 2;
    public static final int BOOT_FAILED = 3;

    public static final class CertInfo {
        public String subject = "";
        public String issuer = "";
        public String validFrom = "";
        public String validTo = "";
        public String sha256 = "";
    }

    // Overall state
    public boolean supported = true;
    public String error = null;

    // KeyDescription fields (-1 = absent)
    public int attestationVersion = -1;
    public int attestationSecurityLevel = -1;
    public int keymasterVersion = -1;
    public int keymasterSecurityLevel = -1;

    // Root of trust
    public boolean hasRootOfTrust = false;
    public boolean deviceLocked = false;
    public int verifiedBootState = -1;
    public byte[] verifiedBootKey = null;
    public byte[] verifiedBootHash = null;

    // Authorization list extras
    public int osVersion = -1;
    public int osPatchLevel = -1;
    public int vendorPatchLevel = -1;
    public int bootPatchLevel = -1;
    public int origin = -1;

    // Key/chain facts
    public boolean hardwareBacked = false;
    public List<CertInfo> chain = new ArrayList<CertInfo>();
    public boolean chainSignaturesValid = false;
    public String rootSubject = "";

    private static final String ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";

    public static AttestationInfo collect() {
        AttestationInfo info = new AttestationInfo();
        if (Build.VERSION.SDK_INT < 24) {
            info.supported = false;
            info.error = "Requires Android 7.0+";
            return info;
        }
        final String alias = "rootchecker_attest_tee_key";
        try {
            byte[] challenge = new byte[32];
            new SecureRandom().nextBytes(challenge);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            kpg.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setAttestationChallenge(challenge)
                    .build());
            KeyPair kp = kpg.generateKeyPair();

            try {
                KeyFactory factory = KeyFactory.getInstance(
                        kp.getPrivate().getAlgorithm(), "AndroidKeyStore");
                KeyInfo keyInfo = factory.getKeySpec(kp.getPrivate(), KeyInfo.class);
                info.hardwareBacked = keyInfo.isInsideSecureHardware();
            } catch (Exception ignored) {}

            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            Certificate[] certs = ks.getCertificateChain(alias);
            try { ks.deleteEntry(alias); } catch (Exception ignored) {}

            if (certs == null || certs.length == 0) {
                info.error = "No certificate chain returned";
                return info;
            }

            SimpleDateFormat df = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (int i = 0; i < certs.length; i++) {
                X509Certificate c = (X509Certificate) certs[i];
                CertInfo ci = new CertInfo();
                ci.subject = c.getSubjectX500Principal().getName();
                ci.issuer = c.getIssuerX500Principal().getName();
                ci.validFrom = df.format(c.getNotBefore());
                ci.validTo = df.format(c.getNotAfter());
                ci.sha256 = hex(md.digest(c.getEncoded()));
                info.chain.add(ci);
            }
            info.rootSubject = info.chain.get(info.chain.size() - 1).subject;

            boolean ok = true;
            try {
                for (int i = 0; i < certs.length - 1; i++) {
                    certs[i].verify(certs[i + 1].getPublicKey());
                }
                certs[certs.length - 1].verify(certs[certs.length - 1].getPublicKey());
            } catch (Exception e) {
                ok = false;
            }
            info.chainSignaturesValid = ok;

            byte[] ext = ((X509Certificate) certs[0]).getExtensionValue(ATTESTATION_OID);
            if (ext == null) {
                info.error = "Attestation extension not present";
                return info;
            }
            parseKeyDescription(ext, info);
        } catch (Exception e) {
            info.error = e.getClass().getSimpleName()
                    + (e.getMessage() != null ? ": " + e.getMessage() : "");
        }
        return info;
    }


    private static void parseKeyDescription(byte[] extOctetString, AttestationInfo info) throws Exception {
        Der outer = new Der(extOctetString, 0, extOctetString.length);
        Der.Tlv wrapped = outer.read();
        Der seqReader = new Der(extOctetString, wrapped.valStart, wrapped.valEnd);
        Der.Tlv seq = seqReader.read();
        Der kd = new Der(extOctetString, seq.valStart, seq.valEnd);

        Der.Tlv t = kd.read();
        info.attestationVersion = (int) intValue(extOctetString, t);
        t = kd.read();
        info.attestationSecurityLevel = (int) intValue(extOctetString, t);
        t = kd.read();
        info.keymasterVersion = (int) intValue(extOctetString, t);
        t = kd.read();
        info.keymasterSecurityLevel = (int) intValue(extOctetString, t);
        kd.read();
        kd.read();
        Der.Tlv software = kd.read();
        Der.Tlv tee = kd.read();

        parseAuthorizationList(extOctetString, tee, info);
        parseAuthorizationList(extOctetString, software, info);
    }

    private static void parseAuthorizationList(byte[] b, Der.Tlv list, AttestationInfo info) {
        try {
            Der d = new Der(b, list.valStart, list.valEnd);
            while (d.hasMore()) {
                Der.Tlv field = d.read();
                if (field.tagClass != 2) continue;
                if (field.tagNum != 702 && field.tagNum != 704 && field.tagNum != 705
                        && field.tagNum != 706 && field.tagNum != 718 && field.tagNum != 719) {
                    continue;
                }
                Der.Tlv inner;
                try {
                    inner = new Der(b, field.valStart, field.valEnd).read();
                } catch (Exception e) {
                    continue;
                }
                switch (field.tagNum) {
                    case 702:
                        if (info.origin < 0) info.origin = (int) intValue(b, inner);
                        break;
                    case 704:
                        if (!info.hasRootOfTrust) parseRootOfTrust(b, inner, info);
                        break;
                    case 705:
                        if (info.osVersion < 0) info.osVersion = (int) intValue(b, inner);
                        break;
                    case 706:
                        if (info.osPatchLevel < 0) info.osPatchLevel = (int) intValue(b, inner);
                        break;
                    case 718:
                        if (info.vendorPatchLevel < 0) info.vendorPatchLevel = (int) intValue(b, inner);
                        break;
                    case 719:
                        if (info.bootPatchLevel < 0) info.bootPatchLevel = (int) intValue(b, inner);
                        break;
                    default:
                        break;
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static void parseRootOfTrust(byte[] b, Der.Tlv seq, AttestationInfo info) {
        Der d = new Der(b, seq.valStart, seq.valEnd);
        Der.Tlv key = d.read();
        info.verifiedBootKey = slice(b, key);
        Der.Tlv locked = d.read();
        info.deviceLocked = b[locked.valStart] != 0;
        Der.Tlv state = d.read();
        info.verifiedBootState = (int) intValue(b, state);
        if (d.hasMore()) {
            Der.Tlv hash = d.read();
            info.verifiedBootHash = slice(b, hash);
        }
        info.hasRootOfTrust = true;
    }

    private static long intValue(byte[] b, Der.Tlv t) {
        long v = 0;
        int len = t.valEnd - t.valStart;
        if (len <= 0 || len > 8) return -1;
        boolean negative = (b[t.valStart] & 0x80) != 0;
        for (int i = t.valStart; i < t.valEnd; i++) {
            v = (v << 8) | (b[i] & 0xff);
        }
        if (negative && len < 8) v -= (1L << (8 * len));
        return v;
    }

    private static byte[] slice(byte[] b, Der.Tlv t) {
        byte[] out = new byte[t.valEnd - t.valStart];
        System.arraycopy(b, t.valStart, out, 0, out.length);
        return out;
    }

    public static String hex(byte[] data) {
        if (data == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i++) {
            sb.append(String.format("%02X", data[i]));
        }
        return sb.toString();
    }

    private static final class Der {
        static final class Tlv {
            int tagClass;
            boolean constructed;
            int tagNum;
            int valStart;
            int valEnd;
        }

        private final byte[] b;
        private int pos;
        private final int end;

        Der(byte[] b, int start, int end) {
            if (start < 0 || end > b.length || start > end) {
                throw new IllegalArgumentException("bad DER bounds");
            }
            this.b = b;
            this.pos = start;
            this.end = end;
        }

        boolean hasMore() {
            return pos < end;
        }

        Tlv read() {
            if (pos >= end) throw new IllegalStateException("DER overrun");
            Tlv t = new Tlv();
            int id = b[pos++] & 0xff;
            t.tagClass = id >> 6;
            t.constructed = (id & 0x20) != 0;
            int num = id & 0x1f;
            if (num == 0x1f) {
                num = 0;
                int x;
                do {
                    if (pos >= end) throw new IllegalStateException("DER overrun");
                    x = b[pos++] & 0xff;
                    num = (num << 7) | (x & 0x7f);
                } while ((x & 0x80) != 0);
            }
            t.tagNum = num;
            if (pos >= end) throw new IllegalStateException("DER overrun");
            int len = b[pos++] & 0xff;
            if (len >= 0x80) {
                int n = len & 0x7f;
                if (n > 4) throw new IllegalStateException("DER length too large");
                len = 0;
                for (int i = 0; i < n; i++) {
                    if (pos >= end) throw new IllegalStateException("DER overrun");
                    len = (len << 8) | (b[pos++] & 0xff);
                }
            }
            t.valStart = pos;
            t.valEnd = pos + len;
            if (len < 0 || t.valEnd > end) throw new IllegalStateException("DER length out of range");
            pos = t.valEnd;
            return t;
        }
    }
}
