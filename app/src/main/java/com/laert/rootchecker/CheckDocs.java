package com.laert.rootchecker;

import java.util.HashMap;
import java.util.Map;

public final class CheckDocs {
    private static final Map<String, String> DOCS = new HashMap<String, String>();

    static {
        DOCS.put("Kernel Freshness", "Reads /proc/version to find the year the kernel was built and compares it with the year of the Android security patch. A gap of two years or more is flagged.");
        DOCS.put("Hardware Key Attestation", "Generates a temporary EC key in the Android Keystore, then asks the system whether the key lives in secure hardware (TEE or StrongBox). The key is deleted afterwards.");
        DOCS.put("SuperUser Binary", "Checks whether a file named su exists in 8 common locations such as /system/bin, /system/xbin, /sbin and /data/local.");
        DOCS.put("su in PATH", "Reads the PATH environment variable and looks for an su file in each folder listed there.");
        DOCS.put("System Path Scan", "Checks whether more than 90 known root-related files and folders exist, such as Magisk, KernelSU, APatch and Xposed files and su backups.");
        DOCS.put("BusyBox Binary", "Checks whether a busybox file exists in /system/bin, /system/xbin, /sbin or /su/xbin.");
        DOCS.put("SuperUser Exists", "Looks for Superuser.apk or SuperSU.apk in the system app folders.");
        DOCS.put("Magisk", "Checks for Magisk folders and files such as /sbin/.magisk, /data/adb/magisk and /data/adb/magisk.db.");
        DOCS.put("Zygisk", "Looks for Zygisk files and folders (such as /data/adb/modules/.zygisk and libzygisk.so) and reads the persist.sys.zygisk system property.");
        DOCS.put("Magisk Modules", "Lists the folder /data/adb/modules and counts the modules inside it.");
        DOCS.put("Root Management Apps", "Checks whether known root manager apps (Magisk, SuperSU, KingRoot, Framaroot and others) are installed, using the package manager and their app data folders.");
        DOCS.put("Potentially Dangerous Apps", "Checks whether apps such as Lucky Patcher or GameGuardian (including renamed variants) are installed, using the package manager and their app data folders.");
        DOCS.put("Root Cloaking Apps", "Checks for apps that hide root (RootCloak, Xposed Installer, LSPosed Manager, Hide My Root) and for the Shamiko and MagiskHide module folders.");
        DOCS.put("Test Keys", "Reads Build.TAGS. Official builds say release-keys; test-keys means the system was signed with a public development key.");
        DOCS.put("Fingerprint Check", "Reads Build.FINGERPRINT and flags it if it contains generic, test-keys or debug.");
        DOCS.put("Dangerous Props", "Runs the getprop command and looks for ro.debuggable=1, ro.secure=0 or service.adb.root=1.");
        DOCS.put("Read/Write Paths", "Reads /proc/mounts and checks whether the /system partition is mounted read-write instead of read-only.");
        DOCS.put("Root Native Test", "Actually runs the command su -c id. If the output contains uid=0, the command ran as root.");
        DOCS.put("Writable /system", "Tries to create a small test file in /system and deletes it again. If creating it works, the partition is writable.");
        DOCS.put("Hidden su Binaries", "Checks unusual locations where su is sometimes hidden, such as /system/bin/.ext/.su, /system/usr/we-need-root/su-backup and /system/xbin/mu.");
        DOCS.put("Xposed Framework", "Looks for XposedBridge.jar, libxposed_art.so and the Xposed Installer data folder, and inspects a test stack trace for XposedBridge.");
        DOCS.put("Play Integrity Heuristics (Offline)", "Combines local signals: a test-keys build, an eng or userdebug build type, a generic or unknown fingerprint and the Magisk folder. It is not Google's real Play Integrity verdict.");
        DOCS.put("Emulator Detection", "Checks the build fingerprint, the hardware name (goldfish or ranchu), the model name and the /dev/socket/qemud file.");
        DOCS.put("OTA Updates", "Reads the system property ro.ota.disable. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.");
        DOCS.put("Magisk DenyList", "Checks for the DenyList files /data/adb/magisk/deny and /data/adb/magisk/denylist.db.");
        DOCS.put("Zygisk Modules", "Looks inside each module folder in /data/adb/modules for a file named zygisk.");
        DOCS.put("KernelSU", "Checks for the KernelSU files /data/adb/ksud, /data/adb/ksu and /system/bin/ksud.");
        DOCS.put("APatch", "Checks for the APatch files /data/adb/ap, /data/adb/apatch and /data/adb/apatch/apatchd.");
        DOCS.put("Verified Boot", "Reads the system property ro.boot.verifiedbootstate. The values orange, yellow and red mean the boot chain was modified. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.");
        DOCS.put("Knox Status", "Reads ro.boot.warranty_bit and ro.knox.fuse_status, which Samsung devices use to record that the warranty bit was tripped. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.");
        DOCS.put("Anti-Rollback Protection", "Reads ro.boot.avb_version to see whether Android Verified Boot, which includes rollback protection, is present. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.");
        DOCS.put("Treble Support", "Reads the system property ro.treble.enabled. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.");
        DOCS.put("Native Capability Check", "Runs cat /proc/self/status and reads CapEff, the Linux capabilities of this process. If the CAP_CHOWN bit is set, the process has root-level privileges.");
        DOCS.put("APK Signature", "Asks the package manager for this app's signing certificate, hashes it with SHA-256 and compares it with the fingerprint of the official release key.");
        DOCS.put("Raw APK Signature", "Opens the installed APK file directly, reads the certificate from META-INF/*.RSA, hashes it and compares it with the official fingerprint. It does not use the package manager, so tools that spoof package manager answers cannot fool it.");
        DOCS.put("Xposed Hook Detected", "Throws a test exception and looks in its stack trace for Xposed classes, then tries to load XposedBridge and XposedHelpers.");
        DOCS.put("Xposed Hook", "Throws a test exception and looks in its stack trace for Xposed classes, then tries to load XposedBridge and XposedHelpers.");
        DOCS.put("Frida Detected", "Reads /proc/self/maps (the libraries loaded into this app) and looks for frida, gum-js-loop, gmain and linjector.");
        DOCS.put("Frida Hook", "Reads /proc/self/maps (the libraries loaded into this app) and looks for frida, gum-js-loop, gmain and linjector.");
        DOCS.put("Suspicious Library", "Reads /proc/self/maps and looks for names of hooking, root and cheat tools (Frida, LSPosed, Zygisk, Magisk, GameGuardian, Cheat Engine and others) among the loaded libraries.");
        DOCS.put("Suspicious Libraries", "Reads /proc/self/maps and looks for names of hooking, root and cheat tools (Frida, LSPosed, Zygisk, Magisk, GameGuardian, Cheat Engine and others) among the loaded libraries.");
        DOCS.put("Stack Trace Hook", "Inspects the current call stack for classes used by hooking frameworks such as XposedBridge, LSPosed and Substrate.");
        DOCS.put("Stack Trace", "Inspects the current call stack for classes used by hooking frameworks such as XposedBridge, LSPosed and Substrate.");
        DOCS.put("Package Name", "Compares the installed package name with the expected name com.laert.rootchecker. A repackaged copy often has a different one.");
        DOCS.put("Debugger", "Asks the system whether a debugger is connected or whether the app is waiting for one.");
        DOCS.put("Process Trace", "Reads TracerPid in /proc/self/status. Any value other than 0 means another process is tracing (ptrace) this app.");
        DOCS.put("Hooking Framework", "Checks whether files and folders of hooking frameworks exist, such as Xposed, Substrate, LSPosed, Zygisk modules, Magisk modules and Shamiko.");
        DOCS.put("Hooking Frameworks", "Checks whether files and folders of hooking frameworks exist, such as Xposed, Substrate, LSPosed, Zygisk modules, Magisk modules and Shamiko.");
        DOCS.put("LSPatch", "Tries to load LSPatch classes and inspects the class loader name for lspatch.");
        DOCS.put("Virtual/Cloned Environment", "Looks at the app's data folder path for signs of cloning or virtual apps, such as /virtual/, parallel, multiapp and dual_.");
        DOCS.put("Mount Namespace", "Reads /proc/self/mountinfo and looks for overlay or tmpfs mounts on /system, /vendor, /product and /apex, and for /debug_ramdisk.");
        DOCS.put("Power-User Apps", "Asks the package manager whether Shizuku, Termux or MT Manager is installed. This is shown for information only and never counted as a root signal.");
        DOCS.put("Manifest Integrity", "Checks the package name, whether the app is marked debuggable and whether allowBackup is enabled in its manifest flags.");
        DOCS.put("ClassLoader", "Walks up the class loader chain and looks for names containing lsposed, lspatch, xposed or zygisk.");
        DOCS.put("AppComponentFactory", "Reads the app's AppComponentFactory and flags it if its name contains lspatch.");
        DOCS.put("System Properties", "Runs getprop for ro.secure, ro.debuggable, ro.build.type, ro.build.tags, ro.boot.verifiedbootstate, ro.boot.flash.locked, ro.crypto.state and ro.boot.vbmeta.device_state and compares each value with what a production phone has. It also lists USB debugging and OEM unlock as warnings. If Android blocks the properties, the result is shown as \"could not be determined\" and is not counted in the score.");
        DOCS.put("Kernel String Check", "Runs uname -a (or reads /proc/version) and scans the text for emoji, Chinese characters, Telegram references, @mentions and names of root solutions such as KernelSU, APatch and Magisk.");
        DOCS.put("Process Context", "Reads /proc/self/attr/current, the SELinux context of this app, and checks that its domain is a normal app domain such as untrusted_app.");
        DOCS.put("Build Spoofing", "Compares what android.os.Build reports (fingerprint, model, manufacturer, Android version and security patch) with the same values read from the system properties with getprop.");
        DOCS.put("SELinux Status", "Reads /sys/fs/selinux/enforce, runs getenforce, checks that the SELinux filesystem is mounted and reads this app's SELinux context. If the policy blocks the reads but the app is confined as untrusted_app, enforcing is inferred.");
        DOCS.put("Xposed Modules", "Asks the package manager for every installed app and looks in each app's metadata for the xposedmodule flag that Xposed and LSPosed modules declare, and for the lspatch entry that LSPatch adds to patched apps. This needs the permission to see all installed apps. Nothing about the apps is stored or sent.");
        DOCS.put("Zygote Heap Residue", "Starts a short-lived isolated process, which is forked from the same zygote as normal apps, and asks it to write a heap snapshot (HPROF) of itself into a pipe. The app scans the stream for the package names of root, hooking and cheat tools that earlier apps may have left in the zygote's memory. The snapshot is never saved to disk. It is experimental and low confidence: it can take several seconds, and a negative result proves nothing.");
        DOCS.put("Custom ROM", "Reads the full list of system properties and the build fields (display name, fingerprint, host), then looks for the names of known custom ROMs such as LineageOS, GrapheneOS, crDroid and PixelExperience. It also scans the system apps for ROM package prefixes, tries to load framework classes that only custom ROMs ship, checks for ROM platform files and the /system/addon.d recovery scripts folder, and looks for overlays named after a ROM.");
        DOCS.put("Sui", "Checks six file paths (the Sui files under /data/system/sui and the adbd files in /apex/com.android.adbd) with the stat, lstat and open system calls and shows each error code (2 means the file does not exist, 13 means access was blocked). It also scans /proc/self/mountinfo and /proc/mounts for Sui markers. Everything is done twice, in the app process and in an isolated process with another user id, because a module can hide from only one of them.");
        DOCS.put("ADB Status", "Reads the USB debugging setting (adb_enabled in the system settings) and the property persist.service.adb.enable. Either one being on counts as ADB enabled.");
        DOCS.put("Developer Options", "Reads the developer options setting (development_settings_enabled) and the property persist.sys.usb.config, and checks whether adb is part of the USB configuration.");
        DOCS.put("ADB Runtime", "Compares several independent sources about ADB: the USB debugging, wireless debugging and developer options settings, the adbd service state (init.svc.adbd), the /dev/socket/adbd socket (stat error code), the JDWP control socket, the USB functions from the system USB broadcast, sys.usb.state, and a local connection to port 5555. A contradiction is counted when the sources disagree, for example adbd running while every setting is off.");
        DOCS.put("Frida Port", "Connects to 127.0.0.1 ports 27042 and 27043 (the frida-server defaults) and sends a D-Bus authentication line. A server that answers like D-Bus is reported as Frida; a port that is open with another service is reported with low confidence. Android requires the INTERNET permission even for a connection to the phone itself.");
    }

    private CheckDocs() {}

    public static String howItWorks(String checkName) {
        return DOCS.get(checkName);
    }
}
