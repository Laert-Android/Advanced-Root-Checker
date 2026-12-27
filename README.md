Advanced Root Checker


![License: GPL-3.0](https://img.shields.io/badge/License-GPL%203.0-blue.svg)


![Version](https://img.shields.io/badge/Version-3.8-teal.svg)


![Android](https://img.shields.io/badge/Android-4.4%2B-green.svg)


A free, open-source Android app that detects root indicators 
on your device. All checks run entirely offline.
No ads. No tracking. The app never contacts a server.

---

## Latest Version: 3.8

### Changelog

**Version 3.8**

TEE and bootloader details inside two existing checks, an English/Albanian
language switch, and a "how it was checked" explanation for every check.

New Features
Expanding the Hardware Key Attestation check now shows the TEE status, and
expanding the Verified Boot check shows the bootloader status. Both come
from a real Android Key Attestation and show the hardware security level
(Software, TEE or StrongBox), attestation and KeyMaster/KeyMint versions,
device lock state, Verified Boot state, security patch levels (system vs
TEE, vendor and boot), the key origin, Boot Key, VBMeta Hash and the full
certificate chain. Everything runs offline.
Added a Settings button at the top with an English/Albanian language
switch. The choice is remembered.
Every root check and anti-tamper check can now be expanded with the arrow
to see the exact result, how the check was done and what it means.
Added four checks: System Properties (a table of the key security
properties with warnings for USB debugging and OEM unlock), Kernel String
Check (emoji, Chinese text, Telegram links, @mentions and root names in the
kernel version string), Process Context (the SELinux domain of the app) and
Build Spoofing (android.os.Build compared with the real system properties).
The SELinux Status check now lists how it was read (filesystem, sysfs,
getenforce and the process context).
Added more Xposed manager packages (LSPatch, EdXposed) to the root cloaking
check.
Added the Xposed Modules check: it reads the metadata of every installed app
to find Xposed/LSPosed modules and apps patched with LSPatch. This needs the
QUERY_ALL_PACKAGES permission. The list of apps is read on the device only
and is never stored or sent anywhere.
Added a notice on the first launch that explains the app is not 100% accurate
and that "Detected" does not always mean real root: checks look for clues such
as a custom ROM, an unlocked bootloader or an Xposed module, and tools that
hide root can slip past them. The notice can be read again from Settings
(About accuracy).
Added Export report: after a scan, tap the download card (or the save icon
at the top) to create a plain-text report of every check with its result, how
it was checked and what it means, plus the anti-tamper results, the key
attestation details and the device info. Save it as a file or share it. The
report is created on the device, the Android ID is left out, and nothing is
sent anywhere unless you share it.
Added the ADB Runtime check: it compares independent sources about ADB (the USB
debugging, wireless debugging and developer options settings, the adbd service,
the adbd and JDWP sockets, the USB state and a local connection to port 5555)
and counts the contradictions. ADB Status and Developer Options now also read
the real system settings, because the old property alone could miss it.
Fixed the Frida Port check: it needs the INTERNET permission to connect to
127.0.0.1, and it now sends a D-Bus line so that a real frida-server is told
apart from another service on the same port.
Added the INTERNET permission. It is used only for connections to the phone
itself (127.0.0.1). The app does not contact any server.
Added the Sui check: Sui is a Zygisk module that gives root apps the Shizuku
API. The check looks for its files (/data/system/sui, the adbd files in the
adbd APEX) with stat, lstat and open and shows the error code of each, and
scans the mount tables for Sui markers, both from the app process and from an
isolated process. It cannot see other processes or measure kernel timing, so
a clean result is not proof.
Added the Custom ROM check: it looks for aftermarket firmware (LineageOS,
GrapheneOS, crDroid and others) in system properties, build fields, system
apps, framework classes and files, recovery scripts and overlays. A custom
ROM is not root by itself, and a clean result is not proof of stock firmware.
Added the experimental Zygote Heap Residue check: a short-lived isolated
process writes a heap snapshot of itself into a pipe, and the app scans it
for package names of root, hooking and cheat tools that earlier apps may
have left in the zygote's memory. The snapshot is never saved. Low
confidence: a negative result proves nothing, and the scan can take a few
seconds.

Other
Added a GitHub Actions workflow (debug builds on every push, signed
release APK when a v* tag is pushed).
The version shown at the bottom of the app is now read from the app's
version automatically.
Removed the separate privacy policy file. The privacy details are in the
Privacy section of this README.
45 root checks, 18 anti-tamper checks.

**Version 3.6**

Removed the Billing Hijack Check (it added little value in practice).

Other
36 root checks, 18 anti-tamper checks total.

**Version 3.5**

New detections inspired by Duck Detector, plus severity levels across
all findings.

New Detections
Added Mount/Namespace Analysis: scans for overlay and debug_ramdisk
mounts left by Magic Mount-style root hiding (Magisk, KernelSU,
APatch).
Added Kernel Freshness check: compares kernel build date against the
claimed security patch level.
Added Hardware Key Attestation: generates a test key in the Android
Keystore and verifies it's actually backed by secure hardware
(TEE/StrongBox).
Added Power-User Apps awareness (Shizuku, Termux, MT Manager) -
informational only, never counted as root evidence.
Added Raw APK Signature check: reads the signing certificate directly
from the APK file on disk, bypassing PackageManager entirely. Catches
tools like "Signature Verification Killer" that spoof PackageManager's
own signature APIs.

Anti-Tamper Improvements
Every finding now has a severity level (Low/Medium/High), shown as a
colored badge. Signature, manifest-integrity, and code-injection
checks are marked High; soft heuristics like the virtualization check
are marked Low.

Other
37 root checks, 18 anti-tamper checks total.
Removed temporary install/signature diagnostics added during v3.4
debugging.

**Version 3.4**

New detections targeting app-tampering and cheat tools, plus reliability
and startup-performance improvements.

New Features
Added Billing Hijack Check: detects Lucky Patcher and similar tools
intercepting the Google Play in-app purchase intent.
Expanded the memory signature scan with GameGuardian and Cheat Engine
indicators.
Added Virtual/Cloned Environment check for apps run inside app-cloning
sandboxes (used by some no-root cheat tools).

Reliability Improvements
Root Management/Dangerous/Cloaking App checks now use PackageManager
in addition to filesystem checks - more reliable on modern Android,
where reading other apps' private folders isn't possible.
System-property checks (ADB, Developer Options, OTA, Verified Boot,
Knox, Anti-Rollback, Treble, Dangerous Props) now distinguish
"restricted by Android" from "checked and clean" instead of silently
counting a restricted read as a pass.
Fixed a false-positive warning in the User/Host device info field
that flagged most non-Google-built devices.

Performance
Anti-Tamper and Device Info checks now run on a background thread
instead of blocking app startup.

Other
Minimum supported Android version lowered to API 19.
Fixed a release build failure related to the monochrome themed app icon.

**Version 3.3**

In this version, improvements have been made regarding anti-tampering, application integrity check, and detection of Android hooking frameworks.

New Features
Anti-Tamper
Improved APK signature validation using SigningInfo API for Android 9+.
Introduced application integrity validation.
Improved package name validation.
Improved debugger validation.
Improved process tracer validation.
Hooking Framework Validation
Improved Xposed validation.
Improved LSPosed validation.
Introduced LSPatch validation.
Improved Frida validation by performing:
Process memory mapping check
Detection of suspicious native libraries
Detection of default port used by Frida.
Added ClassLoader validation.
Added AppComponentFactory validation.
Improved detection of other hooking frameworks at runtime.
Other Security Improvements
Improved detection of runtime tampering.
Improved detection performance and reliability.

Notes
This version makes significant improvement in terms of integrity validation and detection of well-known Android hooking frameworks.

**Version 3.2**

NEW - Anti-Tamper Section:
- Xposed hook detection in process
- Frida detection in process maps
- Suspicious library detection
- Stack trace hook analysis
- APK signature verification
- Package name verification
- Debugger detection
- Process trace detection
- Hooking framework detection
- Frida port detection

NEW - System Path Scan:
- Scans 90+ system paths
- Detects su, Magisk, KernelSU, APatch
- Detects Xposed, LSPosed, Riru
- Detects root cloaking modules
- Detects dangerous apps

No ads. No tracking. GPL-3.0.

**Version 3.1**

New device information fields:
- Manufacturer
- Brand
- Model
- Board
- Hardware
- Android ID
- User
- Host
- Display
- Device codename


**Version 3.0**
Risk Score (0-100 security rating)
Scan History (last 3 scans saved)
Check Explanations (tap any result)
NEW CHECKS (34 total):

Verified Boot status
Knox status (Samsung)
Anti-rollback protection
Treble support
Native capability check

**Version 2.3**
- Added Zygisk detection
- Added Zygisk Modules detection
- Added Magisk Modules count
- Added Magisk DenyList detection
- Added KernelSU detection
- Added APatch detection
- Added Play Integrity check
- Added Emulator detection
- Added ADB Status check
- Added Developer Options check
- Added OTA Updates check
- Total checks increased from 17 to 34

**Version 2.2**
- Added Potentially Dangerous Apps detection
- Added Root Cloaking Apps detection (Shamiko, MagiskHide)
- Added Importance of Root section (What is root, Benefits, Risks, Safety Tips)

**Version 2.1**
- Added Device Security Info section
- Shows Android version and security patch level
- Shows SELinux status, bootloader and screen lock
- Shows CPU architecture and kernel version
- Warnings highlighted in orange

**Version 2.0**
- Complete Material You dark teal UI redesign
- Rounded cards with PASS/FAIL pills
- Animated summary card (green/orange/red)
- Progress bar with percentage counter
- Smooth fade-in animations for results
- App name fixed to Advanced Root Checker

**Version 1.0**
- Initial release
  - 34 root detection checks

---

## Screenshots



![Main Screen](fastlane/metadata/android/en-US/images/phoneScreenshots/main_screen.png)




![Results](fastlane/metadata/android/en-US/images/phoneScreenshots/results_clean.png)




![Results](fastlane/metadata/android/en-US/images/phoneScreenshots/results_clean1.png)




![Results](fastlane/metadata/android/en-US/images/phoneScreenshots/results_clean2.png)




---

## Features

- 45 root detection checks, 18 anti-tamper checks
- Severity levels (Low/Medium/High) on every finding
- TEE and bootloader details inside the Hardware Key Attestation and Verified Boot checks, from a real Android Key Attestation (hardware security level, boot state, patch levels, certificate chain)
- Tap any check to see how it was done and the exact result
- English and Albanian language switch (Settings button)
- Xposed/LSPosed module and LSPatch app detection from app metadata
- Experimental zygote heap residue scan (low confidence)
- Export a full report of all checks (save as a file or share)
- First-run notice about the accuracy limits of the checks
- Device Security Info section
- Importance of Root educational section
- Material You dark teal design
- PASS/FAIL pills for each check
- Animated results and summary card
- 100% offline - the app never contacts a server (the INTERNET permission is used only to connect to the phone itself)
- No ads, no tracking, no analytics
- Open source GPL-3.0

---

## Checks Performed

| Check | Description |
|---|---|
| SuperUser Binary | Looks for su in common paths |
| su in PATH | Checks environment PATH for su |
| BusyBox Binary | Detects BusyBox presence |
| SuperUser Exists | Finds SuperUser/SuperSU APKs |
| Magisk | Detects Magisk directories |
| Root Management Apps | Checks for root manager packages |
| Potentially Dangerous Apps | Detects Lucky Patcher and similar |
| Root Cloaking Apps | Detects Shamiko and MagiskHide |
| Test Keys | Checks build signing keys |
| Fingerprint Check | Analyzes build fingerprint |
| Dangerous Props | Checks system properties |
| Read/Write Paths | Checks /system mount mode |
| SELinux Status | Detects permissive SELinux |
| Root Native Test | Attempts su execution |
| Writable /system | Tests /system write access |
| Hidden su Binaries | Finds hidden su binaries |
| Xposed Framework | Detects Xposed installation |
| Zygisk | Detects Zygisk framework |
| Zygisk Modules | Detects modules with Zygisk support |
| Magisk Modules | Counts installed Magisk modules |
| Magisk DenyList | Detects DenyList database |
| KernelSU | Detects KernelSU root solution |
| APatch | Detects APatch root solution |
| Play Integrity Heuristics (Offline) | Approximates a Play Integrity result using local build signals only — not a real API call to Google |
| Emulator Detection | Detects if running on emulator |
| ADB Status | Checks if ADB is enabled |
| Developer Options | Checks USB ADB configuration |
| OTA Updates | Checks if OTA updates are disabled |
| Kernel Freshness | Compares kernel build date to claimed security patch level |
| Hardware Key Attestation | Verifies a test key is backed by secure hardware (TEE/StrongBox) and shows the TEE status |
| System Path Scan | Checks more than 90 known root-related files and folders |
| Verified Boot | Reads the boot state and shows the bootloader status from Key Attestation |
| Knox Status | Reads the Samsung Knox warranty bit |
| Anti-Rollback Protection | Checks for Android Verified Boot with rollback protection |
| Treble Support | Reads whether Project Treble is enabled |
| Native Capability Check | Reads the Linux capabilities of the app process |
| System Properties | Table of the key security properties (ro.secure, ro.debuggable, boot and crypto state) with warnings |
| Kernel String Check | Looks for emoji, Chinese text, Telegram links, @mentions and root names in the kernel string |
| Process Context | Checks that the app runs in a normal SELinux app domain |
| Build Spoofing | Compares android.os.Build with the real system properties |
| Xposed Modules | Finds Xposed/LSPosed modules and LSPatch apps from app metadata (needs QUERY_ALL_PACKAGES) |
| ADB Runtime | Compares settings, adbd service, sockets and USB state to see if ADB is active and where the sources disagree |
| Sui | Looks for the Sui (Shizuku for root) files and mount markers from the app and from an isolated process |
| Custom ROM | Looks for LineageOS, GrapheneOS, crDroid and other aftermarket firmware traces |
| Zygote Heap Residue | Experimental: scans a heap snapshot of an isolated process for traces of root and hooking tools (low confidence) |

### Anti-Tamper Checks

| Check | Description |
|---|---|
| APK Signature | Compares the signing certificate (via the package manager) with the official release key |
| Raw APK Signature | Reads the certificate straight from the APK file, bypassing the package manager |
| Xposed Hook | Looks for Xposed in stack traces and loaded classes |
| Frida Hook | Looks for Frida in the loaded libraries |
| Suspicious Libraries | Looks for hooking, root and cheat tools among the loaded libraries |
| Stack Trace Hook | Inspects the call stack for hooking frameworks |
| Package Name | Verifies the package name was not changed |
| Debugger | Detects an attached debugger |
| Process Trace | Detects ptrace tracing of the app |
| Hooking Frameworks | Looks for files of Xposed, Substrate, LSPosed, Zygisk and Magisk modules |
| LSPatch | Detects an LSPatch-patched app |
| Frida Port | Probes the default frida-server ports |
| Virtual/Cloned Environment | Detects cloning and virtual app sandboxes |
| Mount Namespace | Looks for overlay/tmpfs mounts used by Magic Mount |
| Power-User Apps | Shows Shizuku, Termux and MT Manager (information only) |
| Manifest Integrity | Checks the package name, debuggable and allowBackup flags |
| ClassLoader | Looks for hooking framework class loaders |
| AppComponentFactory | Detects the LSPatch component factory |

---

## Build from Source

### Build on Android with Termux

**Step 1 - Install Termux from F-Droid (not Play Store)**

**Step 2 - Install dependencies:**
pkg update && pkg upgrade -y

pkg install openjdk-17 git aapt2 wget unzip git apksigner gradle -y

**Step 3 - Set Java path:**
export JAVA_HOME=$PREFIX/lib/jvm/java-17-openjdk

export PATH=$PREFIX/bin:$PATH

**Step 4 - Make it permanent:**
echo 'export JAVA_HOME=$PREFIX/lib/jvm/java-17-openjdk' > ~/.bashrc
echo 'export PATH=PREFIX/bin:HOME/.local/bin:$JAVA_HOME/bin' >> ~/.bashrc
source ~/.bashrc

**Step 5 - Clone the project:**
git clone https://github.com/Laert-Android/Advanced-Root-Checker

cd Advanced-Root-Checker

**Step 6 - Download Android SDK:**
cd ~

wget https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip

unzip commandlinetools-linux-11076708_latest.zip

mkdir -p ~/android-sdk/cmdline-tools/latest

mv ~/cmdline-tools/* ~/android-sdk/cmdline-tools/latest/


**Step 7 - Set SDK environment:**
echo 'export ANDROID_HOME=$HOME/android-sdk' >> ~/.bashrc
echo 'export PATH=PATH:ANDROID_HOME/cmdline-tools/latest/bin' >> ~/.bashrc
source ~/.bashrc



**Step 8 - Set SDK environment permanently:**
export ANDROID_HOME=$HOME/android-sdk

export PATH=$PATH:$ANDROID_HOME/cmdline-tools/latest/bin

yes | sdkmanager --licenses

sdkmanager "platforms;android-34"

sdkmanager "build-tools;34.0.0"

**Step 9 - Configure project:**
cd ~/Advanced-Root-Checker

gradle wrapper

echo "sdk.dir=$HOME/android-sdk" > local.properties
echo "android.aapt2FromMavenOverride=/data/data/com.termux/files/usr/bin/aapt2" > gradle.properties

**Step 10 - Build the APK:**
./gradlew assembleDebug

**Step 11 - Generate a signing keystore (only needed once):**
keytool -genkey -noprompt 
-keystore ~/my.keystore 
-alias mykey 
-keyalg RSA 
-keysize 2048 
-validity 10000 
-storepass android123 
-keypass android123 
-dname "CN=Dev,OU=Dev,O=Dev,L=City,ST=State,C=US"

**Step 12 - Copy and sign the APK:**
cp app/build/outputs/apk/debug/app-debug.apk ~/RootChecker.apk

apksigner sign 
--ks ~/my.keystore 
--ks-pass pass:android123 
--key-pass pass:android123 
~/RootChecker.apk

**Step 13 - Copy to Downloads and install:**
cp ~/RootChecker.apk /sdcard/Download/RootChecker.apk
Then open your file manager, go to Downloads and tap RootChecker.apk to install.

---

### Notes
- Type the commands one by one to avoid errors
- Steps 1-8 only need to be done once
- For future builds just do Steps 9-13
- If you get SDK location error run Step 9 again
- If you get JAVA_HOME error run Steps 3-4 again
- If you get 'sdkmanager: command not found' run Steps 6 and 7 again before Step 8. The SDK path must be set before running sdkmanager.
- If the build fails in the last step type echo "android.aapt2FromMavenOverride=/data/data/com.termux/files/usr/bin/aapt2" > ~/Advanced-Root-Checker/gradle.properties and try again.

## Build on PC (Windows,Linux) (recommended) 

### Android Studio

**Step 1 - Download Android Studio**
Go to developer.android.com/studio and download for your OS

**Step 2 - Install Java 17**
Android Studio includes its own JDK, no separate install needed

**Step 3 - Clone or download the project**
git clone https://github.com/Laert-Android/Advanced-Root-Checker

**Step 4 - Open in Android Studio**
File -> Open -> select the Advanced-Root-Checker folder

**Step 5 - Wait for Gradle Sync**
Android Studio will automatically download dependencies and sync the project. This may take a few minutes on first open.

**Step 6 - Build the APK**
Build -> Build Bundle(s) / APK(s) -> Build APK(s)

**Step 7 - Find your APK**
Click "locate" in the notification, or find it at:
app/build/outputs/apk/debug/app-debug.apk

**Step 8 - Run on a connected device**
Connect your Android phone via USB with USB debugging enabled, then click the green Run button

### GitHub Actions

The repository includes a workflow (`.github/workflows/build.yml`). Every push builds a debug APK. Pushing a tag such as `v3.8` builds, signs and publishes a release APK. For the signed release, add these repository secrets: `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS` and `KEY_PASSWORD`. Never commit your keystore.

---

## Privacy

- The app never contacts a server. The INTERNET permission is only there because Android requires it even for a connection to the phone itself (127.0.0.1), which the Frida and ADB checks use
- No ads or ad SDKs
- No analytics or tracking
- No data collection of any kind
- All checks run locally on device
- The QUERY_ALL_PACKAGES permission is used only to read the metadata of installed apps on the device, to find Xposed modules. The list is never stored or sent anywhere

---

## Download

- [GitHub Releases](https://github.com/Laert-Android/Advanced-Root-Checker/releases)
- [SourceForge](https://sourceforge.net/projects/advanced-root-checker)
- [XDA Forums](https://xdaforums.com/t/advanced-root-checker-free-open-source-root-detection-app-no-ads-no-tracking-17-checks.4791052/)
- [Appteka](https://appteka.store/app/df9r306774)
- F-Droid (submission pending)

## Community

- [XDA Forums Thread](https://xdaforums.com/t/advanced-root-checker-free-open-source-root-detection-app-no-ads-no-tracking-17-checks.4791052/)
- [GitHub Issues](https://github.com/Laert-Android/Advanced-Root-Checker/issues)

## License

GNU General Public License v3.0 - see [LICENSE](LICENSE)

## Author

Made by [Laert](https://github.com/Laert-Android)
