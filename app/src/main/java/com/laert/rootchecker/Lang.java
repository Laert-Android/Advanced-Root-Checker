package com.laert.rootchecker;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

public final class Lang {

    private static final String PREFS = "settings";
    private static final String KEY = "lang";
    private static boolean sq = false;

    private static final Map<String, String> SQ = new HashMap<String, String>();
    private static final String[][] PHRASES = new String[][] {
        {" contradiction(s)", " kontradikta"},
        {" (answers like D-Bus)", " (përgjigjet si D-Bus)"},
        {" (service not identified)", " (shërbimi nuk u identifikua)"},
        {"Port ", "Porta "},
        {" is open", " është e hapur"},
        {"Sui traces found: ", "U gjetën gjurmë Sui: "},
        {"Isolated: ", "I izoluar: "},
        {"Not observed (", "Nuk u vëzhgua ("},
        {"Blocked (", "I bllokuar ("},
        {"Found (", "U gjet ("},
        {"Unavailable (", "Nuk disponohet ("},
        {" lines)", " rreshta)"},
        {"Requires Android 8.0+", "Kërkon Android 8.0+"},
        {"Custom ROM traces found: ", "U gjetën gjurmë ROM-i të personalizuar: "},
        {" target trace(s) observed", " gjurmë u vëzhguan"},
        {"Could not capture a heap snapshot (", "Nuk u kap dot një pamje e heap-it ("},
        {" bytes", " bajtë"},
        {" Xposed module(s) and ", " module Xposed dhe "},
        {" LSPatch app(s) found", " aplikacione LSPatch u gjetën"},
        {"No Xposed modules or LSPatch metadata found", "Nuk u gjetën module Xposed ose metadata LSPatch"},
        {" apps scanned)", " aplikacione u skanuan)"},
        {"Xposed module: ", "Modul Xposed: "},
        {"LSPatch app: ", "Aplikacion LSPatch: "},
        {" property(ies) differ from a production build", " veti ndryshojnë nga një build prodhimi"},
        {" warning(s)", " paralajmërime"},
        {"Suspicious content: ", "Përmbajtje e dyshimtë: "},
        {"Looks normal: ", "Duket normal: "},
        {"Differs from system property: ", "Ndryshon nga vetia e sistemit: "},
        {"Could not determine (", "Nuk u përcaktua ("},
        {"Kernel build year ", "Viti i build-it të kernel-it "},
        {", security patch date unavailable", ", data e përditësimit të sigurisë nuk ka"},
        {" vs security patch year ", " kundrejt vitit të përditësimit të sigurisë "},
        {" consistent with patch year ", " në përputhje me vitin e përditësimit "},
        {"Found at: ", "U gjet në: "},
        {"Found in: ", "U gjet në: "},
        {"Found: ", "U gjet: "},
        {"Detected: ", "U zbulua: "},
        {" suspicious path(s) found. First: ", " shtigje të dyshimta u gjetën. I pari: "},
        {" module(s) installed", " module të instaluara"},
        {"Signed with test-keys: ", "Nënshkruar me test-keys: "},
        {"Tags: ", "Etiketat: "},
        {"Mounted as: ", "Montuar si: "},
        {"Build type: ", "Lloji i build-it: "},
        {"Local signals suggest FAIL: ", "Sinjalet lokale sugjerojnë DËSHTIM: "},
        {"Hardware: ", "Harduer: "},
        {"Model: ", "Modeli: "},
        {"USB config: ", "Konfigurimi USB: "},
        {"Zygisk module: ", "Moduli Zygisk: "},
        {"State: ", "Gjendja: "},
        {"Knox warranty void: ", "Garancia Knox e anuluar: "},
        {"Knox fuse: ", "Siguresa Knox: "},
        {"AVB version: ", "Versioni AVB: "},
        {"MISMATCH (read from disk, bypasses PackageManager) - got ", "PA PËRPUTHJE (lexuar nga disku, anashkalon PackageManager) - u mor "},
        {"MISMATCH - expected ", "PA PËRPUTHJE - pritej "},
        {"... got ", "... u mor "},
        {"Signature verified (matches ", "Firma u verifikua (përputhet me "},
        {"Verified directly from APK file bytes (matches ", "U verifikua drejtpërdrejt nga bajtet e APK (përputhet me "},
        {"Could not parse certificate from ", "Nuk u analizua certifikata nga "},
        {"Package name mismatch: ", "Emri i paketës nuk përputhet: "},
        {"Hook found: ", "Hook u gjet: "},
        {"Detected class: ", "Klasa e zbuluar: "},
        {"Suspicious ClassLoader: ", "ClassLoader i dyshimtë: "},
        {"Suspicious: ", "I dyshimtë: "},
        {"Frida server detected on port ", "Serveri Frida u zbulua në portën "},
        {"Data directory looks virtualized: ", "Direktoria e të dhënave duket e virtualizuar: "},
        {" suspicious mount(s), e.g.: ", " mount i dyshimtë, p.sh.: "},
        {" - legitimate developer tools, not treated as root evidence", " - mjete legjitime zhvilluesish, nuk trajtohen si provë root"},
        {"Error: ", "Gabim: "},
        {"Scanning... ", "Duke skanuar... "},
        {" flags | Score: ", " flamuj | Rezultati: "},
        {"All checks run locally. No data sent anywhere.", "Të gjitha kontrollet ekzekutohen lokalisht. Asnjë e dhënë nuk dërgohet askund."},
        {"Tracer PID: ", "PID i gjurmuesit: "},
    };

    static {
        SQ.put("Compares the kernel build date against the claimed security patch level. A large gap can indicate a re-flashed or custom kernel, but isn't conclusive on its own - some OEMs legitimately keep older kernel builds.", "Krahason datën e build-it të kernel-it me nivelin e deklaruar të përditësimit të sigurisë. Një hendek i madh mund të tregojë kernel të ri-flashuar ose të personalizuar, por nuk është përfundimtar vetëm - disa prodhues mbajnë legjitimisht kernel më të vjetër.");
        SQ.put("Kernel Freshness", "Freskia e Kernel-it");
        SQ.put("Could not read /proc/version", "Nuk u lexua /proc/version");
        SQ.put("No date found in /proc/version", "Nuk u gjet datë në /proc/version");
        SQ.put("Could not determine", "Nuk u përcaktua");
        SQ.put("Generates a test key in the Android Keystore and checks whether the OS actually placed it in secure hardware (TEE/StrongBox). A software-only key on a device that should have hardware security is a strong tamper signal.", "Gjeneron një çelës testimi në Android Keystore dhe kontrollon nëse sistemi e vendosi realisht në harduer të sigurt (TEE/StrongBox). Një çelës vetëm-softuer në një pajisje që duhet të ketë siguri harduerike është sinjal i fortë ndërhyrjeje.");
        SQ.put("Hardware Key Attestation", "Atestimi i Çelësit Harduerik");
        SQ.put("Requires Android 6.0+", "Kërkon Android 6.0+");
        SQ.put("Keys are NOT hardware-backed (software emulated)", "Çelësat NUK mbështeten nga hardueri (emuluar me softuer)");
        SQ.put("Keys are hardware-backed (TEE/StrongBox)", "Çelësat mbështeten nga hardueri (TEE/StrongBox)");
        SQ.put("SuperUser Binary", "Skedari Binar SuperUser");
        SQ.put("The 'su' binary grants superuser access. Its presence strongly indicates root.", "Skedari 'su' jep qasje superuser. Prania e tij tregon fuqishëm root.");
        SQ.put("Not found in common paths", "Nuk u gjet në shtigjet e zakonshme");
        SQ.put("su in PATH", "su në PATH");
        SQ.put("If 'su' is in PATH, any app can easily request root access.", "Nëse 'su' është në PATH, çdo aplikacion mund të kërkojë lehtë qasje root.");
        SQ.put("Not found in PATH", "Nuk u gjet në PATH");
        SQ.put("System Path Scan", "Skanimi i Shtigjeve të Sistemit");
        SQ.put("Scans 90+ system paths for root artifacts including su binaries, Magisk, KernelSU, APatch, Xposed and more.", "Skanon mbi 90 shtigje sistemi për gjurmë root, përfshirë skedarë su, Magisk, KernelSU, APatch, Xposed e të tjera.");
        SQ.put("No suspicious paths found (90+ paths checked)", "Nuk u gjetën shtigje të dyshimta (u kontrolluan mbi 90 shtigje)");
        SQ.put("BusyBox Binary", "Skedari Binar BusyBox");
        SQ.put("BusyBox provides Unix tools often installed alongside root. Indicates root access.", "BusyBox ofron mjete Unix që shpesh instalohen bashkë me root. Tregon qasje root.");
        SQ.put("Not present", "Nuk është i pranishëm");
        SQ.put("SuperUser Exists", "SuperUser Ekziston");
        SQ.put("SuperUser/SuperSU APK in system partition confirms the device is rooted.", "APK-ja SuperUser/SuperSU në ndarjen e sistemit konfirmon se pajisja ka root.");
        SQ.put("Not in system", "Nuk është në sistem");
        SQ.put("Magisk is the most popular root solution. It provides systemless root and module support.", "Magisk është zgjidhja më e njohur e root. Ofron root pa ndryshuar sistemin (systemless) dhe mbështetje për module.");
        SQ.put("No Magisk artifacts found", "Nuk u gjetën gjurmë Magisk");
        SQ.put("Zygisk runs code in every app process. Used for advanced root hiding and modules.", "Zygisk ekzekuton kod në çdo proces aplikacioni. Përdoret për fshehje të avancuar të root dhe module.");
        SQ.put("Not detected", "Nuk u zbulua");
        SQ.put("Magisk Modules", "Modulet Magisk");
        SQ.put("Magisk modules modify system behavior. Their presence confirms Magisk is installed.", "Modulet Magisk ndryshojnë sjelljen e sistemit. Prania e tyre konfirmon se Magisk është i instaluar.");
        SQ.put("No modules found", "Nuk u gjetën module");
        SQ.put("Root Management Apps", "Aplikacionet e Menaxhimit të Root");
        SQ.put("Root management apps control which apps get root access on your device.", "Aplikacionet e menaxhimit të root kontrollojnë cilat aplikacione marrin qasje root në pajisjen tënde.");
        SQ.put("None detected", "Asnjë i zbuluar");
        SQ.put("Potentially Dangerous Apps", "Aplikacione Potencialisht të Rrezikshme");
        SQ.put("Apps like Lucky Patcher can bypass in-app purchases and modify other apps.", "Aplikacione si Lucky Patcher mund të anashkalojnë blerjet brenda aplikacionit dhe të modifikojnë aplikacione të tjera.");
        SQ.put("Root Cloaking Apps", "Aplikacione që Fshehin Root");
        SQ.put("Root cloaking apps hide root from other apps like banking apps and game anti-cheat.", "Aplikacionet që fshehin root e fshehin atë nga aplikacione të tjera si ato bankare dhe anti-cheat i lojërave.");
        SQ.put("Shamiko/MagiskHide detected", "Shamiko/MagiskHide u zbulua");
        SQ.put("Test Keys", "Çelësat e Testimit");
        SQ.put("Official Android builds use release-keys. Test-keys indicate a custom or rooted build.", "Build-et zyrtare Android përdorin release-keys. Test-keys tregojnë një build të personalizuar ose me root.");
        SQ.put("Fingerprint Check", "Kontrolli i Gjurmës së Build-it");
        SQ.put("The build fingerprint identifies the exact software on your device. Anomalies suggest modification.", "Gjurma e build-it identifikon saktësisht softuerin në pajisjen tënde. Anomalitë sugjerojnë modifikim.");
        SQ.put("Dangerous Props", "Veti të Rrezikshme");
        SQ.put("System properties like ro.debuggable=1 indicate a debug build that is easier to exploit.", "Vetitë e sistemit si ro.debuggable=1 tregojnë një build debug që shfrytëzohet më lehtë.");
        SQ.put("Could not determine (restricted on this Android version)", "Nuk u përcaktua (i kufizuar në këtë version Android)");
        SQ.put("No dangerous system properties", "Nuk ka veti të rrezikshme sistemi");
        SQ.put("Read/Write Paths", "Shtigje Lexim/Shkrim");
        SQ.put("The /system partition should be read-only. If writable, system files can be modified.", "Ndarja /system duhet të jetë vetëm për lexim. Nëse mund të shkruhet, skedarët e sistemit mund të modifikohen.");
        SQ.put("Could not determine (likely read-only)", "Nuk u përcaktua (ndoshta vetëm lexim)");
        SQ.put("SELinux Status", "Statusi i SELinux");
        SQ.put("SELinux enforces security policies. Permissive mode disables these protections.", "SELinux zbaton politikat e sigurisë. Modaliteti permissive i çaktivizon këto mbrojtje.");
        SQ.put("Could not read enforce file", "Nuk u lexua skedari enforce");
        SQ.put("Root Native Test", "Testi Nativ i Root");
        SQ.put("This test actually executes su to check if root commands work on this device. On a device with Magisk or similar, this may show a one-time root grant prompt.", "Ky test ekzekuton realisht su për të parë nëse komandat root funksionojnë në këtë pajisje. Në një pajisje me Magisk ose të ngjashme, mund të shfaqet një kërkesë njëherëshe për leje root.");
        SQ.put("su command failed or denied", "Komanda su dështoi ose u refuzua");
        SQ.put("Writable /system", "/system i Shkrueshëm");
        SQ.put("Being able to write to /system means system files can be permanently modified.", "Mundësia për të shkruar në /system do të thotë se skedarët e sistemit mund të modifikohen përgjithmonë.");
        SQ.put("Hidden su Binaries", "Skedarë su të Fshehur");
        SQ.put("Some root methods hide su in unusual locations to avoid detection.", "Disa metoda root e fshehin su në vende të pazakonta për të shmangur zbulimin.");
        SQ.put("None found", "Asnjë i gjetur");
        SQ.put("Xposed can hook and modify any app. It requires root and significantly reduces security.", "Xposed mund të lidhet (hook) dhe të modifikojë çdo aplikacion. Kërkon root dhe ul ndjeshëm sigurinë.");
        SQ.put("Found in stack trace", "U gjet në stack trace");
        SQ.put("test-keys build", "build me test-keys");
        SQ.put("Generic fingerprint", "Gjurmë gjenerike");
        SQ.put("Magisk detected", "Magisk u zbulua");
        SQ.put("Play Integrity Heuristics (Offline)", "Heuristikat e Play Integrity (Offline)");
        SQ.put("No local red flags found", "Nuk u gjetën sinjale alarmi lokale");
        SQ.put("This is NOT a real Play Integrity API verdict. The real Play Integrity API requires an internet connection to verify with Google's servers, which this app intentionally does not use. This check only approximates the result using local build signals (test-keys, build type, fingerprint, Magisk presence) and can be wrong in either direction.", "Ky NUK është një verdikt i vërtetë i Play Integrity API. Play Integrity API i vërtetë kërkon internet për verifikim me serverat e Google, që ky aplikacion nuk i përdor qëllimisht. Ky kontroll vetëm përafron rezultatin me sinjale lokale të build-it (test-keys, lloji i build-it, gjurma, prania e Magisk) dhe mund të gabojë në të dyja drejtimet.");
        SQ.put("Real device detected", "U zbulua pajisje reale");
        SQ.put("QEMU socket found", "U gjet socket QEMU");
        SQ.put("Emulator Detection", "Zbulimi i Emulatorit");
        SQ.put("Running on an emulator may indicate automated testing or analysis of your device.", "Ekzekutimi në emulator mund të tregojë testim të automatizuar ose analizë të pajisjes.");
        SQ.put("ADB Status", "Statusi i ADB");
        SQ.put("ADB allows full device access from a computer. Should be disabled for security.", "ADB lejon qasje të plotë në pajisje nga një kompjuter. Duhet çaktivizuar për siguri.");
        SQ.put("ADB is enabled", "ADB është aktiv");
        SQ.put("ADB not enabled via prop", "ADB nuk është aktiv nga vetia");
        SQ.put("Developer Options", "Opsionet e Zhvilluesit");
        SQ.put("Developer options enable debugging features that can be used to access device data.", "Opsionet e zhvilluesit aktivizojnë veçori debug që mund të përdoren për të aksesuar të dhënat e pajisjes.");
        SQ.put("ADB not in USB config", "ADB nuk është në konfigurimin USB");
        SQ.put("OTA Updates", "Përditësimet OTA");
        SQ.put("OTA updates deliver important security patches. Keeping them enabled is recommended.", "Përditësimet OTA sjellin përditësime të rëndësishme sigurie. Rekomandohet t'i mbash aktive.");
        SQ.put("OTA updates disabled", "Përditësimet OTA janë çaktivizuar");
        SQ.put("Disabled OTA updates means the device cannot receive security patches automatically.", "Përditësimet OTA të çaktivizuara do të thotë se pajisja nuk merr automatikisht përditësime sigurie.");
        SQ.put("OTA updates enabled", "Përditësimet OTA janë aktive");
        SQ.put("DenyList enabled", "DenyList është aktive");
        SQ.put("DenyList hides root from specific apps. Indicates active root hiding attempts.", "DenyList e fsheh root nga aplikacione të caktuara. Tregon përpjekje aktive për fshehje të root.");
        SQ.put("Zygisk Modules", "Modulet Zygisk");
        SQ.put("Zygisk modules inject code into apps and can bypass security checks.", "Modulet Zygisk injektojnë kod në aplikacione dhe mund të anashkalojnë kontrollet e sigurisë.");
        SQ.put("No Zygisk modules found", "Nuk u gjetën module Zygisk");
        SQ.put("KernelSU provides root at the kernel level, making it harder to detect than Magisk.", "KernelSU ofron root në nivel kernel-i, duke e bërë më të vështirë për t'u zbuluar se Magisk.");
        SQ.put("APatch is a kernel-based root solution similar to KernelSU.", "APatch është një zgjidhje root në nivel kernel-i e ngjashme me KernelSU.");
        SQ.put("Verified Boot ensures the OS hasn't been tampered with. Orange/Red means modified.", "Verified Boot siguron që sistemi nuk është ndryshuar. Portokalli/Kuq do të thotë i modifikuar.");
        SQ.put("Knox Status", "Statusi i Knox");
        SQ.put("Samsung Knox warranty bit is tripped when root is attempted. Cannot be reset.", "Biti i garancisë Samsung Knox aktivizohet kur provohet root. Nuk mund të rivendoset.");
        SQ.put("Knox not tripped or not Samsung", "Knox nuk është aktivizuar ose nuk është Samsung");
        SQ.put("Anti-Rollback Protection", "Mbrojtja Anti-Rollback");
        SQ.put("Anti-rollback protection prevents downgrading to vulnerable older OS versions.", "Mbrojtja anti-rollback pengon kthimin në versione të vjetra të cenueshme të sistemit.");
        SQ.put("Treble Support", "Mbështetja Treble");
        SQ.put("Project Treble separates vendor implementation from Android OS for faster updates.", "Project Treble ndan implementimin e prodhuesit nga sistemi Android për përditësime më të shpejta.");
        SQ.put("Project Treble enabled", "Project Treble është aktiv");
        SQ.put("Treble not enabled", "Treble nuk është aktiv");
        SQ.put("Native Capability Check", "Kontrolli i Aftësive Native");
        SQ.put("Checks Linux capabilities directly. CAP_CHOWN set indicates root-level privileges.", "Kontrollon drejtpërdrejt aftësitë Linux. CAP_CHOWN i vendosur tregon privilegje në nivel root.");
        SQ.put("Could not read capabilities", "Nuk u lexuan aftësitë");
        SQ.put("APK Signature", "Firma e APK");
        SQ.put("No signatures found", "Nuk u gjetën firma");
        SQ.put("Xposed is hooking this app: ", "Xposed po e lidh (hook) këtë aplikacion: ");
        SQ.put("XposedBridge class found", "U gjet klasa XposedBridge");
        SQ.put("XposedHelpers class found", "U gjet klasa XposedHelpers");
        SQ.put("Xposed Hook", "Hook Xposed");
        SQ.put("Xposed Hook Detected", "Hook Xposed u zbulua");
        SQ.put("Frida Detected", "Frida u zbulua");
        SQ.put("Found in process maps", "U gjet në hartat e procesit");
        SQ.put("Frida Hook", "Hook Frida");
        SQ.put("Suspicious Library", "Librari e Dyshimtë");
        SQ.put("Suspicious Libraries", "Libraritë e Dyshimta");
        SQ.put("Stack Trace Hook", "Hook në Stack Trace");
        SQ.put("No hooks detected", "Nuk u zbuluan hook-e");
        SQ.put("Raw APK Signature", "Firma e Papërpunuar e APK");
        SQ.put("No V1 (JAR) signature block found in APK file", "Nuk u gjet bllok firme V1 (JAR) në skedarin APK");
        SQ.put("Package Name", "Emri i Paketës");
        SQ.put("Debugger detected", "Debugger u zbulua");
        SQ.put("No debugger", "Pa debugger");
        SQ.put("Process Trace", "Gjurmimi i Procesit");
        SQ.put("No tracing detected", "Nuk u zbulua gjurmim");
        SQ.put("Hooking Framework", "Framework Hooking");
        SQ.put("Hooking Frameworks", "Framework-e Hooking");
        SQ.put("No Frida ports detected", "Nuk u zbuluan porta Frida");
        SQ.put("Frida Port", "Porta Frida");
        SQ.put("Virtual/Cloned Environment", "Mjedis Virtual/I Klonuar");
        SQ.put("Normal data directory", "Direktori normale e të dhënave");
        SQ.put("Could not read mount namespace", "Nuk u lexua mount namespace");
        SQ.put("No overlay/tmpfs mounts found on /system, /vendor, /product, /apex", "Nuk u gjetën mount-e overlay/tmpfs në /system, /vendor, /product, /apex");
        SQ.put("Power-User Apps", "Aplikacione për Përdorues të Avancuar");
        SQ.put("None of the common developer/power-user tools detected", "Asnjë nga mjetet e zakonshme të zhvilluesve/përdoruesve të avancuar nuk u zbulua");
        SQ.put("Manifest Integrity", "Integriteti i Manifestit");
        SQ.put("Package name modified", "Emri i paketës u ndryshua");
        SQ.put("Application is debuggable", "Aplikacioni është debuggable");
        SQ.put("allowBackup is enabled", "allowBackup është aktiv");
        SQ.put("Verified", "I verifikuar");
        SQ.put("Unknown", "E panjohur");
        SQ.put("Manufacturer", "Prodhuesi");
        SQ.put("Brand", "Marka");
        SQ.put("Model", "Modeli");
        SQ.put("Board", "Pllaka");
        SQ.put("Hardware", "Harduer");
        SQ.put("User @ Host", "Përdoruesi @ Host");
        SQ.put("User", "Përdoruesi");
        SQ.put("Device", "Pajisja");
        SQ.put("Android Version", "Versioni i Android");
        SQ.put("Security Patch", "Përditësimi i Sigurisë");
        SQ.put("Build Type", "Lloji i Build-it");
        SQ.put("Screen Lock", "Kyçja e Ekranit");
        SQ.put("Enabled", "Aktiv");
        SQ.put("Not set", "I pavendosur");
        SQ.put("CPU Architecture", "Arkitektura e CPU");
        SQ.put("Build Fingerprint", "Gjurma e Build-it");
        SQ.put("No Ads  |  No Tracking  |  Open Source", "Pa Reklama  |  Pa Gjurmim  |  Burim i Hapur");
        SQ.put("Ready to Scan", "Gati për Skanim");
        SQ.put("Tap SCAN FOR ROOT to check your device", "Shtyp SKANO PËR ROOT për të kontrolluar pajisjen");
        SQ.put("SCAN FOR ROOT", "SKANO PËR ROOT");
        SQ.put("SCAN HISTORY", "HISTORIKU I SKANIMEVE");
        SQ.put("CHECK RESULTS", "REZULTATET E KONTROLLEVE");
        SQ.put("Tap any result to learn more", "Shtyp çdo rezultat për të mësuar më shumë");
        SQ.put("No results yet. Run a scan to see details.", "Ende pa rezultate. Bëj një skanim për të parë detajet.");
        SQ.put("ANTI-TAMPER CHECKS", "KONTROLLET ANTI-NDRYSHIM");
        SQ.put("Checks if this app is being hooked or modified", "Kontrollon nëse ky aplikacion po lidhet (hook) ose po modifikohet");
        SQ.put("Running anti-tamper checks…", "Duke ekzekutuar kontrollet anti-ndryshim…");
        SQ.put("DEVICE SECURITY INFO", "INFO E SIGURISË SË PAJISJES");
        SQ.put("Reading device info…", "Duke lexuar info të pajisjes…");
        SQ.put("IMPORTANCE OF ROOT", "RËNDËSIA E ROOT");
        SQ.put("No previous scans yet.", "Ende pa skanime të mëparshme.");
        SQ.put("Android Freedom at Risk!", "Liria e Android në Rrezik!");
        SQ.put("Android is becoming a locked-down platform. Sideloading and open source apps are under threat.", "Android po kthehet në një platformë të mbyllur. Instalimi i aplikacioneve jashtë dyqanit dhe aplikacionet me burim të hapur janë nën kërcënim.");
        SQ.put("Learn more and take action \u2192", "Mëso më shumë dhe vepro →");
        SQ.put("What is Root?", "Çfarë është Root?");
        SQ.put("Rooting gives you full administrator access to your Android device. It allows you to modify system files, remove pre-installed apps, and install powerful tools that require deep system access.", "Root të jep qasje të plotë administratori në pajisjen tënde Android. Të lejon të modifikosh skedarët e sistemit, të heqësh aplikacionet e para-instaluara dhe të instalosh mjete të fuqishme që kërkojnë qasje të thellë në sistem.");
        SQ.put("Benefits of Root", "Përfitimet e Root");
        SQ.put("- Full control over your device\n- Remove bloatware and ads system-wide\n- Advanced backup and restore\n- Custom ROMs and kernels\n- Better performance tweaks\n- Advanced firewall and privacy tools", "- Kontroll i plotë mbi pajisjen tënde\n- Heq aplikacionet e panevojshme dhe reklamat në të gjithë sistemin\n- Backup dhe rikthim i avancuar\n- ROM dhe kernel të personalizuar\n- Përmirësime më të mira të performancës\n- Mjete të avancuara firewall dhe privatësie");
        SQ.put("Risks of Root", "Rreziqet e Root");
        SQ.put("- Security vulnerabilities if misused\n- Malicious apps can gain full system access\n- May void your device warranty\n- Risk of bricking your device\n- Banking and payment apps may not work\n- OTA updates may fail", "- Cenueshmëri sigurie nëse përdoret keq\n- Aplikacionet keqdashëse mund të marrin qasje të plotë në sistem\n- Mund ta anulojë garancinë e pajisjes\n- Rrezik për ta bërë pajisjen të papërdorshme (brick)\n- Aplikacionet bankare dhe të pagesave mund të mos funksionojnë\n- Përditësimet OTA mund të dështojnë");
        SQ.put("Safety Tips", "Këshilla Sigurie");
        SQ.put("- Only grant root to apps you trust\n- Use Magisk for systemless root\n- Keep your device updated\n- Use a root firewall to control access\n- Regularly audit which apps have root", "- Jep root vetëm aplikacioneve që u beson\n- Përdor Magisk për root pa ndryshuar sistemin\n- Mbaje pajisjen të përditësuar\n- Përdor një firewall root për të kontrolluar qasjen\n- Kontrollo rregullisht cilat aplikacione kanë root");
        SQ.put("SCANNING...", "DUKE SKANUAR...");
        SQ.put("Scanning...", "Duke skanuar...");
        SQ.put("Running all checks on your device", "Duke ekzekutuar të gjitha kontrollet në pajisjen tënde");
        SQ.put("SCAN AGAIN", "SKANO PËRSËRI");
        SQ.put("Device is Clean", "Pajisja është e Pastër");
        SQ.put("Possible Root", "Root i Mundshëm");
        SQ.put("Root Detected!", "Root u Zbulua!");
        SQ.put("Thanks for using Advanced Root Checker!", "Faleminderit që përdor Advanced Root Checker!");
        SQ.put("If you like this app please share my GitHub project with your friends and family!\n\ngithub.com/Laert-Android/Advanced-Root-Checker\n\nHave a good day!", "Nëse të pëlqen ky aplikacion, të lutem ndaje projektin tim në GitHub me miqtë dhe familjen!\n\ngithub.com/Laert-Android/Advanced-Root-Checker\n\nGjithë të mirat!");
        SQ.put("Share", "Ndaj");
        SQ.put("Close App", "Mbyll Aplikacionin");
        SQ.put("Share via", "Ndaj përmes");
        SQ.put("Check out Advanced Root Checker - free open source root detection app for Android!\n\nhttps://github.com/Laert-Android/Advanced-Root-Checker\n\nNo ads. No tracking. Fully open source!", "Shiko Advanced Root Checker - aplikacion falas me burim të hapur për zbulimin e root në Android!\n\nhttps://github.com/Laert-Android/Advanced-Root-Checker\n\nPa reklama. Pa gjurmim. Plotësisht me burim të hapur!");
        SQ.put("PASS", "KALOI");
        SQ.put("FAIL", "DËSHTOI");
        SQ.put("SAFE", "SIGURT");
        SQ.put("WARN", "KUJDES");
        SQ.put("HIGH", "LARTË");
        SQ.put("MEDIUM", "MESME");
        SQ.put("LOW", "ULËT");
        SQ.put("INFO", "INFO");
        SQ.put("DETECTED", "U ZBULUA");
        SQ.put("NOT DETECTED", "NUK U ZBULUA");
        SQ.put("Status: ", "Statusi: ");
        SQ.put("Detail: ", "Detaje: ");
        SQ.put("What this means:\n", "Çfarë do të thotë:\n");
        SQ.put("Settings", "Cilësimet");
        SQ.put("Language", "Gjuha");
        SQ.put("Close", "Mbyll");
        SQ.put("OK", "OK");
        SQ.put("TEE & BOOTLOADER STATUS", "STATUSI I TEE DHE BOOTLOADER");
        SQ.put("Tap a card to see how the check was done and the exact results", "Shtyp një kartë për të parë si u bë kontrolli dhe rezultatet e sakta");
        SQ.put("Running key attestation…", "Duke ekzekutuar atestimin e çelësit…");
        SQ.put("Details", "Detaje");
        SQ.put("Reason", "Arsyeja");
        SQ.put("Key Attestation", "Atestimi i Çelësit");
        SQ.put("Not available on this device", "Nuk është i disponueshëm në këtë pajisje");
        SQ.put("Certificate chain invalid", "Zinxhiri i certifikatave nuk është i vlefshëm");
        SQ.put("StrongBox protected", "I mbrojtur nga StrongBox");
        SQ.put("TEE protected", "I mbrojtur nga TEE");
        SQ.put("Software only (no secure hardware)", "Vetëm softuer (pa harduer të sigurt)");
        SQ.put("Hardware Security Level", "Niveli i Sigurisë Harduerike");
        SQ.put("Software", "Softuer");
        SQ.put("Overview", "Përmbledhje");
        SQ.put("Your device has a StrongBox secure element (dedicated security chip).", "Pajisja jote ka një element të sigurt StrongBox (çip i dedikuar sigurie).");
        SQ.put("Your device has TEE (Trusted Execution Environment) support.", "Pajisja jote mbështet TEE (Mjedisi i Besuar i Ekzekutimit).");
        SQ.put("The attestation was produced by software, not by secure hardware. This is typical for emulators and some custom ROMs.", "Atestimi u prodhua nga softueri, jo nga hardueri i sigurt. Kjo është tipike për emulatorët dhe disa ROM të personalizuara.");
        SQ.put("Hardware-isolated secure processing", "Përpunim i sigurt i izoluar në harduer");
        SQ.put("Protected key storage", "Ruajtje e mbrojtur e çelësave");
        SQ.put("Secure cryptographic operations", "Veprime kriptografike të sigurta");
        SQ.put("Attestation Details", "Detajet e Atestimit");
        SQ.put("Attestation Version", "Versioni i Atestimit");
        SQ.put("KeyMaster/KeyMint Version", "Versioni KeyMaster/KeyMint");
        SQ.put("Security Level", "Niveli i Sigurisë");
        SQ.put("KeyMaster Security Level", "Niveli i Sigurisë KeyMaster");
        SQ.put("Device Locked", "Pajisja e Kyçur");
        SQ.put("Yes", "Po");
        SQ.put("No", "Jo");
        SQ.put("Verified Boot State", "Gjendja e Verified Boot");
        SQ.put("Root of Trust", "Rrënja e Besimit");
        SQ.put("Not reported", "Nuk raportohet");
        SQ.put("Not available", "Nuk disponohet");
        SQ.put("Synchronized", "I sinkronizuar");
        SQ.put("Mismatch", "Mospërputhje");
        SQ.put("Security Patch Levels", "Nivelet e Përditësimit të Sigurisë");
        SQ.put("Status", "Statusi");
        SQ.put("System", "Sistemi");
        SQ.put("Vendor", "Prodhuesi");
        SQ.put("Boot", "Boot");
        SQ.put("The patch level shown by Android differs from the one reported by the secure hardware. This can happen when the system patch date has been spoofed.", "Niveli i përditësimit që shfaq Android ndryshon nga ai që raporton hardueri i sigurt. Kjo mund të ndodhë kur data e përditësimit të sistemit është falsifikuar.");
        SQ.put("TEE Status", "Statusi i TEE");
        SQ.put("Verification failed", "Verifikimi dështoi");
        SQ.put("Unlocked", "I zhbllokuar");
        SQ.put("Locked with a custom key (self-signed)", "I kyçur me çelës të personalizuar (vetënënshkruar)");
        SQ.put("Locked & Verified", "I kyçur dhe i verifikuar");
        SQ.put("Locked but not verified", "I kyçur por i paverifikuar");
        SQ.put("Failed", "Dështoi");
        SQ.put("Self-signed", "Vetënënshkruar");
        SQ.put("Device State", "Gjendja e Pajisjes");
        SQ.put("Security Status", "Statusi i Sigurisë");
        SQ.put("Full hardware chain of trust", "Zinxhir i plotë besimi harduerik");
        SQ.put("Boot images cryptographically verified", "Imazhet e boot-it të verifikuara kriptografikisht");
        SQ.put("System integrity protected", "Integriteti i sistemit i mbrojtur");
        SQ.put("Certificate Chain", "Zinxhiri i Certifikatave");
        SQ.put("Signatures verified", "Firmat u verifikuan");
        SQ.put("Signatures invalid", "Firmat nuk janë të vlefshme");
        SQ.put("Keymaster Version", "Versioni i Keymaster");
        SQ.put("Vendor Patch", "Përditësimi i Prodhuesit");
        SQ.put("Key Origin", "Origjina e Çelësit");
        SQ.put("Boot Key", "Çelësi i Boot-it");
        SQ.put("VBMeta Hash", "Hash-i VBMeta");
        SQ.put("Bootloader Status", "Statusi i Bootloader");
        SQ.put("Root", "Rrënja");
        SQ.put("Subject", "Subjekti");
        SQ.put("Issuer", "Lëshuesi");
        SQ.put("Valid", "E vlefshme");
        SQ.put("View Certificate Chain", "Shiko Zinxhirin e Certifikatave");
        SQ.put("How this check works", "Si funksionon ky kontroll");
        SQ.put("The app asks the Android Keystore to generate a new key together with a random 32-byte attestation challenge. The secure hardware signs a certificate chain that describes the key and the device. The app reads the attestation data from the first certificate, checks that every certificate in the chain is signed by the next one, and shows the exact values reported. Everything happens on your device and nothing is sent anywhere.", "Aplikacioni i kërkon Android Keystore të gjenerojë një çelës të ri bashkë me një sfidë atestimi të rastësishme prej 32 bajtësh. Hardueri i sigurt nënshkruan një zinxhir certifikatash që përshkruan çelësin dhe pajisjen. Aplikacioni lexon të dhënat e atestimit nga certifikata e parë, kontrollon që çdo certifikatë në zinxhir është nënshkruar nga ajo pasardhëse dhe shfaq vlerat e sakta të raportuara. Gjithçka ndodh në pajisjen tënde dhe asgjë nuk dërgohet askund.");
        SQ.put("The boot state and lock state come from the root of trust reported by the secure hardware, not by Android itself, so root-hiding tools have a much harder time faking them.", "Gjendja e boot-it dhe e kyçjes vijnë nga rrënja e besimit e raportuar nga hardueri i sigurt, jo nga vetë Android, ndaj mjetet që fshehin root e kanë shumë më të vështirë t'i falsifikojnë.");
        SQ.put("Limits: the root certificate is not compared with Google's published roots and revoked keys cannot be detected offline, so a device using a leaked or modified attestation key could still look clean.", "Kufizime: certifikata rrënjë nuk krahasohet me rrënjët e publikuara të Google dhe çelësat e revokuar nuk zbulohen offline, ndaj një pajisje që përdor një çelës atestimi të rrjedhur ose të modifikuar mund të duket ende e pastër.");
        SQ.put("Requires Android 7.0+", "Kërkon Android 7.0+");
        SQ.put("No certificate chain returned", "Nuk u kthye zinxhir certifikatash");
        SQ.put("Attestation extension not present", "Zgjatimi i atestimit nuk është i pranishëm");
        SQ.put("Reads /proc/version to find the year the kernel was built and compares it with the year of the Android security patch. A gap of two years or more is flagged.", "Lexon /proc/version për të gjetur vitin kur u ndërtua kernel-i dhe e krahason me vitin e përditësimit të sigurisë së Android. Një hendek prej dy vjetësh ose më shumë shënohet.");
        SQ.put("Generates a temporary EC key in the Android Keystore, then asks the system whether the key lives in secure hardware (TEE or StrongBox). The key is deleted afterwards.", "Gjeneron një çelës të përkohshëm EC në Android Keystore, pastaj pyet sistemin nëse çelësi ruhet në harduer të sigurt (TEE ose StrongBox). Çelësi fshihet pas kontrollit.");
        SQ.put("Checks whether a file named su exists in 8 common locations such as /system/bin, /system/xbin, /sbin and /data/local.", "Kontrollon nëse ekziston një skedar me emrin su në 8 vende të zakonshme si /system/bin, /system/xbin, /sbin dhe /data/local.");
        SQ.put("Reads the PATH environment variable and looks for an su file in each folder listed there.", "Lexon variablën e mjedisit PATH dhe kërkon një skedar su në çdo dosje të listuar aty.");
        SQ.put("Checks whether more than 90 known root-related files and folders exist, such as Magisk, KernelSU, APatch and Xposed files and su backups.", "Kontrollon nëse ekzistojnë mbi 90 skedarë dhe dosje të njohura të lidhura me root, si skedarët e Magisk, KernelSU, APatch, Xposed dhe kopjet rezervë të su.");
        SQ.put("Checks whether a busybox file exists in /system/bin, /system/xbin, /sbin or /su/xbin.", "Kontrollon nëse ekziston një skedar busybox në /system/bin, /system/xbin, /sbin ose /su/xbin.");
        SQ.put("Looks for Superuser.apk or SuperSU.apk in the system app folders.", "Kërkon Superuser.apk ose SuperSU.apk në dosjet e aplikacioneve të sistemit.");
        SQ.put("Checks for Magisk folders and files such as /sbin/.magisk, /data/adb/magisk and /data/adb/magisk.db.", "Kontrollon për dosje dhe skedarë të Magisk si /sbin/.magisk, /data/adb/magisk dhe /data/adb/magisk.db.");
        SQ.put("Looks for Zygisk files and folders (such as /data/adb/modules/.zygisk and libzygisk.so) and reads the persist.sys.zygisk system property.", "Kërkon skedarë dhe dosje të Zygisk (si /data/adb/modules/.zygisk dhe libzygisk.so) dhe lexon vetinë e sistemit persist.sys.zygisk.");
        SQ.put("Lists the folder /data/adb/modules and counts the modules inside it.", "Liston dosjen /data/adb/modules dhe numëron modulet brenda saj.");
        SQ.put("Checks whether known root manager apps (Magisk, SuperSU, KingRoot, Framaroot and others) are installed, using the package manager and their app data folders.", "Kontrollon nëse janë instaluar aplikacione të njohura të menaxhimit të root (Magisk, SuperSU, KingRoot, Framaroot e të tjera), përmes menaxherit të paketave dhe dosjeve të të dhënave të tyre.");
        SQ.put("Checks whether apps such as Lucky Patcher or GameGuardian (including renamed variants) are installed, using the package manager and their app data folders.", "Kontrollon nëse janë instaluar aplikacione si Lucky Patcher ose GameGuardian (përfshirë variantet e riemërtuara), përmes menaxherit të paketave dhe dosjeve të të dhënave të tyre.");
        SQ.put("Checks for apps that hide root (RootCloak, Xposed Installer, LSPosed Manager, Hide My Root) and for the Shamiko and MagiskHide module folders.", "Kontrollon për aplikacione që fshehin root (RootCloak, Xposed Installer, LSPosed Manager, Hide My Root) dhe për dosjet e moduleve Shamiko dhe MagiskHide.");
        SQ.put("Reads Build.TAGS. Official builds say release-keys; test-keys means the system was signed with a public development key.", "Lexon Build.TAGS. Build-et zyrtare shfaqin release-keys; test-keys do të thotë që sistemi u nënshkrua me një çelës zhvillimi publik.");
        SQ.put("Reads Build.FINGERPRINT and flags it if it contains generic, test-keys or debug.", "Lexon Build.FINGERPRINT dhe e shënon nëse përmban generic, test-keys ose debug.");
        SQ.put("Runs the getprop command and looks for ro.debuggable=1, ro.secure=0 or service.adb.root=1.", "Ekzekuton komandën getprop dhe kërkon ro.debuggable=1, ro.secure=0 ose service.adb.root=1.");
        SQ.put("Reads /proc/mounts and checks whether the /system partition is mounted read-write instead of read-only.", "Lexon /proc/mounts dhe kontrollon nëse ndarja /system është montuar me lexim-shkrim në vend të vetëm leximit.");
        SQ.put("Reads /sys/fs/selinux/enforce. The value 1 means enforcing and 0 means permissive.", "Lexon /sys/fs/selinux/enforce. Vlera 1 do të thotë enforcing dhe 0 do të thotë permissive.");
        SQ.put("Actually runs the command su -c id. If the output contains uid=0, the command ran as root.", "Ekzekuton realisht komandën su -c id. Nëse dalja përmban uid=0, komanda u ekzekutua si root.");
        SQ.put("Tries to create a small test file in /system and deletes it again. If creating it works, the partition is writable.", "Provon të krijojë një skedar të vogël testimi në /system dhe e fshin përsëri. Nëse krijimi funksionon, ndarja është e shkrueshme.");
        SQ.put("Checks unusual locations where su is sometimes hidden, such as /system/bin/.ext/.su, /system/usr/we-need-root/su-backup and /system/xbin/mu.", "Kontrollon vende të pazakonta ku su fshihet ndonjëherë, si /system/bin/.ext/.su, /system/usr/we-need-root/su-backup dhe /system/xbin/mu.");
        SQ.put("Looks for XposedBridge.jar, libxposed_art.so and the Xposed Installer data folder, and inspects a test stack trace for XposedBridge.", "Kërkon XposedBridge.jar, libxposed_art.so dhe dosjen e të dhënave të Xposed Installer, dhe inspekton një stack trace testimi për XposedBridge.");
        SQ.put("Combines local signals: a test-keys build, an eng or userdebug build type, a generic or unknown fingerprint and the Magisk folder. It is not Google's real Play Integrity verdict.", "Kombinon sinjale lokale: build me test-keys, lloj build-i eng ose userdebug, gjurmë generic ose unknown dhe dosjen e Magisk. Nuk është verdikti i vërtetë i Play Integrity i Google.");
        SQ.put("Checks the build fingerprint, the hardware name (goldfish or ranchu), the model name and the /dev/socket/qemud file.", "Kontrollon gjurmën e build-it, emrin e harduerit (goldfish ose ranchu), emrin e modelit dhe skedarin /dev/socket/qemud.");
        SQ.put("Reads the system property persist.service.adb.enable. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.", "Lexon vetinë e sistemit persist.service.adb.enable. Nëse Android bllokon qasjen te vetia, rezultati shfaqet si \"nuk u përcaktua\" dhe nuk numërohet në rezultatin përfundimtar.");
        SQ.put("Reads persist.sys.usb.config and checks whether adb is part of the USB configuration. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.", "Lexon persist.sys.usb.config dhe kontrollon nëse adb është pjesë e konfigurimit USB. Nëse Android bllokon qasjen te vetia, rezultati shfaqet si \"nuk u përcaktua\" dhe nuk numërohet në rezultatin përfundimtar.");
        SQ.put("Reads the system property ro.ota.disable. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.", "Lexon vetinë e sistemit ro.ota.disable. Nëse Android bllokon qasjen te vetia, rezultati shfaqet si \"nuk u përcaktua\" dhe nuk numërohet në rezultatin përfundimtar.");
        SQ.put("Checks for the DenyList files /data/adb/magisk/deny and /data/adb/magisk/denylist.db.", "Kontrollon për skedarët e DenyList /data/adb/magisk/deny dhe /data/adb/magisk/denylist.db.");
        SQ.put("Looks inside each module folder in /data/adb/modules for a file named zygisk.", "Kërkon në çdo dosje moduli te /data/adb/modules për një skedar me emrin zygisk.");
        SQ.put("Checks for the KernelSU files /data/adb/ksud, /data/adb/ksu and /system/bin/ksud.", "Kontrollon për skedarët e KernelSU /data/adb/ksud, /data/adb/ksu dhe /system/bin/ksud.");
        SQ.put("Checks for the APatch files /data/adb/ap, /data/adb/apatch and /data/adb/apatch/apatchd.", "Kontrollon për skedarët e APatch /data/adb/ap, /data/adb/apatch dhe /data/adb/apatch/apatchd.");
        SQ.put("Reads the system property ro.boot.verifiedbootstate. The values orange, yellow and red mean the boot chain was modified. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.", "Lexon vetinë e sistemit ro.boot.verifiedbootstate. Vlerat orange, yellow dhe red tregojnë se zinxhiri i boot-it është modifikuar. Nëse Android bllokon qasjen te vetia, rezultati shfaqet si \"nuk u përcaktua\" dhe nuk numërohet në rezultatin përfundimtar.");
        SQ.put("Reads ro.boot.warranty_bit and ro.knox.fuse_status, which Samsung devices use to record that the warranty bit was tripped. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.", "Lexon ro.boot.warranty_bit dhe ro.knox.fuse_status, që pajisjet Samsung i përdorin për të regjistruar aktivizimin e bitit të garancisë. Nëse Android bllokon qasjen te vetia, rezultati shfaqet si \"nuk u përcaktua\" dhe nuk numërohet në rezultatin përfundimtar.");
        SQ.put("Reads ro.boot.avb_version to see whether Android Verified Boot, which includes rollback protection, is present. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.", "Lexon ro.boot.avb_version për të parë nëse është i pranishëm Android Verified Boot, që përfshin mbrojtjen nga kthimi prapa. Nëse Android bllokon qasjen te vetia, rezultati shfaqet si \"nuk u përcaktua\" dhe nuk numërohet në rezultatin përfundimtar.");
        SQ.put("Reads the system property ro.treble.enabled. If Android blocks access to the property, the result is shown as \"could not be determined\" and is not counted in the score.", "Lexon vetinë e sistemit ro.treble.enabled. Nëse Android bllokon qasjen te vetia, rezultati shfaqet si \"nuk u përcaktua\" dhe nuk numërohet në rezultatin përfundimtar.");
        SQ.put("Runs cat /proc/self/status and reads CapEff, the Linux capabilities of this process. If the CAP_CHOWN bit is set, the process has root-level privileges.", "Ekzekuton cat /proc/self/status dhe lexon CapEff, aftësitë Linux të këtij procesi. Nëse bit-i CAP_CHOWN është i vendosur, procesi ka privilegje në nivel root.");
        SQ.put("Asks the package manager for this app's signing certificate, hashes it with SHA-256 and compares it with the fingerprint of the official release key.", "I kërkon menaxherit të paketave certifikatën e nënshkrimit të këtij aplikacioni, e kalon përmes SHA-256 dhe e krahason me gjurmën e çelësit zyrtar të publikimit.");
        SQ.put("Opens the installed APK file directly, reads the certificate from META-INF/*.RSA, hashes it and compares it with the official fingerprint. It does not use the package manager, so tools that spoof package manager answers cannot fool it.", "Hap drejtpërdrejt skedarin APK të instaluar, lexon certifikatën nga META-INF/*.RSA, e kalon përmes hash-it dhe e krahason me gjurmën zyrtare. Nuk përdor menaxherin e paketave, ndaj mjetet që falsifikojnë përgjigjet e tij nuk mund ta mashtrojnë.");
        SQ.put("Throws a test exception and looks in its stack trace for Xposed classes, then tries to load XposedBridge and XposedHelpers.", "Hedh një përjashtim testimi dhe kërkon në stack trace klasa të Xposed, pastaj provon të ngarkojë XposedBridge dhe XposedHelpers.");
        SQ.put("Reads /proc/self/maps (the libraries loaded into this app) and looks for frida, gum-js-loop, gmain and linjector.", "Lexon /proc/self/maps (libraritë e ngarkuara në këtë aplikacion) dhe kërkon frida, gum-js-loop, gmain dhe linjector.");
        SQ.put("Reads /proc/self/maps and looks for names of hooking, root and cheat tools (Frida, LSPosed, Zygisk, Magisk, GameGuardian, Cheat Engine and others) among the loaded libraries.", "Lexon /proc/self/maps dhe kërkon emra mjetesh hooking, root dhe cheat (Frida, LSPosed, Zygisk, Magisk, GameGuardian, Cheat Engine e të tjera) mes librarive të ngarkuara.");
        SQ.put("Inspects the current call stack for classes used by hooking frameworks such as XposedBridge, LSPosed and Substrate.", "Inspekton stack-un aktual të thirrjeve për klasa që përdorin framework-et hooking si XposedBridge, LSPosed dhe Substrate.");
        SQ.put("Compares the installed package name with the expected name com.laert.rootchecker. A repackaged copy often has a different one.", "Krahason emrin e paketës së instaluar me emrin e pritur com.laert.rootchecker. Një kopje e ripaketuar shpesh ka një emër tjetër.");
        SQ.put("Asks the system whether a debugger is connected or whether the app is waiting for one.", "I pyet sistemit nëse është lidhur një debugger ose nëse aplikacioni po pret për një të tillë.");
        SQ.put("Reads TracerPid in /proc/self/status. Any value other than 0 means another process is tracing (ptrace) this app.", "Lexon TracerPid te /proc/self/status. Çdo vlerë tjetër nga 0 do të thotë që një proces tjetër po e gjurmon (ptrace) këtë aplikacion.");
        SQ.put("Checks whether files and folders of hooking frameworks exist, such as Xposed, Substrate, LSPosed, Zygisk modules, Magisk modules and Shamiko.", "Kontrollon nëse ekzistojnë skedarë dhe dosje të framework-eve hooking, si Xposed, Substrate, LSPosed, modulet Zygisk, modulet Magisk dhe Shamiko.");
        SQ.put("Tries to load LSPatch classes and inspects the class loader name for lspatch.", "Provon të ngarkojë klasa të LSPatch dhe inspekton emrin e class loader-it për lspatch.");
        SQ.put("Tries to connect to ports 27042 and 27043 on 127.0.0.1, the default ports of frida-server.", "Provon të lidhet me portat 27042 dhe 27043 në 127.0.0.1, portat e paracaktuara të frida-server.");
        SQ.put("Looks at the app's data folder path for signs of cloning or virtual apps, such as /virtual/, parallel, multiapp and dual_.", "Shikon shtegun e dosjes së të dhënave të aplikacionit për shenja klonimi ose aplikacionesh virtuale, si /virtual/, parallel, multiapp dhe dual_.");
        SQ.put("Reads /proc/self/mountinfo and looks for overlay or tmpfs mounts on /system, /vendor, /product and /apex, and for /debug_ramdisk.", "Lexon /proc/self/mountinfo dhe kërkon mount-e overlay ose tmpfs në /system, /vendor, /product dhe /apex, si dhe /debug_ramdisk.");
        SQ.put("Asks the package manager whether Shizuku, Termux or MT Manager is installed. This is shown for information only and never counted as a root signal.", "I pyet menaxherit të paketave nëse janë instaluar Shizuku, Termux ose MT Manager. Shfaqet vetëm për informim dhe nuk numërohet kurrë si sinjal root.");
        SQ.put("Checks the package name, whether the app is marked debuggable and whether allowBackup is enabled in its manifest flags.", "Kontrollon emrin e paketës, nëse aplikacioni është shënuar si debuggable dhe nëse allowBackup është aktiv në flamujt e manifestit.");
        SQ.put("Walks up the class loader chain and looks for names containing lsposed, lspatch, xposed or zygisk.", "Ecën sipas zinxhirit të class loader-ave dhe kërkon emra që përmbajnë lsposed, lspatch, xposed ose zygisk.");
        SQ.put("Reads the app's AppComponentFactory and flags it if its name contains lspatch.", "Lexon AppComponentFactory të aplikacionit dhe e shënon nëse emri i tij përmban lspatch.");
        SQ.put("Exact result", "Rezultati i saktë");
        SQ.put("How this check was done", "Si u bë ky kontroll");
        SQ.put("What this means", "Çfarë do të thotë");
        SQ.put("Tap any result to see how it was checked and the exact result", "Shtyp çdo rezultat për të parë si u kontrollua dhe rezultatin e saktë");
        SQ.put("Tap a check to see how it was done and the exact result", "Shtyp një kontroll për të parë si u bë dhe rezultatin e saktë");
        SQ.put("This check inspects the device and reports what it finds.", "Ky kontroll inspekton pajisjen dhe raporton çfarë gjen.");
        SQ.put("Severity", "Rëndësia");
        SQ.put("Runs getprop for ro.secure, ro.debuggable, ro.build.type, ro.build.tags, ro.boot.verifiedbootstate, ro.boot.flash.locked, ro.crypto.state and ro.boot.vbmeta.device_state and compares each value with what a production phone has. It also lists USB debugging and OEM unlock as warnings. If Android blocks the properties, the result is shown as \"could not be determined\" and is not counted in the score.", "Ekzekuton getprop për ro.secure, ro.debuggable, ro.build.type, ro.build.tags, ro.boot.verifiedbootstate, ro.boot.flash.locked, ro.crypto.state dhe ro.boot.vbmeta.device_state dhe e krahason secilën vlerë me atë që ka një telefon prodhimi. Gjithashtu liston debug-un USB dhe OEM unlock si paralajmërime. Nëse Android i bllokon vetitë, rezultati shfaqet si \"nuk u përcaktua\" dhe nuk numërohet në rezultatin përfundimtar.");
        SQ.put("Runs uname -a (or reads /proc/version) and scans the text for emoji, Chinese characters, Telegram references, @mentions and names of root solutions such as KernelSU, APatch and Magisk.", "Ekzekuton uname -a (ose lexon /proc/version) dhe skanon tekstin për emoji, shkronja kineze, referenca Telegram, @përmendje dhe emra zgjidhjesh root si KernelSU, APatch dhe Magisk.");
        SQ.put("Reads /proc/self/attr/current, the SELinux context of this app, and checks that its domain is a normal app domain such as untrusted_app.", "Lexon /proc/self/attr/current, kontekstin SELinux të këtij aplikacioni, dhe kontrollon që domeni i tij është një domen normal aplikacioni si untrusted_app.");
        SQ.put("Compares what android.os.Build reports (fingerprint, model, manufacturer, Android version and security patch) with the same values read from the system properties with getprop.", "Krahason çfarë raporton android.os.Build (gjurma, modeli, prodhuesi, versioni Android dhe përditësimi i sigurisë) me të njëjtat vlera të lexuara nga vetitë e sistemit me getprop.");
        SQ.put("Reads /sys/fs/selinux/enforce, runs getenforce, checks that the SELinux filesystem is mounted and reads this app's SELinux context. If the policy blocks the reads but the app is confined as untrusted_app, enforcing is inferred.", "Lexon /sys/fs/selinux/enforce, ekzekuton getenforce, kontrollon që sistemi i skedarëve SELinux është i montuar dhe lexon kontekstin SELinux të këtij aplikacioni. Nëse politika i bllokon leximet por aplikacioni është i kufizuar si untrusted_app, nxirret përfundimi se është enforcing.");
        SQ.put("System Properties", "Vetitë e Sistemit");
        SQ.put("Kernel String Check", "Kontrolli i Tekstit të Kernel-it");
        SQ.put("Process Context", "Konteksti i Procesit");
        SQ.put("Build Spoofing", "Falsifikimi i Build-it");
        SQ.put("These properties describe how locked down the build is. A production phone normally has ro.secure=1, ro.debuggable=0, a user build with release-keys and a locked, verified bootloader.", "Këto veti përshkruajnë sa i mbyllur është build-i. Një telefon prodhimi normalisht ka ro.secure=1, ro.debuggable=0, build user me release-keys dhe bootloader të kyçur e të verifikuar.");
        SQ.put("Custom kernels sometimes carry emoji, Chinese text, Telegram links, @mentions or root-solution names in their version string. A stock kernel string has none of these.", "Kernel-et e personalizuara ndonjëherë mbajnë emoji, tekst kinez, lidhje Telegram, @përmendje ose emra zgjidhjesh root në tekstin e versionit. Teksti i një kernel-i origjinal nuk ka asnjë prej tyre.");
        SQ.put("Every process runs in an SELinux domain. A normal app runs in an untrusted_app domain. A different domain, for example one belonging to su or Magisk, means the app is running with elevated rights.", "Çdo proces ekzekutohet në një domen SELinux. Një aplikacion normal ekzekutohet në një domen untrusted_app. Një domen tjetër, p.sh. i su ose Magisk, do të thotë që aplikacioni po ekzekutohet me të drejta të ngritura.");
        SQ.put("Some tools change the values that android.os.Build reports to an app, for example to hide a modified device. The real system properties stay unchanged, so a difference between the two is a strong sign of spoofing.", "Disa mjete ndryshojnë vlerat që android.os.Build raporton te një aplikacion, p.sh. për të fshehur një pajisje të modifikuar. Vetitë reale të sistemit mbeten të pandryshuara, ndaj një dallim mes të dyjave është shenjë e fortë falsifikimi.");
        SQ.put("All security properties look like a production build", "Të gjitha vetitë e sigurisë duken si të një build prodhimi");
        SQ.put("Could not read the kernel version string", "Nuk u lexua teksti i versionit të kernel-it");
        SQ.put("Could not read the process context", "Nuk u lexua konteksti i procesit");
        SQ.put("Build values match the system properties", "Vlerat e Build përputhen me vetitë e sistemit");
        SQ.put("Enforcing (inferred: this app is confined by the policy)", "Enforcing (e nxjerrë: ky aplikacion është i kufizuar nga politika)");
        SQ.put("Emoji Scan", "Skanimi i Emoji");
        SQ.put("Chinese Characters", "Shkronja Kineze");
        SQ.put("TG Reference", "Referencë Telegram");
        SQ.put("@ Mentions", "@ Përmendje");
        SQ.put("Root-related names", "Emra të lidhur me root");
        SQ.put("Found", "U gjet");
        SQ.put("Clean", "Pastër");
        SQ.put("Context", "Konteksti");
        SQ.put("Domain", "Domeni");
        SQ.put("Match", "Përputhet");
        SQ.put("Differs", "Ndryshon");
        SQ.put("Unavailable", "Nuk disponohet");
        SQ.put("SELinux filesystem", "Sistemi i skedarëve SELinux");
        SQ.put("Active", "Aktiv");
        SQ.put("Not found", "Nuk u gjet");
        SQ.put("sysfs enforce file", "Skedari sysfs enforce");
        SQ.put("Blocked by policy", "Bllokuar nga politika");
        SQ.put("getenforce command", "Komanda getenforce");
        SQ.put("Asks the package manager for every installed app and looks in each app's metadata for the xposedmodule flag that Xposed and LSPosed modules declare, and for the lspatch entry that LSPatch adds to patched apps. This needs the permission to see all installed apps. Nothing about the apps is stored or sent.", "I kërkon menaxherit të paketave çdo aplikacion të instaluar dhe kërkon në metadata-n e secilit për flamurin xposedmodule që deklarojnë modulet Xposed dhe LSPosed, dhe për hyrjen lspatch që LSPatch u shton aplikacioneve të modifikuara. Kjo kërkon lejen për të parë të gjitha aplikacionet e instaluara. Asgjë për aplikacionet nuk ruhet ose dërgohet.");
        SQ.put("Xposed Modules", "Modulet Xposed");
        SQ.put("Xposed and LSPosed modules declare themselves in their app metadata. Installed modules mean the Xposed ecosystem is used on this device, even if the framework itself is hidden. An app patched with LSPatch carries an lspatch entry.", "Modulet Xposed dhe LSPosed e deklarojnë veten në metadata-n e aplikacionit. Modulet e instaluara tregojnë se ekosistemi Xposed përdoret në këtë pajisje, edhe nëse framework-u vetë është i fshehur. Një aplikacion i modifikuar me LSPatch mban një hyrje lspatch.");
        SQ.put("Package Metadata", "Metadata e Paketës");
        SQ.put("Apps scanned", "Aplikacione të skanuara");
        SQ.put("Starts a short-lived isolated process, which is forked from the same zygote as normal apps, and asks it to write a heap snapshot (HPROF) of itself into a pipe. The app scans the stream for the package names of root, hooking and cheat tools that earlier apps may have left in the zygote's memory. The snapshot is never saved to disk. It is experimental and low confidence: it can take several seconds, and a negative result proves nothing.", "Nis një proces të izoluar të përkohshëm, që krijohet nga i njëjti zygote si aplikacionet normale, dhe i kërkon të shkruajë në një pipe një pamje të heap-it të vet (HPROF). Aplikacioni skanon rrjedhën për emra paketash të mjeteve root, hooking dhe cheat që aplikacione të mëparshme mund të kenë lënë në memorien e zygote. Pamja nuk ruhet kurrë në disk. Është eksperimentale dhe me besueshmëri të ulët: mund të zgjasë disa sekonda, dhe një rezultat negativ nuk provon asgjë.");
        SQ.put("Zygote Heap Residue", "Mbetje në Heap të Zygote");
        SQ.put("Strings from one snapshot are correlated evidence. Names can be spoofed; origin and launch time are unverified. Neither a match nor a negative snapshot establishes current installation or compromise.", "Tekstet nga një pamje e vetme janë dëshmi e korreluar. Emrat mund të falsifikohen; origjina dhe koha e nisjes nuk janë të verifikuara. As një përputhje, as një pamje negative nuk provon instalimin aktual ose kompromentimin.");
        SQ.put("Requires Android 8.0+", "Kërkon Android 8.0+");
        SQ.put("No target trace observed (low confidence)", "Nuk u vëzhgua asnjë gjurmë (besueshmëri e ulët)");
        SQ.put("Traces", "Gjurmë");
        SQ.put("Trace", "Gjurmë");
        SQ.put("Snapshot", "Pamja");
        SQ.put("Coverage", "Mbulimi");
        SQ.put("Process age", "Mosha e procesit");
        SQ.put("Dump duration", "Kohëzgjatja e dump-it");
        SQ.put("GC count before dump", "Numri i GC para dump-it");
        SQ.put("Reads the full list of system properties and the build fields (display name, fingerprint, host), then looks for the names of known custom ROMs such as LineageOS, GrapheneOS, crDroid and PixelExperience. It also scans the system apps for ROM package prefixes, tries to load framework classes that only custom ROMs ship, checks for ROM platform files and the /system/addon.d recovery scripts folder, and looks for overlays named after a ROM.", "Lexon listën e plotë të vetive të sistemit dhe fushat e build-it (emri, gjurma, host-i), pastaj kërkon emrat e ROM-eve të njohura të personalizuara si LineageOS, GrapheneOS, crDroid dhe PixelExperience. Skanon edhe aplikacionet e sistemit për parashtesa paketash të ROM-eve, provon të ngarkojë klasa framework-u që i sjellin vetëm ROM-et e personalizuara, kontrollon për skedarë platforme të ROM-it dhe dosjen e skripteve të rikuperimit /system/addon.d, dhe kërkon overlay-e me emër ROM-i.");
        SQ.put("Custom ROM", "ROM i Personalizuar");
        SQ.put("Aftermarket firmware (LineageOS, GrapheneOS, crDroid and others) leaves traces in system properties, build fields, system packages, framework files and overlays. A custom ROM is not root by itself, but it usually means the bootloader was unlocked. A determined ROM can remove obvious signatures, so absence is not proof of stock firmware.", "Firmware-i i personalizuar (LineageOS, GrapheneOS, crDroid e të tjerë) lë gjurmë në vetitë e sistemit, fushat e build-it, paketat e sistemit, skedarët e framework-ut dhe overlay-et. Një ROM i personalizuar nuk është root vetvetiu, por zakonisht do të thotë që bootloader-i është zhbllokuar. Një ROM i vendosur mund t'i heqë nënshkrimet e dukshme, ndaj mungesa nuk provon se firmware-i është origjinal.");
        SQ.put("No common aftermarket firmware traces found", "Nuk u gjetën gjurmë të zakonshme firmware-i të personalizuar");
        SQ.put("Property scan", "Skanimi i vetive");
        SQ.put("Build-field scan", "Skanimi i fushave të Build");
        SQ.put("Package scan", "Skanimi i paketave");
        SQ.put("Reflection scan", "Skanimi i klasave");
        SQ.put("Platform files", "Skedarët e platformës");
        SQ.put("Recovery scripts", "Skriptet e rikuperimit");
        SQ.put("Product overlays", "Overlay-et e produktit");
        SQ.put("Properties checked", "Veti të kontrolluara");
        SQ.put("Build fields checked", "Fusha Build të kontrolluara");
        SQ.put("Packages checked", "Paketa të kontrolluara");
        SQ.put("Package visibility", "Dukshmëria e paketave");
        SQ.put("Full", "E plotë");
        SQ.put("Limited", "E kufizuar");
        SQ.put("Checks six file paths (the Sui files under /data/system/sui and the adbd files in /apex/com.android.adbd) with the stat, lstat and open system calls and shows each error code (2 means the file does not exist, 13 means access was blocked). It also scans /proc/self/mountinfo and /proc/mounts for Sui markers. Everything is done twice, in the app process and in an isolated process with another user id, because a module can hide from only one of them.", "Kontrollon gjashtë shtigje skedarësh (skedarët e Sui nën /data/system/sui dhe skedarët e adbd në /apex/com.android.adbd) me thirrjet e sistemit stat, lstat dhe open dhe shfaq secilin kod gabimi (2 do të thotë që skedari nuk ekziston, 13 do të thotë që qasja u bllokua). Skanon edhe /proc/self/mountinfo dhe /proc/mounts për shenja të Sui. Gjithçka bëhet dy herë, në procesin e aplikacionit dhe në një proces të izoluar me user id tjetër, sepse një modul mund të fshihet vetëm nga njëri.");
        SQ.put("Sui", "Sui");
        SQ.put("Sui is a Zygisk module that gives root apps the Shizuku API, so it needs root. It leaves files under /data/system/sui, a renamed adbd and a preload library in the adbd APEX, and mount entries. This check looks for them from the app process and from an isolated process, because a module can hide from one and not from the other. It cannot see other processes or measure kernel timing, so a clean result is not proof.", "Sui është një modul Zygisk që u jep aplikacioneve root API-në Shizuku, ndaj kërkon root. Lë skedarë nën /data/system/sui, një adbd të riemërtuar dhe një librari preload në APEX-in adbd, si dhe hyrje mount. Ky kontroll i kërkon nga procesi i aplikacionit dhe nga një proces i izoluar, sepse një modul mund të fshihet nga njëri dhe jo nga tjetri. Nuk i sheh proceset e tjera dhe nuk mat kohën e kernel-it, ndaj një rezultat i pastër nuk është provë.");
        SQ.put("Requires Android 5.0+", "Kërkon Android 5.0+");
        SQ.put("No Sui traces observed (partial coverage)", "Nuk u vëzhgua asnjë gjurmë Sui (mbulim i pjesshëm)");
        SQ.put("Mountinfo", "Mountinfo");
        SQ.put("Mount table", "Tabela e mount-eve");
        SQ.put("Isolated probe", "Prova e izoluar");
        SQ.put("Partial", "E pjesshme");
        SQ.put("Export report", "Eksporto raportin");
        SQ.put("Tap to export full report", "Shtyp për të eksportuar raportin e plotë");
        SQ.put("Run a scan first to create a report", "Bëj një skanim së pari për të krijuar raportin");
        SQ.put("Save as file", "Ruaje si skedar");
        SQ.put("Report saved", "Raporti u ruajt");
        SQ.put("Could not save the report", "Raporti nuk u ruajt dot");
        SQ.put("No app is available to save the file", "Asnjë aplikacion nuk është i disponueshëm për ta ruajtur skedarin");
        SQ.put("Advanced Root Checker report", "Raporti i Advanced Root Checker");
        SQ.put("Version", "Versioni");
        SQ.put("Generated", "Krijuar");
        SQ.put("Summary", "Përmbledhje");
        SQ.put("Score", "Rezultati");
        SQ.put("ROOT CHECKS", "KONTROLLET E ROOT");
        SQ.put("Result", "Rezultati");
        SQ.put("How it was checked", "Si u kontrollua");
        SQ.put("TEE & BOOTLOADER (KEY ATTESTATION)", "TEE DHE BOOTLOADER (ATESTIMI I ÇELËSIT)");
        SQ.put("Key attestation was not available on this device", "Atestimi i çelësit nuk ishte i disponueshëm në këtë pajisje");
        SQ.put("This report was created on your device and nothing was sent anywhere. The Android ID is not included.", "Ky raport u krijua në pajisjen tënde dhe asgjë nuk u dërgua askund. Android ID nuk përfshihet.");
        SQ.put("Advanced Root Checker is not 100% accurate.\n\nEach check looks for one kind of sign, such as a file, a setting or a trace left by a tool. These signs are clues, not proof. That is why \"Detected\" does not always mean your phone has real root.\n\nFor example, a custom ROM, an unlocked bootloader, developer options, ADB or an Xposed module can be flagged even when the phone is not rooted.\n\nThe opposite is also true. Tools that hide root can slip past the checks, so a clean result does not prove the phone is safe.\n\nLook at how many checks were flagged and how serious they are (Low, Medium, High), and tap a check to see how it was done.", "Advanced Root Checker nuk është 100% i saktë.\n\nSecili kontroll kërkon një lloj shenje, si një skedar, një cilësim ose një gjurmë e lënë nga një mjet. Këto shenja janë tregues, jo prova. Prandaj \"U zbulua\" nuk do të thotë gjithmonë që telefoni yt ka root të vërtetë.\n\nPër shembull, një ROM i personalizuar, një bootloader i zhbllokuar, opsionet e zhvilluesit, ADB ose një modul Xposed mund të shënohen edhe kur telefoni nuk ka root.\n\nEdhe e kundërta është e vërtetë. Mjetet që fshehin root mund t'i kalojnë kontrollet, ndaj një rezultat i pastër nuk provon që telefoni është i sigurt.\n\nShiko sa kontrolle u shënuan dhe sa serioze janë (Ulët, Mesme, Lartë), dhe shtyp një kontroll për të parë si u bë.");
        SQ.put("Important: please read", "E rëndësishme: lexoje");
        SQ.put("I understand", "E kuptoj");
        SQ.put("About accuracy", "Rreth saktësisë");
        SQ.put("Reads the USB debugging setting (adb_enabled in the system settings) and the property persist.service.adb.enable. Either one being on counts as ADB enabled.", "Lexon cilësimin e USB debugging (adb_enabled te cilësimet e sistemit) dhe vetinë persist.service.adb.enable. Nëse njëra është e ndezur, ADB konsiderohet aktiv.");
        SQ.put("Reads the developer options setting (development_settings_enabled) and the property persist.sys.usb.config, and checks whether adb is part of the USB configuration.", "Lexon cilësimin e opsioneve të zhvilluesit (development_settings_enabled) dhe vetinë persist.sys.usb.config, dhe kontrollon nëse adb është pjesë e konfigurimit USB.");
        SQ.put("Compares several independent sources about ADB: the USB debugging, wireless debugging and developer options settings, the adbd service state (init.svc.adbd), the /dev/socket/adbd socket (stat error code), the JDWP control socket, the USB functions from the system USB broadcast, sys.usb.state, and a local connection to port 5555. A contradiction is counted when the sources disagree, for example adbd running while every setting is off.", "Krahason disa burime të pavarura për ADB: cilësimet USB debugging, wireless debugging dhe opsionet e zhvilluesit, gjendjen e shërbimit adbd (init.svc.adbd), soketën /dev/socket/adbd (kodi i gabimit të stat), soketën e kontrollit JDWP, funksionet USB nga transmetimi i sistemit, sys.usb.state dhe një lidhje lokale me portën 5555. Një kontradiktë numërohet kur burimet nuk përputhen, p.sh. adbd po punon ndërsa të gjitha cilësimet janë off.");
        SQ.put("Connects to 127.0.0.1 ports 27042 and 27043 (the frida-server defaults) and sends a D-Bus authentication line. A server that answers like D-Bus is reported as Frida; a port that is open with another service is reported with low confidence. Android requires the INTERNET permission even for a connection to the phone itself.", "Lidhet me portat 27042 dhe 27043 në 127.0.0.1 (të paracaktuarat e frida-server) dhe dërgon një rresht autentikimi D-Bus. Një server që përgjigjet si D-Bus raportohet si Frida; një portë e hapur me shërbim tjetër raportohet me besueshmëri të ulët. Android kërkon lejen INTERNET edhe për një lidhje me vetë telefonin.");
        SQ.put("ADB Runtime", "ADB Runtime");
        SQ.put("ADB lets a computer control the phone. This check compares several independent sources (the settings, the adbd service, its sockets and the USB state) and counts the ones that disagree with each other. A normal user can turn ADB on, and it does not give root by itself.", "ADB e lejon një kompjuter ta kontrollojë telefonin. Ky kontroll krahason disa burime të pavarura (cilësimet, shërbimin adbd, soketat e tij dhe gjendjen USB) dhe numëron ato që nuk përputhen me njëra-tjetrën. Një përdorues normal mund ta ndezë ADB, dhe ai nuk jep root vetvetiu.");
        SQ.put("ADB is enabled (USB debugging setting)", "ADB është aktiv (cilësimi USB debugging)");
        SQ.put("USB debugging is off", "USB debugging është i fikur");
        SQ.put("Developer options are on", "Opsionet e zhvilluesit janë të ndezura");
        SQ.put("Developer options are off", "Opsionet e zhvilluesit janë të fikura");
        SQ.put("ADB is active", "ADB është aktiv");
        SQ.put("ADB is not active", "ADB nuk është aktiv");
        SQ.put("Platform API", "API i platformës");
        SQ.put("USB debugging setting", "Cilësimi USB debugging");
        SQ.put("Wireless debugging setting", "Cilësimi Wireless debugging");
        SQ.put("Developer options setting", "Cilësimi i opsioneve të zhvilluesit");
        SQ.put("init socket", "Soketa init");
        SQ.put("JDWP control socket", "Soketa e kontrollit JDWP");
        SQ.put("USB runtime", "USB në punë");
        SQ.put("ADB TCP port 5555", "Porta TCP 5555 e ADB");
        SQ.put("Contradictions", "Kontradikta");
        SQ.put("Disabled", "Joaktiv");
        SQ.put("Not observed", "Nuk u vëzhgua");
        SQ.put("Present", "I pranishëm");
        SQ.put("Open", "E hapur");
        SQ.put("Present (label denied)", "I pranishëm (etiketa e refuzuar)");
        SQ.put("Present (abstract @jdwp-control: connected)", "I pranishëm (abstract @jdwp-control: i lidhur)");
        SQ.put("Could not test (no network permission)", "Nuk u testua (pa leje rrjeti)");
        SQ.put("Scanning... %d%%  (%d/%d)", "Duke skanuar... %d%%  (%d/%d)");
        SQ.put("All %d checks passed", "Të gjitha %d kontrollet kaluan");
        SQ.put("%d of %d checks flagged", "%d nga %d kontrolle u shënuan");
    }

    private Lang() {}

    public static void init(Context c) {
        SharedPreferences p = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String l = p.getString(KEY, null);
        if (l == null) {
            l = "sq".equals(Locale.getDefault().getLanguage()) ? "sq" : "en";
        }
        sq = "sq".equals(l);
    }

    public static boolean isSq() {
        return sq;
    }

    public static void set(Context c, boolean albanian) {
        sq = albanian;
        c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(KEY, albanian ? "sq" : "en").apply();
    }

    public static String t(String en) {
        if (en == null || !sq) return en;
        String r = SQ.get(en);
        if (r != null) return r;
        String out = en;
        for (int i = 0; i < PHRASES.length; i++) {
            if (out.contains(PHRASES[i][0])) {
                out = out.replace(PHRASES[i][0], PHRASES[i][1]);
            }
        }
        return out;
    }

    public static String f(String enFormat, Object... args) {
        return String.format(t(enFormat), args);
    }
}
