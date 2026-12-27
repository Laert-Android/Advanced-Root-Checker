package com.laert.rootchecker;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.animation.AlphaAnimation;
import android.view.animation.Animation;
import android.view.animation.ScaleAnimation;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Toast;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import android.widget.TextView;

public class RootCheckerActivity extends Activity {

    private LinearLayout resultsLayout;
    private LinearLayout deviceInfoLayout;
    private LinearLayout tamperLayout;
    private volatile AttestationInfo lastAttestation;
    private volatile RootDetector.CheckResult[] lastChecks;
    private volatile AntiTamper.TamperResult[] lastTamper;
    private volatile DeviceInfo.InfoItem[] lastDevice;
    private String pendingReport;
    private static final int REQ_SAVE_REPORT = 4242;
    private static final int MENU_EXPORT = 2;
    private LinearLayout historyLayout;
    private TextView summaryTitle;
    private TextView summarySubtitle;
    private TextView scoreText;
    private LinearLayout summaryCard;
    private Button scanButton;
    private ProgressBar progressBar;
    private TextView progressText;
    private LinearLayout progressContainer;
    private Handler mainHandler;
    private SharedPreferences prefs;

    private static final int MENU_SETTINGS = 1;
    private static final int BG_PRIMARY   = 0xFF0F1923;
    private static final int BG_CARD      = 0xFF1A2733;
    private static final int TEAL_PRIMARY = 0xFF4DB6AC;
    private static final int GREEN_PASS   = 0xFF4CAF50;
    private static final int RED_FAIL     = 0xFFEF5350;
    private static final int ORANGE_WARN  = 0xFFFF9800;
    private static final int TEXT_PRIMARY = 0xFFE0F2F1;
    private static final int TEXT_SEC     = 0xFF80CBC4;
    private static final int TEXT_HINT    = 0xFF546E7A;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Lang.init(this);
        mainHandler = new Handler(Looper.getMainLooper());
        prefs = getSharedPreferences("scan_history", Context.MODE_PRIVATE);
        buildUI();
        loadTamperAndDeviceInfoInBackground();
        showAccuracyNoticeIfFirstRun();
    }

    private void buildUI() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG_PRIMARY);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(40), dp(20), dp(32));
        root.setBackgroundColor(BG_PRIMARY);

        // Title
        TextView appTitle = new TextView(this);
        appTitle.setText(Lang.t("Advanced Root Checker"));
        appTitle.setTextSize(22f);
        appTitle.setTextColor(TEAL_PRIMARY);
        appTitle.setTypeface(Typeface.DEFAULT_BOLD);
        appTitle.setGravity(Gravity.CENTER);
        root.addView(appTitle);

        TextView appSub = new TextView(this);
        appSub.setText(Lang.t("No Ads  |  No Tracking  |  Open Source"));
        appSub.setTextSize(11f);
        appSub.setTextColor(TEXT_HINT);
        appSub.setGravity(Gravity.CENTER);
        appSub.setPadding(0, dp(4), 0, dp(16));
        root.addView(appSub);

        // Keep Android Open banner
        root.addView(buildKeepOpenBanner());
        root.addView(spacer(16));

        // Summary card
        summaryCard = new LinearLayout(this);
        summaryCard.setOrientation(LinearLayout.VERTICAL);
        summaryCard.setGravity(Gravity.CENTER);
        summaryCard.setPadding(dp(20), dp(24), dp(20), dp(24));
        setRoundedBg(summaryCard, BG_CARD, 24);

        summaryTitle = new TextView(this);
        summaryTitle.setText(Lang.t("Ready to Scan"));
        summaryTitle.setTextSize(20f);
        summaryTitle.setTextColor(TEXT_PRIMARY);
        summaryTitle.setTypeface(Typeface.DEFAULT_BOLD);
        summaryTitle.setGravity(Gravity.CENTER);
        summaryCard.addView(summaryTitle);

        summarySubtitle = new TextView(this);
        summarySubtitle.setText(Lang.t("Tap SCAN FOR ROOT to check your device"));
        summarySubtitle.setTextSize(12f);
        summarySubtitle.setTextColor(TEXT_SEC);
        summarySubtitle.setGravity(Gravity.CENTER);
        summarySubtitle.setPadding(0, dp(6), 0, 0);
        summaryCard.addView(summarySubtitle);

        // Risk score
        scoreText = new TextView(this);
        scoreText.setText("");
        scoreText.setTextSize(36f);
        scoreText.setTypeface(Typeface.DEFAULT_BOLD);
        scoreText.setGravity(Gravity.CENTER);
        scoreText.setPadding(0, dp(8), 0, 0);
        summaryCard.addView(scoreText);

        root.addView(summaryCard);
        root.addView(spacer(16));

        // Progress container
        progressContainer = new LinearLayout(this);
        progressContainer.setOrientation(LinearLayout.VERTICAL);
        progressContainer.setVisibility(View.GONE);

        progressText = new TextView(this);
        progressText.setText(Lang.t("Scanning... 0%"));
        progressText.setTextSize(12f);
        progressText.setTextColor(TEAL_PRIMARY);
        progressText.setGravity(Gravity.CENTER);
        progressContainer.addView(progressText);
        progressContainer.addView(spacer(4));

        progressBar = new ProgressBar(this, null,
            android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setProgress(0);
        progressBar.setProgressTintList(
            android.content.res.ColorStateList.valueOf(TEAL_PRIMARY));
        progressContainer.addView(progressBar);
        progressContainer.addView(spacer(8));
        root.addView(progressContainer);

        // Scan button
        scanButton = new Button(this);
        scanButton.setText(Lang.t("SCAN FOR ROOT"));
        scanButton.setTextColor(BG_PRIMARY);
        scanButton.setTextSize(14f);
        scanButton.setTypeface(Typeface.DEFAULT_BOLD);
        scanButton.setAllCaps(true);
        setRoundedBg(scanButton, TEAL_PRIMARY, 50);
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(52));
        root.addView(scanButton, btnLp);
        root.addView(spacer(24));

        scanButton.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                startScan();
            }
        });

        // Scan history section
        root.addView(makeDivider(Lang.t("SCAN HISTORY")));
        root.addView(spacer(12));
        historyLayout = new LinearLayout(this);
        historyLayout.setOrientation(LinearLayout.VERTICAL);
        root.addView(historyLayout);
        loadHistory();
        root.addView(spacer(24));

        // Check results section
        root.addView(makeDivider(Lang.t("CHECK RESULTS")));
        root.addView(spacer(8));

        TextView tapHint = new TextView(this);
        tapHint.setText(Lang.t("Tap any result to see how it was checked and the exact result"));
        tapHint.setTextSize(11f);
        tapHint.setTextColor(TEXT_HINT);
        tapHint.setGravity(Gravity.CENTER);
        root.addView(tapHint);
        root.addView(spacer(8));

        resultsLayout = new LinearLayout(this);
        resultsLayout.setOrientation(LinearLayout.VERTICAL);

        TextView emptyHint = new TextView(this);
        emptyHint.setText(Lang.t("No results yet. Run a scan to see details."));
        emptyHint.setTextColor(TEXT_HINT);
        emptyHint.setTextSize(12f);
        emptyHint.setGravity(Gravity.CENTER);
        emptyHint.setPadding(0, dp(12), 0, dp(12));
        resultsLayout.addView(emptyHint);
        root.addView(resultsLayout);
        root.addView(spacer(24));

        // Anti-tamper section
        root.addView(makeDivider(Lang.t("ANTI-TAMPER CHECKS")));
        root.addView(spacer(12));

// Show anti tamper hint
        TextView tamperHint = new TextView(this);
        tamperHint.setText(Lang.t("Checks if this app is being hooked or modified") + "\n"
            + Lang.t("Tap a check to see how it was done and the exact result"));
        tamperHint.setTextSize(11f);
        tamperHint.setTextColor(TEXT_HINT);
        tamperHint.setGravity(Gravity.CENTER);
        root.addView(tamperHint);
        root.addView(spacer(8));

        tamperLayout = new LinearLayout(this);
        tamperLayout.setOrientation(LinearLayout.VERTICAL);
        root.addView(tamperLayout);
        addLoadingRow(tamperLayout, Lang.t("Running anti-tamper checks…"));

        // Device security info section
        root.addView(makeDivider(Lang.t("DEVICE SECURITY INFO")));
        root.addView(spacer(12));
        deviceInfoLayout = new LinearLayout(this);
        deviceInfoLayout.setOrientation(LinearLayout.VERTICAL);
        root.addView(deviceInfoLayout);
        addLoadingRow(deviceInfoLayout, Lang.t("Reading device info…"));
        root.addView(spacer(24));

        // Importance of root section
        root.addView(makeDivider(Lang.t("IMPORTANCE OF ROOT")));
        root.addView(spacer(12));
        root.addView(buildImportanceSection());
        root.addView(spacer(24));

        // Footer
        TextView footer = new TextView(this);
        String versionName = "";
        try {
            versionName = getPackageManager()
                .getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception ignored) {}
        footer.setText(Lang.t("All checks run locally. No data sent anywhere.") + "\nv" + versionName);
        footer.setTextColor(TEXT_HINT);
        footer.setTextSize(10f);
        footer.setGravity(Gravity.CENTER);
        root.addView(footer);

        scroll.addView(root);
        setContentView(scroll);
    }

    private void loadHistory() {
        historyLayout.removeAllViews();
        String h1 = prefs.getString("scan_1", "");
        String h2 = prefs.getString("scan_2", "");
        String h3 = prefs.getString("scan_3", "");

        if (h1.isEmpty() && h2.isEmpty() && h3.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText(Lang.t("No previous scans yet."));
            empty.setTextColor(TEXT_HINT);
            empty.setTextSize(12f);
            empty.setGravity(Gravity.CENTER);
            historyLayout.addView(empty);
            return;
        }

        if (!h3.isEmpty()) addHistoryRow(h3);
        if (!h2.isEmpty()) addHistoryRow(h2);
        if (!h1.isEmpty()) addHistoryRow(h1);
    }

    private void addHistoryRow(String entry) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(dp(16), dp(10), dp(16), dp(10));
        row.setGravity(Gravity.CENTER_VERTICAL);
        setRoundedBg(row, BG_CARD, 12);

        TextView text = new TextView(this);
        text.setText(Lang.t(entry));
        text.setTextColor(TEXT_SEC);
        text.setTextSize(12f);
        row.addView(text);

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 0, 0, dp(6));
        historyLayout.addView(row, lp);
    }

    private void saveHistory(int detected, int total, int score) {
        String h1 = prefs.getString("scan_1", "");
        String h2 = prefs.getString("scan_2", "");
        String now = new java.util.Date().toString().substring(0, 19);
        String entry = now + " | " + detected + "/" + total + " flags | Score: " + score + "/100";
        SharedPreferences.Editor editor = prefs.edit();
        editor.putString("scan_3", h2);
        editor.putString("scan_2", h1);
        editor.putString("scan_1", entry);
        editor.apply();
    }

    private LinearLayout buildKeepOpenBanner() {
        LinearLayout banner = new LinearLayout(this);
        banner.setOrientation(LinearLayout.VERTICAL);
        banner.setPadding(dp(16), dp(14), dp(16), dp(14));
        setRoundedBg(banner, 0xFF1A1A2E, 16);

        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.HORIZONTAL);
        inner.setGravity(Gravity.CENTER_VERTICAL);

        View accent = new View(this);
        accent.setBackgroundColor(ORANGE_WARN);
        LinearLayout.LayoutParams accentLp = new LinearLayout.LayoutParams(dp(4),
            LinearLayout.LayoutParams.MATCH_PARENT);
        accentLp.setMargins(0, 0, dp(12), 0);
        inner.addView(accent, accentLp);

        LinearLayout textArea = new LinearLayout(this);
        textArea.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams taLp = new LinearLayout.LayoutParams(
            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        inner.addView(textArea, taLp);

        TextView bannerTitle = new TextView(this);
        bannerTitle.setText(Lang.t("Android Freedom at Risk!"));
        bannerTitle.setTextSize(13f);
        bannerTitle.setTextColor(ORANGE_WARN);
        bannerTitle.setTypeface(Typeface.DEFAULT_BOLD);
        textArea.addView(bannerTitle);

        TextView bannerMsg = new TextView(this);
        bannerMsg.setText(Lang.t("Android is becoming a locked-down platform. " +
            "Sideloading and open source apps are under threat."));
        bannerMsg.setTextSize(11f);
        bannerMsg.setTextColor(TEXT_SEC);
        bannerMsg.setPadding(0, dp(4), 0, dp(8));
        textArea.addView(bannerMsg);

        TextView learnMore = new TextView(this);
        learnMore.setText(Lang.t("Learn more and take action \u2192"));
        learnMore.setTextSize(11f);
        learnMore.setTextColor(TEAL_PRIMARY);
        learnMore.setTypeface(Typeface.DEFAULT_BOLD);
        learnMore.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                Intent intent = new Intent(Intent.ACTION_VIEW,
                    Uri.parse("https://keepandroidopen.org/en/"));
                startActivity(intent);
            }
        });
        textArea.addView(learnMore);
        banner.addView(inner);
        return banner;
    }

    private LinearLayout buildImportanceSection() {
        LinearLayout section = new LinearLayout(this);
        section.setOrientation(LinearLayout.VERTICAL);

        addImportanceCard(section, "What is Root?",
            "Rooting gives you full administrator access to your Android device. " +
            "It allows you to modify system files, remove pre-installed apps, " +
            "and install powerful tools that require deep system access.",
            TEAL_PRIMARY, false);
        section.addView(spacer(8));

        addImportanceCard(section, "Benefits of Root",
            "- Full control over your device\n" +
            "- Remove bloatware and ads system-wide\n" +
            "- Advanced backup and restore\n" +
            "- Custom ROMs and kernels\n" +
            "- Better performance tweaks\n" +
            "- Advanced firewall and privacy tools",
            GREEN_PASS, false);
        section.addView(spacer(8));

        addImportanceCard(section, "Risks of Root",
            "- Security vulnerabilities if misused\n" +
            "- Malicious apps can gain full system access\n" +
            "- May void your device warranty\n" +
            "- Risk of bricking your device\n" +
            "- Banking and payment apps may not work\n" +
            "- OTA updates may fail",
            RED_FAIL, true);
        section.addView(spacer(8));

        addImportanceCard(section, "Safety Tips",
            "- Only grant root to apps you trust\n" +
            "- Use Magisk for systemless root\n" +
            "- Keep your device updated\n" +
            "- Use a root firewall to control access\n" +
            "- Regularly audit which apps have root",
            ORANGE_WARN, false);

        return section;
    }

    private void addImportanceCard(LinearLayout parent, String title,
            String content, int accentColor, boolean isWarning) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        setRoundedBg(card, BG_CARD, 14);

        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView dot = new TextView(this);
        dot.setText(Lang.t("\u25cf  "));
        dot.setTextColor(accentColor);
        dot.setTextSize(12f);
        titleRow.addView(dot);

        TextView titleView = new TextView(this);
        titleView.setText(Lang.t(title));
        titleView.setTextColor(accentColor);
        titleView.setTextSize(14f);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleRow.addView(titleView);
        card.addView(titleRow);

        View div = new View(this);
        div.setBackgroundColor(0xFF1E2F3D);
        LinearLayout.LayoutParams divLp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT, dp(1));
        divLp.setMargins(0, dp(8), 0, dp(8));
        card.addView(div, divLp);

        TextView contentView = new TextView(this);
        contentView.setText(Lang.t(content));
        contentView.setTextColor(TEXT_SEC);
        contentView.setTextSize(12f);
        contentView.setLineSpacing(dp(3), 1f);
        card.addView(contentView);

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT);
        parent.addView(card, lp);
    }

    private void addLoadingRow(LinearLayout parent, String text) {
        TextView loading = new TextView(this);
        loading.setText(text);
        loading.setTextColor(TEXT_HINT);
        loading.setTextSize(12f);
        loading.setGravity(Gravity.CENTER);
        loading.setPadding(0, dp(8), 0, dp(8));
        parent.addView(loading);
    }

    private void loadTamperAndDeviceInfoInBackground() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final AntiTamper antiTamper = new AntiTamper();
                final AntiTamper.TamperResult[] tamperResults = antiTamper.runAllChecks(RootCheckerActivity.this);
                final DeviceInfo.InfoItem[] deviceItems = DeviceInfo.getDeviceInfo(RootCheckerActivity.this);
                lastTamper = tamperResults;
                lastDevice = deviceItems;

                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        tamperLayout.removeAllViews();
                        for (int i = 0; i < tamperResults.length; i++) {
                            addTamperRow(tamperLayout, tamperResults[i]);
                        }
                        deviceInfoLayout.removeAllViews();
                        for (int i = 0; i < deviceItems.length; i++) {
                            addInfoRow(deviceItems[i]);
                        }
                    }
                });
            }
        }).start();
    }

    private void addInfoRow(DeviceInfo.InfoItem item) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setPadding(dp(16), dp(12), dp(16), dp(12));
        card.setGravity(Gravity.CENTER_VERTICAL);
        setRoundedBg(card, BG_CARD, 14);

        TextView dot = new TextView(this);
        dot.setText(Lang.t(" \u25cf "));
        dot.setTextSize(10f);
        dot.setTextColor(item.isWarning ? ORANGE_WARN : TEAL_PRIMARY);
        card.addView(dot);

        LinearLayout info = new LinearLayout(this);
        info.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams infoLp = new LinearLayout.LayoutParams(
            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        card.addView(info, infoLp);

        TextView label = new TextView(this);
        label.setText(Lang.t(item.label));
        label.setTextColor(TEXT_HINT);
        label.setTextSize(10f);
        label.setTypeface(Typeface.DEFAULT_BOLD);
        info.addView(label);

        TextView value = new TextView(this);
        value.setText(Lang.t(item.value));
        value.setTextColor(item.isWarning ? ORANGE_WARN : TEXT_PRIMARY);
        value.setTextSize(12f);
        info.addView(value);

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 0, 0, dp(8));
        deviceInfoLayout.addView(card, lp);
    }

    private LinearLayout makeDivider(String label) {
        LinearLayout dividerRow = new LinearLayout(this);
        dividerRow.setOrientation(LinearLayout.HORIZONTAL);
        dividerRow.setGravity(Gravity.CENTER_VERTICAL);

        View divL = new View(this);
        divL.setBackgroundColor(0xFF1E2F3D);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(0, dp(1), 1f);
        dividerRow.addView(divL, dlp);

        TextView divLabel = new TextView(this);
        divLabel.setText("  " + label + "  ");
        divLabel.setTextSize(10f);
        divLabel.setTextColor(TEXT_HINT);
        divLabel.setTypeface(Typeface.DEFAULT_BOLD);
        dividerRow.addView(divLabel);

        View divR = new View(this);
        divR.setBackgroundColor(0xFF1E2F3D);
        LinearLayout.LayoutParams drp = new LinearLayout.LayoutParams(0, dp(1), 1f);
        dividerRow.addView(divR, drp);

        return dividerRow;
    }

    private void startScan() {
        scanButton.setEnabled(false);
        setRoundedBg(scanButton, TEXT_HINT, 50);
        scanButton.setText(Lang.t("SCANNING..."));
        resultsLayout.removeAllViews();
        progressContainer.setVisibility(View.VISIBLE);
        progressBar.setProgress(0);
        setRoundedBg(summaryCard, BG_CARD, 24);
        summaryTitle.setText(Lang.t("Scanning..."));
        summaryTitle.setTextColor(TEAL_PRIMARY);
        summarySubtitle.setText(Lang.t("Running all checks on your device"));
        summarySubtitle.setTextColor(TEXT_SEC);
        scoreText.setText("");

        Thread t = new Thread(new Runnable() {
            public void run() {
                lastAttestation = AttestationInfo.collect();
                RootDetector detector = new RootDetector(RootCheckerActivity.this);
                final RootDetector.CheckResult[] checks = detector.runAllChecks();
                lastChecks = checks;
                final int total = checks.length;
                int rootCount = 0;

                for (int i = 0; i < checks.length; i++) {
                    final int progress = (int)(((float)(i+1)/total)*100);
                    final RootDetector.CheckResult check = checks[i];
                    if (check.detected) rootCount++;
                    final int idx = i + 1;

                    mainHandler.post(new Runnable() {
                        public void run() {
                            progressBar.setProgress(progress);
                            progressText.setText(Lang.f("Scanning... %d%%  (%d/%d)", progress, idx, total));
                            addResultRow(check);
                        }
                    });
                    try { Thread.sleep(150); } catch (InterruptedException e) { break; }
                }

                final int detected = rootCount;
                final int score = detector.calculateRiskScore(checks);
                mainHandler.post(new Runnable() {
                    public void run() {
                        progressContainer.setVisibility(View.GONE);
                        scanButton.setEnabled(true);
                        setRoundedBg(scanButton, TEAL_PRIMARY, 50);
                        scanButton.setText(Lang.t("SCAN AGAIN"));
                        updateSummary(detected, total, score);
                        saveHistory(detected, total, score);
                        loadHistory();
                        addExportCard();
                    }
                });
            }
        });
        t.start();
    }

    private void addResultRow(final RootDetector.CheckResult check) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setPadding(dp(16), dp(12), dp(16), dp(12));
        card.setGravity(Gravity.CENTER_VERTICAL);

        TextView pill = new TextView(this);
        pill.setText(" " + Lang.t(check.detected ? "FAIL" : "PASS") + " ");
        pill.setTextSize(9f);
        pill.setTypeface(Typeface.DEFAULT_BOLD);
        pill.setTextColor(Color.WHITE);
        pill.setGravity(Gravity.CENTER);
        setRoundedBg(pill, check.detected ? RED_FAIL : GREEN_PASS, 20);
        pill.setPadding(dp(6), dp(3), dp(6), dp(3));
        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT);
        pillLp.setMargins(0, 0, dp(10), 0);
        card.addView(pill, pillLp);

        LinearLayout info = new LinearLayout(this);
        info.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams infoLp = new LinearLayout.LayoutParams(
            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        card.addView(info, infoLp);

        LinearLayout nameRow = new LinearLayout(this);
        nameRow.setOrientation(LinearLayout.HORIZONTAL);
        nameRow.setGravity(Gravity.CENTER_VERTICAL);
        info.addView(nameRow);

        TextView name = new TextView(this);
        name.setText(Lang.t(check.name));
        name.setTextColor(TEXT_PRIMARY);
        name.setTextSize(13f);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        nameRow.addView(name);

        if (check.detected && check.severity != Severity.INFO) {
            TextView sevBadge = new TextView(this);
            sevBadge.setText(" " + Lang.t(check.severity.name()) + " ");
            sevBadge.setTextSize(8f);
            sevBadge.setTypeface(Typeface.DEFAULT_BOLD);
            sevBadge.setTextColor(Color.WHITE);
            setRoundedBg(sevBadge, severityColor(check.severity), 10);
            LinearLayout.LayoutParams sevLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
            sevLp.setMargins(dp(6), 0, 0, 0);
            nameRow.addView(sevBadge, sevLp);
        }

        TextView detail = new TextView(this);
        detail.setText(Lang.t(check.detail));
        detail.setTextColor(TEXT_SEC);
        detail.setTextSize(11f);
        info.addView(detail);

        final TextView chevron = new TextView(this);
        chevron.setText("\u25BE");
        chevron.setTextColor(TEXT_SEC);
        chevron.setTextSize(18f);
        chevron.setPadding(dp(6), 0, 0, 0);
        card.addView(chevron);

        final LinearLayout body = buildCheckBody(check.name, check.detail,
            check.explanation, check.detected, check.severity, RED_FAIL, check.rows);
        body.setVisibility(View.GONE);

        LinearLayout wrapper = new LinearLayout(this);
        wrapper.setOrientation(LinearLayout.VERTICAL);
        setRoundedBg(wrapper, BG_CARD, 14);
        wrapper.addView(card);
        wrapper.addView(body);

        card.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                boolean open = body.getVisibility() == View.VISIBLE;
                body.setVisibility(open ? View.GONE : View.VISIBLE);
                chevron.setText(open ? "\u25BE" : "\u25B4");
            }
        });

        AlphaAnimation anim = new AlphaAnimation(0f, 1f);
        anim.setDuration(200);
        wrapper.startAnimation(anim);

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 0, 0, dp(8));
        resultsLayout.addView(wrapper, lp);
    }


    private int severityColor(Severity s) {
        switch (s) {
            case HIGH: return RED_FAIL;
            case MEDIUM: return ORANGE_WARN;
            case LOW: return TEAL_PRIMARY;
            default: return TEXT_HINT;
        }
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        MenuItem export = menu.add(0, MENU_EXPORT, 0, Lang.t("Export report"));
        export.setIcon(android.R.drawable.ic_menu_save);
        export.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS);
        MenuItem item = menu.add(0, MENU_SETTINGS, 1, Lang.t("Settings"));
        item.setIcon(android.R.drawable.ic_menu_preferences);
        item.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == MENU_EXPORT) {
            exportReport();
            return true;
        }
        if (item.getItemId() == MENU_SETTINGS) {
            showSettingsDialog();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void addExportCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        setRoundedBg(card, BG_CARD, 14);

        TextView icon = new TextView(this);
        icon.setText("\u2193");
        icon.setTextColor(TEAL_PRIMARY);
        icon.setTextSize(20f);
        icon.setTypeface(Typeface.DEFAULT_BOLD);
        icon.setPadding(0, 0, dp(12), 0);
        card.addView(icon);

        TextView label = new TextView(this);
        label.setText(Lang.t("Tap to export full report"));
        label.setTextColor(TEXT_PRIMARY);
        label.setTextSize(14f);
        card.addView(label, new LinearLayout.LayoutParams(
            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView arrow = new TextView(this);
        arrow.setText("\u203A");
        arrow.setTextColor(TEXT_SEC);
        arrow.setTextSize(22f);
        card.addView(arrow);

        card.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                exportReport();
            }
        });

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(8));
        resultsLayout.addView(card, lp);
    }

    private void exportReport() {
        RootDetector.CheckResult[] checks = lastChecks;
        if (checks == null) {
            Toast.makeText(this, Lang.t("Run a scan first to create a report"),
                Toast.LENGTH_LONG).show();
            return;
        }
        final String report = ReportBuilder.build(this, checks, lastTamper, lastDevice,
            lastAttestation);
        final String fileName = "AdvancedRootChecker-report-"
            + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date()) + ".txt";

        AlertDialog.Builder builder = new AlertDialog.Builder(this);
        builder.setTitle(Lang.t("Export report"));
        builder.setItems(new String[]{Lang.t("Save as file"), Lang.t("Share")},
            new DialogInterface.OnClickListener() {
                public void onClick(DialogInterface dialog, int which) {
                    if (which == 0) {
                        pendingReport = report;
                        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                        intent.addCategory(Intent.CATEGORY_OPENABLE);
                        intent.setType("text/plain");
                        intent.putExtra(Intent.EXTRA_TITLE, fileName);
                        try {
                            startActivityForResult(intent, REQ_SAVE_REPORT);
                        } catch (Exception e) {
                            Toast.makeText(RootCheckerActivity.this,
                                Lang.t("No app is available to save the file"),
                                Toast.LENGTH_LONG).show();
                        }
                    } else {
                        Intent send = new Intent(Intent.ACTION_SEND);
                        send.setType("text/plain");
                        send.putExtra(Intent.EXTRA_SUBJECT, fileName);
                        send.putExtra(Intent.EXTRA_TEXT, report);
                        startActivity(Intent.createChooser(send, Lang.t("Share via")));
                    }
                }
            });
        builder.setNegativeButton(Lang.t("Close"), null);
        builder.show();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_SAVE_REPORT) return;
        if (resultCode == RESULT_OK && data != null && data.getData() != null
                && pendingReport != null) {
            try {
                OutputStream os = getContentResolver().openOutputStream(data.getData());
                os.write(pendingReport.getBytes("UTF-8"));
                os.close();
                Toast.makeText(this, Lang.t("Report saved"), Toast.LENGTH_LONG).show();
            } catch (Exception e) {
                Toast.makeText(this, Lang.t("Could not save the report"),
                    Toast.LENGTH_LONG).show();
            }
        }
        pendingReport = null;
    }

    private static final String NOTICE_PREFS = "settings";
    private static final String NOTICE_KEY = "accuracy_notice_seen";

    private void showAccuracyNoticeIfFirstRun() {
        if (getSharedPreferences(NOTICE_PREFS, Context.MODE_PRIVATE)
                .getBoolean(NOTICE_KEY, false)) {
            return;
        }
        showAccuracyNotice(true);
    }

    private void showAccuracyNotice(final boolean firstRun) {
        AlertDialog.Builder builder = new AlertDialog.Builder(this);
        builder.setTitle(Lang.t("Important: please read"));
        builder.setMessage(Lang.t(
            "Advanced Root Checker is not 100% accurate.\n\n" +
            "Each check looks for one kind of sign, such as a file, a setting or a trace left by a tool. " +
            "These signs are clues, not proof. That is why \"Detected\" does not always mean your phone has real root.\n\n" +
            "For example, a custom ROM, an unlocked bootloader, developer options, ADB or an Xposed module " +
            "can be flagged even when the phone is not rooted.\n\n" +
            "The opposite is also true. Tools that hide root can slip past the checks, so a clean result " +
            "does not prove the phone is safe.\n\n" +
            "Look at how many checks were flagged and how serious they are (Low, Medium, High), " +
            "and tap a check to see how it was done."));
        builder.setCancelable(!firstRun);
        builder.setPositiveButton(Lang.t(firstRun ? "I understand" : "OK"),
            new DialogInterface.OnClickListener() {
                public void onClick(DialogInterface dialog, int which) {
                    if (firstRun) {
                        getSharedPreferences(NOTICE_PREFS, Context.MODE_PRIVATE)
                            .edit().putBoolean(NOTICE_KEY, true).apply();
                    }
                }
            });
        builder.show();
    }

    private void showSettingsDialog() {
        final String[] languages = {"English", "Shqip"};
        AlertDialog.Builder builder = new AlertDialog.Builder(this);
        builder.setTitle(Lang.t("Settings") + " - " + Lang.t("Language"));
        builder.setSingleChoiceItems(languages, Lang.isSq() ? 1 : 0,
            new DialogInterface.OnClickListener() {
                public void onClick(DialogInterface dialog, int which) {
                    boolean albanian = (which == 1);
                    dialog.dismiss();
                    if (albanian != Lang.isSq()) {
                        Lang.set(RootCheckerActivity.this, albanian);
                        recreate();
                    }
                }
            });
        builder.setNeutralButton(Lang.t("About accuracy"),
            new DialogInterface.OnClickListener() {
                public void onClick(DialogInterface dialog, int which) {
                    showAccuracyNotice(false);
                }
            });
        builder.setNegativeButton(Lang.t("Close"), null);
        builder.show();
    }

    private void showExplanation(RootDetector.CheckResult check) {
        AlertDialog.Builder builder = new AlertDialog.Builder(this);
        builder.setTitle(Lang.t(check.name));
        builder.setMessage(
            Lang.t("Status: ") + Lang.t(check.detected ? "DETECTED" : "NOT DETECTED") + "\n\n" +
            Lang.t("Detail: ") + Lang.t(check.detail) + "\n\n" +
            Lang.t("What this means:\n") + Lang.t(check.explanation)
        );
        builder.setPositiveButton(Lang.t("OK"), new DialogInterface.OnClickListener() {
            public void onClick(DialogInterface dialog, int which) {
                dialog.dismiss();
            }
        });
        builder.show();
    }

    private void updateSummary(int detected, int total, int score) {
        ScaleAnimation scale = new ScaleAnimation(
            0.95f, 1f, 0.95f, 1f,
            Animation.RELATIVE_TO_SELF, 0.5f,
            Animation.RELATIVE_TO_SELF, 0.5f);
        scale.setDuration(300);
        summaryCard.startAnimation(scale);

        scoreText.setText(score + "/100");

        if (detected == 0) {
            setRoundedBg(summaryCard, 0xFF0D2B1A, 24);
            summaryTitle.setText(Lang.t("Device is Clean"));
            summaryTitle.setTextColor(GREEN_PASS);
            summarySubtitle.setText(Lang.f("All %d checks passed", total));
            summarySubtitle.setTextColor(0xFF81C784);
            scoreText.setTextColor(GREEN_PASS);
        } else if (detected <= 3) {
            setRoundedBg(summaryCard, 0xFF2B1F0D, 24);
            summaryTitle.setText(Lang.t("Possible Root"));
            summaryTitle.setTextColor(ORANGE_WARN);
            summarySubtitle.setText(Lang.f("%d of %d checks flagged", detected, total));
            summarySubtitle.setTextColor(0xFFFFCC80);
            scoreText.setTextColor(ORANGE_WARN);
        } else {
            setRoundedBg(summaryCard, 0xFF2B0D0D, 24);
            summaryTitle.setText(Lang.t("Root Detected!"));
            summaryTitle.setTextColor(RED_FAIL);
            summarySubtitle.setText(Lang.f("%d of %d checks flagged", detected, total));
            summarySubtitle.setTextColor(0xFFEF9A9A);
            scoreText.setTextColor(RED_FAIL);
        }
    }

    @Override
    public void onBackPressed() {
        AlertDialog.Builder builder = new AlertDialog.Builder(this);
        builder.setTitle(Lang.t("Thanks for using Advanced Root Checker!"));
        builder.setMessage(Lang.t(
            "If you like this app please share my " +
            "GitHub project with your friends and family!\n\n" +
            "github.com/Laert-Android/Advanced-Root-Checker\n\n" +
            "Have a good day!"));
        builder.setPositiveButton(Lang.t("Share"), new DialogInterface.OnClickListener() {
            public void onClick(DialogInterface dialog, int which) {
                Intent shareIntent = new Intent(Intent.ACTION_SEND);
                shareIntent.setType("text/plain");
                shareIntent.putExtra(Intent.EXTRA_SUBJECT, "Advanced Root Checker");
                shareIntent.putExtra(Intent.EXTRA_TEXT, Lang.t(
                    "Check out Advanced Root Checker - free open source " +
                    "root detection app for Android!\n\n" +
                    "https://github.com/Laert-Android/Advanced-Root-Checker\n\n" +
                    "No ads. No tracking. Fully open source!"));
                startActivity(Intent.createChooser(shareIntent, Lang.t("Share via")));
            }
        });
        builder.setNegativeButton(Lang.t("Close App"), new DialogInterface.OnClickListener() {
            public void onClick(DialogInterface dialog, int which) {
                dialog.dismiss();
                finish();
            }
        });
        builder.setCancelable(false);
        builder.show();
    }

    private void setRoundedBg(View view, int color, int radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(color);
        gd.setCornerRadius(dp(radiusDp));
        view.setBackground(gd);
    }

    private View spacer(int dp) {
        View v = new View(this);
        v.setMinimumHeight(dp(dp));
        return v;
    }

    private int dp(int val) {
        return (int)(val * getResources().getDisplayMetrics().density);
    }

    private static final int ST_OK = 0;
    private static final int ST_WARN = 1;
    private static final int ST_FAIL = 2;
    private static final int BG_SECTION = 0xFF121C26;
    private static final int BG_CHIP = 0xFF26343F;

    private int statusColor(int st) {
        return st == ST_OK ? GREEN_PASS : (st == ST_WARN ? ORANGE_WARN : RED_FAIL);
    }

    private void fillTeeBody(LinearLayout body, AttestationInfo a) {
        int level = a.attestationSecurityLevel;
        int status;
        String subtitle;
        if (!a.chainSignaturesValid) {
            status = ST_FAIL;
            subtitle = Lang.t("Certificate chain invalid");
        } else if (level == AttestationInfo.LEVEL_STRONGBOX) {
            status = ST_OK;
            subtitle = Lang.t("StrongBox protected");
        } else if (level == AttestationInfo.LEVEL_TEE) {
            status = ST_OK;
            subtitle = Lang.t("TEE protected");
        } else {
            status = ST_WARN;
            subtitle = Lang.t("Software only (no secure hardware)");
        }

        LinearLayout head = newSection(body, Lang.t("TEE Status"));
        addKv(head, Lang.t("Status"), subtitle, statusColor(status));

        LinearLayout lvl = newSection(body, Lang.t("Hardware Security Level"));
        addChips(lvl, new String[]{Lang.t("Software"), "TEE", "StrongBox"},
                (level >= 0 && level <= 2) ? level : -1, statusColor(status));

        LinearLayout ov = newSection(body, Lang.t("Overview"));
        if (level == AttestationInfo.LEVEL_STRONGBOX) {
            addParagraph(ov, Lang.t("Your device has a StrongBox secure element (dedicated security chip)."));
        } else if (level == AttestationInfo.LEVEL_TEE) {
            addParagraph(ov, Lang.t("Your device has TEE (Trusted Execution Environment) support."));
        } else {
            addParagraph(ov, Lang.t("The attestation was produced by software, not by secure hardware. This is typical for emulators and some custom ROMs."));
        }
        if (level >= AttestationInfo.LEVEL_TEE) {
            addCheckLine(ov, Lang.t("Hardware-isolated secure processing"), true);
            addCheckLine(ov, Lang.t("Protected key storage"), a.hardwareBacked);
            addCheckLine(ov, Lang.t("Secure cryptographic operations"), true);
        }

        LinearLayout det = newSection(body, Lang.t("Attestation Details"));
        addKv(det, Lang.t("Attestation Version"), String.valueOf(a.attestationVersion), TEXT_PRIMARY);
        addKv(det, Lang.t("KeyMaster/KeyMint Version"), String.valueOf(a.keymasterVersion), TEXT_PRIMARY);
        addKv(det, Lang.t("Security Level"), levelName(a.attestationSecurityLevel),
                level >= 1 ? GREEN_PASS : ORANGE_WARN);
        addKv(det, Lang.t("KeyMaster Security Level"), levelName(a.keymasterSecurityLevel),
                a.keymasterSecurityLevel >= 1 ? GREEN_PASS : ORANGE_WARN);
        if (a.hasRootOfTrust) {
            addKv(det, Lang.t("Device Locked"), a.deviceLocked ? Lang.t("Yes") : Lang.t("No"),
                    a.deviceLocked ? GREEN_PASS : RED_FAIL);
            addKv(det, Lang.t("Verified Boot State"), bootStateName(a.verifiedBootState),
                    a.verifiedBootState == AttestationInfo.BOOT_VERIFIED ? GREEN_PASS : RED_FAIL);
        } else {
            addKv(det, Lang.t("Root of Trust"), Lang.t("Not reported"), ORANGE_WARN);
        }

        String sysPatch = Build.VERSION.SECURITY_PATCH == null ? "" : Build.VERSION.SECURITY_PATCH;
        int sys6 = -1;
        try {
            if (sysPatch.length() >= 7) {
                sys6 = Integer.parseInt(sysPatch.substring(0, 4) + sysPatch.substring(5, 7));
            }
        } catch (Exception ignored) {}
        int patchStatus;
        String patchLabel;
        if (a.osPatchLevel <= 0 || sys6 < 0) {
            patchStatus = ST_WARN;
            patchLabel = Lang.t("Not available");
        } else if (a.osPatchLevel == sys6) {
            patchStatus = ST_OK;
            patchLabel = Lang.t("Synchronized");
        } else {
            patchStatus = ST_FAIL;
            patchLabel = Lang.t("Mismatch");
        }
        LinearLayout patch = newSection(body, Lang.t("Security Patch Levels"));
        addKv(patch, Lang.t("Status"), patchLabel, statusColor(patchStatus));
        addKv(patch, Lang.t("System"), sysPatch.isEmpty() ? Lang.t("Not available") : sysPatch, TEXT_PRIMARY);
        addKv(patch, "TEE", fmtPatch6(a.osPatchLevel), TEXT_PRIMARY);
        addKv(patch, Lang.t("Vendor"), fmtPatch8(a.vendorPatchLevel), TEXT_PRIMARY);
        addKv(patch, Lang.t("Boot"), fmtPatch8(a.bootPatchLevel), TEXT_PRIMARY);
        if (patchStatus == ST_FAIL) {
            addParagraph(patch, Lang.t("The patch level shown by Android differs from the one reported by the secure hardware. This can happen when the system patch date has been spoofed."));
        }

        addCertificateChain(body, a);
        addHowItWorks(body);
    }

    private void fillBootloaderBody(LinearLayout body, AttestationInfo a) {
        int status;
        String subtitle;
        int chipIndex;
        if (!a.hasRootOfTrust) {
            status = ST_WARN;
            subtitle = Lang.t("Not reported");
            chipIndex = -1;
        } else if (a.verifiedBootState == AttestationInfo.BOOT_FAILED) {
            status = ST_FAIL;
            subtitle = Lang.t("Verification failed");
            chipIndex = 0;
        } else if (!a.deviceLocked) {
            status = ST_FAIL;
            subtitle = Lang.t("Unlocked");
            chipIndex = 1;
        } else if (a.verifiedBootState == AttestationInfo.BOOT_SELF_SIGNED) {
            status = ST_WARN;
            subtitle = Lang.t("Locked with a custom key (self-signed)");
            chipIndex = 2;
        } else if (a.verifiedBootState == AttestationInfo.BOOT_VERIFIED) {
            status = ST_OK;
            subtitle = Lang.t("Locked & Verified");
            chipIndex = 3;
        } else {
            status = ST_FAIL;
            subtitle = Lang.t("Locked but not verified");
            chipIndex = 0;
        }

        LinearLayout head = newSection(body, Lang.t("Bootloader Status"));
        addKv(head, Lang.t("Status"), subtitle, statusColor(status));

        LinearLayout vb = newSection(body, Lang.t("Verified Boot State"));
        addChips(vb, new String[]{Lang.t("Failed"), Lang.t("Unlocked"),
                Lang.t("Self-signed"), Lang.t("Locked & Verified")}, chipIndex, statusColor(status));

        LinearLayout ds = newSection(body, Lang.t("Device State"));
        if (a.hasRootOfTrust) {
            addCheckKv(ds, "deviceLocked", a.deviceLocked ? "true" : "false", a.deviceLocked);
            addCheckKv(ds, "verifiedBootState", bootStateName(a.verifiedBootState),
                    a.verifiedBootState == AttestationInfo.BOOT_VERIFIED);
        } else {
            addKv(ds, Lang.t("Root of Trust"), Lang.t("Not reported"), ORANGE_WARN);
        }
        addCheckKv(ds, "hardwareBacked", a.hardwareBacked ? Lang.t("Yes") : Lang.t("No"), a.hardwareBacked);

        boolean verified = a.hasRootOfTrust && a.verifiedBootState == AttestationInfo.BOOT_VERIFIED;
        boolean trust = a.attestationSecurityLevel >= 1 && a.chainSignaturesValid && a.hardwareBacked;
        LinearLayout ss = newSection(body, Lang.t("Security Status"));
        addCheckLine(ss, Lang.t("Full hardware chain of trust"), trust);
        addCheckLine(ss, Lang.t("Boot images cryptographically verified"), verified);
        addCheckLine(ss, Lang.t("System integrity protected"), verified && a.deviceLocked);

        LinearLayout ka = newSection(body, Lang.t("Key Attestation"));
        addKv(ka, Lang.t("Certificate Chain"),
                a.chainSignaturesValid ? Lang.t("Signatures verified") : Lang.t("Signatures invalid"),
                a.chainSignaturesValid ? GREEN_PASS : RED_FAIL);
        addKv(ka, Lang.t("Security Level"), levelName(a.attestationSecurityLevel),
                a.attestationSecurityLevel >= 1 ? GREEN_PASS : ORANGE_WARN);
        addKv(ka, Lang.t("Attestation Version"), attestVersionName(a.attestationVersion), TEXT_PRIMARY);
        addKv(ka, Lang.t("Keymaster Version"), String.valueOf(a.keymasterVersion), TEXT_PRIMARY);
        addKv(ka, Lang.t("Android Version"), androidVersionName(a.osVersion), TEXT_PRIMARY);
        addKv(ka, Lang.t("Security Patch"), fmtPatch6(a.osPatchLevel), TEXT_PRIMARY);
        addKv(ka, Lang.t("Vendor Patch"), fmtPatch8(a.vendorPatchLevel), TEXT_PRIMARY);
        addKv(ka, Lang.t("Key Origin"), originName(a.origin), TEXT_PRIMARY);
        addHashRow(ka, Lang.t("Boot Key"), AttestationInfo.hex(a.verifiedBootKey));
        addHashRow(ka, Lang.t("VBMeta Hash"), AttestationInfo.hex(a.verifiedBootHash));

        addHowItWorks(body);
    }

    private void addCertificateChain(LinearLayout body, AttestationInfo a) {
        if (a.chain.isEmpty()) return;
        final LinearLayout chainBody = new LinearLayout(this);
        chainBody.setOrientation(LinearLayout.VERTICAL);
        chainBody.setVisibility(View.GONE);
        for (int i = 0; i < a.chain.size(); i++) {
            AttestationInfo.CertInfo c = a.chain.get(i);
            LinearLayout entry = new LinearLayout(this);
            entry.setOrientation(LinearLayout.VERTICAL);
            entry.setPadding(dp(12), dp(10), dp(12), dp(10));
            setRoundedBg(entry, BG_SECTION, 10);
            TextView head = new TextView(this);
            head.setText("#" + (i + 1) + (i == a.chain.size() - 1 ? "  (" + Lang.t("Root") + ")" : ""));
            head.setTextColor(TEAL_PRIMARY);
            head.setTextSize(12f);
            head.setTypeface(Typeface.DEFAULT_BOLD);
            entry.addView(head);
            addKv(entry, Lang.t("Subject"), cnOf(c.subject), TEXT_PRIMARY);
            addKv(entry, Lang.t("Issuer"), cnOf(c.issuer), TEXT_PRIMARY);
            addKv(entry, Lang.t("Valid"), c.validFrom + " \u2192 " + c.validTo, TEXT_PRIMARY);
            addHashRow(entry, "SHA-256", c.sha256);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.setMargins(0, dp(8), 0, 0);
            chainBody.addView(entry, lp);
        }

        final TextView toggle = new TextView(this);
        final String label = Lang.t("View Certificate Chain") + " (" + a.chain.size() + ")";
        toggle.setText(label + "  \u25BE");
        toggle.setTextColor(TEXT_PRIMARY);
        toggle.setTextSize(13f);
        toggle.setGravity(Gravity.CENTER);
        toggle.setPadding(dp(12), dp(12), dp(12), dp(12));
        setRoundedBg(toggle, 0xFF2A3B4A, 12);
        toggle.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                boolean open = chainBody.getVisibility() == View.VISIBLE;
                chainBody.setVisibility(open ? View.GONE : View.VISIBLE);
                toggle.setText(label + (open ? "  \u25BE" : "  \u25B4"));
            }
        });
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        tlp.setMargins(0, dp(8), 0, 0);
        body.addView(toggle, tlp);
        body.addView(chainBody);
    }

    private void addHowItWorks(LinearLayout body) {
        LinearLayout how = newSection(body, Lang.t("How this check works"));
        addParagraph(how, Lang.t("The app asks the Android Keystore to generate a new key together with a random 32-byte attestation challenge. The secure hardware signs a certificate chain that describes the key and the device. The app reads the attestation data from the first certificate, checks that every certificate in the chain is signed by the next one, and shows the exact values reported. Everything happens on your device and nothing is sent anywhere."));
        addParagraph(how, Lang.t("The boot state and lock state come from the root of trust reported by the secure hardware, not by Android itself, so root-hiding tools have a much harder time faking them."));
        addParagraph(how, Lang.t("Limits: the root certificate is not compared with Google's published roots and revoked keys cannot be detected offline, so a device using a leaked or modified attestation key could still look clean."));
    }

    private LinearLayout newSection(LinearLayout body, String title) {
        LinearLayout sec = new LinearLayout(this);
        sec.setOrientation(LinearLayout.VERTICAL);
        sec.setPadding(dp(14), dp(12), dp(14), dp(12));
        setRoundedBg(sec, BG_SECTION, 14);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(TEAL_PRIMARY);
        t.setTextSize(13f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, 0, 0, dp(6));
        sec.addView(t);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(8), 0, 0);
        body.addView(sec, lp);
        return sec;
    }

    private TextView addKv(LinearLayout parent, String label, String value, int valueColor) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(4), 0, dp(4));
        TextView l = new TextView(this);
        l.setText(label);
        l.setTextColor(TEXT_SEC);
        l.setTextSize(12f);
        row.addView(l, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextColor(valueColor);
        v.setTextSize(12f);
        v.setTypeface(Typeface.DEFAULT_BOLD);
        v.setGravity(Gravity.END);
        row.addView(v, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.2f));
        parent.addView(row);
        return v;
    }

    private void addCheckKv(LinearLayout parent, String label, String value, boolean ok) {
        addKv(parent, (ok ? "\u2713  " : "\u2715  ") + label, value, ok ? GREEN_PASS : RED_FAIL);
    }

    private void addCheckLine(LinearLayout parent, String text, boolean ok) {
        TextView tv = new TextView(this);
        tv.setText((ok ? "\u2713  " : "\u2715  ") + text);
        tv.setTextColor(ok ? GREEN_PASS : RED_FAIL);
        tv.setTextSize(12f);
        tv.setPadding(0, dp(3), 0, dp(3));
        parent.addView(tv);
    }

    private void addParagraph(LinearLayout parent, String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(TEXT_SEC);
        tv.setTextSize(12f);
        tv.setPadding(0, dp(3), 0, dp(3));
        parent.addView(tv);
    }

    private void addChips(LinearLayout parent, String[] labels, int active, int activeColor) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        for (int i = 0; i < labels.length; i++) {
            TextView chip = new TextView(this);
            chip.setText(labels[i]);
            chip.setTextSize(11f);
            chip.setGravity(Gravity.CENTER);
            chip.setPadding(dp(4), dp(10), dp(4), dp(10));
            boolean on = (i == active);
            chip.setTextColor(on ? BG_PRIMARY : TEXT_HINT);
            chip.setTypeface(on ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
            setRoundedBg(chip, on ? activeColor : BG_CHIP, 10);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            lp.setMargins(i == 0 ? 0 : dp(6), 0, 0, 0);
            row.addView(chip, lp);
        }
        parent.addView(row);
    }

    private void addHashRow(LinearLayout parent, String label, String hex) {
        if (hex == null || hex.isEmpty()) {
            addKv(parent, label, Lang.t("Not available"), TEXT_HINT);
            return;
        }
        final String full = hex;
        final String shortForm = hex.length() > 24 ? hex.substring(0, 24) + "\u2026" : hex;
        final TextView v = addKv(parent, label, shortForm, TEXT_PRIMARY);
        v.setTypeface(Typeface.MONOSPACE);
        v.setTextSize(10f);
        v.setOnClickListener(new View.OnClickListener() {
            private boolean expanded = false;
            public void onClick(View view) {
                expanded = !expanded;
                v.setText(expanded ? full : shortForm);
            }
        });
    }

    private String cnOf(String dn) {
        if (dn == null) return "";
        int i = dn.indexOf("CN=");
        if (i < 0) return dn;
        int end = dn.indexOf(',', i);
        return end < 0 ? dn.substring(i + 3) : dn.substring(i + 3, end);
    }

    private String levelName(int level) {
        switch (level) {
            case 0: return "SOFTWARE";
            case 1: return "TRUSTED_ENVIRONMENT";
            case 2: return "STRONGBOX";
            default: return Lang.t("Unknown");
        }
    }

    private String bootStateName(int state) {
        switch (state) {
            case 0: return "VERIFIED";
            case 1: return "SELF_SIGNED";
            case 2: return "UNVERIFIED";
            case 3: return "FAILED";
            default: return Lang.t("Unknown");
        }
    }

    private String originName(int origin) {
        switch (origin) {
            case 0: return "GENERATED";
            case 1: return "DERIVED";
            case 2: return "IMPORTED";
            case 3: return "UNKNOWN";
            case 4: return "SECURELY_IMPORTED";
            default: return Lang.t("Not available");
        }
    }

    private String attestVersionName(int v) {
        switch (v) {
            case 1: return "Keymaster 2.0";
            case 2: return "Keymaster 3.0";
            case 3: return "Keymaster 4.0";
            case 4: return "Keymaster 4.1";
            case 100: return "KeyMint 1.0";
            case 200: return "KeyMint 2.0";
            case 300: return "KeyMint 3.0";
            default: return v < 0 ? Lang.t("Not available") : String.valueOf(v);
        }
    }

    private String androidVersionName(int osVersion) {
        if (osVersion <= 0) return Lang.t("Not available");
        return (osVersion / 10000) + "." + ((osVersion / 100) % 100);
    }

    private String fmtPatch6(int v) {
        if (v <= 0) return Lang.t("Not available");
        String s = String.valueOf(v);
        if (s.length() != 6) return s;
        return s.substring(0, 4) + "-" + s.substring(4, 6);
    }

    private String fmtPatch8(int v) {
        if (v <= 0) return Lang.t("Not available");
        String s = String.valueOf(v);
        if (s.length() != 8) return s;
        return s.substring(0, 4) + "-" + s.substring(4, 6) + "-" + s.substring(6, 8);
    }

    private void addTamperRow(LinearLayout parent,
                              final AntiTamper.TamperResult result) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setPadding(dp(16), dp(12), dp(16), dp(12));
        card.setGravity(Gravity.CENTER_VERTICAL);

        TextView pill = new TextView(this);
        pill.setText(" " + Lang.t(result.detected ? "WARN" : "SAFE") + " ");
        pill.setTextSize(9f);
        pill.setTypeface(Typeface.DEFAULT_BOLD);
        pill.setTextColor(Color.WHITE);
        pill.setGravity(Gravity.CENTER);
        setRoundedBg(pill, result.detected ? ORANGE_WARN : GREEN_PASS, 20);
        pill.setPadding(dp(6), dp(3), dp(6), dp(3));
        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        pillLp.setMargins(0, 0, dp(10), 0);
        card.addView(pill, pillLp);

        LinearLayout info = new LinearLayout(this);
        info.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams infoLp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        card.addView(info, infoLp);

        LinearLayout nameRow = new LinearLayout(this);
        nameRow.setOrientation(LinearLayout.HORIZONTAL);
        nameRow.setGravity(Gravity.CENTER_VERTICAL);
        info.addView(nameRow);

        TextView name = new TextView(this);
        name.setText(Lang.t(result.name));
        name.setTextColor(TEXT_PRIMARY);
        name.setTextSize(13f);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        nameRow.addView(name);

        if (result.detected && result.severity != Severity.INFO) {
            TextView sevBadge = new TextView(this);
            sevBadge.setText(" " + Lang.t(result.severity.name()) + " ");
            sevBadge.setTextSize(8f);
            sevBadge.setTypeface(Typeface.DEFAULT_BOLD);
            sevBadge.setTextColor(Color.WHITE);
            setRoundedBg(sevBadge, severityColor(result.severity), 10);
            LinearLayout.LayoutParams sevLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
            sevLp.setMargins(dp(6), 0, 0, 0);
            nameRow.addView(sevBadge, sevLp);
        }

        TextView detail = new TextView(this);
        detail.setText(Lang.t(result.detail));
        detail.setTextColor(TEXT_SEC);
        detail.setTextSize(11f);
        info.addView(detail);

        final TextView chevron = new TextView(this);
        chevron.setText("\u25BE");
        chevron.setTextColor(TEXT_SEC);
        chevron.setTextSize(18f);
        chevron.setPadding(dp(6), 0, 0, 0);
        card.addView(chevron);

        final LinearLayout body = buildCheckBody(result.name, result.detail,
                null, result.detected, result.severity, ORANGE_WARN, null);
        body.setVisibility(View.GONE);

        LinearLayout wrapper = new LinearLayout(this);
        wrapper.setOrientation(LinearLayout.VERTICAL);
        setRoundedBg(wrapper, BG_CARD, 14);
        wrapper.addView(card);
        wrapper.addView(body);

        card.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                boolean open = body.getVisibility() == View.VISIBLE;
                body.setVisibility(open ? View.GONE : View.VISIBLE);
                chevron.setText(open ? "\u25BE" : "\u25B4");
            }
        });

        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 0, 0, dp(8));
        parent.addView(wrapper, lp);
    }

    private LinearLayout buildCheckBody(String name, String detail, String explanation,
                                        boolean detected, Severity sev, int detectedColor,
                                        java.util.List<RootDetector.CheckResult.Row> rows) {
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(12), 0, dp(12), dp(12));

        LinearLayout res = newSection(body, Lang.t("Exact result"));
        addKv(res, Lang.t("Status"), Lang.t(detected ? "DETECTED" : "NOT DETECTED"),
                detected ? detectedColor : GREEN_PASS);
        if (detected && sev != Severity.INFO) {
            addKv(res, Lang.t("Severity"), Lang.t(sev.name()), severityColor(sev));
        }
        addParagraph(res, Lang.t(detail));

        if (rows != null && !rows.isEmpty()) {
            LinearLayout det = newSection(body, Lang.t("Details"));
            for (int i = 0; i < rows.size(); i++) {
                RootDetector.CheckResult.Row r = rows.get(i);
                String label = Lang.t(r.label);
                String value = Lang.t(r.value);
                if (r.status == RootDetector.CheckResult.Row.NEUTRAL) {
                    addKv(det, label, value, TEXT_PRIMARY);
                } else if (r.status == RootDetector.CheckResult.Row.OK) {
                    addKv(det, "\u2713  " + label, value, GREEN_PASS);
                } else if (r.status == RootDetector.CheckResult.Row.WARN) {
                    addKv(det, "!  " + label, value, ORANGE_WARN);
                } else {
                    addKv(det, "\u2715  " + label, value, RED_FAIL);
                }
            }
        }

        String how = CheckDocs.howItWorks(name);
        LinearLayout h = newSection(body, Lang.t("How this check was done"));
        addParagraph(h, how != null ? Lang.t(how)
                : Lang.t("This check inspects the device and reports what it finds."));

        if (explanation != null) {
            LinearLayout w = newSection(body, Lang.t("What this means"));
            addParagraph(w, Lang.t(explanation));
        }

        AttestationInfo att = lastAttestation;
        if (att != null && att.error == null) {
            if ("Hardware Key Attestation".equals(name)) {
                fillTeeBody(body, att);
            } else if ("Verified Boot".equals(name)) {
                fillBootloaderBody(body, att);
            }
        }
        return body;
    }
}
