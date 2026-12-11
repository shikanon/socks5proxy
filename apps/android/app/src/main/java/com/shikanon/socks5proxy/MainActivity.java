package com.shikanon.socks5proxy;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ResolveInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.Collator;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeMap;

import org.json.JSONArray;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final int VPN_PERMISSION = 1;
    private static final int IMPORT_PROFILE = 3;
    private static final String[] GOOGLE_APPS = {
        "com.android.chrome", "com.android.vending", "com.google.android.gms",
        "com.google.android.gsf", "com.google.android.gsf.login",
        "com.google.android.googlequicksearchbox", "com.google.android.apps.bard",
        "com.google.android.gm", "com.google.android.youtube"
    };

    private static final String[] YOUTUBE_APPS = {
        "com.google.android.youtube", "com.google.android.gms", "com.google.android.gsf",
        "com.google.android.gsf.login", "com.android.vending", "com.android.chrome",
        "com.chrome.beta", "com.chrome.dev", "com.chrome.canary"
    };

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Set<String> selected = new HashSet<>();
    private EditText server, password, tunnelServer, clientID, token, serverName, ca;
    private Spinner mode, obfs, transport, tunnelObfs;
    private CheckBox onlySelected, remember, ipv6;
    private LinearLayout proxyFields, tunnelFields;
    private TextView state;
    private Button connect, stop, appPicker;
    private String pendingConfig;
    private String message;
    private boolean wasActive;

    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            boolean active = TunnelVpnService.active;
            if (active || wasActive) message = null;
            wasActive = active;
            state.setText(message == null ? TunnelVpnService.status : message);
            connect.setEnabled(!active);
            stop.setEnabled(active);
            handler.postDelayed(this, 500);
        }
    };

    @Override public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE);
        SharedPreferences prefs = getPreferences(MODE_PRIVATE);
        Set<String> savedApps = prefs.getStringSet("apps", null);
        if (savedApps != null) selected.addAll(savedApps);
        else {
            List<String> available = new ArrayList<>(availableApps().keySet());
            for (String id : GOOGLE_APPS) {
                if (available.contains(id)) selected.add(id);
            }
        }
        selected.retainAll(availableApps().keySet());

        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        int padding = (int) (24 * getResources().getDisplayMetrics().density);
        body.setPadding(padding, padding, padding, padding);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(body);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            body.setPadding(padding + insets.getSystemWindowInsetLeft(),
                padding + insets.getSystemWindowInsetTop(),
                padding + insets.getSystemWindowInsetRight(),
                padding + insets.getSystemWindowInsetBottom());
            return insets;
        });
        setContentView(scroll);
        TextView title = label(body, "Socks5Proxy 手机代理");
        title.setTextSize(28);
        state = label(body, "未连接");
        state.setTextSize(18);
        state.setPadding(0, padding / 2, 0, padding / 2);
        mode = choice(body, "连接模式", new String[]{"现有代理节点", "完整 VPN 隧道"});
        proxyFields = column(body);
        label(proxyFields, "直接连接电脑原来使用的节点。支持 TCP 和 DNS，使用原协议的流量混淆。");
        button(proxyFields, "导入节点配置", () -> startActivityForResult(
            new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),
            IMPORT_PROFILE));
        server = field(proxyFields, "节点地址 host:port", prefs.getString("proxy_server", ""), false);
        password = field(proxyFields, "代理密码", ProfilePassword.read(prefs), true);
        remember = checkbox(proxyFields, "在此手机保存密码", prefs.getBoolean("remember", true));
        obfs = choice(proxyFields, "混淆", new String[]{"random", "simple"});
        obfs.setSelection(prefs.getInt("proxy_obfs", 0));

        tunnelFields = column(body);
        tunnelServer = field(tunnelFields, "隧道服务器 host:port", prefs.getString("server", ""), false);
        clientID = field(tunnelFields, "客户端 ID", prefs.getString("id", ""), false);
        token = field(tunnelFields, "Token（至少 32 字符）", "", true);
        serverName = field(tunnelFields, "TLS 服务器名称（可选）", prefs.getString("sni", ""), false);
        ca = field(tunnelFields, "CA 证书 PEM（私有 CA 必填）", "", false);
        ca.setSingleLine(false);
        ca.setMinLines(3);
        ca.setMaxLines(6);
        ca.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE |
            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        ca.setSaveEnabled(false);
        transport = choice(tunnelFields, "传输协议", new String[]{"quic", "tcp", "tcp-plain"});
        transport.setSelection(prefs.getInt("transport", 0));
        tunnelObfs = choice(tunnelFields, "混淆", new String[]{"none", "simple", "random"});
        tunnelObfs.setSelection(prefs.getInt("tunnel_obfs", 0));
        ipv6 = checkbox(tunnelFields, "启用 IPv6（服务端也需开启）", prefs.getBoolean("ipv6", false));
        label(tunnelFields, "完整隧道需服务端发放 Token。QUIC 和 TCP 使用 TLS；tcp-plain 为明文。");

        onlySelected = checkbox(body, "只代理选定的应用（其他应用直连）", prefs.getBoolean("app_split", true));
        appPicker = button(body, "", this::pickApps);
        onlySelected.setOnCheckedChangeListener((control, checked) -> updatePicker());
        updatePicker();
        connect = button(body, "连接 VPN", this::prepareVPN);
        stop = button(body, "断开", () -> {
            pendingConfig = null;
            message = null;
            startService(new Intent(this, TunnelVpnService.class).setAction(TunnelVpnService.STOP));
        });
        mode.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(android.widget.AdapterView<?> parent, View view, int index, long id) {
                proxyFields.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
                tunnelFields.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
            }
            @Override public void onNothingSelected(android.widget.AdapterView<?> parent) { }
        });
        mode.setSelection(prefs.getInt("mode", 0));
        if (Build.VERSION.SDK_INT >= 33 && !prefs.getBoolean("asked_notifications", false)) {
            prefs.edit().putBoolean("asked_notifications", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 2);
        }
    }

    private TreeMap<String, String> availableApps() {
        TreeMap<String, String> apps = new TreeMap<>();
        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        for (ResolveInfo app : getPackageManager().queryIntentActivities(launcher, 0)) {
            String pkg = app.activityInfo.packageName;
            if (!pkg.equals(getPackageName())) apps.put(pkg, app.loadLabel(getPackageManager()).toString());
        }
        for (String id : YOUTUBE_APPS) {
            if (apps.containsKey(id)) continue;
            try {
                apps.put(id, getPackageManager().getApplicationInfo(id, 0).loadLabel(getPackageManager()).toString());
            } catch (android.content.pm.PackageManager.NameNotFoundException ignored) { }
        }
        return apps;
    }

    private void updatePicker() {
        appPicker.setVisibility(onlySelected.isChecked() ? View.VISIBLE : View.GONE);
        appPicker.setText("选择应用（已选 " + selected.size() + " 个）");
    }

    private void pickApps() {
        TreeMap<String, String> apps = availableApps();
        List<String> packages = new ArrayList<>(apps.keySet());
        Collator sorter = Collator.getInstance(Locale.getDefault());
        packages.sort((a, b) -> sorter.compare(apps.get(a), apps.get(b)));
        String[] labels = new String[packages.size()];
        boolean[] checks = new boolean[packages.size()];
        for (int i = 0; i < packages.size(); i++) {
            String pkg = packages.get(i);
            labels[i] = apps.get(pkg) + "\n" + pkg;
            checks[i] = selected.contains(pkg);
        }
        new AlertDialog.Builder(this).setTitle("选择走代理的应用")
            .setMultiChoiceItems(labels, checks, (dialog, i, checked) -> checks[i] = checked)
            .setNegativeButton("取消", null)
            .setNeutralButton("加选 YouTube 登录应用", (dialog, unused) -> {
                for (String pkg : YOUTUBE_APPS) {
                    if (apps.containsKey(pkg)) selected.add(pkg);
                }
                updatePicker();
            })
            .setPositiveButton("确定", (dialog, unused) -> {
                selected.clear();
                for (int i = 0; i < checks.length; i++) {
                    if (checks[i]) selected.add(packages.get(i));
                }
                updatePicker();
            }).show();
    }

    private void prepareVPN() {
        try {
            selected.retainAll(availableApps().keySet());
            updatePicker();
            if (onlySelected.isChecked() && selected.isEmpty()) {
                showMessage("请先选择至少一个走代理的应用");
                return;
            }
            boolean proxy = mode.getSelectedItemPosition() == 0;
            String endpoint = (proxy ? server : tunnelServer).getText().toString().trim();
            if (endpoint.isEmpty()) {
                showMessage("请填写服务器地址和端口");
                return;
            }
            JSONObject config = new JSONObject().put("mode", proxy ? "proxy" : "tunnel")
                .put("server_addr", endpoint);
            if (onlySelected.isChecked()) config.put("apps", new JSONArray(selected));
            SharedPreferences prefs = getPreferences(MODE_PRIVATE);
            SharedPreferences.Editor edit = prefs.edit().putInt("mode", proxy ? 0 : 1)
                .putBoolean("app_split", onlySelected.isChecked()).putStringSet("apps", new HashSet<>(selected));
            if (proxy) {
                String secret = password.getText().toString();
                if (secret.isEmpty()) {
                    showMessage("请填写代理密码或导入节点配置");
                    return;
                }
                config.put("password", secret).put("obfs", obfs.getSelectedItem().toString());
                edit.putString("proxy_server", endpoint).putInt("proxy_obfs", obfs.getSelectedItemPosition())
                    .putBoolean("remember", remember.isChecked());
                ProfilePassword.write(edit, remember.isChecked() ? secret : "");
            } else {
                String id = clientID.getText().toString().trim();
                String secret = token.getText().toString().trim();
                if (id.isEmpty() || secret.length() < 32) {
                    showMessage("请填写客户端 ID 和至少 32 字符的 Token");
                    return;
                }
                String sni = serverName.getText().toString().trim();
                config.put("client_id", id).put("token", secret).put("server_name", sni)
                    .put("ca_pem", ca.getText().toString()).put("transport", transport.getSelectedItem().toString())
                    .put("ipv6", ipv6.isChecked()).put("obfs", tunnelObfs.getSelectedItem().toString());
                edit.putString("server", endpoint).putString("id", id).putString("sni", sni)
                    .putBoolean("ipv6", ipv6.isChecked()).putInt("transport", transport.getSelectedItemPosition())
                    .putInt("tunnel_obfs", tunnelObfs.getSelectedItemPosition());
            }
            edit.apply();
            pendingConfig = config.toString();
            message = null;
            Intent consent = VpnService.prepare(this);
            if (consent != null) startActivityForResult(consent, VPN_PERMISSION);
            else startVPN();
        } catch (Exception error) {
            showMessage("配置失败：" + error.getMessage());
        }
    }

    private void importProfile(Intent result) {
        if (result == null || result.getData() == null) return;
        try (InputStream input = getContentResolver().openInputStream(result.getData())) {
            if (input == null) throw new IllegalArgumentException();
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] chunk = new byte[4096];
            for (int length; (length = input.read(chunk)) != -1; ) {
                if (bytes.size() + length > 16384) throw new IllegalArgumentException();
                bytes.write(chunk, 0, length);
            }
            JSONObject profile = new JSONObject(new String(bytes.toByteArray(), StandardCharsets.UTF_8));
            String endpoint = profile.getString("server_addr").trim();
            String secret = profile.getString("password");
            String kind = profile.optString("obfs", "random");
            if (endpoint.isEmpty() || secret.isEmpty() || (!kind.equals("random") && !kind.equals("simple"))) {
                throw new IllegalArgumentException();
            }
            server.setText(endpoint);
            password.setText(secret);
            obfs.setSelection(kind.equals("random") ? 0 : 1);
            mode.setSelection(0);
            showMessage("节点已导入，可以连接");
        } catch (Exception error) {
            showMessage("无法读取节点配置，请选择 Socks5Proxy 节点 JSON 文件");
        }
    }

    private void showMessage(String text) {
        message = text;
        state.setText(text);
    }

    private void startVPN() {
        if (pendingConfig == null) return;
        startForegroundService(new Intent(this, TunnelVpnService.class).putExtra("config", pendingConfig));
        pendingConfig = null;
        token.setText("");
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == VPN_PERMISSION) {
            if (result == RESULT_OK) startVPN();
            else {
                pendingConfig = null;
                showMessage("未获得 VPN 授权");
            }
        }
        if (request == IMPORT_PROFILE && result == RESULT_OK) importProfile(data);
    }

    @Override protected void onResume() {
        super.onResume();
        handler.post(refresh);
    }

    @Override protected void onPause() {
        handler.removeCallbacks(refresh);
        super.onPause();
    }

    private LinearLayout column(LinearLayout parent) {
        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        parent.addView(column);
        return column;
    }

    private TextView label(LinearLayout parent, String value) {
        TextView view = new TextView(this);
        view.setText(value);
        parent.addView(view);
        return view;
    }

    private EditText field(LinearLayout body, String label, String value, boolean secret) {
        label(body, label);
        EditText edit = new EditText(this);
        edit.setSingleLine(true);
        edit.setInputType(InputType.TYPE_CLASS_TEXT | (secret
            ? InputType.TYPE_TEXT_VARIATION_PASSWORD : InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS));
        edit.setText(value);
        edit.setSaveEnabled(!secret);
        body.addView(edit);
        return edit;
    }

    private Spinner choice(LinearLayout body, String label, String[] values) {
        label(body, label);
        Spinner select = new Spinner(this);
        ArrayAdapter<String> adapter = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, values);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        select.setAdapter(adapter);
        body.addView(select);
        return select;
    }

    private Button button(LinearLayout body, String text, Runnable action) {
        Button button = new Button(this);
        button.setText(text);
        button.setOnClickListener(view -> action.run());
        body.addView(button);
        return button;
    }

    private CheckBox checkbox(LinearLayout body, String text, boolean checked) {
        CheckBox control = new CheckBox(this);
        control.setText(text);
        control.setChecked(checked);
        body.addView(control);
        return control;
    }
}
