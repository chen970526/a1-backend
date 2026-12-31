package com.chen.a1imu;
import android.app.Activity;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.widget.*;
import android.view.ViewGroup;
import android.graphics.Color;
public class MainActivity extends Activity {
    public static TextView statusView;
    public static TextView logView;
    public static ScrollView logScroll;
    private static final StringBuilder logBuf = new StringBuilder();
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(40, 60, 40, 40);
        root.setBackgroundColor(Color.parseColor("#0a0f1c"));
        TextView title = new TextView(this);
        title.setText("A1 IMU 记录器");
        title.setTextSize(24); title.setTextColor(Color.WHITE);
        root.addView(title);
        final EditText addr = new EditText(this);
        addr.setHint("ESP32 地址，如 192.168.2.102");
        addr.setTextColor(Color.WHITE); addr.setHintTextColor(Color.GRAY);
        SharedPreferences sp = getSharedPreferences("cfg", MODE_PRIVATE);
        addr.setText(sp.getString("addr", "192.168.2.102"));
        root.addView(addr);
        Button conn = new Button(this);
        conn.setText("连接并开始服务（息屏可传）");
        root.addView(conn);
        Button stop = new Button(this);
        stop.setText("停止服务");
        root.addView(stop);
        Button batt = new Button(this);
        batt.setText("允许后台运行（电池不优化）");
        root.addView(batt);
        batt.setOnClickListener(v -> {
            try {
                Intent i = new Intent(android.provider.Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                i.setData(android.net.Uri.parse("package:" + getPackageName()));
                startActivity(i);
            } catch (Exception e) {
                startActivity(new Intent(android.provider.Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            }
        });
        statusView = new TextView(this);
        statusView.setText("未连接");
        statusView.setTextColor(Color.parseColor("#93a2c2"));
        statusView.setTextSize(16);
        root.addView(statusView);
        TextView logTitle = new TextView(this);
        logTitle.setText("日志（WS/A1帧/字节/发送错误）");
        logTitle.setTextColor(Color.parseColor("#93a2c2")); logTitle.setTextSize(13);
        root.addView(logTitle);
        logView = new TextView(this);
        logView.setTextColor(Color.parseColor("#c9d6f2")); logView.setTextSize(12);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        logScroll = new ScrollView(this);
        logScroll.addView(logView);
        root.addView(logScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        synchronized (logBuf) { logView.setText(logBuf.toString()); }
        conn.setOnClickListener(v -> {
            String a = addr.getText().toString().trim();
            sp.edit().putString("addr", a).apply();
            Intent i = new Intent(this, ImuService.class);
            i.putExtra("addr", a);
            startForegroundService(i);
            statusView.setText("服务启动中…");
        });
        stop.setOnClickListener(v -> {
            stopService(new Intent(this, ImuService.class));
            statusView.setText("已停止");
        });
        setContentView(root);
    }
    public static void setStatus(final String s) {
        if (statusView != null) statusView.post(() -> statusView.setText(s));
    }
    public static void log(String s) {
        String line = new java.text.SimpleDateFormat("HH:mm:ss.SSS", java.util.Locale.US).format(new java.util.Date()) + " " + s + "\n";
        final String text;
        synchronized (logBuf) {
            logBuf.append(line);
            if (logBuf.length() > 12000) logBuf.delete(0, logBuf.length() - 12000);
            text = logBuf.toString();
        }
        if (logView != null) logView.post(() -> {
            logView.setText(text);
            if (logScroll != null) logScroll.post(() -> logScroll.fullScroll(android.view.View.FOCUS_DOWN));
        });
    }
}
