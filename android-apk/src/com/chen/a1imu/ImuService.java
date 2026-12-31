package com.chen.a1imu;
import android.app.*;
import android.content.Intent;
import android.hardware.*;
import android.os.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
public class ImuService extends Service implements SensorEventListener {
    private SensorManager sm;
    private volatile long calibStart; boolean recording = false, running = true;
    private final List<String> a1Buf = Collections.synchronizedList(new ArrayList<>());
    private final List<String> allA1 = Collections.synchronizedList(new ArrayList<>());
    private final List<String> buf = Collections.synchronizedList(new ArrayList<>());
    private final List<String> all = Collections.synchronizedList(new ArrayList<>());
    private float[] gyro = new float[3], acc = new float[]{0,0,9.8f};
    private long a1Count = 0;
    private volatile long rxBytes = 0, rxMsgs = 0, a1Bytes = 0, lastA1At = 0, sentMsgs = 0, sentBytes = 0, sendErr = 0, imuSent = 0;
    private volatile Socket sock;
    private long seq = 0, batchSeq = 0, lastT = 0, pingSeq = 0, pingMono = 0, pingWall = 0;
    private double rtt = -1, offset = 0;
    private OutputStream out;
    private PowerManager.WakeLock wake;
    private android.net.wifi.WifiManager.WifiLock wifiLock;
    private android.net.wifi.WifiManager.WifiLock wifiLockHigh;
    private boolean started = false;
    private String addr;
    public IBinder onBind(Intent i) { return null; }
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (started) return START_STICKY;
        started = true;
        addr = intent.getStringExtra("addr");
        NotificationChannel ch = new NotificationChannel("imu", "A1 IMU", NotificationManager.IMPORTANCE_LOW);
        getSystemService(NotificationManager.class).createNotificationChannel(ch);
        Notification n = new Notification.Builder(this, "imu")
            .setContentTitle("A1 IMU 记录中").setContentText("息屏持续传输")
            .setSmallIcon(android.R.drawable.ic_dialog_info).setOngoing(true).build();
        startForeground(1, n);
        PowerManager pm = getSystemService(PowerManager.class);
        wake = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "a1imu:lock");
        wake.setReferenceCounted(false);
        wake.acquire();
        android.net.wifi.WifiManager wm = getSystemService(android.net.wifi.WifiManager.class);
        // LOW_LATENCY only takes effect for foreground apps on Android 10+; screen-off
        // forwarding needs HIGH_PERF as well or Wi-Fi power-save drops large A1 frames.
        wifiLockHigh = wm.createWifiLock(android.net.wifi.WifiManager.WIFI_MODE_FULL_HIGH_PERF, "a1imu:wifi-high");
        wifiLockHigh.setReferenceCounted(false);
        wifiLockHigh.acquire();
        wifiLock = wm.createWifiLock(android.net.wifi.WifiManager.WIFI_MODE_FULL_LOW_LATENCY, "a1imu:wifi");
        wifiLock.setReferenceCounted(false);
        wifiLock.acquire();
        sm = getSystemService(SensorManager.class);
        sm.registerListener(this, sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER), SensorManager.SENSOR_DELAY_FASTEST, 0);
        sm.registerListener(this, sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE), SensorManager.SENSOR_DELAY_FASTEST, 0);
        MainActivity.log("service start addr=" + addr);
        new Thread(this::wsLoop).start();
        new Thread(this::flushLoop).start();
        return START_STICKY;
    }
    public void onDestroy() {
        running = false;
        if (sm != null) sm.unregisterListener(this);
        if (wake != null && wake.isHeld()) wake.release();
        if (wifiLock != null && wifiLock.isHeld()) wifiLock.release();
        if (wifiLockHigh != null && wifiLockHigh.isHeld()) wifiLockHigh.release();
        super.onDestroy();
    }
    public void onSensorChanged(SensorEvent e) {
        if (e.sensor.getType() == Sensor.TYPE_GYROSCOPE) {
            for (int i = 0; i < 3; i++) gyro[i] = (float) Math.toDegrees(e.values[i]);
            return;
        }
        if (e.sensor.getType() != Sensor.TYPE_ACCELEROMETER) return;
        acc = e.values.clone();
        if (!recording) return;
        long now = System.currentTimeMillis();
        if (now - lastT < 10) return;
        lastT = now;
        String s = String.format(Locale.US,
            "{\"seq\":%d,\"t\":%d,\"mono\":%d,\"gyro\":[%.3f,%.3f,%.3f],\"acc\":[%.3f,%.3f,%.3f]}",
            seq++, now, SystemClock.elapsedRealtime(), gyro[0], gyro[1], gyro[2], acc[0], acc[1], acc[2]);
        buf.add(s); all.add(s);
    }
    public void onAccuracyChanged(Sensor s, int a) {}
    private synchronized void sendText(String text) {
        if (out == null) return;
        try {
            byte[] p = text.getBytes(StandardCharsets.UTF_8);
            ByteArrayOutputStream f = new ByteArrayOutputStream();
            f.write(0x81);
            byte[] mask = new byte[4]; new Random().nextBytes(mask);
            if (p.length < 126) f.write(0x80 | p.length);
            else if (p.length < 65536) { f.write(0x80 | 126); f.write(p.length >> 8); f.write(p.length); }
            else { f.write(0x80 | 127); for (int i = 7; i >= 0; i--) f.write((int) ((long) p.length >> (8 * i))); }
            f.write(mask);
            for (int i = 0; i < p.length; i++) f.write(p[i] ^ mask[i % 4]);
            out.write(f.toByteArray()); out.flush();
            sentMsgs++; sentBytes += p.length;
        } catch (Exception e) {
            sendErr++;
            MainActivity.log("SEND ERROR #" + sendErr + " " + e);
            MainActivity.setStatus("发送失败: " + e.getMessage());
            try { if (sock != null) sock.close(); } catch (Exception ignored) {}
        }
    }
    private void flushLoop() {
        long lastPing = 0, lastStat = 0, lastStaleLog = 0;
        while (running) {
            try {
                Thread.sleep(100);
                // Send if EITHER queue has data (screen-off sensor throttling must not
                // strand A1 frames), chunked so one WS message stays well under the
                // ESP32 16KB receive cap -- an oversized batch was dropped whole.
                while (out != null && (!buf.isEmpty() || !a1Buf.isEmpty())) {
                    List<String> batch; List<String> a1batch;
                    synchronized (buf) { int n = Math.min(30, buf.size()); batch = new ArrayList<>(buf.subList(0, n)); buf.subList(0, n).clear(); }
                    synchronized (a1Buf) { int n = Math.min(3, a1Buf.size()); a1batch = new ArrayList<>(a1Buf.subList(0, n)); a1Buf.subList(0, n).clear(); }
                    String msg = "{\"type\":\"imu\",\"seq\":" + (++batchSeq) +
                        ",\"mono\":" + SystemClock.elapsedRealtime() + ",\"wall\":" + System.currentTimeMillis() +
                        ",\"rtt\":" + (rtt < 0 ? "null" : rtt) + ",\"offset\":" + offset +
                        ",\"units\":{\"gyro\":\"deg/s\",\"acc\":\"m/s2\"},\"data\":[" + String.join(",", batch) + "],\"a1\":[" + String.join(",", a1batch) + "]}";
                    imuSent += batch.size(); sendText(msg);
                }
                long nowMs = System.currentTimeMillis();
                if (nowMs - lastStat > 1000) {
                    lastStat = nowMs;
                    long age = lastA1At == 0 ? -1 : nowMs - lastA1At;
                    MainActivity.setStatus((recording ? "录制中" : "已连接待录制") + " IMU已发" + imuSent
                        + " A1帧" + a1Count + " 上一A1帧" + (age < 0 ? "无" : age + "ms前")
                        + "\n收" + rxMsgs + "条/" + (rxBytes / 1024) + "KB 发" + sentMsgs + "条/" + (sentBytes / 1024)
                        + "KB 发送错误" + sendErr + " 队列IMU" + buf.size() + "/A1" + a1Buf.size());
                    if (recording && (age < 0 || age > 3000) && nowMs - lastStaleLog > 5000) {
                        lastStaleLog = nowMs;
                        MainActivity.log("WARN 录制中无A1帧 age=" + age + " a1Count=" + a1Count + " rxMsgs=" + rxMsgs + " rxKB=" + (rxBytes / 1024));
                    }
                }
                if (out != null && System.currentTimeMillis() - lastPing > 1000) {
                    lastPing = System.currentTimeMillis();
                    pingSeq++; pingMono = SystemClock.elapsedRealtime(); pingWall = System.currentTimeMillis();
                    sendText("{\"type\":\"ping\",\"seq\":" + pingSeq + ",\"mono\":" + pingMono + ",\"wall\":" + pingWall + "}");
                }
            } catch (Exception ignored) {}
        }
    }
    private void wsLoop() {
        while (running) {
            try {
                String host = addr; int port = 80;
                if (addr.contains(":")) { host = addr.split(":")[0]; port = Integer.parseInt(addr.split(":")[1]); }
                MainActivity.log("WS connecting " + host + ":" + port);
                sock = new Socket(host, port);
                sock.setTcpNoDelay(true);
                sock.setKeepAlive(true);
                try { sock.setReceiveBufferSize(262144); sock.setSendBufferSize(262144); } catch (Exception ignored) {}
                out = new BufferedOutputStream(sock.getOutputStream(), 65536);
                InputStream in = new BufferedInputStream(sock.getInputStream(), 65536);
                String key = Base64.getEncoder().encodeToString(new byte[16]);
                String req = "GET /ws HTTP/1.1\r\nHost: " + addr + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                    "Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n";
                out.write(req.getBytes(StandardCharsets.UTF_8)); out.flush();
                ByteArrayOutputStream head = new ByteArrayOutputStream();
                int matched = 0;
                while (matched < 4) {
                    int c = in.read(); if (c < 0) throw new IOException("closed");
                    head.write(c);
                    matched = (c == "\r\n\r\n".charAt(matched)) ? matched + 1 : (c == '\r' ? 1 : 0);
                }
                MainActivity.log("WS handshake ok head=" + head.toString().split("\r\n")[0]);
                sendText("{\"role\":\"phone\"}");
                sendText("{\"type\":\"log\",\"msg\":\"phone connected\"}");
                MainActivity.log("WS connected role=phone sent");
                MainActivity.setStatus("已连接 " + addr + "，等待开始录制");
                while (running) {
                    int b0 = in.read(); if (b0 < 0) break;
                    int b1 = in.read(); if (b1 < 0) break;
                    long len = b1 & 0x7f;
                    if (len == 126) len = (in.read() << 8) | in.read();
                    else if (len == 127) { len = 0; for (int i = 0; i < 8; i++) len = (len << 8) | in.read(); }
                    byte[] payload = new byte[(int) len];
                    int off = 0;
                    while (off < len) { int r = in.read(payload, off, (int) len - off); if (r < 0) break; off += r; }
                    if ((b0 & 0x0f) != 1) continue;
                    String msg = new String(payload, StandardCharsets.UTF_8);
                    rxMsgs++; rxBytes += len;
                    if (msg.contains("\"cmd\":\"calibrate\"")) { MainActivity.log("CMD calibrate (提示在电脑浏览器)"); }
                    else if (msg.contains("\"cmd\":\"start\"")) { recording = true; calibStart = System.currentTimeMillis(); all.clear(); allA1.clear(); a1Buf.clear(); seq = 0; a1Count = 0; a1Bytes = 0; lastA1At = 0; imuSent = 0; MainActivity.log("CMD start recording=true"); MainActivity.setStatus("录制中（息屏可传）"); }
                    else if (msg.contains("\"cmd\":\"stop\"")) { recording = false; MainActivity.log("CMD stop imu=" + all.size() + " a1=" + a1Count + " a1KB=" + (a1Bytes / 1024)); MainActivity.setStatus("已停止，共 " + all.size() + " 条"); exportFile(); }
                    else if (msg.contains("\"type\":\"a1\"")) {
                        String frame = "{\"phone_mono\":" + SystemClock.elapsedRealtime() + ",\"phone_wall\":" + System.currentTimeMillis() + ",\"frame\":" + msg + "}";
                        a1Buf.add(frame); allA1.add(frame); a1Count++; a1Bytes += len; lastA1At = System.currentTimeMillis();
                        if (a1Count == 1 || a1Count % 20 == 0) {
                            MainActivity.log("A1 frame #" + a1Count + " bytes=" + len + " totalKB=" + (a1Bytes / 1024) + " recording=" + recording);
                            sendText("{\"type\":\"log\",\"msg\":\"phone a1 frames=" + a1Count + " bytes=" + a1Bytes + "\"}");
                        }
                    }
                    else if (!msg.contains("\"type\":\"pong\"")) {
                        MainActivity.log("WS unknown msg len=" + len + " head=" + msg.substring(0, Math.min(80, msg.length())));
                    }
                    else if (msg.contains("\"type\":\"pong\"")) {
                        long t2 = extractLong(msg, "t2w"), t3 = extractLong(msg, "t3w");
                        rtt = (SystemClock.elapsedRealtime() - pingMono) - (t3 - t2);
                        offset = ((t2 - pingWall) + (t3 - System.currentTimeMillis())) / 2.0;
                    }
                }
            } catch (Exception e) {
                MainActivity.log("WS disconnect/error: " + e + " rxMsgs=" + rxMsgs + " a1=" + a1Count);
                MainActivity.setStatus("连接断开，3秒重连: " + e.getMessage());
            }
            out = null;
            try { Thread.sleep(3000); } catch (Exception ignored) {}
        }
    }
    private long extractLong(String s, String key) {
        int i = s.indexOf("\"" + key + "\":"); if (i < 0) return 0;
        int j = i + key.length() + 3, k = j;
        while (k < s.length() && (Character.isDigit(s.charAt(k)) || s.charAt(k) == '-')) k++;
        return Long.parseLong(s.substring(j, k));
    }
    private void exportFile() {
        try {
            String json = "{\"device\":\"phone-apk\",\"count\":" + all.size() +
                ",\"units\":{\"gyro\":\"deg/s\",\"acc\":\"m/s2\"},\"sync\":{\"rtt_ms\":" + rtt +
                ",\"clock_offset_ms\":" + offset + "},\"data\":[" + String.join(",", all) + "]}";
            android.content.ContentValues cv = new android.content.ContentValues();
            String name = "imu-" + System.currentTimeMillis() + ".json";
            cv.put(android.provider.MediaStore.Downloads.DISPLAY_NAME, name);
            cv.put(android.provider.MediaStore.Downloads.MIME_TYPE, "application/json");
            android.net.Uri uri = getContentResolver().insert(
                android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
            OutputStream os = getContentResolver().openOutputStream(uri);
            os.write(json.getBytes(StandardCharsets.UTF_8)); os.close();
            MainActivity.setStatus("已导出 Download/" + name);
        } catch (Exception e) { MainActivity.setStatus("导出失败: " + e.getMessage()); }
    }
}
