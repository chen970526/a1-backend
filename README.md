# a1-backend
A1 后端三件：Cloudflare Worker + ESP32 桥固件 + 安卓 IMU App。
- worker/：entry.py（Worker 入口，D1+R2 绑定）、wrangler.toml（database_id 已占位，本地填自己的）
- esp32-bridge/：main.cpp（telesky ESP32-S3，USB Host 接 A1 CP2102，AP+STA，录制页+WS）。WiFi SSID/密码已占位 YOUR_WIFI_SSID/YOUR_WIFI_PASSWORD，本地编译前改回或用 sdkconfig CONFIG_A1_WIFI_* 注入，切勿提交真实密码。
- android-apk/：MainActivity.java、ImuService.java、AndroidManifest.xml（前台服务采集 IMU 并中转）
密钥：ADMIN_PASSWORD、SESSION_SECRET 走 Worker secrets（wrangler secret put），不在代码里；初始管理员口令由 ADMIN_PASSWORD 播种。
