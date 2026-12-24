# Android APK / 移动端恶意与涉诈样本逆向取证手册（APK Forensics）

> 综合参考 GitHub 开源 APK 逆向取证体系（`ApkToolSkills`、`jadx-skills`、`guelfoweb/malware-analysis-static`、`Androguard`、`MobSF`），覆盖涉诈 APK、远控木马、Android 勒索、跨平台套壳应用及鸿蒙 `.abc`。

## 1. 首轮静态清单与身份固定（`malware_triage.py` + `androguard`）
1. **样本标识**：MD5 / SHA256、包名（`package`）、应用名、`versionName` / `versionCode`、签名证书（`Subject` / `Issuer` / 证书 SHA256——同团伙涉诈 APK 常复用同一自签名证书）。
2. **高危权限与组件排查（`AndroidManifest.xml`）**：
   - 涉诈/窃密经典组合：`READ_SMS` + `RECEIVE_SMS` + `READ_CONTACTS` + `READ_CALL_LOG` + `INTERNET`；
   - 远控/强控权限：`BIND_ACCESSIBILITY_SERVICE`（无障碍自动化点击/录屏/窃密）、`SYSTEM_ALERT_WINDOW`（悬浮窗遮罩钓鱼）、`BIND_DEVICE_ADMIN`（设备管理器防卸载/勒索锁屏）；
   - 自启保活：`RECEIVE_BOOT_COMPLETED`、`exported="true"` 的 `Receiver`/`Service`；
   - 真实入口：记录 `application android:name`（判断壳入口 vs 业务入口）与 `MAIN/LAUNCHER` Activity。

## 2. 加固壳与跨平台框架判定（先判壳再反编译）
| 类型 | 典型文件/目录特征 | 取证逆向策略 |
|---|---|---|
| 360 / 梆梆 / 爱加密 / 腾讯乐固 / 阿里 / 娜迦 | `libjiagu*.so`、`libsecexe.so`、`libexec.so`、`libshell*.so`、`StubApp` | 先查 `AndroidManifest.xml` 的 `<meta-data>` 与未加密 `assets/`、`res/values/strings.xml`；原生代码被加密时标注加固厂商 |
| Flutter | `libflutter.so` + `libapp.so` + `flutter_assets/` | 优先检查 `flutter_assets/` 配置文件，并对 `libapp.so` 做字符串与 Dart snapshot 常量提取 |
| UniApp / DCloud | `assets/apps/__UNI__*/www/` | **直接静态读 `www/` 下的 JS/HTML/JSON**（常明文包含后端 API、C2 域名与加解密 key，比反编译 DEX 快 10 倍！） |
| ReactNative / Hermes | `assets/index.android.bundle`、`libhermes.so` | 明文 JS Bundle 直接正则提取接口与密钥；Hermes 字节码提字符串表 |
| 鸿蒙 `.abc` | `ets/modules.abc` | 使用 `tools_index.json["local_tools"]["jadx_abc"]`（`app-reverse .abc`）解析 |

## 3. 源码反编译与 C2 / 加密密钥提取（`jadx` + `apktool`）
1. **一键反编译到共享区**：
   - `jadx-cli.bat -d scratch/jadx_out --deobf --no-res <sample.apk>`（仅反编译代码提速；需看资源/XML 时用 `apktool.bat d -f -o scratch/apktool_out <sample.apk>`）。
2. **一次 Python 批量检索（禁逐文件翻看）**：
   - **网络与 C2 层**：全局正则搜 `http://`、`https://`、`ws://`、`wss://`、IP:Port、动态域名、Telegram Bot Token、`OkHttpClient`、`Retrofit`、`HttpURLConnection`、`Socket(`、`BaseUrl`、`API_HOST`；
   - **加解密与密钥层**：检索 `javax.crypto.Cipher`、`SecretKeySpec`、`IvParameterSpec`、`MessageDigest`、`AES/`、`DES/`、`RC4`、`RSA`、SQLCipher（`SQLiteDatabase.openOrCreateDatabase` 密码参数）、`SharedPreferences`；
   - **动态加载（DCL）**：检索 `DexClassLoader`、`InMemoryDexClassLoader`、`assets/` 与 `res/raw/` 中的隐藏 `.dex`/`.dat`/`.cfg`/`.json` 载荷；
   - **Native 层（`.so`）**：若 Java 层出现 `native` 方法且 `System.loadLibrary("xxx")`，立刻定位 `lib/arm64-v8a/libxxx.so`（或 `armeabi-v7a`），用 `malware_triage.py` + `idat.exe` / `capstone` 分析 JNI 函数（`Java_<pkg>_<cls>_<method>` 或 `JNI_OnLoad`）。

## 4. 跨题沉淀规范
- 将解出的 `package`、`cert_sha256`、`c2_urls`、`crypto_algo_keys`、`jadx_out` 路径统一写入 `scratch/shared_facts.json`，供同板块后续 APK 题直接复用。
