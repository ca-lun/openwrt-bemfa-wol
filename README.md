# openwrt-bemfa-wol

超轻量级 OpenWrt / ImmortalWrt 巴法云 + 小爱语音 + 网络唤醒（WOL）插件，用于替代仅需 WOL 功能的 Lucky 与原厂 `luci-app-wol`。

## 特性

- **极致轻量**：纯 C 原生守护进程（仅依赖路由器已内置的 `libopenssl` + `ca-bundle`），二进制约 30 KB、常驻内存 < 1 MB。
- **全协议支持**：
  - **MQTT over TLS（`bemfa.com:9503`，默认推荐）**：私钥加密传输，与巴法云设备云 / 米家无缝对接。
  - **MQTT 明文（`bemfa.com:9501`）**
  - **巴法云 TCP（`bemfa.com:8344`）**
- **双模魔术包唤醒**：内置 L3 UDP 广播 + L2 Raw Ethernet (`0x0842`) 魔术包发送，无需 `etherwake`。支持巴法云语音触发与 LuCI 一键手动唤醒（主题留空即为纯手动设备），支持从 DHCP / ARP 自动下拉补全 MAC 与 IP。
- **在线状态闭环 & 米家同步**：
  - 支持 `自动（ICMP + 主动 ARP）`、`仅 ICMP`、`仅主动 ARP`、`TCP 端口` 多种探测方式，留空 IP 自动按 MAC 查 DHCP 租约/ARP 表。
  - 状态变化时向 `<topic>/up` 上报 `on` / `off`，米家 App 实时显示电脑真实开关机状态且不回环触发指令。
  - 唤醒后自动进入 **180 秒开机宽限期**（可按设备配置），避免开机途中米家开关弹回；连续 2 次探测失败才判定离线。
  - 电脑已在线时收到 `on` 仍补发 WOL（兼容睡眠唤醒）。
- **可选关机动作**：收到 `off` 时可执行管理员在 UCI/LuCI 本地配置的自定义关机命令 / Webhook（绝不将云端消息拼入命令）。
- **原生现代 LuCI 界面**：基于 OpenWrt 25.12 客户端 JS + `ucode` `rpcd`，零 Lua 依赖，自带简体中文翻译与实时状态/日志面板。

## 作为 Feed 集成到 ImmortalWrt / OpenWrt

1. 在 `feeds.conf.default` 中添加：

```text
src-git bemfa_wol https://github.com/ca-lun/openwrt-bemfa-wol.git
```

2. 更新并安装 Feed：

```bash
./scripts/feeds update bemfa_wol
./scripts/feeds install -a -p bemfa_wol
```

3. 在 `make menuconfig` 中勾选：
   - `LuCI -> Applications -> luci-app-bemfa-wol`（自动选中 `bemfa-wol` 与简体中文翻译 `luci-i18n-bemfa-wol-zh-cn`）

## 巴法云与小爱同学配置速查

1. 登录 [巴法云控制台](https://cloud.bemfa.com/) 获取 **私钥（UID）**。
2. 在 **MQTT 设备云**（或 TCP 设备云）新建主题，命名以 `006`（开关）或 `001`（插座）结尾，例如 `mypc006`。
3. 在路由器 LuCI 的 **服务 -> 网络唤醒** 中填入私钥、添加电脑 MAC 与对应主题名并保存应用。
4. 在 **米家 App -> 我的 -> 连接其他平台 -> 添加 -> 巴法** 绑定账号并同步设备，即可通过小爱同学语音开机。
