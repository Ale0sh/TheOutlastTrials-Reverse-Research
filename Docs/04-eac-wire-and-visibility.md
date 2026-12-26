# EAC 网络流量、可见性与空子：方法与结果

全程只读：本机 Wireshark/tshark 抓包 + 独立机器 FPGA DMA 只读，无注入、无改内存。

---

## 1. 方法：抓包与分析

1. Wireshark 自带 `dumpcap.exe` / `tshark.exe`，依赖 `npcap` 服务（`sc query npcap` → RUNNING）
2. `dumpcap -D` 列接口需要管理员（UAC 提权）；**接口编号会漂移**，每次先提权跑一次取当前编号
3. `dumpcap -i <N> -a duration:20 -w cap.pcapng` 抓 20 秒
4. `tshark -r cap.pcapng` 按五元组归类：`ip.addr==<server-ip> && port==7780` 导出
   `-T fields -e frame.number -e ip.src -e tcp.len/udp.length -e data.data` 得到方向、长度、payload
5. 统计：每包长度分布、payload 唯一性 / 熵 / 是否有公共前缀 / 长度是否为 16 倍数 → 判断是否加密
6. 对照本机日志（`OPP.log` 的 `Browse:` 行给出服务器 IP、端口 7780 与 `EncryptionToken`）核对抓到的流

**坑 ①：回环抓包。** Npcap 对 Loopback 适配器 `PacketSetBuff` 报 out of memory 抓不到；UDP 直连时游戏不走回环（只有走本地回环代理时才有回环流量）。
**坑 ②：期望抓到新的 TLS 握手 / DNS。** 游戏 HTTPS 复用已有长连接，20 秒窗口内 0 条 DNS、0 条新握手属正常。
**坑 ③：只看游戏端口。** 本机还有 EOS 后端（443）、语音（UDP 9993 等）、系统 SSDP 等流量，需按 PID / 端口分别归类，不能一锅算。

---

## 2. 结果：连接与流量构成

- **TOTClient**：回环连接 TCP `127.0.0.1:11879/11886/11888 → 127.0.0.1:35019`（ESTABLISHED，tag EpcT），`14978` CLOSED；UDP 33 个 `ApdU` 绑定端口（`62692`、`63579–63639`）；直连时：TCP 443 三条 ESTABLISHED（`104.18.125.108` / `104.18.124.108` Cloudflare、`32.194.44.38` AWS us-east-1），回环连接消失
- **EasyAntiCheat_EOS.exe**：0 条网络记录
- **游戏服流**：`<server-ip>:7780 ↔ <local-ip>:<local-port>`，20 秒 858 帧（C→S 560 包 45 KB，S→C 298 包 61 KB）
  - C→S 长度：主 86（331 包）与 39（225 包），min 39 / max 102 / avg 67.1
  - S→C 长度：min 39 / max 292 / avg 111.6
  - payload 全部唯一、高熵、无公共前缀、长度不是 16 的倍数 → UE NetConnection 加密（URL 带 `EncryptionToken`）
- 其他：UDP 9993、SSDP 1900、若干 443 与其他端口 TCP（未归属）
- TLS SNI：窗口内无新的游戏 HTTPS 握手；DNS 0 条
- `<server-ip>` 无 PTR，AWS 段

---

## 3. 结果：本机日志里的网络事实

**OPP.log**：

- EOS SDK 1.17.1.3；ClientId `xyza7891IkvN4cGdpU6Wh5Mtu01ze75A`；ProductId `ee857b5da5c94cc6a767ca2a00eb64de`；SandboxId `6504cc61472e498796e0b4963a201438`；DeploymentId `099149fbe1f1448bacdd22ba0353ff77`
- `LogEOSAntiCheat`：Notify 49 / Notify 50，`[BeginSession-003] Mode: 1`，`EOS_AntiCheatClient_BeginSession SUCCESS`
- QoS 7 区延迟：us-east-1 244 / us-west-2 198 / sa-east-1 373 / eu-central-1 242 / ap-northeast-2 82 / ap-southeast-1 62 / ap-southeast-2 163 ms，`Current: AP-SOUTHEAST-1`
- 匹配到 selflobby → `Browse: <server-ip>:7780/Game/Maps/Global/MainMenu?PlayerSessionId=psess-…?EncryptionToken=<guid>?Source=MainMenu` → `Welcomed by server (Level: /Game/Maps/Lobby/Lobby_Persistent, Game: /Game/Systems/Global/RBLobbyGameMode_BP.RBLobbyGameMode_BP_C)`
- EOS HTTP 后端 17 个 `prod.rbg-services.com` 端点（auth/sessions、entity、inventory、matchmaking、party、presence、relationship、stats、analytics），application id `0e67af76-2839-4451-880b-471a48757e09`
- `LogEOSMessaging` Stomp connected；`LogEOSP2P` 请求 TURN relay 凭据
- 大厅 16 个玩家条目（Player Id / slot，本地玩家 slot 14，`IsLocallyControlled = Yes`）

**anticheatlauncher.log**：

- EAC Bootstrapper v1.9.3；`https://modules-cdn.eac-prod.on.epicgames.com/modules/ee857b5da5c94cc6a767ca2a00eb64de/099149fbe1f1448bacdd22ba0353ff77/win64` → 200；下载 32,061,880 字节；Destination IP 18.65.14.60
- Settings.json：ProcessTitle `The Outlast Trials`，ExecutablePath `OPP/Binaries/Win64/TOTClient-Win64-Shipping.exe`，ProductId `ee857b5da5c94cc6a767ca2a00eb64de`，SandboxId `6504cc61472e498796e0b4963a201438`，DeploymentId `099149fbe1f1448bacdd22ba0353ff77`

---

## 4. 结果：驱动运行期数据补全

### 4.1 `sub_140076CF3` 第二分支解算

运行期 `byte_14031C1E9 = 0x01` → 走第二分支。

| 项 | 值 |
|---|---|
| `qword_14031D0A0` | `0x0032387DF732E8BB` |
| `qword_14031D098` | `0x00009A326CC01D36` |
| `a1` | `0xC763C90932DC2ABD` |
| `v5 = splitmix(a1)` | `0x66A656BBABF2FBBC` |
| `p1` | EAC+`0x50C7E` |
| `p3` | EAC+`0x1BF664` |
| `addr2` | EAC+`0x31C1F0`（`*addr2 = 0x00407F6E8C70C86D`） |
| `arg4` / `arg5` | `0x108DF5D950F96C48` / `0x0C613A9989ABDAD5` |
| `v6` / `v7` / `v` | `0xA1B0DFEC` / `0x846C9C1F` / `0x846C9C1FA1B0DFEC` |

```
(0xFC3DDBC369CF1423 * v) ^ 0x0D897791A0FF3BF4
= 0xFFFFF804687E36B0
= nt+0x3D76B0
= __C_specific_handler
```

与第一分支同结果：两条分支都归一到一个 SEH handler。运行期 `.rdata` 常量：`0x304298 = 0xFBA928F90645A376`，`0x307FE0 = 0xB3ABDE5335C63ED8`，`0x3042A0 = 0x953005E9571DADA0`。

### 4.2 `.data` 全量指针分类（331,776 字节）

`0xFFFF…` 内核指针共 622 个：驱动自身 156 个、ntoskrnl 5 个、其它内核 461 个（其中 6 个可归属模块，其余为 `0xFFFFC58E…` / `0xFFFFA588…` 形态的池指针）。

5 个 nt 指针都不命中导出起点：

| 值 | 最近导出 |
|---|---|
| nt+`0x0` | 镜像基址（next `FsRtlLegalAnsiCharacterArray`+0xABA0） |
| nt+`0x1000` | next `FsRtlLegalAnsiCharacterArray`+0x9BA0 |
| nt+`0x200000` | prev `NtBuildGUID`+0x1C44D0 / next `RtlIsUntrustedObject`+0xEE0 |
| nt+`0x9CC000` | prev `SeAuditTransactionStateChange`+0xDB0 |
| nt+`0xC01D38` | prev `HalPrivateDispatchTable`+0x398 / next `HalDispatchTable`+0x3A8 |

判定：镜像内部数据地址，不是 API 指针。

### 4.3 `.data` 里的 `{基址, 末尾}` 范围表

| `.data` RVA | 运行期值 | 判定 |
|---|---|---|
| `+0x314BD8` | `0xFFFFF804C91B3000` | EasyAntiCheat_EOS.sys 自身镜像末尾（base+`0x2663000`） |
| `+0x314BE0` | `0xFFFFF804B5080000` | mouhid.sys 基址 |
| `+0x314BE8` | `0xFFFFF804B5091000` | mouhid.sys 末尾（+`0x11000`） |
| `+0x314BF0` | `0xFFFFF804B4BF0000` | mouclass.sys 基址 |
| `+0x314BF8` | `0xFFFFF804B4C05000` | mouclass.sys 末尾（+`0x15000`） |
| `+0x31B500` | win32kfull+`0xE9DB0` | 会话空间地址，函数未解析 |
| `+0x323C00` | `0xFFFFFB8775B3EC78` | 未归属（池指针形态） |

`0x314BD8–0x314BF8` 连续三对 `{base, end}`：EAC 自己、mouhid、mouclass。

---

## 5. 结果：能看见什么、看不见什么

1. 游戏进程 162 模块里没有 EAC 模块 → 无 in-process EAC 模块可比对
2. EAC 用户态进程 0 条网络连接 → 检测结果走游戏进程内 EOS SDK 上报，服务器判定；不存在可单独 kill 的“EAC 上报连接”
3. EAC 驱动 `.data` 有 `{base, end}` 表：EAC 自己、mouhid.sys、mouclass.sys → 直接引用输入设备栈（鼠标/键盘）模块范围
4. 驱动已注册 minifilter（`FltRegisterFilter`），39.9 MB 代码由 VM 页保护（见 02）
5. EAC 用户态进程持有 TOTClient 的 EPROCESS 句柄（access `0x07101000`）
6. 只读 DMA 通道零游戏机足迹；本机提权抓包、安装 npcap 驱动、写本地文件也未触发踢出（弱证据：无即时踢出动作）
7. 网络层看不到检测明细：UE NetConnection 加密 + TLS，EAC 上报混在游戏流量里

---

## 6. 空子、注入点、隐身

只读研究，未做注入/改内存实验。分三档，不外推。

### 已实证

- `EOS_USE_ANTICHEATCLIENTNULL` 环境变量，或跳过 bootstrapper 直接 `CreateProcessW(TOTClient)` → 本地 EAC 客户端根本不加载（无 EAC exe、无驱动会话）→ 服务端 BeginSession 未过 → `Authentication timed out (1/3)` 踢出前存在一段窗口，可在该窗口内注入导出器
- 旧 build 偏移：GObjects `0x6F83CF8`、GNames `0x6F27F00`、GWorld `0x70FBD60`（新 build 见 06）

### 结构推断（未实测）

- 检测面分两层：内核驱动（minifilter + VM + 输入设备范围表）和游戏进程内 EOS SDK 上报，不能只断网络或杀进程
- 驱动范围表只看到 EAC 自己 / mouhid / mouclass → 至少对键鼠驱动有直接引用；`SendInput` / `mouse_event` 类伪造输入落在这个引用面里
- 没有 in-process EAC 模块 → 扫描多半在驱动侧或 EAC exe 侧做（EAC exe 持 TOTClient EPROCESS）→ 外部 DMA 读不在此面内；用户态写内存 / hook 是否会扫到，无实测，不下结论

### 未决（未做）

- 不被踢出的注入点：没有实测证据，不断言存在或不存在
- 能否隐身：只读 DMA 已实证零足迹；游戏机侧任何写动作（注入、改内存、钩子）均未测过

---

# English Version

# EAC Network Traffic, Visibility and Gaps: Method and Results

Read-only throughout: local Wireshark/tshark capture + FPGA DMA read-only from an independent machine; no injection, no memory writes.

---

## 1. Method: capture and analysis

1. Wireshark's `dumpcap.exe` / `tshark.exe`, requires the `npcap` service (`sc query npcap` → RUNNING)
2. `dumpcap -D` needs administrator (UAC); **interface numbers drift**, run it elevated each time to get the current one
3. `dumpcap -i <N> -a duration:20 -w cap.pcapng` for a 20-second capture
4. `tshark -r cap.pcapng`, classify by 5-tuple: `ip.addr==<server-ip> && port==7780`, export with
   `-T fields -e frame.number -e ip.src -e tcp.len/udp.length -e data.data` for direction, length, payload
5. Stats: per-packet length distribution, payload uniqueness / entropy / common prefix / multiple of 16 → encrypted or not
6. Cross-check `OPP.log` (`Browse:` line gives server IP, port 7780 and `EncryptionToken`) against captured flows

**Pitfall 1: loopback capture.** Npcap returns out of memory on `PacketSetBuff` for the Loopback adapter; with direct UDP the game does not use loopback at all (loopback only appears behind a local loopback proxy).
**Pitfall 2: expecting fresh TLS handshakes / DNS.** Game HTTPS reuses existing long connections; 0 DNS and 0 new handshakes in a 20 s window is normal.
**Pitfall 3: watching only the game port.** The host also carries EOS backend (443), voice (UDP 9993 etc.), SSDP and more; classify by PID / port, don't lump together.

---

## 2. Results: connections and traffic

- **TOTClient**: loopback TCP `127.0.0.1:11879/11886/11888 → 127.0.0.1:35019` (ESTABLISHED, tag EpcT), `14978` CLOSED; 33 UDP `ApdU` bound ports (`62692`, `63579–63639`); on direct connection: three ESTABLISHED TCP 443 (`104.18.125.108` / `104.18.124.108` Cloudflare, `32.194.44.38` AWS us-east-1), loopback gone
- **EasyAntiCheat_EOS.exe**: 0 network records
- **Game-server flow**: `<server-ip>:7780 ↔ <local-ip>:<local-port>`, 858 frames in 20 s (C→S 560 packets 45 KB, S→C 298 packets 61 KB)
  - C→S lengths: modes 86 (331 pkts) and 39 (225 pkts), min 39 / max 102 / avg 67.1
  - S→C lengths: min 39 / max 292 / avg 111.6
  - payloads all unique, high entropy, no common prefix, lengths not multiples of 16 → UE NetConnection encryption (URL carries `EncryptionToken`)
- Other: UDP 9993, SSDP 1900, some 443 and other TCP (unattributed)
- TLS SNI: no new game HTTPS handshake; DNS: 0
- `<server-ip>` has no PTR, AWS range

---

## 3. Results: network facts from local logs

**OPP.log**:

- EOS SDK 1.17.1.3; ClientId `xyza7891IkvN4cGdpU6Wh5Mtu01ze75A`; ProductId `ee857b5da5c94cc6a767ca2a00eb64de`; SandboxId `6504cc61472e498796e0b4963a201438`; DeploymentId `099149fbe1f1448bacdd22ba0353ff77`
- `LogEOSAntiCheat`: Notify 49 / Notify 50, `[BeginSession-003] Mode: 1`, `EOS_AntiCheatClient_BeginSession SUCCESS`
- QoS 7-region latency: us-east-1 244 / us-west-2 198 / sa-east-1 373 / eu-central-1 242 / ap-northeast-2 82 / ap-southeast-1 62 / ap-southeast-2 163 ms, `Current: AP-SOUTHEAST-1`
- matched selflobby → `Browse: <server-ip>:7780/Game/Maps/Global/MainMenu?PlayerSessionId=psess-…?EncryptionToken=<guid>?Source=MainMenu` → `Welcomed by server (Level: /Game/Maps/Lobby/Lobby_Persistent, Game: /Game/Systems/Global/RBLobbyGameMode_BP.RBLobbyGameMode_BP_C)`
- EOS HTTP backend, 17 `prod.rbg-services.com` endpoints (auth/sessions, entity, inventory, matchmaking, party, presence, relationship, stats, analytics), application id `0e67af76-2839-4451-880b-471a48757e09`
- `LogEOSMessaging` Stomp connected; `LogEOSP2P` requests TURN relay credentials
- Lobby: 16 player entries (Player Id / slot, local player at slot 14, `IsLocallyControlled = Yes`)

**anticheatlauncher.log**:

- EAC Bootstrapper v1.9.3; `https://modules-cdn.eac-prod.on.epicgames.com/modules/ee857b5da5c94cc6a767ca2a00eb64de/099149fbe1f1448bacdd22ba0353ff77/win64` → 200; 32,061,880 bytes downloaded; destination IP 18.65.14.60
- Settings.json: ProcessTitle `The Outlast Trials`, ExecutablePath `OPP/Binaries/Win64/TOTClient-Win64-Shipping.exe`, ProductId `ee857b5da5c94cc6a767ca2a00eb64de`, SandboxId `6504cc61472e498796e0b4963a201438`, DeploymentId `099149fbe1f1448bacdd22ba0353ff77`

---

## 4. Results: driver runtime data follow-up

### 4.1 `sub_140076CF3` second branch resolved

Runtime `byte_14031C1E9 = 0x01` → second branch taken.

| Item | Value |
|---|---|
| `qword_14031D0A0` | `0x0032387DF732E8BB` |
| `qword_14031D098` | `0x00009A326CC01D36` |
| `a1` | `0xC763C90932DC2ABD` |
| `v5 = splitmix(a1)` | `0x66A656BBABF2FBBC` |
| `p1` | EAC+`0x50C7E` |
| `p3` | EAC+`0x1BF664` |
| `addr2` | EAC+`0x31C1F0` (`*addr2 = 0x00407F6E8C70C86D`) |
| `arg4` / `arg5` | `0x108DF5D950F96C48` / `0x0C613A9989ABDAD5` |
| `v6` / `v7` / `v` | `0xA1B0DFEC` / `0x846C9C1F` / `0x846C9C1FA1B0DFEC` |

```
(0xFC3DDBC369CF1423 * v) ^ 0x0D897791A0FF3BF4
= 0xFFFFF804687E36B0
= nt+0x3D76B0
= __C_specific_handler
```

Same result as branch 1: both branches converge on one SEH handler. Runtime `.rdata` constants: `0x304298 = 0xFBA928F90645A376`, `0x307FE0 = 0xB3ABDE5335C63ED8`, `0x3042A0 = 0x953005E9571DADA0`.

### 4.2 Full `.data` pointer classification (331,776 bytes)

622 `0xFFFF…` kernel pointers: 156 into the driver itself, 5 into ntoskrnl, 461 other kernel (6 attributable to modules, the rest pool-style `0xFFFFC58E…` / `0xFFFFA588…`).

None of the 5 nt pointers hits an export start:

| Value | Nearest export |
|---|---|
| nt+`0x0` | image base (next `FsRtlLegalAnsiCharacterArray`+0xABA0) |
| nt+`0x1000` | next `FsRtlLegalAnsiCharacterArray`+0x9BA0 |
| nt+`0x200000` | prev `NtBuildGUID`+0x1C44D0 / next `RtlIsUntrustedObject`+0xEE0 |
| nt+`0x9CC000` | prev `SeAuditTransactionStateChange`+0xDB0 |
| nt+`0xC01D38` | prev `HalPrivateDispatchTable`+0x398 / next `HalDispatchTable`+0x3A8 |

Verdict: internal image data addresses, not API pointers.

### 4.3 `{base, end}` range table in `.data`

| `.data` RVA | Runtime value | Verdict |
|---|---|---|
| `+0x314BD8` | `0xFFFFF804C91B3000` | end of EasyAntiCheat_EOS.sys itself (base+`0x2663000`) |
| `+0x314BE0` | `0xFFFFF804B5080000` | mouhid.sys base |
| `+0x314BE8` | `0xFFFFF804B5091000` | mouhid.sys end (+`0x11000`) |
| `+0x314BF0` | `0xFFFFF804B4BF0000` | mouclass.sys base |
| `+0x314BF8` | `0xFFFFF804B4C05000` | mouclass.sys end (+`0x15000`) |
| `+0x31B500` | win32kfull+`0xE9DB0` | session-space address, function not resolved |
| `+0x323C00` | `0xFFFFFB8775B3EC78` | unattributed (pool-pointer form) |

`0x314BD8–0x314BF8` holds three consecutive `{base, end}` pairs: EAC itself, mouhid, mouclass.

---

## 5. Results: what is visible and what is not

1. None of the game process's 162 modules is an EAC module → no in-process EAC module to compare against
2. EAC user-mode process has 0 network connections → detection results go through the in-process EOS SDK, judged by the server; there is no separate "EAC reporting connection" to kill
3. Driver `.data` has a `{base, end}` table: EAC itself, mouhid.sys, mouclass.sys → direct references to input device stack module ranges
4. Driver registered a minifilter (`FltRegisterFilter`); its 39.9 MB of code is VM-page protected (see Doc 02)
5. EAC user-mode process holds TOTClient's EPROCESS handle (access `0x07101000`)
6. Read-only DMA leaves zero footprint; elevated local capture, npcap driver install and local file writes also caused no kick (weak evidence: no immediate kick reaction)
7. Network layer exposes no detection detail: UE NetConnection encryption + TLS; EAC reporting is mixed into game traffic

---

## 6. Gaps, injection points, stealth

Read-only study, no injection or memory-write experiments. Three tiers, no extrapolation.

### Verified

- `EOS_USE_ANTICHEATCLIENTNULL` env var, or skipping the bootstrapper and calling `CreateProcessW(TOTClient)` directly → local EAC client never loads (no EAC exe, no driver session) → server BeginSession fails → there is a window before the `Authentication timed out (1/3)` kick in which the exporter can be injected
- Old build offsets: GObjects `0x6F83CF8`, GNames `0x6F27F00`, GWorld `0x70FBD60` (new build in Doc 06)

### Structural inference (untested)

- Two-layer detection surface: kernel driver (minifilter + VM + input-device range table) and in-process EOS SDK reporting; killing a process or cutting one connection is not enough
- Driver range table names only EAC itself / mouhid / mouclass → at least direct references to keyboard/mouse drivers; `SendInput` / `mouse_event` style synthetic input falls inside that referenced surface
- No in-process EAC module → scanning is likely done in the driver or the EAC exe (which holds the TOTClient EPROCESS handle) → external DMA reads are outside that surface; whether user-mode memory writes / hooks are scanned is untested and not concluded here

### Open (not done)

- Injection point that survives without a kick: no measurement, neither asserted nor denied
- Stealth: read-only DMA proven zero-footprint; any write action on the game machine (injection, memory edit, hook) is untested