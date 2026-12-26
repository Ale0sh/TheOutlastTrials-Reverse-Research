# EAC 运行期只读取样与能力边界

## 0. 前提与方法

- 条件：游戏正常运行，EAC 会话真实建立（`[BeginSession-003] Mode: 1` → `EOS_AntiCheatClient_BeginSession SUCCESS`）
- 通道：独立机器的 FPGA DMA 只读（`VMMDLL_*`），不改游戏内存、不注入、不写目标机磁盘
- 驱动：`%ProgramFiles(x86)%\EasyAntiCheat_EOS\EasyAntiCheat_EOS.sys`，SHA-256 `70B07D9FB1E9D8A1B2B3EBA16A79B317E5A0131A08B923FCA31DD0DFEBF59C9F`，与 [02-eac-driver-static.md](02-eac-driver-static.md) 同一份

**方法：只读能读到的东西。** 进程/模块表、线程、VAD、句柄表、内核内存（pid=4，`VMMDLL_MemRead(H, 4, ...)`）、驱动 `.data` 全量（331,776 字节，0 错误页）。内核 VA 一律以 pid=4 读。

---

## 1. 结果：运行期布局

| 对象 | PID | 基址 | 大小 | 备注 |
|---|---|---|---|---|
| TOTClient-Win64-Shipping.exe | 4764 | `0x7FF676030000` | `0x75B1000` | 162 模块 |
| EasyAntiCheat_EOS.exe | 26736 | `0x003A0000` | `0x103000` | 32 位 WOW64，47 模块 |
| EasyAntiCheat_EOS.sys | — | `0xFFFFF804C6B50000` | `0x2663000` | 9 节，SizeOfImage 与静态样本一致 |
| ntoskrnl.exe | — | `0xFFFFF8046840C000` | `0x1047000` | 导出 3298 函数 / 3264 名 |
| FLTMGR.SYS | — | `0xFFFFF80468300000` | `0x7A000` | |

**坑：拿静态文件的 `.data` 值推断初始化状态。** 静态 `byte_14031C1E9 = 0xFF` 是未初始化；必须运行期读取才能判定。

## 2. 结果：驱动 `.data` 运行期回填（RVA 0x313000–0x36C000）

| 符号 | 静态值 | 运行期值 | 判定 |
|---|---|---|---|
| `byte_14031C1E9` | `0xFF` | `0x01` | 走第二分支，初始化完成 |
| `qword_140314B60` | `0x129E23A9CDF4AF60` | `0x502194D781248BF0` | 代入 `sub_140076CF3` 第一分支公式 → `0xFFFFF804687E36B0` = nt+`0x3D76B0`，导出表精确命中 `__C_specific_handler` |
| `qword_140314B50` | `0x129E23A9CDF4AF60` | 同静态 | 未改 |
| `0x140314B58` | `1` | `1` | 未改 |
| `0x140314B38` / `0x140314B40` | `0x140314B38` | `0xFFFFF804C6E64B38` | 自指链表头完成 VA 化（base+0x314B38） |
| `qword_14031D0A0` | `0xFFFF…` | `0x0032387DF732E8BB` | 已回填 |
| `qword_14031D098` | `0xFFFF…` | `0x00009A326CC01D36` | 已回填 |
| `qword_140313188` | `0x2B992DDFA232` | `0x0000FC1E85CB10AE` | `__security_cookie`（默认值被换） |

槽区（RVA 0x3045F8 起 / 0x308220 起）磁盘值是密文，运行期被就地重写：

| 槽 RVA | 静态值 | 运行期值 |
|---|---|---|
| `0x3045F8` | `0xB2D29DC18804A3A7` | `0xB2D295C50EB9A3A7` |
| `0x308220` | `0x04ED48B95C3BE78D` | `0x04ED40BCE2F0E78D` |

3 秒间隔两次采样槽区 0 变化 → 初始化时一次重写，非持续轮转。

`.data` 指针统计：

- 154 个 qword 指向驱动自身镜像（内部函数表，集中于若干代码页）
- 5 个 qword 直指 ntoskrnl：nt+`0x0`、nt+`0x1000`、nt+`0x200000`、nt+`0x9CC000`、nt+`0xC01D38`
- 6 个其它内核指针：`0xFFFFF804C91B3000`、`0xFFFFF804B5080000`、`0xFFFFF804B5091000`、`0xFFFFF804B4BF0000`、`0xFFFFF804B4C05000`、`0xFFFFFB8775B3EC78`

可变字段（运行期状态）：两次采样（3 秒间隔）间变动 6–11 个 qword：

```
0x315850           状态字  0x151 -> 0x171
0x314BB8 / 0x31B4F8 内核指针对 0xFFFFC58E6CDC1BA0 -> 0xFFFFC58E69034320
0x314C10 / 0x314C18 状态块
0x317C90 / 0x317E28
0x31B840           随机值
0x3232C0 / C8 / D0 计数
```

## 3. 结果：EAC 用户态进程（EasyAntiCheat_EOS.exe，PID 26736）

- 32 位 WOW64（模块表含 `wow64*.dll`、`_64-ntdll.dll`），主模块 `0x003A0000` / `0x103000`
- 47 模块。功能簇：`wintrust`、`crypt32`、`bcrypt`、`ncrypt`、`PCPKsp`、`tbs`、`MSASN1`、`rsaenh`（证书/签名校验）、`WS2_32`（网络）、`PROPSYS`/`SHELL32`（属性枚举）
- 句柄表持有 TOTClient 的 EPROCESS（`0xFFFFC58E8084B140`，句柄 `0x424`，授权 `0x07101000`）
- 句柄表内存含字符串 `EasyAntiCheat`、`TOTClient`
- 网络表内按 PID 未定位到该进程条目（不依赖网络直连）

**坑：在游戏进程模块表里找 EAC 模块。** 162 个模块里没有任何 EAC 模块；EAC 由独立用户态进程 + 内核驱动组成，游戏进程内只有 EOSSDK / EOSOVH 两个 DLL。

## 4. 结果：游戏进程内的 EAC 面（TOTClient，PID 4764）

- 162 模块：无 EAC 模块；`EOSSDK-Win64-Shipping.dll`（`0x12DF000`）与 `EOSOVH-Win64-Shipping.dll` 在列
- 160 线程，Win32StartAddress 全部落在已加载模块内：

| 模块+偏移 | 线程数 |
|---|---|
| TOTClient+0x64D910 | 84 |
| nvwgf2umx+0xF36224 | 22 |
| EOSSDK+0x2980 / +0xABE810 | 6 / 3 |
| D3D12Core+0x1713C0 | 4 |
| ntdll+0x355C0 | 3 |
| ucrtbase+0x81550 | 3 |
| nvcuda64+0x1076AE8 | 3 |
| vivoxsdk | 2 |
| EOSOVH+0x71A40 | 1 |
| 其它单线程模块 | 若干 |

无未知区域线程，无隐藏模块。

- VAD 20,806 项；可执行非映像区 352 个，头 16 字节均无 MZ（UE 池 / JIT 大块）
- OPP.log 当前会话：

```
AddNotifyMessageToServer bound with NotificationId=[49]
AddNotifyClientIntegrityViolated bound with NotificationId=[50]
[BeginSession-003] Mode: 1
EOS_AntiCheatClient_BeginSession SUCCESS
```

---

## 5. 结果：能力边界

### 看得见

1. 文件系统 I/O：驱动唯一静态导入 `FLTMGR!FltRegisterFilter`（minifilter 注册），且已初始化（`.data` 分支位 = 1）
2. 进程对象：EAC 用户态持有 TOTClient 进程句柄（`0x424` / access `0x07101000`）
3. 签名校验链：用户态进程加载 wintrust / crypt32 / tbs / PCPKsp
4. 游戏内 EOS AntiCheat 接口：Mode 1，注册 49 / 50 两个通知（消息上行 + 完整性 violation）
5. 服务端侧：完整性 violation 上报与 BeginSession；null client 时被服务器 `Authentication timed out` 踢出

### 看不见

1. FPGA DMA 读取：模块表 / VAD / 线程 / 句柄 / 驱动 `.data` / 内核内存全部经另一台机器的 DMA 完成，游戏机侧无 API 调用、无会话异常、无踢出 → 硬件层只读不可见

### 内核层能 / 不能

- 能：minifilter 注册（FltRegisterFilter）；`.data` 初始化完成（154 个自指指针构成内部表）；解析器主链已回填到真实函数地址（`__C_specific_handler` 命中）
- 不能（静态结论仍成立）：`.idata` 16 字节仅 1 项、thunk xref = 0 → 导入表枚举不到内核 API 调用；`.text` 无明文；检测逻辑在 36.5 MB VM 字节码里
- 未验证：具体注册了哪些回调（Ps*Notify / Ob*Callback）

### 空子（已实证）

1. 启动链闸门：`start_protected_game.exe` 读 `EOS_USE_ANTICHEATCLIENTNULL`；或跳过 bootstrapper 直接 `CreateProcessW(TOTClient)` → EOS 走 null client（EAC 客户端不加载），本地无 EAC 可见性；服务端之后以 `Authentication timed out (1/3)` 踢出（存在窗口）
2. 全量 SDK 即在该窗口内注入导出器得到（见 [01-sdk-export-and-eac-vm.md](01-sdk-export-and-eac-vm.md)）

---

## 附：VMM 结构速查

```
VMMDLL_MAP_THREAD
  hdr  : 0x30 字节，cMap@+0x24（线程数），PID@+0x2C
  条目 : 起点 +0x30，stride 0xC0
         +0x08  vaETHREAD
         +0x18  创建时间（FILETIME）
         +0x28  起始地址（RtlUserThreadStart 一类）
         +0x30/+0x38  stack base / limit
         +0xB0  Win32StartAddress
         +0xB8  TID
         +0xBC  PID

VMMDLL_MAP_HANDLE
  dwVersion = 3；结构未完全解，按 EPROCESS 指针搜索定位条目
  条目内可见 vaObject、dwHandle、granted access、ASCII 类型/名字（如 "Event" / "ph"）

VMMDLL_MAP_NET
  dwVersion = 3；条目内可见 dwPID 与池标签（"TcpTO" 等）
```

---

# English Version

# EAC Runtime Read-Only Sampling and Capability Boundary

## 0. Prerequisites and method

- Conditions: game running normally, EAC session established (`[BeginSession-003] Mode: 1` → `EOS_AntiCheatClient_BeginSession SUCCESS`)
- Channel: FPGA DMA from an independent machine, read-only (`VMMDLL_*`); no game memory modified, no injection, no disk writes on the target
- Driver: `%ProgramFiles(x86)%\EasyAntiCheat_EOS\EasyAntiCheat_EOS.sys`, SHA-256 `70B07D9FB1E9D8A1B2B3EBA16A79B317E5A0131A08B923FCA31DD0DFEBF59C9F`, same sample as [02-eac-driver-static.md](02-eac-driver-static.md)

**Method: what read-only gives you.** Process/module tables, threads, VADs, handle tables, kernel memory (pid=4, `VMMDLL_MemRead(H, 4, ...)`), the whole driver `.data` (331,776 bytes, 0 bad pages). All kernel VAs are read via pid=4.

---

## 1. Results: runtime layout

| Object | PID | Base | Size | Notes |
|---|---|---|---|---|
| TOTClient-Win64-Shipping.exe | 4764 | `0x7FF676030000` | `0x75B1000` | 162 modules |
| EasyAntiCheat_EOS.exe | 26736 | `0x003A0000` | `0x103000` | 32-bit WOW64, 47 modules |
| EasyAntiCheat_EOS.sys | — | `0xFFFFF804C6B50000` | `0x2663000` | 9 sections, SizeOfImage matches static sample |
| ntoskrnl.exe | — | `0xFFFFF8046840C000` | `0x1047000` | 3298 exported functions / 3264 names |
| FLTMGR.SYS | — | `0xFFFFF80468300000` | `0x7A000` | |

**Pitfall: inferring init state from static `.data` values.** Static `byte_14031C1E9 = 0xFF` is uninitialized; only a runtime read can tell.

## 2. Results: `.data` runtime backfill (RVA 0x313000–0x36C000)

| Symbol | Static | Runtime | Verdict |
|---|---|---|---|
| `byte_14031C1E9` | `0xFF` | `0x01` | second branch taken, init complete |
| `qword_140314B60` | `0x129E23A9CDF4AF60` | `0x502194D781248BF0` | feeds `sub_140076CF3` branch-1 formula → `0xFFFFF804687E36B0` = nt+`0x3D76B0` = `__C_specific_handler` |
| `qword_140314B50` | `0x129E23A9CDF4AF60` | same as static | unchanged |
| `0x140314B58` | `1` | `1` | unchanged |
| `0x140314B38` / `0x140314B40` | `0x140314B38` | `0xFFFFF804C6E64B38` | self-referencing list head now a VA (base+0x314B38) |
| `qword_14031D0A0` | `0xFFFF…` | `0x0032387DF732E8BB` | backfilled |
| `qword_14031D098` | `0xFFFF…` | `0x00009A326CC01D36` | backfilled |
| `qword_140313188` | `0x2B992DDFA232` | `0x0000FC1E85CB10AE` | `__security_cookie` (default replaced) |

Slot area (RVA 0x3045F8… / 0x308220…) is ciphertext on disk and rewritten in place at runtime:

| Slot RVA | Static | Runtime |
|---|---|---|
| `0x3045F8` | `0xB2D29DC18804A3A7` | `0xB2D295C50EB9A3A7` |
| `0x308220` | `0x04ED48B95C3BE78D` | `0x04ED40BCE2F0E78D` |

Two samples 3 s apart showed 0 changes in the slot area → rewritten once at init, not rotated continuously.

`.data` pointer statistics:

- 154 qwords point into the driver's own image (internal function tables)
- 5 qwords point straight at ntoskrnl: nt+`0x0`, nt+`0x1000`, nt+`0x200000`, nt+`0x9CC000`, nt+`0xC01D38`
- 6 other kernel pointers: `0xFFFFF804C91B3000`, `0xFFFFF804B5080000`, `0xFFFFF804B5091000`, `0xFFFFF804B4BF0000`, `0xFFFFF804B4C05000`, `0xFFFFFB8775B3EC78`

Mutable fields (runtime state) — 6–11 qwords change between two samples 3 s apart:

```
0x315850           state word  0x151 -> 0x171
0x314BB8 / 0x31B4F8 kernel pointer pair 0xFFFFC58E6CDC1BA0 -> 0xFFFFC58E69034320
0x314C10 / 0x314C18 state block
0x317C90 / 0x317E28
0x31B840           random value
0x3232C0 / C8 / D0 counters
```

## 3. Results: EAC user-mode process (EasyAntiCheat_EOS.exe, PID 26736)

- 32-bit WOW64 (module table includes `wow64*.dll`, `_64-ntdll.dll`), main module `0x003A0000` / `0x103000`
- 47 modules. Feature clusters: `wintrust`, `crypt32`, `bcrypt`, `ncrypt`, `PCPKsp`, `tbs`, `MSASN1`, `rsaenh` (certificate/signature checks), `WS2_32` (network), `PROPSYS`/`SHELL32` (property enumeration)
- Handle table holds TOTClient's EPROCESS (`0xFFFFC58E8084B140`, handle `0x424`, granted access `0x07101000`)
- Handle-table memory contains the strings `EasyAntiCheat`, `TOTClient`
- No network entry for this PID in the net table (does not rely on direct networking)

**Pitfall: looking for EAC modules inside the game process.** None of the 162 modules is an EAC module; EAC is a separate user-mode process plus a kernel driver, and the game process only carries EOSSDK / EOSOVH DLLs.

## 4. Results: EAC surface inside the game process (TOTClient, PID 4764)

- 162 modules, no EAC module; `EOSSDK-Win64-Shipping.dll` (`0x12DF000`) and `EOSOVH-Win64-Shipping.dll` present
- 160 threads, all Win32StartAddress inside loaded modules:

| Module+offset | Threads |
|---|---|
| TOTClient+0x64D910 | 84 |
| nvwgf2umx+0xF36224 | 22 |
| EOSSDK+0x2980 / +0xABE810 | 6 / 3 |
| D3D12Core+0x1713C0 | 4 |
| ntdll+0x355C0 | 3 |
| ucrtbase+0x81550 | 3 |
| nvcuda64+0x1076AE8 | 3 |
| vivoxsdk | 2 |
| EOSOVH+0x71A40 | 1 |
| other single-thread modules | several |

No threads in unknown regions, no hidden modules.

- 20,806 VAD entries; 352 executable non-image regions; none of the first 16 bytes is MZ (UE pools / large JIT blocks)
- Current OPP.log session:

```
AddNotifyMessageToServer bound with NotificationId=[49]
AddNotifyClientIntegrityViolated bound with NotificationId=[50]
[BeginSession-003] Mode: 1
EOS_AntiCheatClient_BeginSession SUCCESS
```

---

## 5. Results: capability boundary

### Visible

1. File system I/O: the driver's only static import is `FLTMGR!FltRegisterFilter` (minifilter registration), and it is initialized (`.data` branch bit = 1)
2. Process object: the EAC user-mode process holds a handle to TOTClient (handle `0x424` / access `0x07101000`)
3. Signature check chain: user-mode process loads wintrust / crypt32 / tbs / PCPKsp
4. In-game EOS AntiCheat interface: Mode 1, two notifications registered (49 message uplink, 50 integrity violation)
5. Server side: integrity violation reporting plus BeginSession; a null client gets kicked with `Authentication timed out`

### Not visible

1. FPGA DMA reads: module table / VAD / threads / handles / driver `.data` / kernel memory all went through another machine's DMA; the game machine saw no API call, no session anomaly, no kick → hardware-level read-only is invisible

### Kernel-layer can / cannot

- Can: minifilter registration (FltRegisterFilter); `.data` init completes (154 self-referencing pointers form internal tables); resolver main chain backfills to a real function address (`__C_specific_handler` hit)
- Cannot (static conclusions hold): `.idata` is 16 bytes with 1 entry and the thunk has 0 xrefs → import enumeration finds no kernel API calls; `.text` has no plaintext; detection logic sits in 36.5 MB of VM bytecode
- Unverified: which callbacks are actually registered (Ps*Notify / Ob*Callback)

### Gaps (verified)

1. Startup-chain gate: `start_protected_game.exe` reads `EOS_USE_ANTICHEATCLIENTNULL`; or skip the bootstrapper and `CreateProcessW(TOTClient)` directly → EOS takes the null-client path (no EAC client loads), local EAC visibility is zero; the server later kicks with `Authentication timed out (1/3)` (a window exists)
2. The full SDK was exported by injecting the exporter inside that window (see [01-sdk-export-and-eac-vm.md](01-sdk-export-and-eac-vm.md))

---

## Appendix: VMM structure notes

```
VMMDLL_MAP_THREAD
  hdr  : 0x30 bytes, cMap@+0x24 (thread count), PID@+0x2C
  entry: hdr +0x30, stride 0xC0
         +0x08  vaETHREAD
         +0x18  create time (FILETIME)
         +0x28  start address (RtlUserThreadStart etc.)
         +0x30/+0x38  stack base / limit
         +0xB0  Win32StartAddress
         +0xB8  TID
         +0xBC  PID

VMMDLL_MAP_HANDLE
  dwVersion = 3; structure only partly decoded; entries located by searching for the EPROCESS pointer
  entry shows vaObject, dwHandle, granted access, ASCII type/name (e.g. "Event" / "ph")

VMMDLL_MAP_NET
  dwVersion = 3; entries show dwPID and pool tag (e.g. "TcpTO")
```