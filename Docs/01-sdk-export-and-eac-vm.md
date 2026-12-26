# SDK 导出与驱动 VM 逆向：方法与结果

本文件讲两件事怎么做、结果是什么：在反作弊正常运行的前提下导出完整 UE4 SDK；逆向 `EasyAntiCheat_EOS` 内核驱动中 VM 解释器与加密槽的解密规则。

> 数据对应 2026-11-21 build。2026-12-26 新 build 的偏移重定位见 [06-offset-relocation.md](06-offset-relocation.md)。

## 1. 目标环境

| 项 | 值 |
|---|---|
| 主可执行文件 | `OPP/Binaries/Win64/TOTClient-Win64-Shipping.exe` |
| 文件大小 | 119,290,880 字节 |
| 引擎版本 | 4.27.1-272417+release-7-2 |
| 映像基址 / 大小 | `0x140000000` / `0x762C000` |
| 图形后端 | D3D12 |
| Steam AppId | 1304930 |
| 反作弊 | Easy Anti-Cheat（EOS 变体） |

PE 节表：

| 节 | RVA | 虚拟大小 | 文件偏移 | 原始大小 |
|---|---|---|---|---|
| `.text` | `0x1000` | `0x506BA6D` | `0x400` | `0x506BC00` |
| `.rdata` | `0x506D000` | `0x1AB5C94` | `0x506C000` | `0x1AB5E00` |
| `.data` | `0x6B23000` | `0x61F7B8` | `0x6B21E00` | `0x1BE400` |
| `.pdata` | `0x7143000` | `0x2A9CD8` | `0x6CE0200` | `0x2A9E00` |
| `.reloc` | `0x743B000` | `0x1F0074` | `0x6FD3A00` | `0x1F0200` |

---

## 2. 方法：注入链路

`start_protected_game.exe` 会拉起 EAC 引导器，不能走。有效顺序：

1. `CreateProcessW` 直接启动 `TOTClient-Win64-Shipping.exe`，标志 `CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT`
2. 设置环境变量 `SteamAppId` / `SteamGameId` 为 `1304930`
3. 主线程冻结期间远程 `LoadLibraryW` 注入自包含 payload
4. payload 在进程内对 8 个 EOS 反作弊入口做三方打桩：静态导入表（IAT）、延迟导入表（INT→IAT）、EOSSDK 导出地址表（EAT）；随后从 PEB 加载器链表摘除自身
5. `ResumeThread`
6. 延迟指定毫秒后，由 payload 在进程内部 `LoadLibraryW` 加载 SDK 导出器（外部注入会被 EAC 驱动拒绝）
7. 导出器输出 SDK 与完成标记文件

验证点：

- 打桩日志应为 `anti-cheat entry points hooked: 8 / 8 (iat=0 delay=8 eat=8)`；`iat=0` 是因为该构建的 EOSSDK 全部为延迟导入
- `%LOCALAPPDATA%/OPP/Saved/Logs/OPP.log` 出现 `LogEOSAntiCheat: [AntiCheatClient] Anti-cheat client not available, using null client`，说明 EOS 走 null client 分支，游戏主循环、渲染、资源加载正常
- SDK 输出目录出现完成标记

---

## 3. 方法：GNames 定位

自动探测在本构建失效（`FName::StaticInit` 的 `ByteProperty` 字符串回溯不成立），改用运行期结构扫描：

1. 在 `.data` 与 `.rdata` 内按 4 字节步进候选池头
2. `+0x08` 为 `int32 CurrentBlock`，取值 `(0, 0x2000]`
3. `+0x0C` 为 `uint16 CurrentByteCursor`，取值 `(0, 0x20000]`
4. `+0x10` 的 `Blocks[0]` 指向可读内存
5. `Blocks[0]` 起始 `0x40` 字节内含 `None`，`0x400` 字节内含 `/Script/CoreUObject`

命中 `RVA 0x6F27F00`，`CurrentBlock = 0xC0`，`ByteCursor = 0x7648`。解码 `Blocks[0]` 前若干条（2 字节头 + ASCII）应为：

```
None  ByteProperty  IntProperty  BoolProperty  FloatProperty  ObjectProperty
NameProperty  DelegateProperty  DoubleProperty  ArrayProperty  StructProperty
VectorProperty  RotatorProperty  StrProperty  TextProperty  InterfaceProperty
MulticastDelegateProperty  LazyObjectProperty  SoftObjectProperty  Int64Property
```

---

## 4. 结果：SDK 导出

四个生成器全部成功，无崩溃、无跳过。

| 统计项 | 数值 |
|---|---|
| 总文件数 | 1,440 |
| 总大小 | 94.36 MB |
| C++ 头文件 | 1,025 |
| `*_classes.hpp` | 483 |
| `*_functions.cpp` | 402 |
| `*_parameters.hpp` | 401 |
| `*_structs.hpp` | 136 |

| 文件 | 大小 |
|---|---|
| `OPP_classes.hpp` | 4,655,970 |
| `OPP_functions.cpp` | 6,297,967 |
| `OPP_parameters.hpp` | 3,382,576 |
| `OPP_structs.hpp` | 2,425,831 |
| `Engine_classes.hpp` | 2,209,802 |
| `UMG_classes.hpp` | 275,555 |
| `GObjects-Dump.txt` | 7,570,599 |
| `Assertions.inl` | 22,582,880 |

关键偏移（与 `Dumpspace/OffsetsInfo.json` 一致，并与运行期扫描结果互相验证）：

| 符号 | RVA | 文件内 qword 校验值 |
|---|---|---|
| `OFFSET_GOBJECTS` | `0x6F83CF8` | `0x4FB53D704FB5390` |
| `OFFSET_GNAMES` | `0x6F27F00` | `0x4523F6006A748D0` |
| `OFFSET_GWORLD` | `0x70FBD60` | `0xA758A750A748A740` |

`OFFSET_APPENDSTRING`、`OFFSET_PROCESSEVENT`、`INDEX_PROCESSEVENT` 为 0：该构建使用内联 `FName::ToString` 与直接 `ProcessEvent` 调用，没有可定位的独立符号。

---

## 5. 方法：驱动 VM 逆向

### 5.1 样本

| 项 | 值 |
|---|---|
| 文件 | `24_EasyAntiCheat_EOS_new.sys` |
| 大小 | 39,930,520 字节 |
| SHA-256 | `70B07D9FB1E9D8A1B2B3EBA16A79B317E5A0131A08B923FCA31DD0DFEBF59C9F` |
| 映像基址 / 入口 RVA | `0x140000000` / `0x26AEB8` |
| 导出 | 仅 `DriverEntry` |

| 节 | 范围 | 大小 | 熵 | 函数数 |
|---|---|---|---|---|
| `.text` | `0x140001000`–`0x14026B000` | 2,531,328 | 6.750 | 2,029 |
| `.rdata` | `0x14026B000`–`0x140309FF0` | 651,248 | 6.100 | — |
| （IAT） | `0x140309FF0` | — | — | — |
| 未命名 | `0x14030A000`–`0x140313000` | 36,864 | 4.323 | — |
| 未命名 | `0x140313000`–`0x140364000` | 331,776 | 0.261 | — |
| 未命名 | `0x140364000`–`0x14036C000` | 32,768 | 0.201 | — |
| 未命名 | `0x14036C000`–`0x14036D000` | 4,096 | 1.500 | — |
| 未命名 | `0x140371000`–`0x140379000` | 32,768 | 6.283 | — |
| 未命名 | `0x140379000`–`0x142652000` | 36,540,416 | 6.680 | 1,623 |
| 未命名 | `0x142652000`–`0x142663000` | 69,632 | 6.529 | — |

导入表仅一项：`FLTMGR!FltRegisterFilter`（`0x140309FF0`，thunk `0x14026AE80`）。

### 5.2 密钥派生函数（KDF）

解释器入口 `0x140136721` 前 38 条指令内完成：

```
0x14013673C  mov   rsi, r9            ; 状态指针
0x14013673F  mov   rbx, r8            ; x = 第三个参数
0x140136742  mov   rdi, rcx           ; 字节码基址
0x140136745  mov   rax, 0BF58476D1CE4E5B9h
0x14013674F  imul  r8,  rax           ; t = x * K
0x140136753  mov   r13, r8
0x140136756  shr   r13, 20h           ; t >> 32
0x14013675A  mov   rcx, r8
0x14013675D  shr   rcx, 3Ch           ; t >> 60
0x140136761  shr   r13, cl            ; t >> (32 + (t >> 60))
0x140136764  xor   r13, r8            ; t ^ (t >> shift)
0x140136767  imul  r13, rax           ; (...) * K
0x14013676B  xor   r13, rbx           ; ^ x
```

等价形式（SplitMix64 finalizer）：

```
K = 0xBF58476D1CE4E5B9
t = x * K
h = ((t ^ (t >> (32 + (t >> 60)))) * K) ^ x
```

自检值：`splitmix(0) = 0`，`splitmix(1) = 0xA370EF30C96DF2E8`。

### 5.3 操作码分派

```
0x140136772  movzx ecx, word ptr [rdi]     ; 读 16 位操作码
0x140136775  imul  eax, r13d, 1B4Bh        ; h.low * 0x1B4B
0x14013677C  movzx eax, ax
0x14013677F  xor   eax, 3CCEh
0x140136784  and   eax, ecx                ; 与操作码按位与
0x140136786  mov   ecx, r13d
0x140136789  shl   ecx, 4
0x14013678C  lea   ebp, [rcx+rcx*4]
0x14013678F  mov   r11d, ebp
0x140136792  xor   r11b, 0F1h
```

```
mask  = (((h & 0xFFFFFFFF) * 0x1B4B) & 0xFFFF) ^ 0x3CCE
index = opcode_word & mask
```

`r11b = ((h.low << 4) + (h.low << 6)) ^ 0xF1` 为 handler 内辅助常量。

### 5.4 分派表

四张表，均为有符号 4 字节自相对偏移，目标 = 表项地址 + 表项值：

| 表地址 | 项数 | 索引范围 | 目标区间 |
|---|---|---|---|
| `0x140308D34` | 7 | — | `0x140136B9C`–`0x140139581` |
| `0x140308D50` | 47 | 284–330 | `0x140137235`–`0x140137689` |
| `0x140308E0C` | 60 | 145–204 | `0x14013692F`–`0x140136CD8` |
| `0x140308F40` | 115 | 663–777 | `0x140136E2A`–`0x140137EA2` |

229 个 case 全部落在解释器区间 `0x140136721`–`0x14013A71F`（16,382 字节）内，越界 0；唯一 handler 目标 184 个，区间 `0x140136891`–`0x1401397CA`；默认分支 `0x140139606`。

### 5.5 加密槽

`.rdata` 内两组连续高熵 qword 数组：A 组 `0x3045F8`–`0x304690`（19 项），B 组 `0x308220`–`0x3082A0`（16 项），共 35 个。其中被代码引用 34 个，具备完整 `mov imm64 → imul rsi → mov cs:off → sub` 链的 29 个。

槽引用集中在两个函数：`0x1401EB0B9`–`0x1401EC39F`（43 次）、`0x1401F097D`–`0x1401F0Bxx`（6 次）。`0x1401EB0B9` 无直接调用点（8 字节指针引用 0 处；`.pdata` 中 `RVA 0x265575C`，`start=0x1EB0B9`，`end=0x1EC39F`，`unwind=0x310428`），只能经 VM 分派器间接进入。

### 5.6 单槽解密规则

以槽 `0x140308220` 为例：

```
0x1401EB163  mov  rax, 0B36371EB0779D25Bh   ; 槽专属常数
0x1401EB16D  imul rax, rsi                  ; rax = const * h
0x1401EB171  mov  rcx, cs:off_140308220     ; 槽密文
0x1401EB178  sub  rcx, rax                  ; target = slot - const * h
0x1401EB17B  mov  [rsp+var_B8], rcx         ; 存目标地址
```

通用形式：

```
target = slot_cipher - const * h
h      = ((x*K) ^ ((x*K) >> (32 + ((x*K)>>60)))) * K ^ x
```

槽内存放的是加密后的地址而非函数指针；解出 `target` 后代码直接 `call` 或按索引访问。

### 5.7 静态不可得的部分

`h = splitmix(x)` 中 `x` 是解释器第三个参数（`r8`），由调用侧 VM 上下文在运行期构造；函数无静态调用点，样本文件内不含 `x`。因此 **规则**（常数表、派生式、减法方向、符号性）可以完全确定并复现，`target` 的具体数值必须由目标机器的运行期寄存器值代入。动态取值方法见 [03-eac-runtime-capability.md](03-eac-runtime-capability.md)、[02-eac-driver-static.md](02-eac-driver-static.md) 第 9 节。

### 5.8 工具：槽解密器

`Tools/eac-slot-decrypt/decrypt_slots.py` 按上述规则解析驱动文件，输出 JSON：驱动 SHA-256、29 槽全表（槽 VA / RVA / 密文 / 常数）、VM 表校验字段（`slot_count`、`resolved`、`unresolved`、`vm_cases`、`vm_unique_handlers`、`vm_all_inside`）。内置自检断言：

```
splitmix_finalizer(0) == 0
splitmix_finalizer(1) == 0xA370EF30C96DF2E8
```

用法：`python decrypt_slots.py [驱动路径]`（缺省读同目录 `EasyAntiCheat_EOS.sys`）。

---

## 6. 结果：29 个槽数据

| # | 槽 VA | RVA | 密文 | 常数 |
|---|---|---|---|---|
| 1 | `0x1403045F8` | `0x3045F8` | `0xB2D29DC18804A3A7` | `0xE602F0701272AC41` |
| 2 | `0x140304600` | `0x304600` | `0xF5CE778BD34F8D88` | `0xB8883B36FABBB50A` |
| 3 | `0x140304610` | `0x304610` | `0x8F717CBD63217FEE` | `0x83873EA5E2B3A6BF` |
| 4 | `0x140304618` | `0x304618` | `0x7DBA877327F747D6` | `0xBFCC70654D3A905D` |
| 5 | `0x140304620` | `0x304620` | `0x0968443A85BA5D8B` | `0xED7E622D5193001D` |
| 6 | `0x140304628` | `0x304628` | `0x06FA29331E1EB2D3` | `0x33E92C7C1DE3E7DF` |
| 7 | `0x140304630` | `0x304630` | `0xC69F67F7F467FBEC` | `0x18077395D3DB28DC` |
| 8 | `0x140304638` | `0x304638` | `0x871C4F79ECA0C669` | `0x567246AE3C79957F` |
| 9 | `0x140304640` | `0x304640` | `0xBEBA998A72198350` | `0xAF30035B00600532` |
| 10 | `0x140304648` | `0x304648` | `0x6DB5D9C062CF0A14` | `0x88DB0F58E909129A` |
| 11 | `0x140304650` | `0x304650` | `0x7613F510075F2272` | `0x6A9068EE42B37944` |
| 12 | `0x140304658` | `0x304658` | `0x09265C2C1440A132` | `0x32799FEEC2DE7C60` |
| 13 | `0x140304660` | `0x304660` | `0xBC2BA046B5CE8CB2` | `0x7C5E1C8325CDA7CA` |
| 14 | `0x140304668` | `0x304668` | `0x5EACC9E26984DBF4` | `0x07625D69CE091D8C` |
| 15 | `0x140304670` | `0x304670` | `0xFFA6E60F3CC5904F` | `0x269EBAC16D4C38EA` |
| 16 | `0x140304678` | `0x304678` | `0xC65A2518CAD790A3` | `0x3AFDD91F569FC198` |
| 17 | `0x140308220` | `0x308220` | `0x04ED48B95C3BE78D` | `0xB36371EB0779D25B` |
| 18 | `0x140308228` | `0x308228` | `0x687B1CFD97767CD6` | `0xB789E2DBB16EDE02` |
| 19 | `0x140308230` | `0x308230` | `0x18D7C74666A54705` | `0x8EC5E76D75707D3D` |
| 20 | `0x140308238` | `0x308238` | `0x9BF5699F3A909225` | `0x952E1953F0C00D67` |
| 21 | `0x140308240` | `0x308240` | `0x6BB0ED748E8FD88D` | `0x0220C041F83FF687` |
| 22 | `0x140308248` | `0x308248` | `0xCCC7A6A1669B1991` | `0x99AE816A38805D3B` |
| 23 | `0x140308250` | `0x308250` | `0xC82BD1378EF7712F` | `0xBFCC70654D3A905D` |
| 24 | `0x140308258` | `0x308258` | `0xA817F3AB6498EFED` | `0x818C0871F299BADF` |
| 25 | `0x140308260` | `0x308260` | `0xF2FBB72176294DBC` | `0x0A22C03659741824` |
| 26 | `0x140308268` | `0x308268` | `0x5E13475B849574B7` | `0x9BEBEFC0F542C9AD` |
| 27 | `0x140308270` | `0x308270` | `0xC4ECF505581EE9DB` | `0xC595028F224B18C1` |
| 28 | `0x140308278` | `0x308278` | `0x55CA555DDCA2C68D` | `0x0E54B0378D157D9F` |
| 29 | `0x140308280` | `0x308280` | `0x016D5F48F1A7B6CD` | `0x60465AC94D478DC7` |

另有 5 个未解出常数的槽（`0x140304608`、`0x140304680`、`0x140308288`、`0x140308290`、`0x140308298`），使用 `neg reg` + 索引访问形式，不参与 `const*h` 地址解算。

---

## 7. 结果：无效路径与判据

| 路径 | 失败现象 |
|---|---|
| 经 `start_protected_game.exe` 启动后注入 | `ERROR_PARTIAL_COPY (299)`，EAC 内核驱动拦截跨进程内存操作 |
| 主线程恢复后从外部改写导入表 | `ERROR_PARTIAL_COPY (299)` 持续 |
| 主线程恢复后从外部 `LoadLibraryW` | 返回 0 |
| 手动映射（ManualMap）注入导出器 | 导入表绑定依赖本进程模块基址，跨进程不可用；DllMain 返回值未校验导致误判成功 |
| 导出器 GNames 自动探测 | `FName::StaticInit` 的 `ByteProperty` 字符串回溯不成立，`FNameInit` 失败 |
| 静态扫描 `.data` 定位 FNamePool | 指针在文件内是未重定位 RVA，候选 3,824 个无法收敛 |

---

# English Version

# SDK Export and Driver VM Reverse Engineering: Method and Results

This document covers how to do two things and what came out: exporting the full UE4 SDK while anti-cheat runs normally, and reversing the VM interpreter and encrypted-slot decryption rules in the `EasyAntiCheat_EOS` kernel driver.

> Data is for the 2026-11-21 build. For the 2026-12-26 build relocation see [06-offset-relocation.md](06-offset-relocation.md).

## 1. Target environment

| Item | Value |
|---|---|
| Main executable | `OPP/Binaries/Win64/TOTClient-Win64-Shipping.exe` |
| File size | 119,290,880 bytes |
| Engine version | 4.27.1-272417+release-7-2 |
| Image base / size | `0x140000000` / `0x762C000` |
| Graphics backend | D3D12 |
| Steam AppId | 1304930 |
| Anti-cheat | Easy Anti-Cheat (EOS variant) |

PE sections:

| Section | RVA | Virtual size | File offset | Raw size |
|---|---|---|---|---|
| `.text` | `0x1000` | `0x506BA6D` | `0x400` | `0x506BC00` |
| `.rdata` | `0x506D000` | `0x1AB5C94` | `0x506C000` | `0x1AB5E00` |
| `.data` | `0x6B23000` | `0x61F7B8` | `0x6B21E00` | `0x1BE400` |
| `.pdata` | `0x7143000` | `0x2A9CD8` | `0x6CE0200` | `0x2A9E00` |
| `.reloc` | `0x743B000` | `0x1F0074` | `0x6FD3A00` | `0x1F0200` |

---

## 2. Method: injection chain

`start_protected_game.exe` starts the EAC bootstrapper and cannot be used. Working order:

1. `CreateProcessW` on `TOTClient-Win64-Shipping.exe` with `CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT`
2. Set `SteamAppId` / `SteamGameId` to `1304930`
3. While the main thread is frozen, inject a self-contained payload via remote `LoadLibraryW`
4. The payload stubs the 8 EOS anti-cheat entry points across three tables: static imports (IAT), delay imports (INT→IAT), EOSSDK export address table (EAT); then unlinks itself from the PEB loader list
5. `ResumeThread`
6. After a configured delay the payload loads the SDK exporter from inside the process (external injection is rejected by the EAC driver)
7. The exporter writes the SDK and a completion marker

Checks:

- Stub log should read `anti-cheat entry points hooked: 8 / 8 (iat=0 delay=8 eat=8)`; `iat=0` because EOSSDK is entirely delay-imported in this build
- `%LOCALAPPDATA%/OPP/Saved/Logs/OPP.log` shows `LogEOSAntiCheat: [AntiCheatClient] Anti-cheat client not available, using null client` → EOS takes the null-client branch; main loop, rendering and asset loading work normally
- Completion marker appears in the SDK output directory

---

## 3. Method: locating GNames

Automatic detection fails on this build (the `ByteProperty` string backtrack in `FName::StaticInit` does not hold); use a runtime structure scan:

1. Step `.data` and `.rdata` at 4-byte increments as candidate pool headers
2. `+0x08` is `int32 CurrentBlock` in `(0, 0x2000]`
3. `+0x0C` is `uint16 CurrentByteCursor` in `(0, 0x20000]`
4. `Blocks[0]` at `+0x10` points to readable memory
5. `Blocks[0]` contains `None` within its first `0x40` bytes and `/Script/CoreUObject` within `0x400` bytes

Hit: `RVA 0x6F27F00`, `CurrentBlock = 0xC0`, `ByteCursor = 0x7648`. Decoding the first entries of `Blocks[0]` (2-byte header + ASCII) should give:

```
None  ByteProperty  IntProperty  BoolProperty  FloatProperty  ObjectProperty
NameProperty  DelegateProperty  DoubleProperty  ArrayProperty  StructProperty
VectorProperty  RotatorProperty  StrProperty  TextProperty  InterfaceProperty
MulticastDelegateProperty  LazyObjectProperty  SoftObjectProperty  Int64Property
```

---

## 4. Results: SDK export

All four generators succeeded, no crash, no skips.

| Metric | Value |
|---|---|
| Files | 1,440 |
| Total size | 94.36 MB |
| C++ headers | 1,025 |
| `*_classes.hpp` | 483 |
| `*_functions.cpp` | 402 |
| `*_parameters.hpp` | 401 |
| `*_structs.hpp` | 136 |

| File | Size |
|---|---|
| `OPP_classes.hpp` | 4,655,970 |
| `OPP_functions.cpp` | 6,297,967 |
| `OPP_parameters.hpp` | 3,382,576 |
| `OPP_structs.hpp` | 2,425,831 |
| `Engine_classes.hpp` | 2,209,802 |
| `UMG_classes.hpp` | 275,555 |
| `GObjects-Dump.txt` | 7,570,599 |
| `Assertions.inl` | 22,582,880 |

Key offsets (match `Dumpspace/OffsetsInfo.json`, cross-checked against the runtime scan):

| Symbol | RVA | qword check in file |
|---|---|---|
| `OFFSET_GOBJECTS` | `0x6F83CF8` | `0x4FB53D704FB5390` |
| `OFFSET_GNAMES` | `0x6F27F00` | `0x4523F6006A748D0` |
| `OFFSET_GWORLD` | `0x70FBD60` | `0xA758A750A748A740` |

`OFFSET_APPENDSTRING`, `OFFSET_PROCESSEVENT` and `INDEX_PROCESSEVENT` are 0: this build uses an inlined `FName::ToString` and direct `ProcessEvent` calls, so no standalone symbols exist.

---

## 5. Method: driver VM reverse engineering

### 5.1 Sample

| Item | Value |
|---|---|
| File | `24_EasyAntiCheat_EOS_new.sys` |
| Size | 39,930,520 bytes |
| SHA-256 | `70B07D9FB1E9D8A1B2B3EBA16A79B317E5A0131A08B923FCA31DD0DFEBF59C9F` |
| Image base / entry RVA | `0x140000000` / `0x26AEB8` |
| Exports | `DriverEntry` only |

| Section | Range | Size | Entropy | Functions |
|---|---|---|---|---|
| `.text` | `0x140001000`–`0x14026B000` | 2,531,328 | 6.750 | 2,029 |
| `.rdata` | `0x14026B000`–`0x140309FF0` | 651,248 | 6.100 | — |
| (IAT) | `0x140309FF0` | — | — | — |
| unnamed | `0x14030A000`–`0x140313000` | 36,864 | 4.323 | — |
| unnamed | `0x140313000`–`0x140364000` | 331,776 | 0.261 | — |
| unnamed | `0x140364000`–`0x14036C000` | 32,768 | 0.201 | — |
| unnamed | `0x14036C000`–`0x14036D000` | 4,096 | 1.500 | — |
| unnamed | `0x140371000`–`0x140379000` | 32,768 | 6.283 | — |
| unnamed | `0x140379000`–`0x142652000` | 36,540,416 | 6.680 | 1,623 |
| unnamed | `0x142652000`–`0x142663000` | 69,632 | 6.529 | — |

One import only: `FLTMGR!FltRegisterFilter` (`0x140309FF0`, thunk `0x14026AE80`).

### 5.2 Key derivation function (KDF)

Done in the first 38 instructions of interpreter entry `0x140136721`:

```
0x14013673C  mov   rsi, r9            ; state pointer
0x14013673F  mov   rbx, r8            ; x = third argument
0x140136742  mov   rdi, rcx           ; bytecode base
0x140136745  mov   rax, 0BF58476D1CE4E5B9h
0x14013674F  imul  r8,  rax           ; t = x * K
0x140136753  mov   r13, r8
0x140136756  shr   r13, 20h           ; t >> 32
0x14013675A  mov   rcx, r8
0x14013675D  shr   rcx, 3Ch           ; t >> 60
0x140136761  shr   r13, cl            ; t >> (32 + (t >> 60))
0x140136764  xor   r13, r8            ; t ^ (t >> shift)
0x140136767  imul  r13, rax           ; (...) * K
0x14013676B  xor   r13, rbx           ; ^ x
```

Equivalent form (SplitMix64 finalizer):

```
K = 0xBF58476D1CE4E5B9
t = x * K
h = ((t ^ (t >> (32 + (t >> 60)))) * K) ^ x
```

Self-checks: `splitmix(0) = 0`, `splitmix(1) = 0xA370EF30C96DF2E8`.

### 5.3 Opcode dispatch

```
0x140136772  movzx ecx, word ptr [rdi]     ; 16-bit opcode
0x140136775  imul  eax, r13d, 1B4Bh        ; h.low * 0x1B4B
0x14013677C  movzx eax, ax
0x14013677F  xor   eax, 3CCEh
0x140136784  and   eax, ecx                ; AND with opcode
0x140136786  mov   ecx, r13d
0x140136789  shl   ecx, 4
0x14013678C  lea   ebp, [rcx+rcx*4]
0x14013678F  mov   r11d, ebp
0x140136792  xor   r11b, 0F1h
```

```
mask  = (((h & 0xFFFFFFFF) * 0x1B4B) & 0xFFFF) ^ 0x3CCE
index = opcode_word & mask
```

`r11b = ((h.low << 4) + (h.low << 6)) ^ 0xF1` is a helper constant inside the handler.

### 5.4 Dispatch tables

Four tables, signed 4-byte self-relative offsets; target = entry address + entry value:

| Table | Entries | Index range | Target range |
|---|---|---|---|
| `0x140308D34` | 7 | — | `0x140136B9C`–`0x140139581` |
| `0x140308D50` | 47 | 284–330 | `0x140137235`–`0x140137689` |
| `0x140308E0C` | 60 | 145–204 | `0x14013692F`–`0x140136CD8` |
| `0x140308F40` | 115 | 663–777 | `0x140136E2A`–`0x140137EA2` |

All 229 cases fall inside the interpreter range `0x140136721`–`0x14013A71F` (16,382 bytes), 0 out-of-range; 184 unique handler targets, `0x140136891`–`0x1401397CA`; default branch `0x140139606`.

### 5.5 Encrypted slots

Two contiguous high-entropy qword arrays in `.rdata`: group A `0x3045F8`–`0x304690` (19), group B `0x308220`–`0x3082A0` (16); 35 in total, 34 referenced by code, 29 with the full `mov imm64 → imul rsi → mov cs:off → sub` chain.

Slot references concentrate in two functions: `0x1401EB0B9`–`0x1401EC39F` (43), `0x1401F097D`–`0x1401F0Bxx` (6). `0x1401EB0B9` has no direct call site (0 pointer refs; `.pdata` entry `RVA 0x265575C`, `start=0x1EB0B9`, `end=0x1EC39F`, `unwind=0x310428`) and can only be reached through the VM dispatcher.

### 5.6 Per-slot decryption rule

Slot `0x140308220` as example:

```
0x1401EB163  mov  rax, 0B36371EB0779D25Bh   ; slot-specific constant
0x1401EB16D  imul rax, rsi                  ; rax = const * h
0x1401EB171  mov  rcx, cs:off_140308220     ; slot ciphertext
0x1401EB178  sub  rcx, rax                  ; target = slot - const * h
0x1401EB17B  mov  [rsp+var_B8], rcx         ; store target address
```

General form:

```
target = slot_cipher - const * h
h      = ((x*K) ^ ((x*K) >> (32 + ((x*K)>>60)))) * K ^ x
```

The slot holds an encrypted address, not a function pointer; after resolving `target` the code calls or indexes it directly.

### 5.7 What static analysis cannot give

In `h = splitmix(x)`, `x` is the interpreter's third argument (`r8`), built at runtime by the caller's VM context. The function has no static call site and the file contains no value for `x`. The **rules** (constant table, derivation, subtraction direction, signedness) are fully determined and reproducible; concrete `target` values must be computed from runtime register values on the target machine. For dynamic sampling methods see [03-eac-runtime-capability.md](03-eac-runtime-capability.md) and [02-eac-driver-static.md](02-eac-driver-static.md) §9.

### 5.8 Tool: slot decryptor

`Tools/eac-slot-decrypt/decrypt_slots.py` parses the driver file with the rules above and prints JSON: driver SHA-256, the 29-slot table (slot VA / RVA / ciphertext / constant) and VM table checks (`slot_count`, `resolved`, `unresolved`, `vm_cases`, `vm_unique_handlers`, `vm_all_inside`). Built-in assertions:

```
splitmix_finalizer(0) == 0
splitmix_finalizer(1) == 0xA370EF30C96DF2E8
```

Usage: `python decrypt_slots.py [driver path]` (defaults to `EasyAntiCheat_EOS.sys` next to the script).

---

## 6. Results: the 29 slots

| # | Slot VA | RVA | Ciphertext | Constant |
|---|---|---|---|---|
| 1 | `0x1403045F8` | `0x3045F8` | `0xB2D29DC18804A3A7` | `0xE602F0701272AC41` |
| 2 | `0x140304600` | `0x304600` | `0xF5CE778BD34F8D88` | `0xB8883B36FABBB50A` |
| 3 | `0x140304610` | `0x304610` | `0x8F717CBD63217FEE` | `0x83873EA5E2B3A6BF` |
| 4 | `0x140304618` | `0x304618` | `0x7DBA877327F747D6` | `0xBFCC70654D3A905D` |
| 5 | `0x140304620` | `0x304620` | `0x0968443A85BA5D8B` | `0xED7E622D5193001D` |
| 6 | `0x140304628` | `0x304628` | `0x06FA29331E1EB2D3` | `0x33E92C7C1DE3E7DF` |
| 7 | `0x140304630` | `0x304630` | `0xC69F67F7F467FBEC` | `0x18077395D3DB28DC` |
| 8 | `0x140304638` | `0x304638` | `0x871C4F79ECA0C669` | `0x567246AE3C79957F` |
| 9 | `0x140304640` | `0x304640` | `0xBEBA998A72198350` | `0xAF30035B00600532` |
| 10 | `0x140304648` | `0x304648` | `0x6DB5D9C062CF0A14` | `0x88DB0F58E909129A` |
| 11 | `0x140304650` | `0x304650` | `0x7613F510075F2272` | `0x6A9068EE42B37944` |
| 12 | `0x140304658` | `0x304658` | `0x09265C2C1440A132` | `0x32799FEEC2DE7C60` |
| 13 | `0x140304660` | `0x304660` | `0xBC2BA046B5CE8CB2` | `0x7C5E1C8325CDA7CA` |
| 14 | `0x140304668` | `0x304668` | `0x5EACC9E26984DBF4` | `0x07625D69CE091D8C` |
| 15 | `0x140304670` | `0x304670` | `0xFFA6E60F3CC5904F` | `0x269EBAC16D4C38EA` |
| 16 | `0x140304678` | `0x304678` | `0xC65A2518CAD790A3` | `0x3AFDD91F569FC198` |
| 17 | `0x140308220` | `0x308220` | `0x04ED48B95C3BE78D` | `0xB36371EB0779D25B` |
| 18 | `0x140308228` | `0x308228` | `0x687B1CFD97767CD6` | `0xB789E2DBB16EDE02` |
| 19 | `0x140308230` | `0x308230` | `0x18D7C74666A54705` | `0x8EC5E76D75707D3D` |
| 20 | `0x140308238` | `0x308238` | `0x9BF5699F3A909225` | `0x952E1953F0C00D67` |
| 21 | `0x140308240` | `0x308240` | `0x6BB0ED748E8FD88D` | `0x0220C041F83FF687` |
| 22 | `0x140308248` | `0x308248` | `0xCCC7A6A1669B1991` | `0x99AE816A38805D3B` |
| 23 | `0x140308250` | `0x308250` | `0xC82BD1378EF7712F` | `0xBFCC70654D3A905D` |
| 24 | `0x140308258` | `0x308258` | `0xA817F3AB6498EFED` | `0x818C0871F299BADF` |
| 25 | `0x140308260` | `0x308260` | `0xF2FBB72176294DBC` | `0x0A22C03659741824` |
| 26 | `0x140308268` | `0x308268` | `0x5E13475B849574B7` | `0x9BEBEFC0F542C9AD` |
| 27 | `0x140308270` | `0x308270` | `0xC4ECF505581EE9DB` | `0xC595028F224B18C1` |
| 28 | `0x140308278` | `0x308278` | `0x55CA555DDCA2C68D` | `0x0E54B0378D157D9F` |
| 29 | `0x140308280` | `0x308280` | `0x016D5F48F1A7B6CD` | `0x60465AC94D478DC7` |

Five slots without a resolved constant (`0x140304608`, `0x140304680`, `0x140308288`, `0x140308290`, `0x140308298`) use a `neg reg` plus indexed access form and take no part in the `const*h` computation.

---

## 7. Results: paths that do not work

| Path | Failure |
|---|---|
| Inject after starting via `start_protected_game.exe` | `ERROR_PARTIAL_COPY (299)`; EAC kernel driver blocks cross-process memory operations |
| Rewrite import table from outside after the main thread resumes | `ERROR_PARTIAL_COPY (299)` persists |
| External `LoadLibraryW` after the main thread resumes | returns 0 |
| ManualMap inject the exporter | import binding depends on in-process module base; unusable cross-process; unchecked DllMain return caused a false success |
| Exporter automatic GNames detection | `FName::StaticInit` `ByteProperty` backtrack does not hold; `FNameInit` fails |
| Static scan of `.data` for FNamePool | pointers are unrelocated RVAs in the file; 3,824 candidates never converge |