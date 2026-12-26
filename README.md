# The Outlast Trials 逆向研究学习

> *The Outlast Trials*（`TOTClient-Win64-Shipping.exe`，UE 4.27.1）逆向学习记录 ｜ 全量 UE4 SDK、EAC（EOS）内核驱动静态分析、FPGA DMA 只读运行期取样、UE 网络层解密
>
> 看不懂中文？直接跳到 **[English Version](#english-version)**。 Don't read Chinese? Jump to the **[English Version](#english-version)** below.

## 1、怎么用 如何下载？

东西都在仓库里，没有 release 二进制：

- 全量 SDK：直接拿 [`SDK/`](SDK/)（2026-12-26 新 build，CppSDK + Dumpspace + Mappings + IDAMappings + GObjects 转储）
- SDK dump 工具链源码：[`Tools/`](Tools/)，怎么编、怎么跑看 [`Tools/README.md`](Tools/README.md)
- 研究文档：[`Docs/`](Docs/)，每篇中文在前、英文在后

**游戏更新了还能用吗？**

偏移、RVA、常量、哈希全作废，SDK 只能当结构参考。怎么重新定位看 [`Docs/06`](Docs/06-offset-relocation.md)。

## 2、这是什么项目？

个人对 *The Outlast Trials* 的逆向学习记录，免费开源，仅供学习与技术交流。东西不多，就这些：

- UE 4.27.1 全量 SDK（79,430 个对象）
- 给 EOS 反作弊入口打桩、用来把 SDK 导出来的加载器和 payload 源码
- EAC 内核驱动（`EasyAntiCheat_EOS.sys`，39.9 MB）的静态逆向：VM 解释器、SplitMix64 KDF、29 个加密槽的解密规则
- 运行期只读取样（FPGA DMA）：驱动 `.data` 回填、EAC 用户态进程、游戏进程里的 EAC 面、能力边界
- 网络：UE NetConnection 的 AES-256-GCM 加密帧格式，13503 / 13503 包全解，明文 8 字节头

只读那部分不往目标进程写任何东西；dump 工具链源码只拿来学注入和反作弊怎么打交道。

## 3、有什么内容？

### SDK — `SDK/`

| 项 | 值 |
|---|---|
| 引擎版本 | 4.27.1 |
| 对象数 | 79,430 |
| 文件数 / 大小 | 1,421 个 / 94.2 MB |
| CppSDK | `CppSDK/SDK/` 1,405 个文件（1006 hpp / 399 cpp），另有 `SDK.hpp`、`Assertions.inl`、`UnrealContainers.hpp`、`PropertyFixup.hpp`、`NameCollisions.inl` |
| Dumpspace | `Dumpspace/` 5 个 JSON：Classes / Enums / Functions / Structs / Offsets |
| Mappings | `Mappings/4.27.1-TheOutlastTrials.usmap` |
| IDAMappings | `IDAMappings/4.27.1-TheOutlastTrials.idmap` |
| GObjects | `GObjects-Dump.txt`、`GObjects-Dump-WithProperties.txt` |

2026-12-26 build 关键偏移：GNames `0x6EB4D00`（FNamePool）、GObjects `0x6F10AF8`、GWorld `0x70835D0`。

### 工具 — `Tools/`

| 路径 | 说明 |
|---|---|
| `sdk-dumploader/` | 加载器源码：挂起启动游戏、远程注入 payload、调度 Dumper-7、等待导出完成 |
| `eac-payload/EACPayload.cpp` | 进程内 payload：8 个 EOS 反作弊入口打桩 + PEB 摘链 + 延迟加载目标 DLL |
| `gnfinder/gnfinder.cpp` | FNamePool 结构探针 |
| `eac-slot-decrypt/decrypt_slots.py` | EAC 驱动加密槽确定性解密器（含 29 槽全表输出与自检） |
| `Dumper-7.ini` | Dumper-7 配置（新 build 的 `GNamesOffset=6EB4D00`） |

### 文档 — `Docs/`

| 文档 | 内容 |
|---|---|
| [`01-sdk-export-and-eac-vm.md`](Docs/01-sdk-export-and-eac-vm.md) | 方法与结果：注入链路、GNames 定位、SDK 导出、驱动 VM 解释器、KDF、29 槽解密规则与全表、无效路径判据 |
| [`02-eac-driver-static.md`](Docs/02-eac-driver-static.md) | 方法与结果：段表、启动链、9585 个 VM 分派站点、API 解析器、加密表规模、静态分析硬边界、6 条坑与动态取样路线 |
| [`03-eac-runtime-capability.md`](Docs/03-eac-runtime-capability.md) | 运行期只读结果：驱动 `.data` 回填、EAC 用户态进程、游戏内 EAC 面、看得见 / 看不见什么、能 / 不能 |
| [`04-eac-wire-and-visibility.md`](Docs/04-eac-wire-and-visibility.md) | 抓包方法与结果：连接与流量构成、日志里的网络事实、可见性边界、空子与隐身三档结论 |
| [`05-wire-decrypt.md`](Docs/05-wire-decrypt.md) | UE 网络层解密：活 key 定位与读取、位级帧格式、明文 8 字节头结构、坑与未完成项 |
| [`06-offset-relocation.md`](Docs/06-offset-relocation.md) | 2026-12-26 新 build 偏移重定位：三个偏移的定位方法与判据、Dumper-7 兼容性、重导结果 |

每篇文档中文在前，`# English Version` 附完整英文翻译。

## 4、几个结论

- 驱动：`.idata` 就 1 个导入（`FLTMGR!FltRegisterFilter`），检测逻辑藏在 36.5 MB 的 VM 字节码里；`seg008` 有 9585 个分派站点 / 5455 个唯一目标；KDF 是 `h = splitmix64(x)`，槽解出来是 `target = slot - const * h`
- 运行期：驱动 `.data` 回填后，解析器主链命中 `__C_specific_handler`；EAC 用户态进程 0 条网络连接，检测结果走游戏进程里的 EOS SDK 上报；游戏进程 162 个模块里没有 EAC 模块
- 只读隐身：FPGA DMA 只读全程没留脚印，也没被踢
- 网络：单会话 13503 / 13503 个 UDP 包全解（AES-256-GCM）；明文 = 8 字节头（Seq / AckedSeq）+ bunch 位流；bunch 层还没解析
- 空子：`EOS_USE_ANTICHEATCLIENTNULL`，或者跳过 bootstrapper 直接起游戏 → EOS 走 null client，服务端 `Authentication timed out (1/3)` 踢人之前有一段窗口；不被踢的注入点、写操作隐身都没实测，不下结论

## 5、游戏更新后怎么自己重定位偏移

1. 对比新旧 exe 的 `.text` / `.rdata` / `.data` 段表和 SizeOfImage，确认偏移漂了
2. GNames：扫 `.data` / `.rdata` 找候选池头，看 `CurrentBlock`、`ByteCursor`，`Blocks[0]` 可读并且里面有 `None` 和 `/Script/CoreUObject`
3. GObjects：chunked 数组头，看 `NumElements`、`NumChunks`、`ElementsPerChunk`，逐 chunk 对 `FUObjectItem` 步长和 `InternalIndex`
4. GWorld：在 `.data` 里找指向 `World` 实例、名字像 `*_Persistent` 的全局指针
5. 把 `GNamesOffset` 填进 `Dumper-7.ini`，按 `Tools/` 的流程重导

每一步的判据和数据在 [`Docs/06`](Docs/06-offset-relocation.md)。

## 6、做到这儿先停了，剩下的还没弄完

先说清楚，这个仓库并不是完结了，是作者本人实在做不动了，眼皮子在打架。

还欠着的：

- 驱动 VM 那 5455 个 handler 的语义，没还原。得把 36.5 MB 的 `seg008` 字节码全读完，等于自己写一个 EAC VM 反编译器，没那个精力了
- 29 个槽的规则和常数表是定死了，可每个槽对应的 `x` / `target` 还没在运行期一个个代出来
- 网络明文只解到“8 字节头 + bunch 位流”。再往下 bunch 层（ChIndex / ChSequence / BunchDataBits，还有属性名和 RPC 名）没动
- 驱动到底注册了哪些回调（Ps*Notify / Ob*Callback），没验证
- 不被踢的注入点、游戏机侧写操作能不能隐身，都没实测，不乱下结论

作者不知不觉熬了个通宵，之前又打了很久游戏，脑子已经转不动了，就先到这儿。剩下的等有空再接着弄；哪位大神愿意接接力棒也欢迎，Q 群在下面。

---

## 交流

QQ 群：**1102821216**

加群注明来源（比如「GitHub 看到的」），不然不给过。有问题群里喊，作者很懒，主打一个能用就行。

## 事先叠个甲（必读）

1. 本项目全部内容仅用于逆向工程、计算机系统原理、图形渲染等技术的个人学习、研究与技术交流，**不构成任何形式的软件发布、外挂制作、使用教程或使用建议**。
2. 本项目不提供任何可执行成品、商业服务或使用担保；内容可能过时、不完整或存在错误，不保证准确性、可用性、时效性与适用性。
3. 本项目作者反对、不参与、不鼓励任何破坏计算机信息系统安全、非法获取计算机信息系统数据、干扰网络正常功能、侵犯第三方合法权益，或违反当地法律法规及游戏服务条款的行为。
4. 任何人下载、克隆、查阅、引用、修改或传播本项目内容前，应自行确认其行为符合所在地法律法规与相关软件的服务条款，并自行承担全部责任。
5. 因使用、引用、修改、传播本项目任何内容（包括但不限于代码、偏移、常量、文档、思路）所产生的一切后果——包括但不限于账号封禁、数据丢失、设备损坏、经济损失、民事纠纷、行政处罚或刑事责任——均由使用者自行承担，本项目作者不承担任何直接、间接、连带或补充责任。
6. 本项目作者未授权任何人将本项目内容用于前述禁止用途；任何第三方行为均属其个人行为，与作者无关。
7. 如本项目内容侵犯了第三方合法权益，请通过 Q 群联系作者删除，核实后第一时间处理。
8. 一旦访问、下载、克隆或以任何方式使用本项目内容，即视为已完整阅读、理解并同意上述全部声明。

---

# English Version

> The Outlast Trials reverse engineering notes ｜ full UE 4.27.1 SDK, Easy Anti-Cheat (EOS) kernel driver static analysis, FPGA DMA read-only runtime sampling, UE network layer decryption
>
> 中文版在页首；以下为完整英文版。

## 1. How to use / How to download

Everything's in the repo; no release binaries:

- Full SDK: grab [`SDK/`](SDK/) (2026-12-26 build: CppSDK + Dumpspace + Mappings + IDAMappings + GObjects dump)
- SDK dump toolchain source: [`Tools/`](Tools/), build and run in [`Tools/README.md`](Tools/README.md)
- Research docs: [`Docs/`](Docs/), Chinese first, English after in each file

**Does it still work after a game update?**

Offsets, RVAs, constants and hashes all go stale. The SDK only works as a structural reference. Relocation method in [`Docs/06`](Docs/06-offset-relocation.md).

## 2. What is this project?

Personal reverse engineering notes on *The Outlast Trials*, free and open source, for learning and technical exchange only. That's about it:

- Full UE 4.27.1 SDK (79,430 objects)
- Source of the loader and payload that stub EOS anti-cheat entry points to export the SDK
- Static analysis of the EAC kernel driver (`EasyAntiCheat_EOS.sys`, 39.9 MB): VM interpreter, SplitMix64 KDF, decryption rule for the 29 encrypted slots
- Runtime read-only sampling (FPGA DMA): driver `.data` backfill, EAC user-mode process, EAC surface inside the game process, capability boundary
- Network: UE NetConnection AES-256-GCM frame format, 13503 / 13503 packets decrypted, 8-byte plaintext header

The read-only work writes nothing to the target process; the dump toolchain source is only for studying injection and anti-cheat interaction.

## 3. Contents

### SDK — `SDK/`

| Item | Value |
|---|---|
| Engine | 4.27.1 |
| Objects | 79,430 |
| Files / size | 1,421 files / 94.2 MB |
| CppSDK | `CppSDK/SDK/` 1,405 files (1006 hpp / 399 cpp), plus `SDK.hpp`, `Assertions.inl`, `UnrealContainers.hpp`, `PropertyFixup.hpp`, `NameCollisions.inl` |
| Dumpspace | `Dumpspace/` 5 JSON files: Classes / Enums / Functions / Structs / Offsets |
| Mappings | `Mappings/4.27.1-TheOutlastTrials.usmap` |
| IDAMappings | `IDAMappings/4.27.1-TheOutlastTrials.idmap` |
| GObjects | `GObjects-Dump.txt`, `GObjects-Dump-WithProperties.txt` |

2026-12-26 build key offsets: GNames `0x6EB4D00` (FNamePool), GObjects `0x6F10AF8`, GWorld `0x70835D0`.

### Tools — `Tools/`

| Path | Description |
|---|---|
| `sdk-dumploader/` | Loader source: suspended start, remote payload injection, Dumper-7 scheduling, wait for completion |
| `eac-payload/EACPayload.cpp` | In-process payload: stubs the 8 EOS anti-cheat entry points, unlinks from PEB, loads the target DLL after a delay |
| `gnfinder/gnfinder.cpp` | FNamePool structure probe |
| `eac-slot-decrypt/decrypt_slots.py` | Deterministic decryptor for the EAC driver encrypted slots (29-slot table + self-checks) |
| `Dumper-7.ini` | Dumper-7 config (new build `GNamesOffset=6EB4D00`) |

### Docs — `Docs/`

| Doc | Content |
|---|---|
| [`01-sdk-export-and-eac-vm.md`](Docs/01-sdk-export-and-eac-vm.md) | Method and results: injection chain, GNames location, SDK export, VM interpreter, KDF, 29-slot rule and table, dead-end criteria |
| [`02-eac-driver-static.md`](Docs/02-eac-driver-static.md) | Method and results: sections, startup chain, 9585 dispatch sites, API resolver, encrypted-table size, hard limits, 6 pitfalls, dynamic route |
| [`03-eac-runtime-capability.md`](Docs/03-eac-runtime-capability.md) | Runtime read-only results: driver `.data` backfill, EAC user-mode process, in-game EAC surface, visible vs invisible, can vs cannot |
| [`04-eac-wire-and-visibility.md`](Docs/04-eac-wire-and-visibility.md) | Capture method and results: flows, network facts from logs, visibility boundary, gaps and stealth in three tiers |
| [`05-wire-decrypt.md`](Docs/05-wire-decrypt.md) | UE network layer decryption: live key lookup and read, bit-level frame format, 8-byte plaintext header, pitfalls |
| [`06-offset-relocation.md`](Docs/06-offset-relocation.md) | 2026-12-26 build offset relocation: method and criteria per offset, Dumper-7 compatibility, re-export result |

Each doc has the Chinese original first and a full `# English Version` after it.

## 4. A few findings

- Driver: `.idata` has a single import (`FLTMGR!FltRegisterFilter`); detection logic sits in 36.5 MB of VM bytecode; `seg008` has 9585 dispatch sites / 5455 unique targets; the KDF is `h = splitmix64(x)`, slot rule `target = slot - const * h`
- Runtime: after `.data` backfill the resolver chain hits `__C_specific_handler`; the EAC user-mode process has 0 network connections and reporting goes through the in-process EOS SDK; none of the game process's 162 modules is an EAC module
- Read-only stealth: FPGA DMA read-only left zero footprint and no kick throughout
- Network: 13503 / 13503 UDP packets of one session decrypted (AES-256-GCM); plaintext = 8-byte header (Seq / AckedSeq) + bunch bitstream; bunch layer not parsed
- Gaps: `EOS_USE_ANTICHEATCLIENTNULL`, or skipping the bootstrapper and starting the game directly → null client path; there is a window before the server kicks with `Authentication timed out (1/3)`. An injection point that survives without a kick, and stealth for write actions, are untested, no conclusions drawn

## 5. Relocating offsets after a game update

1. Compare old/new exe sections (`.text` / `.rdata` / `.data`) and SizeOfImage to confirm the drift
2. GNames: scan `.data` / `.rdata` for candidate pool headers; check `CurrentBlock`, `ByteCursor`, readable `Blocks[0]` containing `None` and `/Script/CoreUObject`
3. GObjects: chunked array header; check `NumElements`, `NumChunks`, `ElementsPerChunk`, and `FUObjectItem` stride / `InternalIndex` per chunk
4. GWorld: find the `.data` global pointing at a `World` instance named like `*_Persistent`
5. Put `GNamesOffset` into `Dumper-7.ini` and re-export via `Tools/`

Criteria and data per step in [`Docs/06`](Docs/06-offset-relocation.md).

## 6. Stopping here: what's still left undone

Straight up: this repo isn't finished. The author just can't do any more — eyes are fighting to stay open.

What's still owed:

- Semantics of the 5,455 VM handlers: not recovered. That means reading all 36.5 MB of `seg008` bytecode, basically writing an EAC VM decompiler. Not the energy for that.
- Rules and constant table for the 29 slots are settled, but each slot's `x` / `target` wasn't computed across the board at runtime.
- Network plaintext stops at "8-byte header + bunch bitstream". The bunch layer below (ChIndex / ChSequence / BunchDataBits, property names / RPC names) wasn't touched.
- Which callbacks the driver actually registers (Ps*Notify / Ob*Callback): unverified.
- An injection point that doesn't get you kicked, and whether writes on the game machine can stay invisible: not tested, no claims made.

The author pulled an all-nighter without noticing, on top of a long game session, and the brain's fried — stopping here. The rest waits until there's time. Anyone who wants to take the baton, hop in; the QQ group is below.

---

## Community

QQ group: **1102821216**

Mention the source when joining (e.g. "found on GitHub"), otherwise the request is denied. Ask in the group if anything is unclear; the author is lazy — works-as-is is the motto.

## Disclaimer (read first)

1. All content in this project is for personal study, research and technical exchange in reverse engineering, computer systems and rendering only. It is **not** a software release, a cheat, a how-to, or a recommendation to use anything described here.
2. No executable products, commercial services or warranties are provided. Content may be outdated, incomplete or wrong; accuracy, usability, timeliness and fitness are not guaranteed.
3. The author opposes, does not participate in and does not encourage any activity that damages computer information system security, unlawfully obtains data, interferes with network operation, infringes third-party rights, or violates local law or game terms of service.
4. Anyone who downloads, clones, reads, quotes, modifies or redistributes this content must first make sure their actions comply with local law and the relevant software's terms of service, and bears full responsibility.
5. All consequences of using, quoting, modifying or redistributing any content (including code, offsets, constants, docs, ideas) — account bans, data loss, device damage, financial loss, civil disputes, administrative penalties or criminal liability — are borne solely by the user. The author assumes no direct, indirect, joint or supplementary liability.
6. The author has not authorized anyone to use this content for the prohibited purposes above; any third-party behavior is that party's own.
7. If this content infringes third-party rights, contact the author via the QQ group; verified issues are handled immediately.
8. Accessing, downloading, cloning or using this content in any way means the above has been fully read, understood and agreed.