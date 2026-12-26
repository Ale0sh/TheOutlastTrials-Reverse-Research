# build 更新后的偏移重定位：方法与结果

旧 build（2026-11-21）的 GNames / GObjects / GWorld 在新 exe 上全部失效。方法：独立机器 FPGA DMA 只读扫描内存定位新值 → 更新 `Dumper-7.ini` → 按旧注入流程重导全量 SDK。

## 1. 结果：新旧偏移对照

| 符号 | 旧 RVA | 新 RVA | 验证方式 |
|---|---|---|---|
| GNames (FNamePool) | `0x6F27F00` | `0x6EB4D00` | 池结构 + 名字解码 |
| GObjects (FChunkedFixedUObjectArray) | `0x6F83CF8` | `0x6F10AF8` | 348k 元素枚举，iidx 全对齐 |
| GWorld (UWorld** 全局) | `0x70FBD60` | `0x70835D0` | `.data` 中指向 UWorld 实例的指针 |

Dumper-7 运行时写入 `Dumpspace/OffsetsInfo.json` 的值与上表一致（`OFFSET_GWORLD=0x70835D0`）。

## 2. 结果：新 exe 基础信息

| 项 | 值 |
|---|---|
| 文件大小 | 118,812,160 |
| 修改时间 | 2026-12-26 05:40:24 |
| `.text` | RVA `0x1000` vsz `0x502565D` |
| `.rdata` | RVA `0x5027000` vsz `0x1A8F7AC` |
| `.data` | RVA `0x6AB7000` vsz `0x618648` |
| SizeOfImage | `0x75B1000` |

## 3. 方法与判据：三个偏移怎么定、怎么验

**GNames**

- 判据：`+0x08` block 计数 75，`+0x0C` bytecursor ≈0x1C8DC，`Blocks[0]=0xD6C0000`；首块 offset 2 是 `None`，offset 0x8EC 是 `/Script/CoreUObject`；76 个 block 指针非空
- FNameEntry 头 2 字节：`(Len << 6) | hash6`（`None`=0x11E→4，`ByteProperty`=0x310→12）；`FNameBlockOffsetBits=16`（每块 65536 项，stride 2）

**GObjects**

- 判据：chunk 表指针 `0x1A5E7240`，`MaxElements=2162688`、`NumElements=347842`、`MaxChunks=33`、`NumChunks=6`、`ElementsPerChunk=65536`，6 个 chunk 全可读
- FUObjectItem 步长 **0x18**（旧 0x10）：`Object*@0`，`Flags@8`，`InternalIndex@0xC`，`Class@0x10`，`Name@0x18`，`Outer@0x20`
- 枚举 167,010 个有效对象，`InternalIndex == 槽位号` 零错位

**GWorld**

- UWorld 实例 `0x5D475950`：类 `World`（`0x18FD88C0`），名字 `Lobby_Persistent`
- `.data` 中两个全局指针指向它：`0x70835D0`（GWorld）与 `0x7088BD8`（GActiveLogWorld）

## 4. Dumper-7 兼容性（无需改代码）

- FNameEntry 头位移：`FNameEntry::Init` 把 `ByteProperty` 头右移直到等于 12 → 自动得到 6（`0x310 >> 6 = 12`）
- FUObjectItem 步长：chunked 分支 `ObjectArray::InitializeFUObjectItem` 用 `p[i]` / `p[2i]` 双合法对象探测，i=0x18 成立 → 自动得到 0x18
- 只需改 `Dumper-7.ini`（仓库内 `Tools/Dumper-7.ini`）：`GNamesOffset=6F27F00` → `GNamesOffset=6EB4D00`

**坑：** loader 以 stage 完成日志判断导出结束；StageLog 未落盘时 loader 会一直等到 stage 超时。判定是否完成以 `dumper_generation_done` 标记为准（`4.27.1-TheOutlastTrials 11045.9`）。

## 5. 结果：重导

- 流程：`sdk-dumploader.exe --game-root <游戏根目录>`，挂起态注入 EACPayload，30 s 后进程内 Load Dumper-7
- 对象数 79,430（旧 77,160），`CppSDK/SDK` 1,405 个文件（旧 1,424）
- 差异：新增 `BL_Whitehorn_*`、`Whitehorn_Face_AnimBP`、`MenuPrimeAsset_Cam_Mongrel_*`、`IntroductionPopup*` 等（内容更新）；旧版有而新版无的是 `GooglePAD` / `MagicLeap*` / `MovieRenderPipeline*` / `OpenColorIO` / `SequencerScripting` / `MotoSynth` 等插件类

---

# English Version

# Offset Relocation After a Build Update: Method and Results

Old-build (2026-11-21) GNames / GObjects / GWorld all fail on the new exe. Method: locate new values by read-only FPGA DMA memory scanning from an independent machine → update `Dumper-7.ini` → re-export the full SDK through the same injection flow.

## 1. Results: old vs new offsets

| Symbol | Old RVA | New RVA | Verification |
|---|---|---|---|
| GNames (FNamePool) | `0x6F27F00` | `0x6EB4D00` | pool structure + name decoding |
| GObjects (FChunkedFixedUObjectArray) | `0x6F83CF8` | `0x6F10AF8` | 348k element enumeration, iidx fully aligned |
| GWorld (UWorld** global) | `0x70FBD60` | `0x70835D0` | pointer in `.data` to the UWorld instance |

Dumper-7 writes the same values to `Dumpspace/OffsetsInfo.json` at runtime (`OFFSET_GWORLD=0x70835D0`).

## 2. Results: new exe basics

| Item | Value |
|---|---|
| File size | 118,812,160 |
| Modified | 2026-12-26 05:40:24 |
| `.text` | RVA `0x1000` vsz `0x502565D` |
| `.rdata` | RVA `0x5027000` vsz `0x1A8F7AC` |
| `.data` | RVA `0x6AB7000` vsz `0x618648` |
| SizeOfImage | `0x75B1000` |

## 3. Method and criteria: how each offset is found and checked

**GNames**

- Criteria: `+0x08` block count 75, `+0x0C` bytecursor ≈0x1C8DC, `Blocks[0]=0xD6C0000`; first block offset 2 is `None`, offset 0x8EC is `/Script/CoreUObject`; 76 non-null block pointers
- FNameEntry 2-byte header: `(Len << 6) | hash6` (`None`=0x11E→4, `ByteProperty`=0x310→12); `FNameBlockOffsetBits=16` (65536 entries per block, stride 2)

**GObjects**

- Criteria: chunk table pointer `0x1A5E7240`, `MaxElements=2162688`, `NumElements=347842`, `MaxChunks=33`, `NumChunks=6`, `ElementsPerChunk=65536`, all 6 chunks readable
- FUObjectItem stride **0x18** (old 0x10): `Object*@0`, `Flags@8`, `InternalIndex@0xC`, `Class@0x10`, `Name@0x18`, `Outer@0x20`
- 167,010 valid objects enumerated, `InternalIndex == slot index` with zero mismatch

**GWorld**

- UWorld instance `0x5D475950`: class `World` (`0x18FD88C0`), name `Lobby_Persistent`
- Two globals in `.data` point to it: `0x70835D0` (GWorld) and `0x7088BD8` (GActiveLogWorld)

## 4. Dumper-7 compatibility (no code changes)

- FNameEntry header shift: `FNameEntry::Init` shifts the `ByteProperty` header right until it equals 12 → shift 6 found automatically (`0x310 >> 6 = 12`)
- FUObjectItem stride: the chunked branch `ObjectArray::InitializeFUObjectItem` probes `p[i]` / `p[2i]` for two valid objects; i=0x18 matches → stride 0x18 found automatically
- Only `Dumper-7.ini` needs editing (`Tools/Dumper-7.ini` in this repo): `GNamesOffset=6F27F00` → `GNamesOffset=6EB4D00`

**Pitfall:** the loader treats the stage completion log as the end signal; if StageLog is not written, the loader waits until the stage timeout. Use the `dumper_generation_done` marker (`4.27.1-TheOutlastTrials 11045.9`) to tell whether the export finished.

## 5. Results: re-export

- Flow: `sdk-dumploader.exe --game-root <game root>`, suspended-state injection of EACPayload, in-process Load Dumper-7 after 30 s
- 79,430 objects (old 77,160), 1,405 files under `CppSDK/SDK` (old 1,424)
- Diff: added `BL_Whitehorn_*`, `Whitehorn_Face_AnimBP`, `MenuPrimeAsset_Cam_Mongrel_*`, `IntroductionPopup*` etc. (content update); dropped: `GooglePAD` / `MagicLeap*` / `MovieRenderPipeline*` / `OpenColorIO` / `SequencerScripting` / `MotoSynth` plugin classes