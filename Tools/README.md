# Tools — SDK 导出工具链

`sdk-dumploader.exe` 挂起态拉起游戏本体 → 注入 `EACPayload.dll` → payload 在进程内打桩 EOS 反作弊入口并延迟加载 `Dumper-7.dll` → 导出 SDK。

| 路径 | 说明 |
|---|---|
| `sdk-dumploader/` | 加载器源码（C++17）：`CreateProcessW` 挂起启动、远程 `LoadLibraryW` 注入、环境变量编排、等待导出完成 |
| `eac-payload/EACPayload.cpp` | 进程内 payload 源码：8 个 EOS 反作弊入口的 IAT / 延迟导入表 / EAT 打桩、PEB 摘链、延迟内部加载目标 DLL；`EACBYPASS_MODE=stub\|filter` |
| `gnfinder/gnfinder.cpp` | FNamePool 结构探针：读 `GNFINDER_POOL_RVA` 指定的池头并解码前 16 条 name entry |
| `eac-slot-decrypt/decrypt_slots.py` | EAC 内核驱动加密槽确定性解密器（规则与输出见 `Docs/01` 第 5–6 节） |
| `Dumper-7.ini` | Dumper-7 配置（2026-12-26 新 build 偏移） |

## 构建

```bat
:: sdk-dumploader（VS2022 x64）
cmake -S sdk-dumploader -B sdk-dumploader\build
cmake --build sdk-dumploader\build --config Release

:: EACPayload.dll（MinGW g++）
g++ -O2 -s -shared -static -o EACPayload.dll eac-payload\EACPayload.cpp

:: gnfinder.dll（MSVC x64）
cl /LD /O2 gnfinder\gnfinder.cpp
```

`Dumper-7.dll` 来自上游 [Encryqed/Dumper-7](https://github.com/Encryqed/Dumper-7)，本仓库只保留配置，不改其源码（兼容性依据见 `Docs/06` 第 4 节）。

## 运行顺序

1. 按当前 build 填 `Dumper-7.ini`：`SDKGenerationPath`、`GNamesOffset`（十六进制 RVA）
2. `sdk-dumploader.exe`、`EACPayload.dll`、`Dumper-7.dll` 放同一目录
3. `sdk-dumploader.exe --game-root <游戏根目录>`
4. 等待 `sdk/dumper_generation_done` 出现，产物在 `sdk/4.27.1-TheOutlastTrials/`

常用参数：`--dump-wait <秒>`（默认 1200）、`--inject-delay <毫秒>`（默认 30000）、`--keep-game`、`--stage-dir <目录>`。

## 说明

- 仓库不含编译产物（exe / dll / obj）。
- 仅供学习研究，见根目录 README 免责声明。

---

# Tools — SDK Export Toolchain (English)

`sdk-dumploader.exe` starts the game executable suspended → injects `EACPayload.dll` → the payload stubs EOS anti-cheat entry points in-process and loads `Dumper-7.dll` after a delay → SDK is exported.

| Path | Description |
|---|---|
| `sdk-dumploader/` | Loader source (C++17): `CreateProcessW` suspended start, remote `LoadLibraryW` injection, environment setup, waits for the dump to finish |
| `eac-payload/EACPayload.cpp` | In-process payload source: stubs the 8 EOS anti-cheat entry points across IAT / delay-import / EAT, unlinks from the PEB loader list, loads the target DLL from inside after a delay; `EACBYPASS_MODE=stub\|filter` |
| `gnfinder/gnfinder.cpp` | FNamePool structure probe: reads the pool header at `GNFINDER_POOL_RVA` and decodes the first 16 name entries |
| `eac-slot-decrypt/decrypt_slots.py` | Deterministic decryptor for the EAC kernel driver encrypted slots (rules and output in `Docs/01` §5–6) |
| `Dumper-7.ini` | Dumper-7 config (2026-12-26 build offsets) |

## Build

```bat
:: sdk-dumploader (VS2022 x64)
cmake -S sdk-dumploader -B sdk-dumploader\build
cmake --build sdk-dumploader\build --config Release

:: EACPayload.dll (MinGW g++)
g++ -O2 -s -shared -static -o EACPayload.dll eac-payload\EACPayload.cpp

:: gnfinder.dll (MSVC x64)
cl /LD /O2 gnfinder\gnfinder.cpp
```

`Dumper-7.dll` comes from upstream [Encryqed/Dumper-7](https://github.com/Encryqed/Dumper-7); this repo only keeps the config, no source changes (compatibility notes in `Docs/06` §4).

## Run order

1. Fill `Dumper-7.ini` for the current build: `SDKGenerationPath`, `GNamesOffset` (hex RVA)
2. Put `sdk-dumploader.exe`, `EACPayload.dll`, `Dumper-7.dll` in one directory
3. `sdk-dumploader.exe --game-root <game root>`
4. Wait for `sdk/dumper_generation_done`; output lands in `sdk/4.27.1-TheOutlastTrials/`

Common options: `--dump-wait <sec>` (default 1200), `--inject-delay <ms>` (default 30000), `--keep-game`, `--stage-dir <dir>`.

## Notes

- No build artifacts (exe / dll / obj) are included.
- For study and research only; see the disclaimer in the root README.