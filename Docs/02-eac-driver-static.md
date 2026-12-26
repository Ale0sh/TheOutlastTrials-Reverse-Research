# EAC 内核驱动静态逆向：方法与结果

样本 `EasyAntiCheat_EOS.sys`（`24_EasyAntiCheat_EOS_new.sys`）

| 项 | 值 |
|---|---|
| SHA-256 | `70B07D9FB1E9D8A1B2B3EBA16A79B317E5A0131A08B923FCA31DD0DFEBF59C9F` |
| 大小 | 39,930,520 字节 |
| ImageBase / ImageSize | `0x140000000` / `0x2663000` |
| 入口 RVA | `0x26AEB8` |

同一哈希的驱动被多款作品共用，结论可跨项目复用。

---

## 1. 段表与字符串分布（结果 + 先避坑）

| 段 | 范围 | 大小 | 权限 |
|---|---|---|---|
| `.text` | `0x140001000`–`0x14026B000` | 2,531,328 | RX |
| `.rdata` | `0x14026B000`–`0x140309FF0` | 651,248 | R |
| `.idata` | `0x140309FF0`–`0x14030A000` | **16** | R |
| `.rdata2` | `0x14030A000`–`0x140313000` | 36,864 | R |
| `.data` | `0x140313000`–`0x140364000` | 331,776 | RW |
| `seg005` | `0x140364000`–`0x14036C000` | 32,768 | R |
| `.rsrc` | `0x14036C000`–`0x14036D000` | 4,096 | R |
| `seg007` | `0x140371000`–`0x140379000` | 32,768 | RX |
| `seg008` | `0x140379000`–`0x142652000` | **36,540,416** | RX |
| `.pdata` | `0x142652000`–`0x142663000` | 69,632 | R |

- 函数 1,773 个，命名函数 1 个（仅 `DriverEntry`）
- 字符串 1,210 条；`.text` 内 31,340 条全是机器码误报，`seg008` 内 168,446 条全是乱码
- 有效明文只存在于 `.rdata` / `.rdata2`，约 7,800 条：

```
DriverInitializePolicy   DriverFinalPolicy   DriverCleanupPolicy
WintrustCertificateTrust SoftpubCheckCert    SoftpubLoadSignature
SoftpubLoadMessage       CertCheck           Certificate
%s\SOFTWARE\Microsoft\SystemCertificates\%s\Certificates\
F750E6C3-38EE-11D1-85E5-00C04FC295EE     Authenticode 证书链
00AAC56B-CD44-11D0-8CC2-00C04FC295EE     Authenticode
FltRegisterFilter        FLTMGR.SYS
Copyright Epic Games, Inc. All Rights Reserved.
```

**坑 ①：按常规“读导入表 → 查 xref”找 API 调用。**

`.idata` 只有 16 字节 = 1 个导入项 `FLTMGR!FltRegisterFilter`，且该 thunk（`0x14026AE80`）的 xref 数为 0，连它自己也是经解析器间接调用的。全驱动内核 API 一律运行期 hash 解析，导入表路线必然一无所获。

**坑 ②：在 `.text` 里搜 API 名或检测特征字符串。**

`.text` 无明文，`seg008` 是加密字节码区。字符串扫描结果除误报外为空。

---

## 2. 方法：跟启动链

从 `DriverEntry` 顺指令跳：

```
DriverEntry                0x14026AEB8
  call sub_14026AE88       __security_cookie 取反
  call sub_1401FD1A9       thunk → jmp 0x140449896
sub_140449896              (位于 seg008)
  lea  rsp, [rsp-1C0h]
  call 0x140379005         seg007 上下文保存 stub
  and  rsp, -16
  sub  rsp, 8
  jmp  0x142242674         VM 入口
0x142242674
  mov  rax, 0FC490E3252502E8Bh
  mov  [r12+190h], rax
  mov  eax, 42C463h
  add  rax, [r12+60h]      [r12+60h] = 镜像基址
  jmp  rax
```

**判据：`seg007` 是 VM 上下文 stub，不是检测逻辑。**

```
0x140379000  e9 a6 26 c9 ff        jmp  0x14000B6AB
0x140379005  50 9c 58               push rax / lahf / pop rax
             48 89 44 24 10         mov  [rsp+10h], rax
             0f 11 6c 24 10         movaps [rsp+10h], xmm5
             ...                    xmm0-xmm15 + GPR 全量保存
             0f 11 a4 ...           xmm12/xmm13/xmm14/xmm15
             e8 d8 00 00 00         call 0x1403791xx
0x14037912D  44 0f 10 6c 24 10      movaps xmm5, [rsp+10h]
             48 8b 44 24 20         mov  rax, [rsp+20h]
             ...                    逆序恢复
```

`0x140379005` / `0x14037912D` 只有寄存器搬运，无内存引用、无分支；`seg007` 整段（32 KB）只放这一对 stub。

---

## 3. 方法：扫 VM 分派站点

在 `seg008` 全段按三连模式扫描：`mov eax, imm32` + `add rax, [r12+60h]` + `jmp rax`。

```
dispatch_sites   9585
unique_imm       5455
imm32 范围       0x376692 – 0x4638FB
```

实际跳转目标 = `imm32 + ImageBase`，落在 `0x140376692`–`0x1424638FB`，覆盖 `.text` 尾部与 `seg008` 全域。

**坑 ③：只扫部分区间会漏算。** 早期只扫了部分范围得到 6,858 处；全段扫描的真实规模是 **9,585 站点 / 5,455 唯一目标**。

---

## 4. 方法：找 API 解析器

按 `.text` 内 xref 密度找被调用最多的非平凡函数，得到 `sub_140076CF3`，xref 4,112 处：

```c
__int64 sub_140076CF3(a1, a2, a3, a4)
{
  if (byte_14031C1E9 != 1)
    return ((0xD1F0A788BB858B93 * qword_140314B60 - 0x41A9B30B75E0A31A)
            ^ 0xAF908183E5B93106)(a1, a2, a3, a4);

  v8 = 0xFC3DDBC369CF1423 * sub_1401BF566(0xC763C90932DC2ABD, qword_14031D0A0, qword_14031D098);
  return (v8 ^ 0x0D897791A0FF3BF4)(a1, a2, a3, a4);
}
```

静态实测值：

```
byte_14031C1E9      = 0xFF              （≠ 1，走第一分支）
qword_140314B60     = 0x129E23A9CDF4AF60
qword_14031D0A0     = 0xFFFFFFFFFFFFFFFF
qword_14031D098     = 0xFFFFFFFFFFFFFFFF
公式结果            = 0x0
```

**坑 ④：把静态文件里读到的 qword 当解析结果算地址。** 公式代入得 0，`call 0` 必崩：静态值是占位密文，`DriverEntry` 早期初始化时回填。

`.data` 邻域（两个自引用链表头，运行期初始化态）：

```
0x140314AF0  → 0x140314AF0     自指
0x140314AF8  → 0x140314AF0
0x140314B50  → 0x129E23A9CDF4AF60
0x140314B58  → 0x1
0x140314B60  → 0x129E23A9CDF4AF60
0x140314B38  → 0x140314B38     自指
0x140314B40  → 0x140314B38
```

`0x140314B50/B60` 是同一条链表的 head/tail 双写，`DriverEntry` 解析完 API 后回填。

---

## 5. 方法：统一解密核心 `sub_1401BF566`

按 KDF 常量 `0xBF58476D1CE4E5B9` 的调用点枚举，命中 33 个调用点，核心函数：

```c
__int64 sub_1401BF566(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  v5 = a1 ^ (0xBF58476D1CE4E5B9 * ((0xBF58476D1CE4E5B9 * a1)
        ^ ((0xBF58476D1CE4E5B9 * a1) >> 32 >> ((0xBF58476D1CE4E5B9 * a1) >> 60))));

  v6 = ((off_140304298 - 0x430D82C9ACA71622 * v5))(
          a3 >> 30, a3 & 0x3FFFFFFF,
          *(off_140307FE0 - 0x5255F779BB78F466 * v5),
          (0xA178B1B0CD3BD38A * v5) ^ a1 ^ 0xFFBD8D69E4EEE1AD);

  return v6 | (((off_1403042A0 - 0x32CAB0AB159A7F21 * v5))(
          (0xF153E29171C49F9 * v5) ^ a1 ^ 0x67CFAF4F4ED885B4, a2)
        << ((-32 * v5) ^ 0xA0));
}
```

KDF 与 VM 一致（SplitMix64 finalizer），用途是**一次解出两个 API 地址，打包成单个 64 位返回值**（低 32 位 | 高 32 位 << shift）。

三个固定常量槽静态值：

```
off_140304298   = 0xFBA930F57F90A376
off_1403042A0   = 0x95300DE5D068ADA0
off_140307FE0   = 0xB3ABE64FAF113ED8
```

33 个调用点中 `a1` 恒为 `0xC763C90932DC2ABD`，`a2`/`a3` 取自 `qword_140322DB8` / `qword_140322DB0`。典型调用者 `sub_1401FF22B`：

```c
v3 = sub_1401BF566(0xC763C90932DC2ABD, qword_140322DB8, qword_140322DB0);
return ((0x8B7D9CE133D43E8B * v3) ^ 0x866454A4BEA0B95C)(v2 + 336);
```

解出地址后再乘一次常量、异或一次常量才 `call`。一次调用 = 两常数乘 + 两异或，纯算术无查表；33 个调用点即 33 处 API 解密点。

---

## 6. 方法：统计加密表规模

在 `.rdata` 全段按「连续 ≥8 个高熵 qword 且不落在镜像地址空间内」扫描：

```
候选区段数          1000+ 段
最大单段            0x1402FF990 – 0x1403091F8   4878 qword
次大                0x1402F0C80 – 0x1402F7560   3357 qword
第三                0x1402CA008 – 0x1402CF410   2690 qword
其它大段            0x1402D4F20 – 0x1402D5D00    445
                    0x1402DA150 – 0x1402DCE70   1445
                    0x1402DE500 – 0x1402E0540   1033
                    0x14029B378 – 0x14029B908    179
                    0x14028CAa0 – 0x14028E140    725
```

**坑 ⑤：把两个小窗口当成全部加密槽。** 早前查到的“29 个槽”只是 `0x1403045F8` 起 19 格与 `0x140308220` 起 16 格两个小窗口。真实表规模是 **10⁴ 量级 qword**，分布在约 1000 个区段里。

---

## 7. 静态能确定的与不能确定的（边界）

`target = slot_cipher - const * h`，`h = splitmix(x)`，`x` 由 VM 上下文在运行期构造；每个槽要解出来必须知道其对应的 `x`。`x` 不在文件里，来自 `0x142242674` 起的 VM 执行流。9,585 个分派站点 / 5,455 个唯一目标构成的状态机产生 `x`。

| 项 | 状态 |
|---|---|
| KDF 数学形式 | 完全确定，可复现（自检 `splitmix(0)=0`、`splitmix(1)=0xA370EF30C96DF2E8`） |
| 单槽解密公式 | 完全确定（`slot - const*h`，符号与减法方向已定） |
| 常数表位置 | 已定位（约 1000 段，最大 4878 qword） |
| 每个槽对应的 `x` | 静态不可得，需 VM 执行或运行期内存 |
| 5455 个分派目标的 handler 语义 | 未还原，需逐条读 `seg008` 字节码 |
| 内核 API 实际调用集合 | 静态不可枚举，全走 hash 解析，`.idata` 仅 1 项 |

三条结构性事实决定**驱动无法纯静态逆向到“检测点清单”**：

1. 无导入表可枚举（`.idata` 16 字节、1 个导入、thunk xref = 0；静态表内容为占位密文）
2. 无明文符号（1,773 个函数只有 `DriverEntry` 一个名字，`.text` 与 `seg008` 无可用字符串）
3. 检测逻辑在 VM 字节码里（`seg008` 36.5 MB，入口 `0x142242674`，9,585 个分派站点，要语义就得写一个 EAC VM 反编译器）

这不是“再挖几层”的量级问题，是“缺运行期输入”的问题。

---

## 8. 正确路线：动态取样 `.data`

不用反编译 VM：真机加载后把 `.data` 里已经解析好的结果读走即可。

### 8.1 要取的值

`DriverEntry` 执行完毕后：

```
qword_140314B60          → 已回填的 API 指针（解析器主链）
0x14031D0A0 / D098       → 已回填 or 仍是 FFFF...（走第二分支的标志）
byte_14031C1E9           → 分支选择器，应为 1
0x140314B38 / B40        → 第二链表头
0x140313188              → 259 处 text 引用的全局（未解析时为 0x2B992DDFA232）
```

dump 出来即可知驱动实际调用了哪些内核 API（把地址映射回 `ntoskrnl` 导出）。

### 8.2 拿驱动内核加载基址（本机、无需 DMA）

```powershell
# 1) 驱动在内核的实际加载基址（不受 EAC 用户态保护影响）
Get-CimInstance Win32_SystemDriver | Where-Object Name -eq 'EasyAntiCheat_EOS' |
  Select-Object Name, State, PathName

# 2) EnumDeviceDrivers 拿基址（无需驱动、无需内核权限）
$sig = @'
[DllImport("psapi.dll")] public static extern bool EnumDeviceDrivers(IntPtr[] p, int cb, out int n);
[DllImport("psapi.dll")] public static extern int GetDeviceDriverBaseName(IntPtr b, System.Text.StringBuilder s, int n);
'@
Add-Type -MemberDefinition $sig -Name Dbg -Namespace W
$buf = New-Object IntPtr[] 1024; $need = 0
[W.Dbg]::EnumDeviceDrivers($buf, $buf.Length * [IntPtr]::Size, [ref]$need) | Out-Null
$cnt = $need / [IntPtr]::Size
for ($i = 0; $i -lt $cnt; $i++) {
  $sb = New-Object System.Text.StringBuilder 260
  [W.Dbg]::GetDeviceDriverBaseName($buf[$i], $sb, 260) | Out-Null
  if ($sb.ToString() -match 'EasyAntiCheat') {
    "base = 0x{0:X}" -f $buf[$i].ToInt64()
  }
}
```

目标地址 = `base + 0x314B60`。

### 8.3 读内核内存的三条路

**坑 ⑥：为读一个地址自己装只读转储驱动。** 会新增驱动对象 → 落入检测面。

| 路径 | 说明 |
|---|---|
| a) 自写只读转储驱动 | 新增驱动对象，落检测面，不推荐 |
| b) 已有的合法内核读接口 | 不引入新对象 |
| c) VM / 快照里让 EAC 加载一次，整机内存 dump 后离线解 | 最干净：不触碰生产机，不新增文件，不改注册表 |

在快照里跑时，离线可同时解出 `0x140314B60` 链与 5,455 个分派目标的实际流向。实测结果见 [03-eac-runtime-capability.md](03-eac-runtime-capability.md)。

---

## 9. 结果：可复用事实汇总

| 事实 | 值 | 用途 |
|---|---|---|
| 驱动的 API 解析器 | `sub_140076CF3` @ `0x140076CF3`，xref 4112 | 定位所有 API 调用点的锚 |
| 解析器主链全局 | `qword_140314B60`，邻域 `0x140314B38`/`B40`/`B50`/`B58` | 动态取样目标地址 |
| 分支选择器 | `byte_14031C1E9`（静态 0xFF，运行期应为 1） | 判定驱动是否初始化完成 |
| 统一 API 解密核心 | `sub_1401BF566` @ `0x1401BF566`，33 调用点 | 按常数表枚举所有解密点 |
| 三槽常量 | `0x140304298` / `0x1403042A0` / `0x140307FE0` | 复现解密所需 |
| 双返回值打包常量 | `0x8B7D9CE133D43E8B ^ 0x866454A4BEA0B95C` | 调用者侧二次运算 |
| VM 入口 | `0x142242674` | VM 逆向起点 |
| VM enter/exit stub | `0x140379005` / `0x14037912D` | 上下文布局 |
| 分派规模 | 9585 站点 / 5455 唯一目标，imm32 `0x376692`–`0x4638FB` | VM 状态机规模 |
| 加密表规模 | 约 1000 段 / 10⁴ qword，最大 4878 | 修正旧结论 |
| 证书校验锚点 | `0x1401EB0B9`，字符串 `\EasyAntiCheat_EOS\` + `SystemCertificates` | 签名校验逻辑位置 |

另：按 `FLT_REGISTRATION` / `FLT_OPERATION_REGISTRATION` 结构特征扫描命中 0，与「`.idata` 只有 1 项且 thunk xref = 0」一致，`FltRegisterFilter` 的参数同样是运行期构造的。

---

# English Version

# EAC Kernel Driver Static Reverse Engineering: Method and Results

Sample `EasyAntiCheat_EOS.sys` (`24_EasyAntiCheat_EOS_new.sys`)

| Item | Value |
|---|---|
| SHA-256 | `70B07D9FB1E9D8A1B2B3EBA16A79B317E5A0131A08B923FCA31DD0DFEBF59C9F` |
| Size | 39,930,520 bytes |
| ImageBase / ImageSize | `0x140000000` / `0x2663000` |
| Entry RVA | `0x26AEB8` |

The same driver hash is shared by multiple titles; conclusions carry across projects.

---

## 1. Sections and string distribution (results + pitfalls first)

| Section | Range | Size | Protection |
|---|---|---|---|
| `.text` | `0x140001000`–`0x14026B000` | 2,531,328 | RX |
| `.rdata` | `0x14026B000`–`0x140309FF0` | 651,248 | R |
| `.idata` | `0x140309FF0`–`0x14030A000` | **16** | R |
| `.rdata2` | `0x14030A000`–`0x140313000` | 36,864 | R |
| `.data` | `0x140313000`–`0x140364000` | 331,776 | RW |
| `seg005` | `0x140364000`–`0x14036C000` | 32,768 | R |
| `.rsrc` | `0x14036C000`–`0x14036D000` | 4,096 | R |
| `seg007` | `0x140371000`–`0x140379000` | 32,768 | RX |
| `seg008` | `0x140379000`–`0x142652000` | **36,540,416** | RX |
| `.pdata` | `0x142652000`–`0x142663000` | 69,632 | R |

- 1,773 functions; 1 named (`DriverEntry` only)
- 1,210 strings; 31,340 in `.text` are disassembly noise, 168,446 in `seg008` are garbage
- Real plaintext only lives in `.rdata` / `.rdata2` (~7,800 strings):

```
DriverInitializePolicy   DriverFinalPolicy   DriverCleanupPolicy
WintrustCertificateTrust SoftpubCheckCert    SoftpubLoadSignature
SoftpubLoadMessage       CertCheck           Certificate
%s\SOFTWARE\Microsoft\SystemCertificates\%s\Certificates\
F750E6C3-38EE-11D1-85E5-00C04FC295EE     Authenticode cert chain
00AAC56B-CD44-11D0-8CC2-00C04FC295EE     Authenticode
FltRegisterFilter        FLTMGR.SYS
Copyright Epic Games, Inc. All Rights Reserved.
```

**Pitfall 1: the usual "read imports, then xref" route to find API call sites.**

`.idata` is 16 bytes = 1 import `FLTMGR!FltRegisterFilter`, and that thunk (`0x14026AE80`) has 0 xrefs — even it is called indirectly through the resolver. Every kernel API is resolved by hash at runtime; the import route yields nothing.

**Pitfall 2: searching `.text` for API names or detection strings.**

`.text` has no plaintext, `seg008` is encrypted bytecode. String scans return only noise.

---

## 2. Method: walk the startup chain

Follow the jumps from `DriverEntry`:

```
DriverEntry                0x14026AEB8
  call sub_14026AE88       negate __security_cookie
  call sub_1401FD1A9       thunk -> jmp 0x140449896
sub_140449896              (inside seg008)
  lea  rsp, [rsp-1C0h]
  call 0x140379005         seg007 context-save stub
  and  rsp, -16
  sub  rsp, 8
  jmp  0x142242674         VM entry
0x142242674
  mov  rax, 0FC490E3252502E8Bh
  mov  [r12+190h], rax
  mov  eax, 42C463h
  add  rax, [r12+60h]      [r12+60h] = image base
  jmp  rax
```

**Criterion: `seg007` is the VM context stub, not detection logic.**

```
0x140379000  e9 a6 26 c9 ff        jmp  0x14000B6AB
0x140379005  50 9c 58               push rax / lahf / pop rax
             48 89 44 24 10         mov  [rsp+10h], rax
             0f 11 6c 24 10         movaps [rsp+10h], xmm5
             ...                    full save of xmm0-xmm15 + GPRs
             0f 11 a4 ...           xmm12/xmm13/xmm14/xmm15
             e8 d8 00 00 00         call 0x1403791xx
0x14037912D  44 0f 10 6c 24 10      movaps xmm5, [rsp+10h]
             48 8b 44 24 20         mov  rax, [rsp+20h]
             ...                    reverse-order restore
```

`0x140379005` / `0x14037912D` only move registers, no memory references, no branches; the whole `seg007` (32 KB) holds only this stub pair.

---

## 3. Method: scan VM dispatch sites

Scan `seg008` for the triple `mov eax, imm32` + `add rax, [r12+60h]` + `jmp rax`:

```
dispatch_sites   9585
unique_imm       5455
imm32 range      0x376692 - 0x4638FB
```

Actual target = `imm32 + ImageBase`, covering `0x140376692`–`0x1424638FB`: tail of `.text` plus all of `seg008`.

**Pitfall 3: scanning only part of the range undercounts.** An earlier partial scan gave 6,858 sites; the full-segment count is **9,585 sites / 5,455 unique targets**.

---

## 4. Method: find the API resolver

Pick the non-trivial function with the highest `.text` xref density → `sub_140076CF3`, 4,112 xrefs:

```c
__int64 sub_140076CF3(a1, a2, a3, a4)
{
  if (byte_14031C1E9 != 1)
    return ((0xD1F0A788BB858B93 * qword_140314B60 - 0x41A9B30B75E0A31A)
            ^ 0xAF908183E5B93106)(a1, a2, a3, a4);

  v8 = 0xFC3DDBC369CF1423 * sub_1401BF566(0xC763C90932DC2ABD, qword_14031D0A0, qword_14031D098);
  return (v8 ^ 0x0D897791A0FF3BF4)(a1, a2, a3, a4);
}
```

Static values:

```
byte_14031C1E9      = 0xFF              (not 1: first branch taken)
qword_140314B60     = 0x129E23A9CDF4AF60
qword_14031D0A0     = 0xFFFFFFFFFFFFFFFF
qword_14031D098     = 0xFFFFFFFFFFFFFFFF
formula result      = 0x0
```

**Pitfall 4: treating qwords read from the static file as resolved addresses.** The formula gives 0; `call 0` would crash — the static values are placeholder ciphertext, written back early in `DriverEntry`.

`.data` neighbourhood (two self-referencing list heads, typical runtime-initialized state):

```
0x140314AF0  → 0x140314AF0     self
0x140314AF8  → 0x140314AF0
0x140314B50  → 0x129E23A9CDF4AF60
0x140314B58  → 0x1
0x140314B60  → 0x129E23A9CDF4AF60
0x140314B38  → 0x140314B38     self
0x140314B40  → 0x140314B38
```

`0x140314B50/B60` are the head/tail pair of one list, filled back after `DriverEntry` resolves its APIs.

---

## 5. Method: unified decryption core `sub_1401BF566`

Enumerate call sites of the KDF constant `0xBF58476D1CE4E5B9` → 33 call sites:

```c
__int64 sub_1401BF566(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  v5 = a1 ^ (0xBF58476D1CE4E5B9 * ((0xBF58476D1CE4E5B9 * a1)
        ^ ((0xBF58476D1CE4E5B9 * a1) >> 32 >> ((0xBF58476D1CE4E5B9 * a1) >> 60))));

  v6 = ((off_140304298 - 0x430D82C9ACA71622 * v5))(
          a3 >> 30, a3 & 0x3FFFFFFF,
          *(off_140307FE0 - 0x5255F779BB78F466 * v5),
          (0xA178B1B0CD3BD38A * v5) ^ a1 ^ 0xFFBD8D69E4EEE1AD);

  return v6 | (((off_1403042A0 - 0x32CAB0AB159A7F21 * v5))(
          (0xF153E29171C49F9 * v5) ^ a1 ^ 0x67CFAF4F4ED885B4, a2)
        << ((-32 * v5) ^ 0xA0));
}
```

Same KDF as the VM (SplitMix64 finalizer); it resolves **two API addresses in one call** and packs them into one 64-bit return (low 32 | high 32 << shift).

Static values of the three fixed constant slots:

```
off_140304298   = 0xFBA930F57F90A376
off_1403042A0   = 0x95300DE5D068ADA0
off_140307FE0   = 0xB3ABE64FAF113ED8
```

All 33 call sites pass `a1 = 0xC763C90932DC2ABD`; `a2`/`a3` come from `qword_140322DB8` / `qword_140322DB0`. Typical caller `sub_1401FF22B`:

```c
v3 = sub_1401BF566(0xC763C90932DC2ABD, qword_140322DB8, qword_140322DB0);
return ((0x8B7D9CE133D43E8B * v3) ^ 0x866454A4BEA0B95C)(v2 + 336);
```

The resolved address is multiplied and xored with one constant each before `call`. One call = two constant multiplies + two xors, pure arithmetic, no lookup table; the 33 sites are the 33 API decryption points.

---

## 6. Method: measure the encrypted tables

Scan `.rdata` for "≥8 consecutive high-entropy qwords that do not fall inside the image address space":

```
candidate regions        1000+ regions
largest single region    0x1402FF990 – 0x1403091F8   4878 qwords
second                   0x1402F0C80 – 0x1402F7560   3357 qwords
third                    0x1402CA008 – 0x1402CF410   2690 qwords
other large regions      0x1402D4F20 – 0x1402D5D00    445
                         0x1402DA150 – 0x1402DCE70   1445
                         0x1402DE500 – 0x1402E0540   1033
                         0x14029B378 – 0x14029B908    179
                         0x14028CAa0 – 0x14028E140    725
```

**Pitfall 5: mistaking two small windows for the whole table.** The earlier "29 slots" covered only the 19 entries at `0x1403045F8` and 16 at `0x140308220`. The real table is on the order of **10⁴ qwords** over ~1000 regions.

---

## 7. What static analysis can and cannot settle

`target = slot_cipher - const * h`, `h = splitmix(x)`, `x` is built at runtime by the VM context; each slot needs its own `x`. `x` is not in the file; it comes from VM execution starting at `0x142242674` — the state machine of 9,585 dispatch sites / 5,455 unique targets produces `x`.

| Item | Status |
|---|---|
| KDF math | fully determined, reproducible (`splitmix(0)=0`, `splitmix(1)=0xA370EF30C96DF2E8`) |
| Per-slot formula | fully determined (`slot - const*h`, sign and subtraction direction confirmed) |
| Constant table location | located (~1000 regions, largest 4878 qwords) |
| Per-slot `x` | not available statically — needs VM execution or runtime memory |
| Handler semantics of the 5455 targets | not recovered — needs reading `seg008` bytecode |
| Actual kernel API call set | not statically enumerable — all via hash resolution, `.idata` has 1 entry |

Three structural facts mean **the driver cannot be reverse engineered to a detection checklist by static analysis alone**:

1. No import table to enumerate (`.idata` 16 bytes, 1 import, thunk xref = 0; static table content is placeholder ciphertext)
2. No plaintext symbols (1,773 functions, only `DriverEntry` named; `.text` and `seg008` hold no usable strings)
3. Detection logic lives in VM bytecode (`seg008` 36.5 MB, entry `0x142242674`, 9,585 dispatch sites — semantics means writing an EAC VM decompiler)

This is not a "dig a few layers deeper" problem; it is a missing-runtime-input problem.

---

## 8. The right route: dynamic sampling of `.data`

No VM decompilation needed — after the driver loads on a live machine, read the already-resolved results from `.data`.

### 8.1 Values to take

After `DriverEntry` completes:

```
qword_140314B60          → backfilled API pointer (resolver main chain)
0x14031D0A0 / D098       → backfilled or still FFFF... (second-branch flag)
byte_14031C1E9           → branch selector, should be 1
0x140314B38 / B40        → second list head
0x140313188              → global referenced by 259 .text sites (0x2B992DDFA232 when unresolved)
```

Dumping these shows which kernel APIs the driver actually calls (map addresses back to ntoskrnl exports).

### 8.2 Get the driver's kernel base (local, no DMA needed)

```powershell
# 1) kernel load base (unaffected by EAC user-mode protection)
Get-CimInstance Win32_SystemDriver | Where-Object Name -eq 'EasyAntiCheat_EOS' |
  Select-Object Name, State, PathName

# 2) EnumDeviceDrivers base (no driver, no kernel privilege)
$sig = @'
[DllImport("psapi.dll")] public static extern bool EnumDeviceDrivers(IntPtr[] p, int cb, out int n);
[DllImport("psapi.dll")] public static extern int GetDeviceDriverBaseName(IntPtr b, System.Text.StringBuilder s, int n);
'@
Add-Type -MemberDefinition $sig -Name Dbg -Namespace W
$buf = New-Object IntPtr[] 1024; $need = 0
[W.Dbg]::EnumDeviceDrivers($buf, $buf.Length * [IntPtr]::Size, [ref]$need) | Out-Null
$cnt = $need / [IntPtr]::Size
for ($i = 0; $i -lt $cnt; $i++) {
  $sb = New-Object System.Text.StringBuilder 260
  [W.Dbg]::GetDeviceDriverBaseName($buf[$i], $sb, 260) | Out-Null
  if ($sb.ToString() -match 'EasyAntiCheat') {
    "base = 0x{0:X}" -f $buf[$i].ToInt64()
  }
}
```

Target address = `base + 0x314B60`.

### 8.3 Three ways to read kernel memory

**Pitfall 6: installing a read-only dump driver of your own.** It adds a driver object → lands in the detection surface.

| Path | Note |
|---|---|
| a) custom read-only dump driver | adds a driver object, lands in detection surface, not recommended |
| b) an existing legitimate kernel read interface | introduces no new object |
| c) run inside a VM / snapshot, let EAC load once, dump full memory, resolve offline | cleanest: production machine untouched, no files added, no registry changes |

With a snapshot run you can also resolve the `0x140314B60` chain and the real flow of the 5,455 targets offline. Measured results are in [03-eac-runtime-capability.md](03-eac-runtime-capability.md).

---

## 9. Results: reusable facts

| Fact | Value | Use |
|---|---|---|
| Driver API resolver | `sub_140076CF3` @ `0x140076CF3`, 4112 xrefs | Anchor for every API call site |
| Resolver main-chain global | `qword_140314B60`, neighbourhood `0x140314B38`/`B40`/`B50`/`B58` | Dynamic sampling target |
| Branch selector | `byte_14031C1E9` (static 0xFF, runtime should be 1) | Whether the driver finished init |
| Unified API decrypt core | `sub_1401BF566` @ `0x1401BF566`, 33 call sites | Enumerate all decryption points via the constant table |
| Three slot constants | `0x140304298` / `0x1403042A0` / `0x140307FE0` | Required to reproduce decryption |
| Double-return packing constant | `0x8B7D9CE133D43E8B ^ 0x866454A4BEA0B95C` | Caller-side second operation |
| VM entry | `0x142242674` | Starting point for VM work |
| VM enter/exit stub | `0x140379005` / `0x14037912D` | Context layout |
| Dispatch scale | 9585 sites / 5455 unique targets, imm32 `0x376692`–`0x4638FB` | VM state machine size |
| Encrypted table size | ~1000 regions / 10⁴ qwords, largest 4878 | Corrects the old conclusion |
| Certificate check anchor | `0x1401EB0B9`, strings `\EasyAntiCheat_EOS\` + `SystemCertificates` | Signature verification logic location |

Also: scanning for `FLT_REGISTRATION` / `FLT_OPERATION_REGISTRATION` shapes returns 0 hits — consistent with "`.idata` has 1 entry and its thunk xref is 0": `FltRegisterFilter` arguments are built at runtime too.