# UE 网络层加密解密：方法与结果

## 1. 方法：定位加密处理器与取 key（DMA 只读）

1. 与游戏服建立会话后，本机抓包（`dumpcap`，会话期间持续抓）
2. 独立机器 DMA 对游戏进程全内存扫 vptr：遍历 19,156 个 VAD 区，可读 3.03 GB，命中 1 个对象
3. 对象字段：

| 项 | 值 |
|---|---|
| 对象地址 | `0x27B53ED50` |
| vptr | `base + 0x584B120`（`FAESGCMHandlerComponent` vtable） |
| +0x28 ctx | `0x44225E80` |
| +0x30 key data | `0x224A00820`，Num=0x20，Max=0x20 |
| +0x40 ciphertext | `0x76B4E930`，Num=0x45 |
| +0x50 IV | `0x4C736DE0`，Num=0x0C |
| +0x60 tag | `0x5C59B360`，Num=0x10 |
| +0x70 / +0x71 | `01` / `01`（已启用、已收到过加密包） |

key（32 字节，此处以占位符代替）：

```
<32-byte session key>
```

判活：字段完好（TArray 块不在空闲链），`+0x71=1`，且该 key 能验过该会话全部 13,503 个包的 GCM tag。

**坑 ①：把 `EncryptionToken` 当密钥。** 它是 URL 参数，跨会话同一个 GUID，不是 AES key。
**坑 ②：先抓包、过后再取 key。** key 每会话新生成，旧会话对象释放后 key 随之失效：用新 key 试解上一会话的包 0/50 成功。抓包与取 key 必须在同一会话存活期间完成。

---

## 2. 方法：定位 `SetEncryptionKey` 与收发函数（静态）

- `FAESGCMHandlerComponent` vtable 槽 `+0xA0` → RVA `0x2F88D70` = `SetEncryptionKey(this, TArray<uint8>* NewKey)`：
  - `cmp dword [rdx+8], 0x20`（要求 32 字节，即 AES-256-GCM），不符走日志；
  - 通过则把 NewKey 拷入 `this+0x30`，置 `[this+0x71]=0`
- Outgoing RVA `0x2F88E60`：写 flag 位 → 生成 IV(12B) → 对明文（尾部补 1 bit termination）做 GCM → 依次写 IV/tag/密文
- Incoming RVA `0x12F1D70`：读 flag → 余量不足 0x59 bit 报错 → 读 IV(12B) → tag(16B) → 余下位 ceil/8 为密文 → GCM 解密

**坑 ③：在 `.text` 里搜报错字符串找 xref。** 串 `...NewKey is not %d bytes long`（RVA `0x68B0796`）的 RIP 引用全 `.text` 扫描 0 命中，该函数经 vtable 间接调用；同法只对直接引用的串（如 Incoming 的 `0x12F1E4→0x65B775A`）有效。

---

## 3. 方法：确定线上帧格式

对 UDP 载荷按位（LSB-first）从 0 开始逐位暴力试解（找“加密位=1”的位置），唯一命中 `pos=1`：

| 位 | 内容 |
|---|---|
| bit0 | 恒 0（全 13503 包均为 0） |
| bit1 | 加密位 = 1 |
| bit2..97 | IV 12 字节 |
| 98..225 | tag 16 字节 |
| 225.. | 密文，长度 = 剩余位数 // 8 |

解密：Windows BCrypt（AES + ChainingModeGCM，32 字节 key，nonce=IV，tag=tag）。

结果：该会话 7785 端口 UDP 包 **13,503 / 13,503 全部解出，0 失败**（无第二偏移）。

---

## 4. 结果：明文结构

每包 = 8 字节头 + bunch 数据：

| 偏移 | 内容 |
|---|---|
| +0 | uint32 packed：bit0..3 恒 0；bit4..17 = AckedSeq（对端序号，14 位）；bit18..31 = Seq（本源发送序号，14 位，每包 +1） |
| +4 | 32 bit `0xffffffff`（Ack 历史字，恒全 1） |
| +8 | 载荷（bunch 区） |

- `Seq` 每包严格 +1：C→S 从 5139 起、S→C 从 8334 起（抓包起点处的序号）
- `AckedSeq` 滞后对端 `Seq` 约 1–2 包

方向统计（明文）：

| 方向 | 包数 | 明文字节 |
|---|---|---|
| C→S | 9024 | 535,035 |
| S→C | 4479 | 504,635 |

- C→S 载荷长度 top：10 B ×3193、59 B ×2233、57 B ×1073、65 B ×359、110 B ×183、108 B ×177、190 B ×123、64 B ×113 …
- S→C 长度：69/81/61/65/87/49… 分布分散，最大 260 B
- 10 字节包（8 头 + 2 B）= 纯 ACK / 心跳包，C→S 侧 3193 个
- 明文载荷中可读 ASCII 串（≥5）：`LobbyMessageC01` ×18，其余多为短随机字节串（bit packed 数据）

---

## 5. 未完成

- bunch 层（ChIndex / ChSequence / BunchDataBits / 属性与 RPC 名）尚未解析，明文停在「8 字节头 + 原始 bunch 位流」层面

---

# English Version

# UE Network Layer Decryption: Method and Results

## 1. Method: locate the crypto handler and read the key (DMA read-only)

1. Establish a session with the game server; capture locally with `dumpcap` while the session lives
2. Full-memory vptr scan from the independent machine via DMA: 19,156 VAD regions, 3.03 GB readable, 1 hit
3. Object fields:

| Item | Value |
|---|---|
| Object address | `0x27B53ED50` |
| vptr | `base + 0x584B120` (`FAESGCMHandlerComponent` vtable) |
| +0x28 ctx | `0x44225E80` |
| +0x30 key data | `0x224A00820`, Num=0x20, Max=0x20 |
| +0x40 ciphertext | `0x76B4E930`, Num=0x45 |
| +0x50 IV | `0x4C736DE0`, Num=0x0C |
| +0x60 tag | `0x5C59B360`, Num=0x10 |
| +0x70 / +0x71 | `01` / `01` (enabled, encrypted packet already received) |

Key (32 bytes, placeholder here):

```
<32-byte session key>
```

Liveness: fields intact (TArray blocks not on the free list), `+0x71=1`, and the key validates the GCM tags of all 13,503 packets of that session.

**Pitfall 1: treating `EncryptionToken` as the key.** It is a URL parameter, the same GUID across sessions, not the AES key.
**Pitfall 2: capturing first and fetching the key later.** The key is generated fresh per session and dies with the old object: the new key decrypts 0/50 packets of the previous session. Capture and key read must happen within the same live session.

---

## 2. Method: locate `SetEncryptionKey` and the send/recv functions (static)

- `FAESGCMHandlerComponent` vtable slot `+0xA0` → RVA `0x2F88D70` is `SetEncryptionKey(this, TArray<uint8>* NewKey)`:
  - `cmp dword [rdx+8], 0x20` (requires 32 bytes, i.e. AES-256-GCM), else logs;
  - on pass copies NewKey into `this+0x30` and sets `[this+0x71]=0`
- Outgoing RVA `0x2F88E60`: writes flag bit → generates IV (12 B) → GCM over plaintext (with a 1-bit termination appended) → writes IV/tag/ciphertext in order
- Incoming RVA `0x12F1D70`: reads flag → errors if less than 0x59 bits remain → reads IV (12 B) → tag (16 B) → remaining bits ceil/8 as ciphertext → GCM decrypt

**Pitfall 3: searching `.text` for xrefs to the error message string.** `...NewKey is not %d bytes long` (RVA `0x68B0796`) has 0 RIP references across `.text` — the function is called via vtable; the method only works on directly referenced strings (e.g. Incoming's `0x12F1E4→0x65B775A`).

---

## 3. Method: determine the wire frame format

Brute-force bit offsets from 0 over the UDP payload (LSB-first, looking for the "encrypted" flag bit = 1); the only hit is `pos=1`:

| Bits | Content |
|---|---|
| bit0 | always 0 (all 13503 packets) |
| bit1 | encrypted flag = 1 |
| bit2..97 | IV, 12 bytes |
| 98..225 | tag, 16 bytes |
| 225.. | ciphertext, length = remaining bits // 8 |

Decryption: Windows BCrypt (AES + ChainingModeGCM, 32-byte key, nonce=IV, tag=tag).

Result: **13,503 / 13,503** UDP packets on port 7785 in that session decrypted, 0 failures (no second offset).

---

## 4. Results: plaintext structure

Each packet = 8-byte header + bunch data:

| Offset | Content |
|---|---|
| +0 | uint32 packed: bit0..3 always 0; bit4..17 = AckedSeq (peer sequence, 14 bits); bit18..31 = Seq (own send sequence, 14 bits, +1 per packet) |
| +4 | 32-bit `0xffffffff` (Ack history word, always all ones) |
| +8 | payload (bunch area) |

- `Seq` strictly +1 per packet: C→S starts at 5139, S→C at 8334 (sequence at capture start)
- `AckedSeq` lags the peer `Seq` by about 1–2 packets

Direction statistics (plaintext):

| Direction | Packets | Plaintext bytes |
|---|---|---|
| C→S | 9024 | 535,035 |
| S→C | 4479 | 504,635 |

- Top C→S payload lengths: 10 B ×3193, 59 B ×2233, 57 B ×1073, 65 B ×359, 110 B ×183, 108 B ×177, 190 B ×123, 64 B ×113 …
- S→C lengths: 69/81/61/65/87/49… spread out, max 260 B
- 10-byte packets (8 header + 2 B) are pure ACK / heartbeat; 3193 on C→S
- Readable ASCII strings (≥5) in plaintext payloads: `LobbyMessageC01` ×18; the rest are mostly short random byte runs (bit-packed data)

---

## 5. Open items

- The bunch layer (ChIndex / ChSequence / BunchDataBits / property and RPC names) is not parsed yet; plaintext stops at "8-byte header + raw bunch bitstream"