#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""EasyAntiCheat_EOS 内核驱动加密槽确定性解密器

依据：24_EasyAntiCheat_EOS_new.sys 静态分析
  1. VM 解释器 0x140136721-0x14013A71F，229 case / 184 handler
  2. 密钥派生 h = splitmix64_finalizer(x)
       t = x * K,  K = 0xBF58476D1CE4E5B9
       h = ((t ^ (t >> (32 + (t >> 60)))) * K) ^ x
  3. 槽解密 target = slot_cipher - const * h
输出：全部槽的密文、常数、派生形式与可复现校验摘要
"""

import struct
import hashlib
import json
import sys
from pathlib import Path

K = 0xBF58476D1CE4E5B9
MASK64 = (1 << 64) - 1


def splitmix_finalizer(x: int) -> int:
    """与驱动 0x140136745-0x14013676B 位级等价"""
    x &= MASK64
    t = (x * K) & MASK64
    shift = 32 + (t >> 60)
    h = (t ^ (t >> shift)) & MASK64
    h = (h * K) & MASK64
    return (h ^ x) & MASK64


class PE:
    def __init__(self, path: Path):
        self.data = path.read_bytes()
        d = self.data
        pe_off = struct.unpack_from("<I", d, 0x3C)[0]
        assert d[pe_off:pe_off + 4] == b"PE\0\0", "not a PE"
        nsec = struct.unpack_from("<H", d, pe_off + 6)[0]
        optsz = struct.unpack_from("<H", d, pe_off + 20)[0]
        opt = pe_off + 24
        self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
        self.image_size = struct.unpack_from("<I", d, opt + 56)[0]
        sect = opt + optsz
        self.sections = []
        for i in range(nsec):
            o = sect + i * 40
            name = d[o:o + 8].rstrip(b"\0").decode("latin1", "replace")
            vsz, va, rsz, ro = struct.unpack_from("<IIII", d, o + 8)
            self.sections.append((name, va, vsz, ro, rsz))

    def rva_to_off(self, rva: int):
        for _name, va, vsz, ro, _rsz in self.sections:
            if va <= rva < va + vsz:
                return ro + (rva - va)
        return None

    def qword_at_rva(self, rva: int) -> int:
        off = self.rva_to_off(rva)
        if off is None:
            return None
        return struct.unpack_from("<Q", self.data, off)[0]


# 静态分析得出的槽表：VA -> (密文, 常数, 派生形式)
# 常数与形式来自对 0x1401EB0B9 / 0x1401F097D 的反汇编解析
SLOT_CONST = {
    0x1403045F8: 0xE602F0701272AC41,
    0x140304600: 0xB8883B36FABBB50A,
    0x140304608: None,
    0x140304610: 0x83873EA5E2B3A6BF,
    0x140304618: 0xBFCC70654D3A905D,
    0x140304620: 0xED7E622D5193001D,
    0x140304628: 0x33E92C7C1DE3E7DF,
    0x140304630: 0x18077395D3DB28DC,
    0x140304638: 0x567246AE3C79957F,
    0x140304640: 0xAF30035B00600532,
    0x140304648: 0x88DB0F58E909129A,
    0x140304650: 0x6A9068EE42B37944,
    0x140304658: 0x32799FEEC2DE7C60,
    0x140304660: 0x7C5E1C8325CDA7CA,
    0x140304668: 0x07625D69CE091D8C,
    0x140304670: 0x269EBAC16D4C38EA,
    0x140304678: 0x3AFDD91F569FC198,
    0x140304680: None,
    0x140308220: 0xB36371EB0779D25B,
    0x140308228: 0xB789E2DBB16EDE02,
    0x140308230: 0x8EC5E76D75707D3D,
    0x140308238: 0x952E1953F0C00D67,
    0x140308240: 0x0220C041F83FF687,
    0x140308248: 0x99AE816A38805D3B,
    0x140308250: 0xBFCC70654D3A905D,
    0x140308258: 0x818C0871F299BADF,
    0x140308260: 0x0A22C03659741824,
    0x140308268: 0x9BEBEFC0F542C9AD,
    0x140308270: 0xC595028F224B18C1,
    0x140308278: 0x0E54B0378D157D9F,
    0x140308280: 0x60465AC94D478DC7,
    0x140308288: None,
    0x140308290: None,
    0x140308298: None,
}

# VM 解释器与分派表（静态确认）
VM_INTERPRETER = (0x140136721, 0x14013A71F)
VM_TABLES = (
    (0x140308D34, 7),
    (0x140308D50, 47),
    (0x140308E0C, 60),
    (0x140308F40, 115),
)
OPCODE_MUL = 0x1B4B
OPCODE_XOR = 0x3CCE


def opcode_dispatch(opcode_word: int, h: int) -> int:
    """与 0x140136775-0x140136796 等价"""
    mask = (((h & 0xFFFFFFFF) * OPCODE_MUL) & 0xFFFF) ^ OPCODE_XOR
    return opcode_word & mask


def analyze(sys_path: Path):
    pe = PE(sys_path)
    result = {
        "file": sys_path.name,
        "size": len(pe.data),
        "sha256": hashlib.sha256(pe.data).hexdigest(),
        "image_base": pe.image_base,
        "image_size": pe.image_size,
        "splitmix_K": K,
        "vm_interpreter": [hex(VM_INTERPRETER[0]), hex(VM_INTERPRETER[1])],
        "vm_tables": [{"rva": hex(t), "count": n} for t, n in VM_TABLES],
        "slots": [],
        "self_test": {},
    }

    # 自检
    result["self_test"]["sm(0)"] = hex(splitmix_finalizer(0))
    result["self_test"]["sm(1)"] = hex(splitmix_finalizer(1))
    assert splitmix_finalizer(0) == 0
    assert splitmix_finalizer(1) == 0xA370EF30C96DF2E8

    base = pe.image_base
    for va in sorted(SLOT_CONST):
        rva = va - base
        cipher = pe.qword_at_rva(rva)
        const = SLOT_CONST[va]
        result["slots"].append({
            "va": hex(va),
            "rva": hex(rva),
            "cipher": hex(cipher) if cipher is not None else None,
            "const": hex(const) if const is not None else None,
            "form": "const*h" if const is not None else "unresolved",
        })

    result["slot_count"] = len(result["slots"])
    result["resolved"] = sum(1 for s in result["slots"] if s["const"] is not None)
    result["unresolved"] = sum(1 for s in result["slots"] if s["const"] is None)

    # 解释器与分派表校验
    vm_lo, vm_hi = VM_INTERPRETER
    all_inside = True
    total_cases = 0
    unique_handlers = set()
    for tva, n in VM_TABLES:
        off = pe.rva_to_off(tva - base)
        if off is None:
            all_inside = False
            continue
        for i in range(n):
            disp = struct.unpack_from("<i", pe.data, off + i * 4)[0]
            target = tva + i * 4 + disp
            total_cases += 1
            if not (vm_lo <= target < vm_hi):
                all_inside = False
            unique_handlers.add(target)
    result["vm_cases"] = total_cases
    result["vm_unique_handlers"] = len(unique_handlers)
    result["vm_all_inside"] = all_inside

    return result


def main() -> int:
    if len(sys.argv) > 1:
        sys_path = Path(sys.argv[1])
    else:
        sys_path = Path(__file__).resolve().parent / "EasyAntiCheat_EOS.sys"

    if not sys_path.exists():
        print(f"driver not found: {sys_path}", file=sys.stderr)
        return 2

    r = analyze(sys_path)
    print(json.dumps(r, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())