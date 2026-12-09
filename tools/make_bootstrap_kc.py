#!/usr/bin/env python3
"""Build a minimal valid thin x86_64 MH_FILESET bootstrap BootKernelExtensions.kc.

Wraps the real thin x86_64 Mach-O binaries (Darwin 27 kernel, Tahoe donor IOSurface,
and Tahoe donor Sandbox) into a single MH_FILESET kernel collection suitable for
running hao-patcher's kernel-fixes (complete-profile, commpage-kext, build-repairs)
and repair_binding.py profile on CI runners where no prebuilt x86_64 BootKC exists
in the arm64e UniversalMac IPSW.

The standalone kernel is embedded with vm_slide = 0 so every RIP-relative instruction
in its __TEXT already resolves to its exact segment virtual addresses. IOSurface and
Sandbox are placed at non-overlapping 0xffffff... kernel-space virtual addresses above
the kernel. On the guest, hao-opencore's kc_bind.py (binder-only mode) re-stamps
IntelCommpage.kext's __DATA,__ic_table and binds the early-VM patches to the real
kmutil-linked BootKernelExtensions.kc.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
CPU_SUBTYPE_X86_64_ALL = 3
MH_FILESET = 12

LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_FILESET_ENTRY = 0x80000035

PAGE_ALIGN = 0x4000
VA_ALIGN = 0x1000000
HEADER_RESERVE = 0x4000
MIN_KEXT_VA = 0xFFFFFF8040000000


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def _iter_load_commands(data: bytes | bytearray, offset: int = 0):
    if len(data) < offset + 32:
        raise ValueError('Truncated Mach-O header')
    magic, cputype, _cpusubtype, _filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from(
        '<8I', data, offset
    )
    if (magic, cputype) != (MH_MAGIC_64, CPU_TYPE_X86_64):
        raise ValueError(f'Expected thin x86_64 Mach-O, got magic={magic:#x} cputype={cputype:#x}')
    pos = offset + 32
    end = pos + sizeofcmds
    if end > len(data):
        raise ValueError('Truncated Mach-O load commands')
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            raise ValueError(f'Invalid load command size {cmdsize} at {pos:#x}')
        yield cmd, pos, cmdsize
        pos += cmdsize
    if pos != end:
        raise ValueError('Mach-O load command size mismatch')


def _inspect_macho(data: bytes, label: str) -> dict:
    segs = []
    uuid_bytes = None
    for cmd, pos, _cmdsize in _iter_load_commands(data):
        if cmd == LC_UUID:
            uuid_bytes = data[pos + 8 : pos + 24]
        elif cmd == LC_SEGMENT_64:
            segname = data[pos + 8 : pos + 24].split(b'\0', 1)[0].decode('ascii')
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags = struct.unpack_from(
                '<QQQQiiII', data, pos + 24
            )
            segs.append(
                {
                    'name': segname,
                    'pos': pos,
                    'vmaddr': vmaddr,
                    'vmsize': vmsize,
                    'fileoff': fileoff,
                    'filesize': filesize,
                    'maxprot': maxprot,
                    'initprot': initprot,
                    'nsects': nsects,
                    'flags': flags,
                }
            )
    if uuid_bytes is None:
        raise ValueError(f'{label}: thin x86_64 Mach-O has no LC_UUID')
    if not segs:
        raise ValueError(f'{label}: thin x86_64 Mach-O has no LC_SEGMENT_64')
    return {'uuid': uuid_bytes, 'segments': segs}


def _relocate_member(raw: bytes, member_off: int, vm_slide: int, label: str) -> tuple[bytearray, int, list[dict]]:
    buf = bytearray(raw)
    header_vmaddr = None
    relocated_segs: list[dict] = []

    for cmd, pos, _cmdsize in _iter_load_commands(buf):
        if cmd == LC_SEGMENT_64:
            segname = bytes(buf[pos + 8 : pos + 24]).split(b'\0', 1)[0].decode('ascii')
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags = struct.unpack_from(
                '<QQQQiiII', buf, pos + 24
            )
            new_vmaddr = vmaddr + vm_slide
            new_fileoff = (fileoff + member_off) if filesize > 0 else 0
            if fileoff == 0 and filesize > 0 and header_vmaddr is None:
                header_vmaddr = new_vmaddr

            struct.pack_into('<QQQQ', buf, pos + 24, new_vmaddr, vmsize, new_fileoff, filesize)

            for i in range(nsects):
                sec_pos = pos + 72 + i * 80
                sec_addr, sec_size, sec_off = struct.unpack_from('<QQI', buf, sec_pos + 32)
                new_sec_addr = sec_addr + vm_slide
                new_sec_off = (sec_off + member_off) if sec_off != 0 else 0
                struct.pack_into('<QQI', buf, sec_pos + 32, new_sec_addr, sec_size, new_sec_off)

            relocated_segs.append(
                {
                    'name': segname,
                    'vmaddr': new_vmaddr,
                    'vmsize': vmsize,
                    'fileoff': new_fileoff,
                    'filesize': filesize,
                    'maxprot': maxprot,
                    'initprot': initprot,
                    'flags': flags,
                }
            )
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from('<4I', buf, pos + 8)
            if symoff != 0:
                symoff += member_off
            if stroff != 0:
                stroff += member_off
            struct.pack_into('<4I', buf, pos + 8, symoff, nsyms, stroff, strsize)

    if header_vmaddr is None:
        raise ValueError(f'{label}: no segment maps fileoff=0 with filesize>0')
    return buf, header_vmaddr, relocated_segs


def _pack_cmd(cmd: int, body: bytes) -> bytes:
    return struct.pack('<II', cmd, 8 + len(body)) + body


def _pack_segment_64(
    name: str,
    vmaddr: int,
    vmsize: int,
    fileoff: int,
    filesize: int,
    maxprot: int = 7,
    initprot: int = 5,
    sections: list[bytes] | None = None,
    flags: int = 0,
) -> bytes:
    secs = sections or []
    name_b = name.encode('ascii')
    if len(name_b) > 16:
        raise ValueError(f'Segment name exceeds 16 bytes: {name!r}')
    body = name_b.ljust(16, b'\0') + struct.pack(
        '<QQQQiiII', vmaddr, vmsize, fileoff, filesize, maxprot, initprot, len(secs), flags
    ) + b''.join(secs)
    return _pack_cmd(LC_SEGMENT_64, body)


def _pack_section_64(sectname: str, segname: str, addr: int, size: int, offset: int) -> bytes:
    return (
        sectname.encode('ascii').ljust(16, b'\0')
        + segname.encode('ascii').ljust(16, b'\0')
        + struct.pack('<QQIIIIIIII', addr, size, offset, 0, 0, 0, 0, 0, 0, 0)
    )


def _pack_fileset_entry(name: str, vmaddr: int, fileoff: int) -> bytes:
    raw_name = name.encode('ascii') + b'\0'
    total = align_up(32 + len(raw_name), 8)
    pad = total - (32 + len(raw_name))
    body = struct.pack('<QQII', vmaddr, fileoff, 32, 0) + raw_name + (b'\0' * pad)
    return _pack_cmd(LC_FILESET_ENTRY, body)


def _unique_outer_segname(prefix: str, segname: str, used: set[str]) -> str:
    base = (prefix + segname)[:16]
    cand = base
    idx = 0
    while cand in used or cand == '__PRELINK_INFO':
        suffix = f'_{idx}'
        cand = base[: 16 - len(suffix)] + suffix
        idx += 1
    used.add(cand)
    return cand


def build_bootstrap_kc(
    kernel_path: Path,
    iosurface_path: Path,
    sandbox_path: Path,
    out_path: Path,
) -> dict:
    """Assemble a thin x86_64 MH_FILESET bootstrap KC from kernel, IOSurface, and Sandbox."""
    kernel_raw = Path(kernel_path).read_bytes()
    iosurface_raw = Path(iosurface_path).read_bytes()
    sandbox_raw = Path(sandbox_path).read_bytes()

    k_info = _inspect_macho(kernel_raw, 'kernel')
    io_info = _inspect_macho(iosurface_raw, 'IOSurface')
    sb_info = _inspect_macho(sandbox_raw, 'Sandbox')

    # Keep standalone kernel VAs untouched (vm_slide = 0) so RIP-relative kernel code resolves directly.
    k_max_va = max(s['vmaddr'] + max(s['vmsize'], s['filesize']) for s in k_info['segments'])
    io_min_va = min(s['vmaddr'] for s in io_info['segments'] if s['vmsize'] > 0 or s['filesize'] > 0)
    io_base_va = max(MIN_KEXT_VA, align_up(k_max_va, VA_ALIGN))
    io_slide = io_base_va - io_min_va
    io_max_va = max(s['vmaddr'] + io_slide + max(s['vmsize'], s['filesize']) for s in io_info['segments'])

    sb_min_va = min(s['vmaddr'] for s in sb_info['segments'] if s['vmsize'] > 0 or s['filesize'] > 0)
    sb_base_va = align_up(io_max_va, VA_ALIGN)
    sb_slide = sb_base_va - sb_min_va
    sb_max_va = max(s['vmaddr'] + sb_slide + max(s['vmsize'], s['filesize']) for s in sb_info['segments'])

    if io_base_va < 0xFFFFFF0000000000 or sb_base_va < 0xFFFFFF0000000000:
        raise ValueError('Computed kext virtual addresses must lie in kernel space (0xffffff...)')

    specs = [
        ('com.apple.kernel', '', kernel_raw, 0, k_info['uuid']),
        ('com.apple.iokit.IOSurface', 'IO', iosurface_raw, io_slide, io_info['uuid']),
        ('com.apple.security.sandbox', 'SB', sandbox_raw, sb_slide, sb_info['uuid']),
    ]

    outer_uuid_seed = hashlib.sha256(
        b''.join(hashlib.sha256(raw).digest() for _, _, raw, _, _ in specs)
    ).digest()[:16]

    body = bytearray(HEADER_RESERVE)
    outer_cmds: list[bytes] = [_pack_cmd(LC_UUID, outer_uuid_seed)]
    used_segnames: set[str] = set()
    member_records: dict[str, dict] = {}

    for bundle_id, seg_prefix, raw, slide, member_uuid in specs:
        member_off = align_up(len(body), PAGE_ALIGN)
        if member_off > len(body):
            body.extend(b'\0' * (member_off - len(body)))

        rel_buf, header_va, rel_segs = _relocate_member(raw, member_off, slide, bundle_id)
        body.extend(rel_buf)

        outer_cmds.append(_pack_fileset_entry(bundle_id, header_va, member_off))
        for seg in rel_segs:
            if seg['filesize'] == 0:
                continue
            outer_name = _unique_outer_segname(seg_prefix, seg['name'], used_segnames)
            outer_cmds.append(
                _pack_segment_64(
                    outer_name,
                    seg['vmaddr'],
                    max(seg['vmsize'], seg['filesize']),
                    seg['fileoff'],
                    seg['filesize'],
                    maxprot=seg['maxprot'],
                    initprot=seg['initprot'],
                    flags=seg['flags'],
                )
            )
        member_records[bundle_id] = {
            'uuid': member_uuid.hex(),
            'header_vmaddr': hex(header_va),
            'fileoff': hex(member_off),
            'size': len(rel_buf),
        }

    # Append __PRELINK_INFO / __info binary plist for repair_binding.py normalized_prelink()
    prelink_plist = plistlib.dumps(
        {
            '_PrelinkKCID': outer_uuid_seed,
            '_PrelinkInfoDictionary': [
                {'CFBundleIdentifier': bundle_id} for bundle_id, _, _, _, _ in specs
            ],
        },
        fmt=plistlib.FMT_BINARY,
        sort_keys=True,
    )
    prelink_off = align_up(len(body), PAGE_ALIGN)
    if prelink_off > len(body):
        body.extend(b'\0' * (prelink_off - len(body)))
    body.extend(prelink_plist)

    prelink_va = align_up(sb_max_va, VA_ALIGN)
    prelink_sec = _pack_section_64('__info', '__PRELINK_INFO', prelink_va, len(prelink_plist), prelink_off)
    outer_cmds.append(
        _pack_segment_64(
            '__PRELINK_INFO',
            prelink_va,
            align_up(len(prelink_plist), PAGE_ALIGN),
            prelink_off,
            len(prelink_plist),
            maxprot=3,
            initprot=1,
            sections=[prelink_sec],
        )
    )

    cmds_blob = b''.join(outer_cmds)
    outer_header = struct.pack(
        '<8I',
        MH_MAGIC_64,
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        MH_FILESET,
        len(outer_cmds),
        len(cmds_blob),
        0,
        0,
    )
    if len(outer_header) + len(cmds_blob) > HEADER_RESERVE:
        raise ValueError(
            f'Outer MH_FILESET header ({len(outer_header) + len(cmds_blob)} bytes) exceeds {HEADER_RESERVE}'
        )
    body[: len(outer_header) + len(cmds_blob)] = outer_header + cmds_blob

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(body))

    return {
        'output': str(out_path),
        'size': len(body),
        'sha256': hashlib.sha256(body).hexdigest(),
        'outer_uuid': outer_uuid_seed.hex(),
        'members': member_records,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--kernel', type=Path, required=True, help='Thin x86_64 Darwin 27 kernel')
    ap.add_argument('--iosurface', type=Path, required=True, help='Thin x86_64 donor IOSurface kext binary')
    ap.add_argument('--sandbox', type=Path, required=True, help='Thin x86_64 donor Sandbox kext binary')
    ap.add_argument('--out', type=Path, required=True, help='Output bootstrap BootKernelExtensions.kc path')
    args = ap.parse_args(argv)
    record = build_bootstrap_kc(args.kernel, args.iosurface, args.sandbox, args.out)
    print(json.dumps(record, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
