"""Deterministic x86_64 Mach-O stub and kext bundle builder for RgfxPointerFix.kext.

macOS 27 (Darwin 26B131) guest environments without working DriverKit user-space
HID driver launch leave ``RgfxPointerDevice`` (VendorID 0x1234 / ProductIDs
0x5247 & 0x5248) without a matched HID event driver, which disables mouse wheel
scrolling. Generating a zero-import ``MH_KEXT_BUNDLE`` kext allows OpenCore's
prelinked/KC injector to publish personalities binding in-kernel
``com.apple.iokit.IOHIDFamily`` ``IOHIDEventDriver`` directly to both interfaces.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import plistlib
import struct
import uuid

BUNDLE_ID = 'org.reims.RgfxPointerFix'
VERSION = '1.0.0'
EXECUTABLE_NAME = 'RgfxPointerFix'
KEXT_NAME = 'RgfxPointerFix.kext'

# VendorID 0x1234 (4660); ProductIDs 0x5247 (21063 Mouse) and 0x5248 (21064 Scroller)
REIMS_VENDOR_ID = 0x1234
REIMS_MOUSE_PRODUCT_ID = 0x5247
REIMS_SCROLLER_PRODUCT_ID = 0x5248


def build_minimal_kext_macho(bundle_id: str = BUNDLE_ID, version: str = VERSION) -> bytes:
    """Emit a deterministic, zero-import x86_64 MH_KEXT_BUNDLE Mach-O binary."""
    # Page 0 (0x0000..0x1000): Mach-O header + load commands + __TEXT.__text at 0x400
    # Page 1 (0x1000..0x2000): __DATA.__data (_kmod_info, 196 bytes) at 0x1000
    # Page 2 (0x2000..0x3000): __LINKEDIT (locrel + nlist_64 symtab + strtab)
    text_addr = 0x400
    # _rgfx_start: xor eax, eax; ret (31 c0 c3) padded to 16 bytes; _rgfx_stop at 0x410
    text_code = b'\x31\xc0\xc3' + b'\x90' * 13 + b'\x31\xc0\xc3' + b'\x90' * 13
    start_addr = text_addr
    stop_addr = text_addr + 16

    name_bytes = bundle_id.encode('ascii')[:63].ljust(64, b'\x00')
    vers_bytes = version.encode('ascii')[:63].ljust(64, b'\x00')
    # kmod_info_t (196 bytes on LP64 with #pragma pack(4))
    kmod_info = struct.pack(
        '<QiI64s64siQQQQQQ',
        0,             # next
        1,             # info_version = KMOD_INFO_VERSION
        0xFFFFFFFF,    # id = -1
        name_bytes,
        vers_bytes,
        -1,            # reference_count = -1
        0,             # reference_list
        0,             # address
        0,             # size
        0,             # hdr_size
        start_addr,    # start (+180 = 0xb4 -> 0x10b4)
        stop_addr,     # stop  (+188 = 0xbc -> 0x10bc)
    )

    locreloff = 0x2000
    nlocrel = 2
    # X86_64_RELOC_UNSIGNED = 0, length = 3 (8 bytes), pcrel = 0, extern = 0, r_symbolnum = 1 (__TEXT,__text)
    rel_val = 1 | (0 << 24) | (3 << 25) | (0 << 27) | (0 << 28)
    locrel_bytes = struct.pack('<iIiI', 0x10B4, rel_val, 0x10BC, rel_val)

    symoff = 0x2010
    strtab = b'\x00_kmod_info\x00_rgfx_start\x00_rgfx_stop\x00'
    # nlist_64: n_strx(4), n_type(1)=0x0f (N_EXT|N_SECT), n_sect(1), n_desc(2), n_value(8)
    # Sections: 1=__TEXT.__text, 2=__DATA.__data
    symtab_bytes = (
        struct.pack('<IBBHQ', 1, 0x0F, 2, 0, 0x1000) +
        struct.pack('<IBBHQ', 12, 0x0F, 1, 0, start_addr) +
        struct.pack('<IBBHQ', 24, 0x0F, 1, 0, stop_addr)
    )
    stroff = symoff + len(symtab_bytes)
    strtab_padded = strtab + b'\x00' * ((8 - (len(strtab) % 8)) % 8)
    linkedit_bytes = locrel_bytes + symtab_bytes + strtab_padded

    def seg64(
        name: bytes,
        vmaddr: int,
        vmsize: int,
        fileoff: int,
        filesize: int,
        maxprot: int,
        initprot: int,
        nsects: int,
        sections_bytes: bytes = b'',
    ) -> bytes:
        cmdsize = 72 + len(sections_bytes)
        return struct.pack(
            '<II16sQQQQIIII',
            0x19, cmdsize, name.ljust(16, b'\x00'),
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, 0,
        ) + sections_bytes

    def sect64(
        sectname: bytes,
        segname: bytes,
        addr: int,
        size: int,
        offset: int,
        align: int,
        flags: int,
    ) -> bytes:
        return struct.pack(
            '<16s16sQQIIIIIIII',
            sectname.ljust(16, b'\x00'), segname.ljust(16, b'\x00'),
            addr, size, offset, align, 0, 0, flags, 0, 0, 0,
        )

    cmd_text = seg64(
        b'__TEXT', 0x0, 0x1000, 0x0, 0x1000, 5, 5, 1,
        sect64(b'__text', b'__TEXT', text_addr, len(text_code), text_addr, 4, 0x80000400),
    )
    cmd_data = seg64(
        b'__DATA', 0x1000, 0x1000, 0x1000, 0x1000, 3, 3, 1,
        sect64(b'__data', b'__DATA', 0x1000, len(kmod_info), 0x1000, 3, 0x0),
    )
    cmd_linkedit = seg64(b'__LINKEDIT', 0x2000, 0x1000, 0x2000, len(linkedit_bytes), 1, 1, 0)
    cmd_symtab = struct.pack('<IIIIII', 0x2, 24, symoff, 3, stroff, len(strtab_padded))
    cmd_dysymtab = struct.pack(
        '<20I',
        0xB, 80,
        0, 0,    # ilocalsym, nlocalsym
        0, 3,    # iextdefsym, nextdefsym
        3, 0,    # iundefsym, nundefsym
        0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,    # extreloff, nextrel
        locreloff, nlocrel,
    )
    uid_bytes = uuid.uuid5(uuid.NAMESPACE_DNS, f'{bundle_id}:{version}').bytes
    cmd_uuid = struct.pack('<II16s', 0x1B, 24, uid_bytes)
    cmd_srcver = struct.pack('<IIQ', 0x2A, 16, 0x0001000000000000)

    cmds = cmd_text + cmd_data + cmd_linkedit + cmd_symtab + cmd_dysymtab + cmd_uuid + cmd_srcver
    assert 32 + len(cmds) <= text_addr, f'load commands exceed text offset: {32 + len(cmds)}'

    hdr = struct.pack(
        '<IIIIIIII',
        0xFEEDFACF, 0x01000007, 3, 11, 7, len(cmds), 0x85, 0,
    )
    page0 = ((hdr + cmds).ljust(text_addr, b'\x00') + text_code).ljust(0x1000, b'\x00')
    page1 = kmod_info.ljust(0x1000, b'\x00')
    return page0 + page1 + linkedit_bytes


def build_info_plist(bundle_id: str = BUNDLE_ID, version: str = VERSION) -> bytes:
    """Build Info.plist binding IOHIDEventDriver to Reims vGPU Mouse and Scroller."""
    info = {
        'AppleKernelExternalComponent': True,
        'CFBundleDevelopmentRegion': 'en',
        'CFBundleExecutable': EXECUTABLE_NAME,
        'CFBundleIdentifier': bundle_id,
        'CFBundleInfoDictionaryVersion': '6.0',
        'CFBundleName': EXECUTABLE_NAME,
        'CFBundlePackageType': 'KEXT',
        'CFBundleShortVersionString': version,
        'CFBundleVersion': version,
        'IOKitPersonalities': {
            'RgfxPointerMouse': {
                'CFBundleIdentifier': 'com.apple.iokit.IOHIDFamily',
                'IOClass': 'IOHIDEventDriver',
                'IOProbeScore': 10000,
                'IOPropertyMatch': {
                    'ProductID': REIMS_MOUSE_PRODUCT_ID,
                    'VendorID': REIMS_VENDOR_ID,
                },
                'IOProviderClass': 'IOHIDInterface',
            },
            'RgfxPointerScroller': {
                'CFBundleIdentifier': 'com.apple.iokit.IOHIDFamily',
                'IOClass': 'IOHIDEventDriver',
                'IOProbeScore': 10000,
                'IOPropertyMatch': {
                    'ProductID': REIMS_SCROLLER_PRODUCT_ID,
                    'VendorID': REIMS_VENDOR_ID,
                },
                'IOProviderClass': 'IOHIDInterface',
            },
        },
        'OSBundleLibraries': {
            'com.apple.kpi.iokit': '8.0.0',
            'com.apple.kpi.libkern': '8.0.0',
            'com.apple.kpi.mach': '8.0.0',
        },
        'OSBundleRequired': 'Root',
    }
    return plistlib.dumps(info, sort_keys=True)


def write_rgfx_pointer_fix_bundle(bundle_dir: os.PathLike[str] | str) -> pathlib.Path:
    """Write Contents/{Info.plist,MacOS/RgfxPointerFix} into bundle_dir."""
    kext_dir = pathlib.Path(bundle_dir)
    contents_dir = kext_dir / 'Contents'
    macos_dir = contents_dir / 'MacOS'
    macos_dir.mkdir(parents=True, exist_ok=True)

    info_path = contents_dir / 'Info.plist'
    info_bytes = build_info_plist()
    if not info_path.is_file() or info_path.read_bytes() != info_bytes:
        info_path.write_bytes(info_bytes)

    bin_path = macos_dir / EXECUTABLE_NAME
    bin_bytes = build_minimal_kext_macho()
    if not bin_path.is_file() or bin_path.read_bytes() != bin_bytes:
        bin_path.write_bytes(bin_bytes)
    if os.name == 'posix':
        os.chmod(bin_path, 0o755)

    return kext_dir


def canonical_kernel_add_entry() -> dict[str, object]:
    """Return the OpenCore Kernel->Add dictionary for RgfxPointerFix.kext."""
    return {
        'Arch': 'x86_64',
        'BundlePath': KEXT_NAME,
        'Comment': 'Bind in-kernel IOHIDEventDriver to Reims vGPU Mouse and Scroller',
        'Enabled': True,
        'ExecutablePath': f'Contents/MacOS/{EXECUTABLE_NAME}',
        'MaxKernel': '27.99.99',
        'MinKernel': '27.0.0',
        'PlistPath': 'Contents/Info.plist',
    }


def ensure_config_plist_entry(config: dict) -> bool:
    """Ensure Kernel->Add includes an enabled RgfxPointerFix.kext entry. Return True if modified."""
    kernel = config.setdefault('Kernel', {})
    add_list = kernel.get('Add')
    if not isinstance(add_list, list):
        add_list = []
        kernel['Add'] = add_list

    canonical = canonical_kernel_add_entry()
    existing = next(
        (item for item in add_list if isinstance(item, dict) and item.get('BundlePath') == KEXT_NAME),
        None,
    )
    if existing is not None:
        changed = any(existing.get(k) != v for k, v in canonical.items())
        if changed:
            existing.update(canonical)
        return changed

    rgfx_gate_idx = next(
        (i for i, item in enumerate(add_list) if isinstance(item, dict) and item.get('BundlePath') == 'RgfxGate.kext'),
        None,
    )
    if rgfx_gate_idx is not None:
        add_list.insert(rgfx_gate_idx + 1, canonical)
    else:
        add_list.append(canonical)
    return True


def ensure_rgfx_pointer_fix_kext(kexts_dir: os.PathLike[str] | str) -> pathlib.Path:
    """Ensure <kexts_dir>/RgfxPointerFix.kext exists with current stub and Info.plist."""
    return write_rgfx_pointer_fix_bundle(pathlib.Path(kexts_dir) / KEXT_NAME)


def patch_config_plist_file(
    source_path: os.PathLike[str] | str,
    dest_path: os.PathLike[str] | str | None = None,
    *,
    only_if_changed: bool = False,
) -> bool:
    """Ensure Kernel->Add in source_path enables RgfxPointerFix.kext; write to dest_path (or source_path)."""
    src = pathlib.Path(source_path)
    cfg = plistlib.loads(src.read_bytes())
    changed = ensure_config_plist_entry(cfg)
    if only_if_changed and not changed:
        return False
    out = pathlib.Path(dest_path) if dest_path is not None else src
    if changed or dest_path is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(plistlib.dumps(cfg, sort_keys=False))
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Generate RgfxPointerFix.kext bundle.')
    parser.add_argument('pos_kexts_dir', nargs='?', help='Directory containing .kext bundles')
    parser.add_argument('--kexts-dir', help='Directory containing .kext bundles')
    parser.add_argument('--output', help='Explicit target path ending in RgfxPointerFix.kext')
    parser.add_argument('--config', help='Optional OpenCore config.plist to ensure Kernel->Add entry')
    parser.add_argument('--out-config', help='Optional destination plist path when --config is given')
    parser.add_argument('--only-if-changed', action='store_true', help='Only write --out-config when Kernel->Add needed changes')
    args = parser.parse_args(argv)

    if args.output:
        write_rgfx_pointer_fix_bundle(args.output)
    else:
        target_dir = args.kexts_dir or args.pos_kexts_dir
        if not target_dir:
            parser.error('Provide --kexts-dir or --output')
        ensure_rgfx_pointer_fix_kext(target_dir)

    if args.config:
        patch_config_plist_file(args.config, args.out_config, only_if_changed=args.only_if_changed)
    return 0


if __name__ == '__main__':
    rc = main()
    if rc:
        raise SystemExit(rc)
