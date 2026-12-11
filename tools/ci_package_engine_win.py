"""Package the Golden Gate Windows engine built from pinned tqmane/reims-vgpu & tqmane/qemu-reims-vgpu."""
from __future__ import annotations

import argparse
import bz2
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)
import rgfx_pointer_fix


def pe_imports(path: Path) -> set[str]:
    data = path.read_bytes()
    if data[:2] != b'MZ':
        raise ValueError(f'Not a PE executable: {path.name}')
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise ValueError(f'Invalid PE header: {path.name}')
    machine, sections = struct.unpack_from('<HH', data, pe + 4)
    if machine != 0x8664:
        raise ValueError(f'Expected x64 PE: {path.name}')
    optional = pe + 24
    if struct.unpack_from('<H', data, optional)[0] != 0x20b:
        raise ValueError(f'Expected PE32+: {path.name}')
    table = optional + struct.unpack_from('<H', data, pe + 20)[0]
    image_base = struct.unpack_from('<Q', data, optional + 24)[0]

    def offset(rva: int) -> int:
        for i in range(sections):
            size, virtual, raw_size, raw = struct.unpack_from('<IIII', data, table + i * 40 + 8)
            if virtual <= rva < virtual + max(size, raw_size):
                value = raw + rva - virtual
                if value < len(data):
                    return value
        raise ValueError(f'PE RVA outside file: {path.name}')

    def dll_name(rva: int) -> str:
        start = offset(rva)
        value = data[start:data.index(b'\0', start)].decode('ascii').lower()
        if not value.endswith(('.dll', '.drv')) or any(c in value for c in '/\\:'):
            raise ValueError(f'Invalid DLL name: {value}')
        return value

    imports: set[str] = set()
    for directory, stride in [(1, 20), (13, 32)]:
        rva, size = struct.unpack_from('<II', data, optional + 112 + directory * 8)
        if not rva:
            continue
        start = offset(rva)
        for at in range(start, start + size, stride):
            descriptor = struct.unpack_from('<' + 'I' * (stride // 4), data, at)
            if not any(descriptor):
                break
            name_rva = descriptor[3] if directory == 1 else descriptor[1]
            if directory == 13 and not descriptor[0] & 1:
                name_rva -= image_base
            imports.add(dll_name(name_rva))
    return imports


def collect_dlls(seeds: list[Path], destination: Path, search: list[Path], system: Path) -> list[str]:
    candidates: dict[str, Path] = {}
    for directory in reversed(search):
        if directory.is_dir():
            candidates.update({p.name.lower(): p for pat in ('*.dll', '*.drv') for p in directory.glob(pat)})
    windows = {p.name.lower() for pat in ('*.dll', '*.drv') for p in system.glob(pat)}
    queue = list(seeds)
    seen: set[str] = set()
    while queue:
        source = queue.pop()
        if not source.is_file():
            raise FileNotFoundError(f'Missing required binary seed: {source}')
        name = source.name.lower()
        if name in seen:
            continue
        seen.add(name)
        shutil.copy2(source, destination / source.name)
        for dep in pe_imports(source):
            if dep in candidates:
                queue.append(candidates[dep])
            elif dep not in windows and not dep.startswith(('api-ms-win-', 'ext-ms-win-')):
                raise ValueError(f'Missing DLL dependency: {source.name} -> {dep}')
    return sorted(seen)


def validate_git_revision(directory: Path, expected_commit: str, exclude_qemu: bool = False) -> None:
    head = subprocess.run(['git', '-C', str(directory), 'rev-parse', 'HEAD'],
                          check=True, capture_output=True, text=True).stdout.strip()
    if head != expected_commit:
        raise ValueError(f'Commit mismatch in {directory}: expected {expected_commit}, got {head}')
    status_cmd = ['git', '-C', str(directory), 'status', '--porcelain', '--untracked-files=no']
    if exclude_qemu:
        status_cmd += ['--', '.', ':(exclude)vendor/qemu', ':(exclude)Cargo.lock']
    dirty = subprocess.run(status_cmd, check=True, capture_output=True, text=True).stdout.strip()
    if dirty:
        raise ValueError(f'Source directory is dirty: {directory}\n{dirty}')


def package_engine(args: argparse.Namespace, pins: dict) -> Path:
    reims_dir: Path = args.reims.resolve()
    qemu_src: Path = (args.qemu_source or reims_dir / 'vendor/qemu').resolve()
    qemu_build: Path = (args.qemu_build or reims_dir / 'build/qemu').resolve()
    dist_dir: Path = args.reims_dist.resolve()
    clang_bin: Path = (args.msys / 'clang64/bin').resolve()
    out: Path = args.output.resolve()

    if not args.skip_git_check:
        validate_git_revision(reims_dir, pins['sources']['reims']['commit'], exclude_qemu=True)
        validate_git_revision(qemu_src, pins['sources']['qemu']['commit'], exclude_qemu=False)

    out.mkdir(parents=True, exist_ok=False)
    for sub in ('bin', 'share/qemu', 'share/reims/kexts', 'downloads', 'licenses'):
        (out / sub).mkdir(parents=True, exist_ok=True)

    def pick_exe(*candidates: Path) -> Path:
        for cand in candidates:
            if cand.is_file():
                return cand
        raise FileNotFoundError('Could not locate any of: ' + ', '.join(str(c) for c in candidates))

    qemu_exe = pick_exe(qemu_build / 'qemu-system-x86_64.exe', qemu_build / 'bin/qemu-system-x86_64.exe')
    qemu_img = pick_exe(qemu_build / 'qemu-img.exe', qemu_build / 'bin/qemu-img.exe')
    qemu_io = pick_exe(qemu_build / 'qemu-io.exe', qemu_build / 'bin/qemu-io.exe')
    helper_exe = pick_exe(dist_dir / 'bin/reims-vgpu-compile.exe', qemu_build / 'reims-vgpu-compile.exe')
    vulkan_dll = pick_exe(clang_bin / 'vulkan-1.dll', clang_bin / 'libvulkan-1.dll')

    seeds = [
        qemu_exe,
        qemu_img,
        qemu_io,
        helper_exe,
        args.sevenzip / '7z.exe',
        args.sevenzip / '7z.dll',
        vulkan_dll,
    ]
    for extra_dll in ('libva.dll', 'libva_win32.dll', 'vaon12_drv_video.dll', 'libusb-1.0.dll'):
        p = clang_bin / extra_dll
        if p.is_file():
            seeds.append(p)

    search = [qemu_build, dist_dir / 'bin', dist_dir / 'lib', args.sevenzip, clang_bin]
    sys32 = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32'
    collect_dlls(seeds, out / 'bin', search, sys32)

    if not (out / 'bin/libusb-1.0.dll').is_file():
        raise FileNotFoundError(f'Missing required USB library in packaged engine: {out / "bin/libusb-1.0.dll"}')

    # Ensure standard vulkan-1.dll name exists even if clang64 named it libvulkan-1.dll
    if not (out / 'bin/vulkan-1.dll').is_file():
        shutil.copy2(vulkan_dll, out / 'bin/vulkan-1.dll')

    # QEMU BIOS + pinned EDK2 OVMF
    bios = qemu_src / 'pc-bios'
    for name in ('bios.bin', 'bios-256k.bin', 'vgabios-stdvga.bin', 'kvmvapic.bin',
                 'efi-e1000.rom', 'efi-e1000e.rom', 'efi-virtio.rom', 'efi-vmxnet3.rom'):
        shutil.copy2(bios / name, out / 'share/qemu' / name)

    for name, digest in pins['firmware']['files'].items():
        src = args.downloads / name
        raw = src.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f'Firmware checksum mismatch: {name}')
        target = out / 'share/qemu' / name.removesuffix('.bz2')
        target.write_bytes(bz2.decompress(raw) if name.endswith('.bz2') else raw)

    # ReimsGraphics option ROM + prebuilt guest kexts
    rom_src = pick_exe(
        dist_dir / 'share/reims-vgpu/ReimsGraphics.rom',
        reims_dir / 'firmware/prebuilt/ReimsGraphics.rom',
    )
    shutil.copy2(rom_src, out / 'share/reims/ReimsGraphics.rom')

    kext_root = reims_dir / 'guest/prebuilt'
    for kext in ('Graft.kext', 'ReimsGraphics.kext', 'RgfxGate.kext'):
        src = kext_root / kext
        if not src.is_dir():
            raise FileNotFoundError(f'Missing guest prebuilt kext: {src}')
        shutil.copytree(src, out / 'share/reims/kexts' / kext, dirs_exist_ok=True)
    rgfx_pointer_fix.ensure_rgfx_pointer_fix_kext(out / 'share/reims/kexts')
    if (kext_root / 'set.toml').is_file():
        shutil.copy2(kext_root / 'set.toml', out / 'share/reims/kexts/set.toml')

    # OpenCore archive
    oc_file = pins['opencore']['file']
    oc_src = args.downloads / oc_file
    if hashlib.sha256(oc_src.read_bytes()).hexdigest() != pins['opencore']['sha256']:
        raise ValueError('OpenCore archive checksum mismatch')
    shutil.copy2(oc_src, out / 'downloads' / oc_file)

    # Licenses
    for lic in ('GPL-2.0-or-later.txt', 'GPL-3.0-or-later.txt', 'LGPL-3.0-or-later.txt'):
        if (reims_dir / 'LICENSES' / lic).is_file():
            shutil.copy2(reims_dir / 'LICENSES' / lic, out / 'licenses' / lic)
    if (reims_dir / 'LICENSE').is_file():
        shutil.copy2(reims_dir / 'LICENSE', out / 'licenses/REIMS-LICENSE.txt')
    if (qemu_src / 'COPYING').is_file():
        shutil.copy2(qemu_src / 'COPYING', out / 'licenses/QEMU-COPYING')
    for name in ('License.txt', 'readme.txt'):
        if (args.sevenzip / name).is_file():
            shutil.copy2(args.sevenzip / name, out / 'licenses' / ('7zip-' + name))
    clang_lic = args.msys / 'clang64/share/licenses'
    if clang_lic.is_dir():
        shutil.copytree(clang_lic, out / 'licenses/native-dependencies', dirs_exist_ok=True)
    if args.msys_packages and args.msys_packages.is_file():
        shutil.copy2(args.msys_packages, out / 'licenses/msys2-packages.txt')

    paths = {
        'qemu': 'bin/qemu-system-x86_64.exe',
        'qemu_img': 'bin/qemu-img.exe',
        'qemu_io': 'bin/qemu-io.exe',
        'seven_zip': 'bin/7z.exe',
        'firmware': 'share/qemu',
        'firmware_code': 'share/qemu/edk2-x86_64-code.fd',
        'firmware_vars': 'share/qemu/edk2-i386-vars.fd',
        'rom': 'share/reims/ReimsGraphics.rom',
        'graphics_rom': 'share/reims/ReimsGraphics.rom',
        'graphics_kexts': 'share/reims/kexts',
        'opencore_archive': 'downloads/' + oc_file,
    }
    files = {
        p.relative_to(out).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(out.rglob('*'))
        if p.is_file()
    }
    sources = {
        k: {'repository': v['repository'], 'commit': v['commit']}
        for k, v in pins['sources'].items()
        if k in ('reims', 'qemu', 'metal2vulkan')
    }
    manifest = {
        'schema': 1,
        'id': pins['id'],
        'kind': 'golden-gate',
        'sources': sources,
        'paths': paths,
        'files': files,
    }
    (out / 'reims-engine.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    return out


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--reims', type=Path, required=True)
    p.add_argument('--reims-dist', type=Path, required=True)
    p.add_argument('--qemu-source', type=Path)
    p.add_argument('--qemu-build', type=Path)
    p.add_argument('--msys', type=Path, required=True)
    p.add_argument('--downloads', type=Path, required=True)
    p.add_argument('--sevenzip', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--msys-packages', type=Path)
    p.add_argument('--pins', type=Path, default=Path(__file__).resolve().parent.parent / 'manifest/pins.json')
    p.add_argument('--skip-git-check', action='store_true')
    args = p.parse_args()
    pins = json.loads(args.pins.read_text(encoding='utf-8'))
    out = package_engine(args, pins)
    print(f'Packaged Golden Gate Windows engine into {out}')


if __name__ == '__main__':
    main()
