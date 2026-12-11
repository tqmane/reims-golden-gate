"""In-guest macOS orchestrator for building a Golden Gate (26B131) disk image from an IPSW.

Runs inside EITHER:
1. A clean-slate Apple macOS Recovery environment booted directly via OpenCore (Zero-Donor mode,
   no zsh, no pkgutil, with an APFS work disk ``GGWORK01`` and blank target ``GGTARGET01``), OR
2. An ephemeral local Reims macOS VM clone (``-snapshot``).

Streams downloads, Python/wheels, and apple-hosted large files through the Windows host
HTTP Range bridge (``10.0.2.2`` / ``HAO_MIRROR``), prepares the open-source ``ours`` and
``made-on-mac`` artifacts, stages a Recovery-compatible relocatable kit in pure Python, runs
``golden-assemble.sh --disk ... --external --no-cryptex-cache``, injects ``ReimsGraphics``
kexts and ``hao-runtime-tools`` (for ARM64 third-party apps), and uploads ``gg-oc.tar.gz``.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
try:
    import pwd
except ImportError:
    pwd = None  # type: ignore[assignment]
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request

PROGRESS_URL: str | None = None
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _load_rgfx_pointer_fix(kit_dir: Path | None = None):
    """Locate sibling or staged kit rgfx_pointer_fix.py without duplicating kext generation logic."""
    candidates = [Path(__file__).resolve().parent / 'rgfx_pointer_fix.py']
    if kit_dir is not None:
        candidates.append(kit_dir / 'reims-graphics' / 'rgfx_pointer_fix.py')
    for cand in candidates:
        if cand.is_file():
            spec = importlib.util.spec_from_file_location('rgfx_pointer_fix', cand)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
    return None


def _urlopen_local(req: urllib.request.Request | str, timeout: int = 30):
    target = req.full_url if isinstance(req, urllib.request.Request) else req
    if target.startswith('http://127.0.0.1') or target.startswith('http://10.0.2.2'):
        return _NO_PROXY_OPENER.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def emit_guest_progress(pct: int, message: str) -> None:
    print(f'==> [{pct}%] {message}', flush=True)
    if not PROGRESS_URL:
        return
    try:
        body = json.dumps({'pct': pct, 'message': message}).encode('utf-8')
        req = urllib.request.Request(
            PROGRESS_URL,
            data=body,
            method='POST',
            headers={'Content-Type': 'application/json'},
        )
        with _urlopen_local(req, timeout=10):
            pass
    except Exception:
        pass


def run(cmd: list[str | Path], cwd: Path | None = None, env: dict | None = None) -> None:
    str_cmd = [str(x) for x in cmd]
    print('+', ' '.join(str_cmd), flush=True)
    subprocess.run(str_cmd, cwd=cwd, env=env, check=True)


def run_capture(cmd: list[str | Path], cwd: Path | None = None, env: dict | None = None) -> str:
    str_cmd = [str(x) for x in cmd]
    return subprocess.check_output(str_cmd, cwd=cwd, env=env, text=True).strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            blk = f.read(1 << 22)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


def fetch(url: str, dest: Path, expected_sha256: str | None = None, fallback_url: str | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and expected_sha256 and sha256_file(dest).lower() == expected_sha256.lower():
        return dest

    urls = [url] + ([fallback_url] if fallback_url and fallback_url != url else [])
    last_err: Exception | None = None
    for cand in urls:
        print(f'==> Downloading {cand} -> {dest}', flush=True)
        part = dest.with_suffix(dest.suffix + '.part')
        try:
            with _urlopen_local(cand, timeout=120) as resp, part.open('wb') as out:
                shutil.copyfileobj(resp, out, length=1 << 20)
            shutil.move(part, dest)
            if expected_sha256:
                actual = sha256_file(dest)
                if actual.lower() != expected_sha256.lower():
                    dest.unlink(missing_ok=True)
                    raise ValueError(f'SHA256 mismatch for {dest}: {actual} != {expected_sha256}')
            return dest
        except Exception as err:
            last_err = err
            part.unlink(missing_ok=True)
            print(f'WARN: download from {cand} failed ({err})', flush=True)
    raise RuntimeError(f'Failed to download {dest}: {last_err}')


def find_disk_by_serial(serial: str, min_bytes: int = 10 * (1 << 30)) -> str:
    out = subprocess.check_output(['diskutil', 'list', '-plist', 'physical'])
    plist = plistlib.loads(out)
    exact: list[str] = []
    fallback: list[str] = []
    for d in plist.get('AllDisksAndPartitions', []):
        dev = d.get('DeviceIdentifier')
        if not dev:
            continue
        info = plistlib.loads(subprocess.check_output(['diskutil', 'info', '-plist', dev]))
        if serial and serial in str(info):
            exact.append(dev)
            continue
        if info.get('Internal', False) and d.get('Partitions'):
            continue
        if info.get('TotalSize', 0) >= min_bytes and not d.get('Partitions'):
            fallback.append(dev)
    if exact:
        return exact[-1]
    if fallback:
        return fallback[-1]
    raise RuntimeError(f'Could not find attached disk with serial={serial!r}')


def ensure_work_volume(work_serial: str, fallback_dir: Path) -> Path:
    try:
        dev = find_disk_by_serial(work_serial, min_bytes=20 * (1 << 30))
    except RuntimeError:
        fallback_dir.mkdir(parents=True, exist_ok=True)
        return fallback_dir
    mnt = Path('/Volumes/GGWORK')
    if mnt.is_dir():
        return mnt
    emit_guest_progress(32, f'作業用 APFS ボリュームを準備しています (/dev/{dev})…')
    run(['diskutil', 'eraseDisk', 'APFS', 'GGWORK', f'/dev/{dev}'])
    return mnt


def weaken_python_tree(py_root: Path, weaken_script: Path) -> None:
    """Make all Mach-O binaries/extension modules inside py_root weak-link libedit/libncurses/libpanel."""
    weaken = runpy.run_path(str(weaken_script))['weaken']
    for cand in sorted(py_root.rglob('*')):
        if not cand.is_file() or cand.is_symlink():
            continue
        with cand.open('rb') as f:
            magic = f.read(4)
        if magic != b'\xcf\xfa\xed\xfe':
            continue
        changed = weaken(cand)
        if changed:
            subprocess.run(['codesign', '-f', '-s', '-', str(cand)], check=True, capture_output=True)


def seal_local_lock_row(patcher_dir: Path, lock_dir: Path, row: str, path_in_store: Path) -> None:
    """Point a lock file in the transient guest workspace at a CI-built open-source artifact and seal its hash."""
    lock_file = lock_dir / row
    rel = path_in_store.relative_to(patcher_dir).as_posix()
    comments = []
    if lock_file.is_file():
        for ln in lock_file.read_text(encoding='utf-8').splitlines():
            if ln.strip().startswith('#'):
                comments.append(ln)
    # Write a placeholder row first so lock.py's row_hash() reads `# hash: release-files` / `# hash: without`
    lock_file.write_text('\n'.join(comments + [f'- {rel}']) + '\n', encoding='utf-8')
    if path_in_store.is_file():
        digest = sha256_file(path_in_store)
    else:
        lock_mod = runpy.run_path(str(patcher_dir / 'pipeline' / 'lock.py'))
        digest = lock_mod['row_hash'](str(lock_dir), row, str(path_in_store))
    body = '\n'.join(comments + [f'{digest} {rel}']) + '\n'
    lock_file.write_text(body, encoding='utf-8')


def stage_ci_ours_artifacts(
    patcher_dir: Path,
    kit_dir: Path,
    inputs_common: Path,
    inputs_donor: Path,
    inputs_golden: Path,
) -> list[str]:
    """Copy CI-built open-source `ours` artifacts into patcher_dir/store/ours and seal their lock rows.

    Raises FileNotFoundError if any required artifact (including kernel_repair_efi,
    kernel_repair_binding, and intel_commpage_abi) is absent from kit_dir/ours.
    """
    ours = kit_dir / 'ours'
    ours_map: list[tuple[Path, str, Path | None]] = [
        (inputs_golden, 'display_state_shim', next((ours / 'display_state_shim').glob('*/dss_shim.dylib'), None)),
        (inputs_golden, 'windowserver_filter_shim', next((ours / 'ws').glob('*/windowserver_filter.dylib'), None)),
        (inputs_donor, 'corespotlight_compat_shim', next((ours / 'cs').glob('*/corespotlight_compat.dylib'), None)),
        (inputs_golden, 'corewifi_compat', ours / 'corewifi' / 'corewifi_compat.dylib'),
        (inputs_common, 'codeid_carrier', next((ours / 'codeid').glob('codeid-carrier-*'), None)),
        (inputs_common, 'fl', ours / 'fl' / 'fl'),
        (inputs_common, 'ripatch', next((ours / 'ripatch').glob('*/ripatch'), None)),
        (inputs_common, 'oclp_source', next((ours / 'oclp_source').glob('*/oclp-source.tar'), None)),
        (inputs_golden, 'kernel_repair_efi', ours / 'kernel_repair_efi' if (ours / 'kernel_repair_efi').is_dir() else None),
        (inputs_golden, 'kernel_repair_binding', ours / 'kernel_repair_binding' if (ours / 'kernel_repair_binding').is_dir() else None),
        (inputs_golden, 'intel_commpage_abi', ours / 'commpage' / 'build' / 'commpage_abi.hpp' if (ours / 'commpage' / 'build' / 'commpage_abi.hpp').is_file() else None),
    ]
    missing = [row_name for _ldir, row_name, built in ours_map if built is None or not built.exists()]
    if missing:
        raise FileNotFoundError(
            'Missing required GoldenGateKit ours artifact(s): '
            + ', '.join(missing)
            + f' (searched under {ours}). Rebuild GoldenGateKit-macos.tar.gz with BUILD_KERNEL_REPAIRS=1.'
        )

    sealed: list[str] = []
    for ldir, row_name, built in ours_map:
        assert built is not None
        dst = patcher_dir / 'store' / 'ours' / row_name / built.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if built.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(built, dst)
        else:
            shutil.copy2(built, dst)
        seal_local_lock_row(patcher_dir, ldir, row_name, dst)
        sealed.append(row_name)
    return sealed


def stage_kit_pure_python(
    patcher_dir: Path,
    share_dir: Path,
    kit_dir: Path,
    local_root_placeholder: str = '/private/var/tmp/gg-local',
    kit_root_placeholder: str = '/private/var/tmp/gg-kit',
) -> None:
    """Pure-Python equivalent of pipeline/stages/inputs.sh + golden-run --stage-kit (no zsh/pkgutil)."""
    import re as _re

    pipeline = patcher_dir / 'pipeline'
    lockrows = runpy.run_path(str(pipeline / 'lock.py'))
    patches_mod = runpy.run_path(str(pipeline / 'patches.py'))
    kit_mod = runpy.run_path(str(pipeline / 'kit.py'))
    build_efi = runpy.run_path(str(pipeline / 'stages' / 'build-efi.py'))

    assembly = json.loads((pipeline / 'assemblies' / 'generic-26B131.json').read_text(encoding='utf-8'))
    target_path = pipeline / 'targets' / f"{assembly['target']}.json"
    target = json.loads(target_path.read_text(encoding='utf-8'))
    golden_lock = pipeline / 'inputs' / 'golden' / assembly['golden_build']
    build_lock = pipeline / 'inputs' / assembly['donor_build']
    common = pipeline / 'inputs' / 'common'

    def lock_of(row: str) -> Path:
        for d in (golden_lock, build_lock, common):
            if (d / row).is_file():
                return d
        raise FileNotFoundError(f'No lock row {row!r}')

    if share_dir.exists():
        shutil.rmtree(share_dir)
    share_dir.mkdir(parents=True)
    for sub in ('pristine', 'oclp', 'kdk', 'hooks', 'post', 'assembly-inputs', 'assembly-source'):
        (share_dir / sub).mkdir()

    lockrows['stage'](str(lock_of('fl')), 'fl', str(share_dir / 'pristine' / 'fl'))
    os.chmod(share_dir / 'pristine' / 'fl', 0o755)
    shutil.copy2(pipeline / 'stages' / 'copy-hooks.py', share_dir / 'copy-hooks.py')

    # Unpack oclp_source into share/oclp
    oclp_src_row = Path(lockrows['where'](str(lock_of('oclp_source')), 'oclp_source'))
    with tarfile.open(oclp_src_row, 'r:*') as tf:
        tf.extractall(share_dir / 'oclp')
    shutil.copy2(lockrows['where'](str(lock_of('psp_2.0.5')), 'psp_2.0.5'), share_dir / 'oclp' / 'Universal-Binaries.dmg')

    # KDK minimal tree (System/Library/Extensions + SystemVersion.plist)
    kdk_dmg = Path(lockrows['where'](str(lock_of('kdk')), 'kdk'))
    with tempfile.TemporaryDirectory(prefix='gg-kdk-mnt-') as mtd:
        mnt = Path(mtd) / 'kdk'
        mnt.mkdir()
        run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mnt), str(kdk_dmg)])
        try:
            kdk_bundle = next(mnt.glob('Library/Developer/KDKs/*.kdk'))
            kdk_out = share_dir / 'kdk' / kdk_bundle.name
            (kdk_out / 'System' / 'Library').mkdir(parents=True)
            shutil.copy2(kdk_bundle / 'System/Library/CoreServices/SystemVersion.plist', kdk_out / 'SystemVersion.plist')
            run(['ditto', str(kdk_bundle / 'System/Library/Extensions'), str(kdk_out / 'System/Library/Extensions')])
        finally:
            subprocess.run(['hdiutil', 'detach', str(mnt)], check=False)

    # Extract both CPythons (and weaken py-x86_64 for Recovery dyld)
    for row, folder in (('python_arm64', 'py'), ('python_x86_64', 'py-x86_64')):
        py_tgz = Path(lockrows['where'](str(lock_of(row)), row))
        dest_py = share_dir / folder
        dest_py.mkdir()
        run(['tar', '-xzf', str(py_tgz), '-C', str(dest_py), '--strip-components=1'])
    weaken_python_tree(share_dir / 'py-x86_64', pipeline / 'stages' / 'weaken-dylibs.py')

    site_src = Path(lockrows['where'](str(lock_of('python_site')), 'python_site'))
    run(['ditto', str(site_src), str(share_dir / 'site')])

    # Plan generic patch set skipping optional 'caches'
    plan_txt = run_capture([
        sys.executable, '-I', str(pipeline / 'patches.py'), 'plan',
        patches_mod['set_path'](assembly['patch_set']), str(target_path),
        f"{assembly['golden_build']}/{assembly['donor_build']}",
        '--locks', f'{golden_lock}:{build_lock}:{common}',
        '--skip-optional', 'caches',
        '--record', str(share_dir / 'optional.json'),
    ])
    patch_lines = [ln for ln in plan_txt.splitlines() if ln.strip() and ln.split()[0] != 'recovery']
    (share_dir / 'patches.txt').write_text('\n'.join(patch_lines) + '\n', encoding='utf-8')

    staged_rows: dict[str, Path] = {}
    for idx, ln in enumerate(patch_lines, 1):
        parts = ln.split()
        stage_kind, name, ins = parts[0], parts[1], parts[2:]
        recipe_dir = Path(patches_mod['path'](name))
        folder = f'{idx:02d}-{name}'
        dst = (share_dir / 'hooks' / folder) if stage_kind == 'oclp-hook' else (share_dir / 'post' / folder)
        src_tree = (recipe_dir / 'src') if stage_kind == 'oclp-hook' else recipe_dir
        run(['ditto', str(src_tree), str(dst)])
        if (recipe_dir / 'make.sh').is_file():
            run(['/bin/sh', str(recipe_dir / 'make.sh'), str(dst / 'build')])
        (dst / 'inputs').mkdir(parents=True, exist_ok=True)
        for row_name in ins:
            if row_name in staged_rows:
                run(['cp', '-Rp', str(staged_rows[row_name]), str(dst / 'inputs' / row_name)])
                continue
            lockrows['stage'](str(lock_of(row_name)), row_name, str(dst / 'inputs' / row_name))
            staged_rows[row_name] = dst / 'inputs' / row_name

    (share_dir / 'profile.json').write_text(
        json.dumps(target.get('oclp_hardware_profile')) + '\n',
        encoding='utf-8',
    )
    (share_dir / 'target-data.json').write_text(
        json.dumps(target.get('platform_data') or {}) + '\n',
        encoding='utf-8',
    )

    revs = run_capture([sys.executable, '-I', str(pipeline / 'patches.py'), 'revisions', *[ln.split()[1] for ln in patch_lines]])
    manifest_lines = [
        f"oclp {assembly['oclp']} ({assembly['oclp']}), PatcherSupportPkg 2.0.5",
        f"kdk {kdk_bundle.name if 'kdk_bundle' in locals() else '25G342'} ({sha256_file(kdk_dmg)[:16]})",
        f"set {assembly['patch_set']}: {revs}",
        'foundation golden-first',
    ]
    (share_dir / 'MANIFEST.txt').write_text('\n'.join(manifest_lines) + '\n', encoding='utf-8')

    # Stage assembly inputs & sources
    extras = share_dir / 'assembly-inputs'
    for role, row in assembly['inputs'].items():
        lockrows['stage'](str(lock_of(row)), row, str(extras / role), 'ditto')

    source = share_dir / 'assembly-source'
    for name in ('golden-image.py', 'golden-layout.py', 'golden-pristine.sh', 'golden-workspace.py', 'recovery-tools.py', 'copy-hooks.py', 'golden-assemble.sh'):
        shutil.copy2(pipeline / 'stages' / name, source / name)
    shutil.copy2(pipeline / 'kit.py', source / 'kit.py')
    shutil.copy2(share_dir / 'oclp/opencore_legacy_patcher/sys_patch/utilities/kdk_intel_payload.py', source / 'kdk_intel_payload.py')
    shutil.copy2(share_dir / 'pristine' / 'fl', source / 'fl')
    shutil.copytree(patcher_dir / 'tools' / 'tahoe-donors', source / 'tahoe-donors', ignore=shutil.ignore_patterns('__pycache__'))

    # Build base ESP via pipeline/stages/build-efi.py
    with tempfile.TemporaryDirectory(prefix='gg-efi-rows-') as etd:
        etmp = Path(etd)
        oc_row = 'opencore_' + assembly.get('opencore', 'release')
        oc_staged = etmp / Path(lockrows['where'](str(lock_of(oc_row)), oc_row)).name
        ref_staged = etmp / Path(lockrows['where'](str(lock_of('qemu_reference_efi')), 'qemu_reference_efi')).name
        lockrows['stage'](str(lock_of(oc_row)), oc_row, str(oc_staged))
        lockrows['stage'](str(lock_of('qemu_reference_efi')), 'qemu_reference_efi', str(ref_staged))
        run([
            str(share_dir / 'py-x86_64' / 'bin' / 'python3.12'), '-I', str(pipeline / 'stages' / 'build-efi.py'),
            '--source', str(share_dir / 'oclp'),
            '--site', str(share_dir / 'site'),
            '--target', str(target_path),
            '--revision', assembly['oclp'],
            '--opencore', str(oc_staged),
            '--reference', str(ref_staged),
            '--out', str(source / 'esp'),
            '--record', str(share_dir / 'base-efi.json'),
        ])

    # Build declared.json
    declared = {}
    for ln in patch_lines:
        name = ln.split()[1]
        p = json.loads((patcher_dir / 'patches' / name / 'patch.json').read_text(encoding='utf-8'))
        declared[name] = {
            'pack': p.get('pack'),
            'files': sorted({f['path'] for f in p.get('files', []) if f.get('path')}),
            'seed': {f['path']: f.get('reason') for f in p.get('files', []) if f.get('content') == 'seed'},
        }
    (share_dir / 'declared.json').write_text(json.dumps(declared, indent=2) + '\n', encoding='utf-8')

    # Render kit.json template with ${KIT} / ${LOCAL} placeholders
    rows_meta = [(ln.split()[0], ln.split()[1], f'{i:02d}-{ln.split()[1]}') for i, ln in enumerate(patch_lines, 1)]
    hooks = [(name, folder) for st, name, folder in rows_meta if st == 'oclp-hook']
    selected = dict(hooks)
    kdk_dir = next((share_dir / 'kdk').iterdir())
    cfg = {
        'work': f'{local_root_placeholder}/work',
        'size_bytes': assembly['size_bytes'],
        'name': assembly['name'],
        'python': f'{local_root_placeholder}/py/bin/python3.12',
        'layout_helper': f'{local_root_placeholder}/source/golden-layout.py',
        'pristine_script': f'{local_root_placeholder}/source/golden-pristine.sh',
        'payload': f"{kit_root_placeholder}/hooks/{selected['golden-gate-userspace']}/inputs/golden_gate_userspace",
        'kernel': f"{local_root_placeholder}/hooks/{selected['darwin27-kernel']}/inputs/darwin27_kernel",
        'kdk': f'{kit_root_placeholder}/kdk/{kdk_dir.name}',
        'kdk_preparer': f'{local_root_placeholder}/source/kdk_intel_payload.py',
        'fl': f'{local_root_placeholder}/source/fl',
        'donor_tool': f'{local_root_placeholder}/source/tahoe-donors/make',
        'donors': {role: f'{kit_root_placeholder}/assembly-inputs/{role}' for role in ('native', 'extensions', 'boot', 'driverkit', 'recovery')},
        'esp': f'{local_root_placeholder}/source/esp',
        'hardware': None,
        'declared': f'{kit_root_placeholder}/declared.json',
        'hooks': [{'name': name, 'kc_hook': f'{local_root_placeholder}/hooks/{folder}/kc-hook.sh'} for name, folder in hooks],
        'posts': [{'name': name, 'script': f'{local_root_placeholder}/post/{folder}/apply.sh', 'folder': f'{local_root_placeholder}/post/{folder}'}
                  for st, name, folder in rows_meta if st == 'post'],
        'environment': {
            'PYTHONPATH': f'{local_root_placeholder}/site',
            'PYTHONDONTWRITEBYTECODE': '1',
            'TMPDIR': f'{local_root_placeholder}/tmp',
            'S': kit_root_placeholder,
            'OCLP': f'{kit_root_placeholder}/oclp',
            'HAO_TARGET_MODEL': target['model'],
            'HAO_TARGET_DATA': f'{kit_root_placeholder}/target-data.json',
        },
    }
    kit_json = kit_mod['template'](cfg, 'generic-26B131', kit_root_placeholder, local_root_placeholder)
    (share_dir / 'kit.json').write_text(json.dumps(kit_json, indent=2) + '\n', encoding='utf-8')


def export_bound_opencore(disk_dev: str, kit_dir: Path, out_tar: Path) -> None:
    """Mount target EFI partition, package apfs.efi + bound kexts + Kernel->Patch JSON."""
    with tempfile.TemporaryDirectory(prefix='gg-export-oc-') as td:
        tmp = Path(td)
        mnt = tmp / 'efi'
        mnt.mkdir()
        run(['diskutil', 'mount', '-mountPoint', str(mnt), f'{disk_dev}s1'])
        try:
            oc_src = mnt / 'EFI' / 'OC'
            stage = tmp / 'oc-stage'
            (stage / 'Drivers').mkdir(parents=True)
            (stage / 'Kexts').mkdir(parents=True)
            apfs = oc_src / 'Drivers' / 'apfs.efi'
            if apfs.is_file():
                shutil.copy2(apfs, stage / 'Drivers' / 'apfs.efi')
            elif Path('/usr/standalone/i386/apfs.efi').is_file():
                shutil.copy2('/usr/standalone/i386/apfs.efi', stage / 'Drivers' / 'apfs.efi')

            for kext in ('HaoExec.kext', 'IntelCommpage.kext', 'CryptexFixup.kext', 'Lilu.kext', 'RestrictEvents.kext'):
                src_k = oc_src / 'Kexts' / kext
                if src_k.is_dir():
                    shutil.copytree(src_k, stage / 'Kexts' / kext)

            for gk in ('Graft.kext', 'ReimsGraphics.kext', 'RgfxGate.kext', 'RgfxPointerFix.kext'):
                src_gk = kit_dir / 'reims-graphics' / 'kexts' / gk
                if src_gk.is_dir():
                    shutil.copytree(src_gk, stage / 'Kexts' / gk)
                    shutil.copytree(src_gk, oc_src / 'Kexts' / gk, dirs_exist_ok=True)
            pointer_fix_mod = _load_rgfx_pointer_fix(kit_dir)
            if pointer_fix_mod is not None:
                pointer_fix_mod.ensure_rgfx_pointer_fix_kext(stage / 'Kexts')
                pointer_fix_mod.ensure_rgfx_pointer_fix_kext(oc_src / 'Kexts')

            cfg_path = oc_src / 'config.plist'
            if cfg_path.is_file():
                cfg = plistlib.loads(cfg_path.read_bytes())
                if pointer_fix_mod is not None and (oc_src / 'Kexts' / 'RgfxPointerFix.kext').is_dir():
                    if pointer_fix_mod.ensure_config_plist_entry(cfg):
                        cfg_path.write_bytes(plistlib.dumps(cfg, sort_keys=False))
                patches = []
                for item in cfg.get('Kernel', {}).get('Patch', []):
                    if item.get('Enabled'):
                        patches.append({
                            'Arch': item.get('Arch', 'x86_64'),
                            'Base': item.get('Base', ''),
                            'Comment': item.get('Comment', ''),
                            'Count': int(item.get('Count', 0)),
                            'Enabled': True,
                            'Find': bytes(item['Find']).hex() if isinstance(item.get('Find'), (bytes, bytearray)) else str(item.get('Find', '')),
                            'Identifier': item.get('Identifier', 'kernel'),
                            'Limit': int(item.get('Limit', 0)),
                            'Mask': bytes(item['Mask']).hex() if isinstance(item.get('Mask'), (bytes, bytearray)) else '',
                            'MaxKernel': item.get('MaxKernel', ''),
                            'MinKernel': item.get('MinKernel', ''),
                            'Replace': bytes(item['Replace']).hex() if isinstance(item.get('Replace'), (bytes, bytearray)) else str(item.get('Replace', '')),
                            'ReplaceMask': bytes(item['ReplaceMask']).hex() if isinstance(item.get('ReplaceMask'), (bytes, bytearray)) else '',
                            'Skip': int(item.get('Skip', 0)),
                        })
                (stage / 'kernel-patches.json').write_text(json.dumps(patches, indent=2) + '\n', encoding='utf-8')

            with tarfile.open(out_tar, 'w:gz') as tf:
                for p in sorted(stage.rglob('*')):
                    tf.add(p, arcname=p.relative_to(stage).as_posix())
        finally:
            subprocess.run(['diskutil', 'unmount', str(mnt)], check=False)


def upgrade_target_hao_runtime(disk_dev: str, kit_dir: Path) -> None:
    """Upgrade /usr/lib/hao and /usr/libexec/hao on the target System APFS volume from kit_dir."""
    bin_src = kit_dir / 'hao-runtime-tools' / 'bin'
    if not bin_src.is_dir():
        return
    try:
        apfs_info = plistlib.loads(subprocess.check_output(['diskutil', 'apfs', 'list', '-plist', disk_dev]))
    except Exception:
        return
    sys_dev = None
    for c in apfs_info.get('Containers', []):
        for v in c.get('Volumes', []):
            roles = v.get('Roles', [])
            if 'System' in roles:
                sys_dev = v.get('DeviceIdentifier')
                break
    if not sys_dev:
        return
    with tempfile.TemporaryDirectory(prefix='gg-sys-hao-') as td:
        mnt = Path(td) / 'sys'
        mnt.mkdir()
        try:
            run(['diskutil', 'mount', '-mountPoint', str(mnt), sys_dev])
            lib_dst = mnt / 'usr' / 'lib' / 'hao'
            libexec_dst = mnt / 'usr' / 'libexec'
            lib_dst.mkdir(parents=True, exist_ok=True)
            libexec_dst.mkdir(parents=True, exist_ok=True)
            updated = 0
            for dylib in ('libhao.dylib', 'libhao_identity.dylib', 'libhao_swift_compat.dylib'):
                src_f = bin_src / dylib
                if src_f.is_file():
                    dst_f = lib_dst / dylib
                    shutil.copy2(src_f, dst_f)
                    os.chmod(dst_f, 0o755)
                    updated += 1
            hao_bin = bin_src / 'hao'
            if hao_bin.is_file():
                dst_hao = libexec_dst / 'hao'
                shutil.copy2(hao_bin, dst_hao)
                os.chmod(dst_hao, 0o755)
                updated += 1
            if updated:
                bless_res = subprocess.run(
                    ['bless', '--mount', str(mnt), '--bootefi', '--create-snapshot'],
                    capture_output=True, text=True, check=False,
                )
                if bless_res.returncode != 0:
                    print(f'WARN: bless --create-snapshot returned {bless_res.returncode}: {bless_res.stderr.strip()}', flush=True)
                else:
                    print(f'==> Upgraded {updated} patched hao-runtime binaries on {sys_dev} and created APFS snapshot', flush=True)
        except Exception as err:
            print(f'WARN: could not upgrade hao-runtime on System volume: {err}', flush=True)
        finally:
            subprocess.run(['diskutil', 'unmount', str(mnt)], check=False)


def install_arm64_tools_to_target(
    disk_dev: str,
    kit_dir: Path,
    python_x86_64_tgz: Path | None = None,
    bridge_url: str | None = None,
) -> None:
    """Copy hao-runtime-tools and standalone Python onto the target Data APFS volume."""
    tools_src = kit_dir / 'hao-runtime-tools'
    if not tools_src.is_dir():
        return
    try:
        apfs_info = plistlib.loads(subprocess.check_output(['diskutil', 'apfs', 'list', '-plist', disk_dev]))
    except Exception:
        return
    data_dev = None
    for c in apfs_info.get('Containers', []):
        for v in c.get('Volumes', []):
            roles = v.get('Roles', [])
            if 'Data' in roles or 'Data' in str(v.get('Name', '')):
                data_dev = v.get('DeviceIdentifier')
                break
    if not data_dev:
        return
    with tempfile.TemporaryDirectory(prefix='gg-data-arm64-') as td:
        mnt = Path(td) / 'data'
        mnt.mkdir()
        try:
            run(['diskutil', 'mount', '-mountPoint', str(mnt), data_dev])
            dest = mnt / 'private' / 'var' / 'db' / 'reims-arm64-tools'
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(tools_src, dest)
            if python_x86_64_tgz and python_x86_64_tgz.is_file():
                py_dest = dest / 'python'
                py_dest.mkdir(parents=True, exist_ok=True)
                run(['tar', '-xzf', str(python_x86_64_tgz), '-C', str(py_dest), '--strip-components=1'])
            if bridge_url:
                try:
                    gta_dst = dest / 'guest-tools-agent.py'
                    fetch(f"{bridge_url.rstrip('/')}/guest-tools-agent.py", gta_dst)
                    os.chmod(gta_dst, 0o755)
                except Exception as err:
                    print(f'WARN: could not refresh guest-tools-agent.py from bridge ({err}); keeping kit copy', flush=True)
            # Expose hao-stub, front/stub.o, and libhao dylibs under /usr/local/lib/hao
            local_hao = mnt / 'usr' / 'local' / 'lib' / 'hao'
            (local_hao / 'front').mkdir(parents=True, exist_ok=True)
            for link_rel, target_path in (
                ('hao-stub', '/private/var/db/reims-arm64-tools/bin/hao-stub'),
                ('front/stub.o', '/private/var/db/reims-arm64-tools/bin/front/stub.o'),
                ('libhao.dylib', '/usr/lib/hao/libhao.dylib'),
                ('libhao_identity.dylib', '/usr/lib/hao/libhao_identity.dylib'),
                ('libhao_async_contract.dylib', '/usr/lib/hao/libhao_async_contract.dylib'),
            ):
                lp = local_hao / link_rel
                if lp.is_symlink() or lp.exists():
                    lp.unlink()
                lp.symlink_to(target_path)
            # Install com.reims.hao-embedd LaunchDaemon to auto-embed arm64-only apps
            ld_dir = mnt / 'Library' / 'LaunchDaemons'
            ld_dir.mkdir(parents=True, exist_ok=True)
            plist_path = ld_dir / 'com.reims.hao-embedd.plist'
            plist_data = {
                'Label': 'com.reims.hao-embedd',
                'ProgramArguments': [
                    '/private/var/db/reims-arm64-tools/python/bin/python3',
                    '/private/var/db/reims-arm64-tools/guest-tools-agent.py',
                    '--watch-embed',
                ],
                'WatchPaths': ['/Applications'],
                'RunAtLoad': True,
                'KeepAlive': True,
                'StandardOutPath': '/var/log/reims-hao-embedd.log',
                'StandardErrorPath': '/var/log/reims-hao-embedd.log',
            }
            plist_path.write_bytes(plistlib.dumps(plist_data))
            os.chmod(plist_path, 0o644)
        except Exception as err:
            print(f'WARN: could not copy arm64 tools onto Data volume: {err}', flush=True)
        finally:
            subprocess.run(['diskutil', 'unmount', str(mnt)], check=False)


def run_as_nonroot_in_recovery(cmd: list[str | Path], env_extra: dict[str, str]) -> None:
    """Drop root to an unprivileged macOS account when running hao-runtime-on-mac inside Recovery."""
    pw = pwd.getpwnam('_www')
    env = dict(os.environ)
    env.update(env_extra)
    env.update({'HOME': '/private/var/empty', 'USER': pw.pw_name, 'LOGNAME': pw.pw_name})
    subprocess.run(
        [str(x) for x in cmd],
        check=True,
        user=pw.pw_uid,
        group=pw.pw_gid,
        extra_groups=[pw.pw_gid],
        env=env,
    )


def main() -> int:
    global PROGRESS_URL
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bridge-url', required=True, help='Base URL of host HTTP Range bridge, e.g. http://10.0.2.2:18080')
    p.add_argument('--ipsw-url')
    p.add_argument('--kit-url')
    p.add_argument('--upload-url')
    p.add_argument('--progress-url')
    p.add_argument('--installer-url')
    p.add_argument('--target-serial', default='GGTARGET01')
    p.add_argument('--work-serial', default='GGWORK01')
    p.add_argument('--work', type=Path, default=Path('/private/var/tmp/gg-ipsw-build'))
    args = p.parse_args()

    base_bridge = args.bridge_url.rstrip('/')
    PROGRESS_URL = args.progress_url or f'{base_bridge}/progress'
    kit_url = args.kit_url or f'{base_bridge}/GoldenGateKit-macos.tar.gz'
    upload_url = args.upload_url or f'{base_bridge}/upload-oc'
    ipsw_url = args.ipsw_url or f'{base_bridge}/source.ipsw'

    work = ensure_work_volume(args.work_serial, args.work) / 'build'
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    emit_guest_progress(35, 'GoldenGateKit を展開しています…')
    kit_tgz = fetch(kit_url, work / 'GoldenGateKit-macos.tar.gz')
    kit_dir = work / 'kit'
    kit_dir.mkdir()
    with tarfile.open(kit_tgz, 'r:gz') as tf:
        tf.extractall(kit_dir)

    pins = json.loads((kit_dir / 'pins.json').read_text(encoding='utf-8'))
    ipsw_info = pins['ipsw_tool']['macos']
    ipsw_tgz = fetch(
        f"{base_bridge}/sha256/{ipsw_info['sha256']}",
        work / ipsw_info['file'],
        ipsw_info['sha256'],
        fallback_url=ipsw_info['url'],
    )
    ipsw_bin_dir = work / 'ipsw-bin'
    ipsw_bin_dir.mkdir()
    with tarfile.open(ipsw_tgz, 'r:gz') as tf:
        tf.extractall(ipsw_bin_dir)
    os.environ['PATH'] = f"{ipsw_bin_dir}:{os.environ.get('PATH', '')}"

    target_disk = find_disk_by_serial(args.target_serial)
    emit_guest_progress(40, f'ターゲットディスク /dev/{target_disk} にインストール準備を開始します…')

    patcher_dir = kit_dir / 'hao-patcher'
    inputs_common = patcher_dir / 'pipeline' / 'inputs' / 'common'
    inputs_donor = patcher_dir / 'pipeline' / 'inputs' / pins['golden_gate']['donor_build']
    inputs_golden = patcher_dir / 'pipeline' / 'inputs' / 'golden' / pins['golden_gate']['build']
    lock_py = patcher_dir / 'pipeline' / 'lock.py'
    weaken_py = patcher_dir / 'pipeline' / 'stages' / 'weaken-dylibs.py'

    # Download third-party pins via host mirror/cache and seal into store paths
    emit_guest_progress(45, '依存パッケージと OpenCore / KDK を取得しています…')
    tp = pins['third_party_downloads']
    for item in [tp['opencore_1_0_5'], tp['ocbinarydata_hfsplus'], tp['virtualsmc_1_3_8'], tp['psp_2_0_5'],
                 tp['python_x86_64'], tp['python_arm64'], *tp['python_site_wheels']]:
        dest = patcher_dir / item['relpath']
        fetch(f"{base_bridge}/sha256/{item['sha256']}", dest, item['sha256'], fallback_url=item['url'])

    kdk_dest = patcher_dir / 'store' / 'inputs' / f"kdk-{pins['golden_gate']['donor_build']}" / f"Kernel_Debug_Kit_26.7.3_build_{pins['golden_gate']['donor_build']}.dmg"
    fetch(
        f"{base_bridge}/sha256/{pins['golden_gate']['donor_kdk_sha256']}",
        kdk_dest,
        pins['golden_gate']['donor_kdk_sha256'],
        fallback_url=pins['golden_gate']['donor_kdk_url'],
    )

    # Copy CI-built ours artifacts into patcher_dir/store and update lock rows in transient tree
    ours = kit_dir / 'ours'
    if (ours / 'hao_runtime_public').is_dir():
        rt_payload = patcher_dir / 'store' / 'artifacts' / 'hao-runtime' / 'payload'
        if rt_payload.parent.exists():
            shutil.rmtree(rt_payload.parent)
        shutil.copytree(ours / 'hao_runtime_public', rt_payload)
        seal_local_lock_row(patcher_dir, inputs_golden, 'hao_runtime', rt_payload)

    stage_ci_ours_artifacts(patcher_dir, kit_dir, inputs_common, inputs_donor, inputs_golden)

    # Set HAO_MIRROR to host Range bridge so ipsw-stream & donor-inputs read via host proxy/local files
    mirror_env = os.environ.copy()
    mirror_env['HAO_MIRROR'] = base_bridge
    py = sys.executable

    emit_guest_progress(52, 'Golden Gate IPSW からシステムイメージを展開しています…')
    gg_us_dir = patcher_dir / 'store' / 'artifacts' / 'golden-gate-userspace'
    ipsw_sha = pins['golden_gate']['ipsw_sha256']
    run([
        py, '-I', str(patcher_dir / 'pipeline/unpack/ipsw-stream'),
        '--ipsw', pins['golden_gate']['ipsw_url'],
        '--board', 'j293ap',
        '--out', str(gg_us_dir),
        '--trust-local',
    ], cwd=patcher_dir, env=mirror_env)
    seal_local_lock_row(patcher_dir, inputs_golden, 'golden_gate_userspace', gg_us_dir)

    emit_guest_progress(60, 'Darwin 27 カーネルと Tahoe x86_64 ドナーを抽出しています…')
    mnt_sys = work / 'mnt-gg-sys'
    mnt_ros = work / 'mnt-gg-ros'
    mnt_sys.mkdir()
    mnt_ros.mkdir()
    run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mnt_sys), str(gg_us_dir / 'filesystem.dmg')])
    try:
        k_out = patcher_dir / 'store' / 'artifacts' / 'darwin27-kernel'
        run([py, '-I', str(patcher_dir / 'tools/kernel-foundation/make'), 'kernel',
             '--kernel', str(mnt_sys / 'System/Library/Kernels/kernel'), '--out', str(k_out)], cwd=patcher_dir)
        seal_local_lock_row(patcher_dir, inputs_golden, 'darwin27_kernel', k_out / 'payload' / 'kernel')

        # Build python_site
        site_out = patcher_dir / 'store' / 'artifacts' / 'python-site'
        run([py, '-I', str(patcher_dir / 'pipeline/python-site'), 'make', str(site_out), str(inputs_common)], cwd=patcher_dir)
        seal_local_lock_row(patcher_dir, inputs_common, 'python_site', site_out)

        # Build qemu_reference_efi
        qref_out = patcher_dir / 'store' / 'artifacts' / 'qemu-reference-efi'
        run([
            py, '-I', str(patcher_dir / 'pipeline/unpack/qemu-reference'), str(qref_out),
            '--opencore', str(patcher_dir / tp['opencore_1_0_5']['relpath']),
            '--oclp-source', str(next((patcher_dir / 'store/ours/oclp_source').iterdir())),
            '--hfsplus', str(patcher_dir / tp['ocbinarydata_hfsplus']['relpath']),
            '--virtualsmc', str(patcher_dir / tp['virtualsmc_1_3_8']['relpath']),
        ], cwd=patcher_dir)
        seal_local_lock_row(patcher_dir, inputs_donor, 'qemu_reference_efi', qref_out)

        # Extract x86_64 Tahoe donors + libKernelCollectionBuilder.dylib
        run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mnt_ros), str(gg_us_dir / 'rosetta.dmg')])
        try:
            images_txt = work / 'gg-cache-images.txt'
            run([py, '-I', str(patcher_dir / 'pipeline/unpack/cache-images'), 'list',
                 str(mnt_ros / 'System/Library/dyld/dyld_shared_cache_x86_64'), str(images_txt)], cwd=patcher_dir)
            d_pass = work / 'donor-pass'
            inst_url = args.installer_url or pins['golden_gate']['donor_installer_url']
            inst_sha = pins['golden_gate']['donor_installer_sha256']
            ripatch_bin = next((patcher_dir / 'store/ours/ripatch').iterdir())
            run([
                py, '-I', str(patcher_dir / 'pipeline/unpack/donor-inputs'),
                inst_url, str(d_pass),
                '--requirements', str(patcher_dir / 'tools/tahoe-donors/recipes/intel-donors.json'),
                '--kdk', str(kdk_dest),
                '--ripatch', str(ripatch_bin),
                '--target-system', str(mnt_sys),
                '--target-cache-images', str(images_txt),
                '--installer-sha256', inst_sha,
            ], cwd=patcher_dir, env=mirror_env)

            kmutil_dest = patcher_dir / 'store/inputs/tahoe_kmutil/kmutil'
            kmutil_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(d_pass / 'tree/usr/bin/kmutil', kmutil_dest)
            seal_local_lock_row(patcher_dir, inputs_donor, 'tahoe_kmutil', kmutil_dest)

            os_cache_dir = patcher_dir / 'store/inputs/os-cryptex-x86_64h'
            shutil.copytree(d_pass / 'out/os-cache', os_cache_dir, dirs_exist_ok=True)
            seal_local_lock_row(patcher_dir, inputs_donor, 'tahoe_os_cache_x86_64h', os_cache_dir / 'dyld_shared_cache_x86_64h')

            kcb_out = patcher_dir / 'store/artifacts/tahoe-kc-builder'
            run([py, '-I', str(patcher_dir / 'pipeline/unpack/kc-builder'), str(kcb_out), '--inputs', str(inputs_donor)], cwd=patcher_dir)
            seal_local_lock_row(patcher_dir, inputs_donor, 'tahoe_kc_builder', kcb_out / 'libKernelCollectionBuilder.dylib')

            for role, row_n in (('native', 'tahoe_native_donors'), ('extensions', 'tahoe_extensions_donors'),
                                ('driverkit', 'tahoe_driverkit_donors'), ('boot', 'tahoe_boot_donors'),
                                ('recovery', 'tahoe_recovery_donors')):
                out_d = patcher_dir / 'store/artifacts' / row_n
                extra_args = ['--tree', str(d_pass / 'tree'), '--metadata', str(d_pass / 'lists/sys.tsv'),
                              '--links', str(d_pass / 'zip/AssetData/payloadv2/links.txt')]
                if role == 'native':
                    extra_args += ['--cache', str(os_cache_dir)]
                elif role == 'driverkit':
                    extra_args = ['--source', str(d_pass / 'out/driverkit'), '--metadata', str(d_pass / 'lists/sys.tsv')]
                elif role in ('boot', 'recovery'):
                    extra_args = ['--tree', str(d_pass / 'tree'), '--unpack', str(d_pass), '--map', str(d_pass / 'preboot-recovery-map.tsv')]
                run([py, '-I', str(patcher_dir / 'tools/tahoe-donors/make'), role,
                     '--recipe', str(d_pass / 'recipe.json'), '--out', str(out_d), *extra_args], cwd=patcher_dir)
                seal_local_lock_row(patcher_dir, inputs_golden, row_n, out_d)
        finally:
            subprocess.run(['hdiutil', 'detach', str(mnt_ros)], check=False)

        # Complete hao_runtime stubs/dyld if hao_runtime_public was loaded
        rt_top = patcher_dir / 'store/artifacts/hao-runtime'
        rt_tool = rt_top / 'payload/tools/hao-runtime-on-mac'
        if not rt_tool.is_file():
            rt_tool = kit_dir / 'hao-runtime/tools/hao-runtime-on-mac'
        if rt_tool.is_file():
            emit_guest_progress(70, 'ARM64 (Hao) 変換スタブを生成しています…')
            view = work / 'hao-root-view'
            mnt_os = work / 'mnt-gg-os'
            mnt_app = work / 'mnt-gg-app'
            mnt_os.mkdir(); mnt_app.mkdir()
            run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-owners', 'off', '-mountpoint', str(mnt_os), str(gg_us_dir / 'os.dmg')])
            run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-owners', 'off', '-mountpoint', str(mnt_app), str(gg_us_dir / 'app.dmg')])
            run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mnt_ros), str(gg_us_dir / 'rosetta.dmg')])
            try:
                manifest = json.loads((rt_top / 'payload/embed/manifest.json').read_text(encoding='utf-8'))
                rels = {'usr/lib/dyld'}
                for e in manifest['files']:
                    rels.add(e['path'])
                    rels.update(b['file'] for b in e.get('bound', []) if b.get('file'))
                prefix = 'System/Volumes/Preboot/Cryptexes/'
                for rel in sorted(rels):
                    if rel.startswith(prefix):
                        name, _, inner = rel[len(prefix):].partition('/')
                        src = (mnt_os if name == 'OS' else mnt_app) / inner
                    else:
                        src = mnt_sys / rel
                    dst = view / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    if src.is_file():
                        shutil.copyfile(src, dst)
                        shutil.copymode(src, dst)
                nonroot_tmp = work / 'nobody-tmp'
                nonroot_tmp.mkdir(mode=0o777, exist_ok=True)
                if os.geteuid() == 0:
                    pw = pwd.getpwnam('_www')
                    for root_p in (rt_top, view, work):
                        os.chmod(root_p, 0o755)
                    subprocess.run(['chown', '-R', f'{pw.pw_uid}:{pw.pw_gid}', str(rt_top), str(view), str(nonroot_tmp)], check=True)
                    run_as_nonroot_in_recovery(
                        [py, '-I', str(rt_tool), str(view), str(mnt_ros / 'System/Library/dyld'), str(rt_top)],
                        {'TMPDIR': str(nonroot_tmp)},
                    )
                else:
                    run([py, '-I', str(rt_tool), str(view), str(mnt_ros / 'System/Library/dyld'), str(rt_top)])
                seal_local_lock_row(patcher_dir, inputs_golden, 'hao_runtime', rt_top / 'payload')
            finally:
                subprocess.run(['hdiutil', 'detach', str(mnt_os)], check=False)
                subprocess.run(['hdiutil', 'detach', str(mnt_app)], check=False)
                subprocess.run(['hdiutil', 'detach', str(mnt_ros)], check=False)
    finally:
        subprocess.run(['hdiutil', 'detach', str(mnt_sys)], check=False)

    emit_guest_progress(76, 'アセンブリキットを構築し、ディスクへ書き込んでいます…')
    share_dir = work / 'share'
    local_dir = work / 'local'
    stage_kit_pure_python(patcher_dir, share_dir, kit_dir, local_root_placeholder='/private/var/tmp/gg-local', kit_root_placeholder=str(share_dir))

    env_asm = os.environ.copy()
    env_asm['INSTALL_WITHOUT_PROMPT'] = '1'
    run([
        '/bin/sh', str(share_dir / 'assembly-source' / 'golden-assemble.sh'),
        str(share_dir), str(local_dir),
        '--disk', target_disk, '--confirm-disk', target_disk,
        '--external', '--no-cryptex-cache',
    ], cwd=patcher_dir, env=env_asm)

    emit_guest_progress(90, 'ReimsGraphics Kext と ARM64 実行環境を書き込んでいます…')
    upgrade_target_hao_runtime(target_disk, kit_dir)
    py_x64_tgz = patcher_dir / tp['python_x86_64']['relpath']
    install_arm64_tools_to_target(target_disk, kit_dir, py_x64_tgz, bridge_url=base_bridge)

    out_tar = work / 'gg-oc.tar.gz'
    export_bound_opencore(f'/dev/{target_disk}', kit_dir, out_tar)

    emit_guest_progress(95, 'ホストへ OpenCore パックを転送しています…')
    req = urllib.request.Request(
        upload_url,
        data=out_tar.read_bytes(),
        method='POST',
        headers={'Content-Type': 'application/gzip'},
    )
    with _urlopen_local(req, timeout=180) as resp:
        if resp.status not in (200, 201, 204):
            raise RuntimeError(f'Upload failed with HTTP {resp.status}')
    emit_guest_progress(98, 'ディスク構築完了！')
    print('GG_GUEST_BUILD_COMPLETE', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
