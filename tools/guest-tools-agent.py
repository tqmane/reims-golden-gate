#!/usr/bin/env python3
"""macOS Guest Tools agent for Reims Manager HTTP + WebDAV bridge.

Syncs bidirectional UTF-8 text and PNG images with the host clipboard and mounts
configured WebDAV shared folders / read-only drives under ~/ReimsShared.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import base64
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

CONFIG_PATH = Path.home() / 'Library' / 'Application Support' / 'ReimsGuestTools' / 'config.json'
AGENT_LABEL = 'com.reims.guesttools'
EMBED_DAEMON_LABEL = 'com.reims.hao-embedd'
EMBED_DAEMON_PLIST = Path('/Library/LaunchDaemons/com.reims.hao-embedd.plist')
PREPARED_APPS_DIR = Path.home() / 'Applications' / 'Reims ARM64 Apps'
LSREGISTER_BIN = '/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister'
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def pick_python_executable() -> str:
    candidates = [
        '/usr/local/lib/hao/python/bin/python3',
        '/private/var/db/reims-arm64-tools/python/bin/python3',
        '/Library/Frameworks/Python.framework/Versions/Current/bin/python3',
        '/usr/local/bin/python3',
        '/opt/homebrew/bin/python3',
        sys.executable,
        '/usr/bin/python3',
    ]
    for cand in candidates:
        if not cand or not os.path.isfile(cand) or not os.access(cand, os.X_OK):
            continue
        if os.path.realpath(cand) == '/usr/bin/python3':
            try:
                res = subprocess.run([cand, '--version'], capture_output=True, text=True, timeout=2)
                if res.returncode != 0:
                    continue
            except Exception:
                continue
        return cand
    return sys.executable or '/usr/bin/python3'


def _first_existing(paths: list[str]) -> str | None:
    for p in paths:
        if os.path.exists(p):
            return p
    return None


def find_hao_paths() -> dict:
    hao_cli = _first_existing([
        '/usr/libexec/hao',
        '/usr/local/lib/hao/hao',
        '/private/var/db/reims-arm64-tools/bin/hao',
        '/usr/local/bin/hao',
    ])
    stub = _first_existing([
        '/usr/local/lib/hao/hao-stub',
        '/usr/local/lib/hao/bin/hao-stub',
        '/private/var/db/reims-arm64-tools/bin/hao-stub',
        '/usr/local/bin/hao-stub',
    ])
    stub_obj = _first_existing([
        '/usr/local/lib/hao/front/stub.o',
        '/usr/local/lib/hao/stub.o',
        '/private/var/db/reims-arm64-tools/bin/front/stub.o',
        '/private/var/db/reims-arm64-tools/bin/stub.o',
    ])
    watch = _first_existing([
        '/private/var/db/reims-arm64-tools/tools/hao-watch-apps',
        '/usr/local/lib/hao/tools/hao-watch-apps',
        '/usr/local/bin/hao-watch-apps',
    ])
    embed = _first_existing([
        '/private/var/db/reims-arm64-tools/tools/hao-embed',
        '/usr/local/lib/hao/tools/hao-embed',
        '/usr/local/bin/hao-embed',
    ])
    dylib = _first_existing([
        '/usr/lib/hao/libhao.dylib',
        '/usr/local/lib/hao/libhao.dylib',
        '/private/var/db/reims-arm64-tools/bin/libhao.dylib',
        '/usr/lib/libhao.dylib',
    ])
    kext = _first_existing([
        '/Library/Extensions/HaoExec.kext',
        '/System/Library/Extensions/HaoExec.kext',
    ])
    clang = _first_existing([
        '/Library/Developer/CommandLineTools/usr/bin/clang',
        '/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang',
    ])
    return {
        'hao_cli_path': hao_cli,
        'stub_path': stub,
        'stub_obj_path': stub_obj,
        'watch_apps_path': watch,
        'embed_path': embed,
        'dylib_path': dylib,
        'kext_path': kext,
        'clang_path': clang,
        'python_path': pick_python_executable(),
    }


def _cputype_to_arch(cputype: int, cpusubtype: int) -> str | None:
    sub = cpusubtype & 0xff
    if cputype == 0x01000007:
        return 'x86_64h' if sub == 8 else 'x86_64'
    if cputype == 0x0100000c:
        return 'arm64e' if sub == 2 else 'arm64'
    if cputype == 7:
        return 'i386'
    return None


def _macho_architectures(exe: Path) -> list[str]:
    try:
        with exe.open('rb') as f:
            head = f.read(8)
            if len(head) < 8:
                return []
            magic = struct.unpack('>I', head[:4])[0]
            arches: list[str] = []

            def add(arch: str | None) -> None:
                if arch and arch not in arches:
                    arches.append(arch)

            if magic in (0xcafebabe, 0xbebafeca):
                endian = '>' if magic == 0xcafebabe else '<'
                nfat = struct.unpack(endian + 'I', head[4:8])[0]
                if nfat == 0 or nfat > 64:
                    return []
                raw = f.read(nfat * 20)
                for i in range(nfat):
                    off = i * 20
                    if off + 20 > len(raw):
                        break
                    ct, cst, _, _, _ = struct.unpack_from(endian + 'IIIII', raw, off)
                    add(_cputype_to_arch(ct, cst))
                return arches

            if magic in (0xcafebabf, 0xbfbafeca):
                endian = '>' if magic == 0xcafebabf else '<'
                nfat = struct.unpack(endian + 'I', head[4:8])[0]
                if nfat == 0 or nfat > 64:
                    return []
                raw = f.read(nfat * 32)
                for i in range(nfat):
                    off = i * 32
                    if off + 32 > len(raw):
                        break
                    ct, cst, _, _, _, _ = struct.unpack_from(endian + 'IIQQII', raw, off)
                    add(_cputype_to_arch(ct, cst))
                return arches

            if magic in (0xfeedfacf, 0xfeedface):
                rest = f.read(4)
                if len(rest) == 4:
                    ct = struct.unpack('>I', head[4:8])[0]
                    cst = struct.unpack('>I', rest)[0]
                    add(_cputype_to_arch(ct, cst))
                return arches

            if magic in (0xcffaedfe, 0xcefaedfe):
                rest = f.read(4)
                if len(rest) == 4:
                    ct = struct.unpack('<I', head[4:8])[0]
                    cst = struct.unpack('<I', rest)[0]
                    add(_cputype_to_arch(ct, cst))
                return arches
    except Exception:
        pass
    return []


def _app_executable(app_path: Path) -> Path | None:
    info_plist = app_path / 'Contents' / 'Info.plist'
    if not info_plist.is_file():
        return None
    try:
        info = plistlib.loads(info_plist.read_bytes())
        exe_name = info.get('CFBundleExecutable')
        if not exe_name:
            return None
        exe = app_path / 'Contents' / 'MacOS' / exe_name
        return exe if exe.is_file() else None
    except Exception:
        return None


def _app_architectures(app_path: Path) -> list[str]:
    exe = _app_executable(app_path)
    if not exe:
        return []
    return _macho_architectures(exe)


def _slice_has_lc_main_and_execute(f, offset: int, size: int) -> bool:
    if size < 32:
        return False
    f.seek(offset)
    hdr = f.read(32)
    if len(hdr) < 32:
        return False
    magic = struct.unpack('<I', hdr[:4])[0]
    if magic != 0xfeedfacf:
        return False
    _, _, filetype, ncmds, sizeofcmds, _ = struct.unpack('<IIIIII', hdr[4:28])
    if filetype != 2:  # MH_EXECUTE
        return False
    if sizeofcmds > size or ncmds > 4096:
        return False
    cmds = f.read(sizeofcmds)
    pos = 0
    has_main = False
    for _ in range(ncmds):
        if pos + 8 > len(cmds):
            break
        cmd, cmdsize = struct.unpack_from('<II', cmds, pos)
        if cmd == 0x80000028:  # LC_MAIN
            has_main = True
        elif cmd == 0x32 and pos + 12 <= len(cmds):  # LC_BUILD_VERSION
            platform = struct.unpack_from('<I', cmds, pos + 8)[0]
            # 1 = PLATFORM_MACOS, 6 = PLATFORM_MACCATALYST; skip iOS/tvOS/watchOS/visionOS/BridgeOS
            if platform not in (1, 6):
                return False
        elif cmd in (0x25, 0x2f, 0x30):  # LC_VERSION_MIN_IPHONEOS / TVOS / WATCHOS
            return False
        if cmdsize < 8:
            break
        pos += cmdsize
    return has_main


def _is_arm64_only_lc_main(exe: Path) -> bool:
    try:
        st = exe.lstat()
        if not (st.st_mode & 0o111) or st.st_size < 4096 or exe.is_symlink() or not exe.is_file():
            return False
        with exe.open('rb') as f:
            head = f.read(8)
            if len(head) < 8:
                return False
            magic = struct.unpack('>I', head[:4])[0]
            if magic == 0xcffaedfe:
                ct = struct.unpack('<I', head[4:8])[0]
                if ct != 0x0100000c:
                    return False
                return _slice_has_lc_main_and_execute(f, 0, st.st_size)
            if magic in (0xcafebabe, 0xbebafeca):
                endian = '>' if magic == 0xcafebabe else '<'
                nfat = struct.unpack(endian + 'I', head[4:8])[0]
                if nfat == 0 or nfat > 64:
                    return False
                raw = f.read(nfat * 20)
                arm_slice = None
                for i in range(nfat):
                    off = i * 20
                    if off + 20 > len(raw):
                        break
                    ct, _, sl_off, sl_size, _ = struct.unpack_from(endian + 'IIIII', raw, off)
                    if ct == 0x01000007:
                        return False
                    if ct == 0x0100000c and arm_slice is None:
                        arm_slice = (sl_off, sl_size)
                return bool(arm_slice and _slice_has_lc_main_and_execute(f, arm_slice[0], arm_slice[1]))
            if magic in (0xcafebabf, 0xbfbafeca):
                endian = '>' if magic == 0xcafebabf else '<'
                nfat = struct.unpack(endian + 'I', head[4:8])[0]
                if nfat == 0 or nfat > 64:
                    return False
                raw = f.read(nfat * 32)
                arm_slice = None
                for i in range(nfat):
                    off = i * 32
                    if off + 32 > len(raw):
                        break
                    ct, _, sl_off, sl_size, _, _ = struct.unpack_from(endian + 'IIQQII', raw, off)
                    if ct == 0x01000007:
                        return False
                    if ct == 0x0100000c and arm_slice is None:
                        arm_slice = (sl_off, sl_size)
                return bool(arm_slice and _slice_has_lc_main_and_execute(f, arm_slice[0], arm_slice[1]))
    except Exception:
        return False
    return False


def _scan_arm64_only_executables(app: Path) -> list[Path]:
    found: list[Path] = []
    seen_ino: set[tuple[int, int]] = set()
    for base, dirs, files in os.walk(app):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
        for name in files:
            p = Path(base) / name
            try:
                if p.is_symlink():
                    continue
                st = p.lstat()
                key = (st.st_dev, st.st_ino)
                if key in seen_ino:
                    continue
                if _is_arm64_only_lc_main(p):
                    seen_ino.add(key)
                    found.append(p)
            except OSError:
                continue
    main_exe = _app_executable(app)
    found.sort(key=lambda x: (0 if main_exe and x == main_exe else 1, str(x)))
    return found


def _is_embedded_in_place(app: Path) -> bool:
    exe = _app_executable(app)
    if not exe:
        return False
    arches = _macho_architectures(exe)
    if not (any(a in ('x86_64', 'x86_64h') for a in arches) and any(a in ('arm64', 'arm64e') for a in arches)):
        return False
    try:
        with exe.open('rb') as f:
            blob = f.read(131072)
        return b'__hao_slice' in blob or b'libhao.dylib' in blob
    except Exception:
        return False


def detect_hao_status() -> dict:
    hp = find_hao_paths()
    PREPARED_APPS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    prepared_names = sorted(p.name for p in PREPARED_APPS_DIR.glob('*.app'))
    apps = []
    seen = set()
    for base in (Path('/Applications'), Path.home() / 'Applications'):
        if not base.is_dir() or base == PREPARED_APPS_DIR:
            continue
        for app in sorted(base.glob('*.app')):
            if app == PREPARED_APPS_DIR or app.is_symlink() or str(app) in seen:
                continue
            seen.add(str(app))
            arches = _app_architectures(app)
            if any(a in ('arm64', 'arm64e') for a in arches):
                prep = PREPARED_APPS_DIR / app.name
                has_x64 = any(a in ('x86_64', 'x86_64h') for a in arches)
                embedded_here = _is_embedded_in_place(app)
                apps.append({
                    'name': app.name,
                    'path': str(app),
                    'arches': arches,
                    'arm64_only': not has_x64,
                    'embedded_in_place': embedded_here,
                    'prepared': embedded_here or prep.exists(),
                    'prepared_path': str(app) if embedded_here else (str(prep) if prep.exists() else None),
                })
    runtime_available = bool(hp['hao_cli_path'] and hp['dylib_path'])
    embed_ready = bool(hp['embed_path'] and hp['stub_path'] and hp['stub_obj_path'] and hp['clang_path'])
    app_wrapper_available = bool(embed_ready or (hp['stub_path'] and hp['watch_apps_path']))
    available = bool(runtime_available or app_wrapper_available)
    return {
        'schema': 1,
        'available': available,
        'runtime_available': runtime_available,
        'app_wrapper_available': app_wrapper_available,
        'embed_ready': embed_ready,
        'clang_available': bool(hp['clang_path']),
        'arch_label': 'x86_64 + ARM64 (Hao)' if available else 'x86_64',
        'prepared_dir': str(PREPARED_APPS_DIR),
        'prepared_apps': prepared_names,
        'arm64_apps': apps,
        **hp,
    }


def _strip_quarantine_and_perms(bundle: Path) -> None:
    subprocess.run(['/usr/bin/xattr', '-dr', 'com.apple.quarantine', str(bundle)], capture_output=True, check=False)


def _touch_bundle_timestamps(app: Path) -> None:
    for p in (app, app / 'Contents', app / 'Contents' / 'Info.plist'):
        try:
            if p.exists():
                os.utime(p, None)
        except OSError:
            pass


def _active_gui_users() -> list[tuple[int, str]]:
    users: list[tuple[int, str]] = []
    seen_uids: set[int] = set()
    try:
        out = subprocess.run(['/usr/bin/stat', '-f', '%Su', '/dev/console'], capture_output=True, text=True, timeout=3)
        name = (out.stdout or '').strip()
        if name and name not in ('root', 'loginwindow', '_mbsetupuser'):
            pw = pwd.getpwnam(name)
            if pw.pw_uid >= 500:
                users.append((pw.pw_uid, name))
                seen_uids.add(pw.pw_uid)
    except Exception:
        pass
    if os.geteuid() != 0:
        uid = os.getuid()
        if uid >= 500 and uid not in seen_uids:
            try:
                users.append((uid, pwd.getpwuid(uid).pw_name))
            except Exception:
                pass
    return users


def _register_launch_services(app: Path) -> None:
    _touch_bundle_timestamps(app)
    app_str = str(app)
    if os.path.isfile(LSREGISTER_BIN):
        subprocess.run([LSREGISTER_BIN, '-f', '-R', '-trusted', app_str], capture_output=True, check=False, timeout=20)
    subprocess.run(['/usr/bin/mdimport', app_str], capture_output=True, check=False, timeout=10)

    js_notify = (
        'ObjC.import("AppKit");'
        f'$.NSWorkspace.sharedWorkspace.noteFileSystemChanged($({json.dumps(app_str)}));'
    )
    finder_update = (
        f'try\n tell application "Finder" to update (POSIX file {json.dumps(app_str)})\nend try'
    )
    if os.geteuid() == 0:
        for uid, uname in _active_gui_users():
            if os.path.isfile(LSREGISTER_BIN):
                subprocess.run(
                    ['/bin/launchctl', 'asuser', str(uid), '/usr/bin/sudo', '-u', uname, LSREGISTER_BIN, '-f', '-R', '-trusted', app_str],
                    capture_output=True, check=False, timeout=15,
                )
            subprocess.run(
                ['/bin/launchctl', 'asuser', str(uid), '/usr/bin/sudo', '-u', uname, '/usr/bin/osascript', '-l', 'JavaScript', '-e', js_notify],
                capture_output=True, check=False, timeout=5,
            )
            subprocess.run(
                ['/bin/launchctl', 'asuser', str(uid), '/usr/bin/sudo', '-u', uname, '/usr/bin/osascript', '-e', finder_update],
                capture_output=True, check=False, timeout=5,
            )
    else:
        subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', '-e', js_notify], capture_output=True, check=False, timeout=5)
        subprocess.run(['/usr/bin/osascript', '-e', finder_update], capture_output=True, check=False, timeout=5)


def _scan_cache_path() -> Path:
    if os.geteuid() == 0:
        return Path('/private/var/db/reims-arm64-tools/scan-cache.json')
    return Path.home() / '.cache' / 'reims-arm64-scan-cache.json'


def _load_scan_cache() -> dict:
    p = _scan_cache_path()
    try:
        if p.is_file():
            obj = json.loads(p.read_text(encoding='utf-8'))
            return obj if isinstance(obj, dict) else {}
    except Exception:
        pass
    return {}


def _save_scan_cache(cache: dict) -> None:
    p = _scan_cache_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix('.tmp')
        tmp.write_text(json.dumps(cache), encoding='utf-8')
        os.replace(tmp, p)
    except Exception:
        pass


def _self_source_bytes() -> bytes | None:
    self_file = globals().get('__file__')
    if self_file:
        p = Path(self_file)
        try:
            if p.is_file():
                return p.read_bytes()
        except OSError:
            pass
    b64 = os.environ.get('REIMS_AGENT_B64', '')
    if b64:
        try:
            return base64.b64decode(b64)
        except Exception:
            pass
    return None


def _dir_tree_stamp(root: Path, max_depth: int = 4) -> tuple[int, int, int]:
    """Fast timestamp+count digest across code folders without touching Resources/."""
    if not root.is_dir():
        return (0, 0, 0)
    max_mt = 0
    max_ct = 0
    count = 0
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    count += 1
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_mtime_ns > max_mt:
                            max_mt = st.st_mtime_ns
                        if st.st_ctime_ns > max_ct:
                            max_ct = st.st_ctime_ns
                    except OSError:
                        continue
                    if depth < max_depth and entry.is_dir(follow_symlinks=False):
                        ename = entry.name
                        if ename in ('Resources', '_CodeSignature') or ename.endswith('.lproj'):
                            continue
                        stack.append((Path(entry.path), depth + 1))
        except OSError:
            continue
    return (max_mt, max_ct, count)


def _bundle_stamp(app: Path) -> tuple | None:
    contents = app / 'Contents'
    info_plist = contents / 'Info.plist'
    if not info_plist.is_file():
        return None
    exe = _app_executable(app)
    if exe is None or not exe.is_file():
        return None
    try:
        ap_st = app.lstat()
        ct_st = contents.lstat()
        pl_st = info_plist.lstat()
        ex_st = exe.lstat()
        cs = contents / '_CodeSignature'
        cs_st = cs.lstat() if cs.is_dir() else None
    except OSError:
        return None
    parts: list[int] = [
        ap_st.st_mtime_ns, ap_st.st_ctime_ns,
        ct_st.st_mtime_ns, ct_st.st_ctime_ns,
        pl_st.st_mtime_ns, pl_st.st_ctime_ns, pl_st.st_size,
        ex_st.st_mtime_ns, ex_st.st_ctime_ns, ex_st.st_size,
        cs_st.st_mtime_ns if cs_st else 0, cs_st.st_ctime_ns if cs_st else 0,
    ]
    for sub in ('MacOS', 'Frameworks', 'PlugIns', 'Helpers', 'XPCServices', 'Library'):
        parts.extend(_dir_tree_stamp(contents / sub))
    return tuple(parts)


def _should_skip_known_universal_heavy(app: Path) -> bool:
    if app.name == 'Xcode.app' or app.name.startswith('Xcode-'):
        arches = _app_architectures(app)
        if any(a in ('x86_64', 'x86_64h') for a in arches):
            return True
    return False


def _backup_root() -> Path:
    sys_dir = Path('/private/var/db/reims-arm64-tools/backups')
    try:
        sys_dir.mkdir(parents=True, exist_ok=True)
        if os.access(sys_dir, os.W_OK):
            return sys_dir
    except OSError:
        pass
    user_dir = Path.home() / '.cache' / 'reims-arm64-backups'
    user_dir.mkdir(parents=True, exist_ok=True)
    return user_dir


def _tool_env() -> dict[str, str]:
    env = os.environ.copy()
    clt_bin = '/Library/Developer/CommandLineTools/usr/bin'
    cur_path = env.get('PATH', '/usr/bin:/bin:/usr/sbin:/sbin')
    parts = [p for p in cur_path.split(':') if p]
    if clt_bin not in parts:
        parts.insert(0, clt_bin)
    env['PATH'] = ':'.join(parts)
    # hao-embed refuses world-writable /tmp (mode 1777) for code-signing work when
    # running under a root LaunchDaemon with no TMPDIR. Provide a mode-0700 private dir.
    priv_tmp = Path('/private/var/db/reims-arm64-tools/tmp') if os.geteuid() == 0 else (Path.home() / '.cache' / 'reims-arm64-tmp')
    try:
        priv_tmp.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(priv_tmp, 0o700)
        env['TMPDIR'] = str(priv_tmp)
    except OSError:
        pass
    if not env.get('SDKROOT'):
        for sdk in (
            '/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk',
            '/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk',
            '/Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk',
        ):
            if os.path.isdir(sdk):
                env['SDKROOT'] = sdk
                break
    return env


def embed_arm64_app_in_place(app: Path, hp: dict) -> dict:
    if not (hp.get('embed_path') and hp.get('stub_path') and hp.get('stub_obj_path') and hp.get('clang_path')):
        raise RuntimeError('hao-embed, hao-stub, front/stub.o, and clang are all required for in-place embedding.')

    target_app = app
    readonly_mount = str(app).startswith('/Volumes/') or not os.access(app, os.W_OK)
    if readonly_mount:
        PREPARED_APPS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        dest = PREPARED_APPS_DIR / app.name
        if dest.exists():
            shutil.rmtree(dest)
        ditto = subprocess.run(['/usr/bin/ditto', str(app), str(dest)], capture_output=True, text=True, timeout=180)
        if ditto.returncode != 0:
            raise RuntimeError(f'ditto failed for read-only app {app}: {(ditto.stderr or ditto.stdout).strip()}')
        target_app = dest

    _strip_quarantine_and_perms(target_app)
    try:
        app_stat = target_app.lstat()
        orig_uid, orig_gid = app_stat.st_uid, app_stat.st_gid
    except OSError:
        orig_uid, orig_gid = 0, 0
    execs = _scan_arm64_only_executables(target_app)
    if not execs:
        _register_launch_services(target_app)
        return {
            'schema': 1,
            'ok': True,
            'prepared_path': str(target_app),
            'mode': 'already_universal',
            'embedded_count': 0,
            'arches': _app_architectures(target_app),
        }

    # Back up originals once before modifying in-place.
    app_key = hashlib.sha256(str(target_app.resolve()).encode('utf-8')).hexdigest()[:16]
    bak_base = _backup_root() / app_key
    for exe in execs:
        try:
            rel = exe.relative_to(target_app)
            bak_file = bak_base / rel
            if not bak_file.exists():
                bak_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(exe, bak_file)
        except Exception:
            pass

    env = _tool_env()
    # Embed the main bundle executable first so LaunchServices/Finder sees an x86_64 slice asap.
    ordered: list[list[Path]] = []
    if execs:
        ordered.append([execs[0]])
        if len(execs) > 1:
            ordered.extend([[e] for e in execs[1:]])

    def run_embed_one(batch: list[Path]) -> None:
        worker_env = env.copy()
        base_tmp = worker_env.get('TMPDIR')
        worker_tmp = None
        if base_tmp:
            worker_tmp = tempfile.mkdtemp(prefix='hao-w-', dir=base_tmp)
            os.chmod(worker_tmp, 0o700)
            worker_env['TMPDIR'] = worker_tmp
        try:
            cmd = [
                hp['python_path'], '-I', hp['embed_path'],
                '--stub', hp['stub_path'],
                '--in-place',
                *[str(e) for e in batch],
            ]
            timeout_sec = min(1800, max(300, len(batch) * 20))
            res = subprocess.run(cmd, capture_output=True, text=True, env=worker_env, timeout=timeout_sec)
            if res.returncode != 0:
                lines = [
                    ln for ln in ((res.stdout or '') + '\n' + (res.stderr or '')).splitlines()
                    if ln.strip() and 'open() failed due to 2' not in ln
                ]
                detail = ' | '.join(lines[-8:]) or (res.stderr or res.stdout).strip()
                raise RuntimeError(f'hao-embed --in-place failed ({res.returncode}): {detail}')
        finally:
            if worker_tmp:
                shutil.rmtree(worker_tmp, ignore_errors=True)

    if ordered:
        run_embed_one(ordered[0])
        rest = ordered[1:]
        if rest:
            workers = min(4, max(1, (os.cpu_count() or 2) // 2), len(rest))
            if workers <= 1:
                run_embed_one([b[0] for b in rest])
            else:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futs = [pool.submit(run_embed_one, b) for b in rest]
                    for fut in as_completed(futs):
                        fut.result()

    if os.geteuid() == 0 and orig_uid >= 500:
        for exe in execs:
            try:
                os.chown(exe, orig_uid, orig_gid, follow_symlinks=False)
            except OSError:
                pass
    _strip_quarantine_and_perms(target_app)
    _register_launch_services(target_app)
    arches = _app_architectures(target_app)
    return {
        'schema': 1,
        'ok': True,
        'prepared_path': str(target_app),
        'mode': 'hao_embed_in_place',
        'embedded_count': len(execs),
        'arches': arches,
    }


def _bundle_is_copy_stable(app: Path, min_age_sec: float = 0.5) -> bool:
    """Return True only when an .app bundle looks fully copied and readable (not mid-copy)."""
    now = time.time()
    info_plist = app / 'Contents' / 'Info.plist'
    if not info_plist.is_file():
        return False
    exe = _app_executable(app)
    if exe is None or not exe.is_file():
        return False
    check_paths = [app, app / 'Contents', info_plist, exe]
    fw = app / 'Contents' / 'Frameworks'
    if fw.is_dir():
        check_paths.append(fw)
    for p in check_paths:
        try:
            st = p.lstat()
        except OSError:
            return False
        # Require both mtime and ctime age: Finder often preserves source mtime when copying from DMGs.
        newest = max(st.st_mtime, st.st_ctime)
        if now - newest < min_age_sec:
            return False
    try:
        with exe.open('rb') as f:
            if len(f.read(32)) < 32:
                return False
    except OSError:
        return False
    return True


def _embed_scan_dirs() -> list[Path]:
    dirs: list[Path] = [Path('/Applications')]
    seen: set[Path] = {Path('/Applications')}
    home_bases = []
    if os.geteuid() == 0:
        for user_home in sorted(Path('/Users').iterdir()):
            if user_home.is_symlink() or user_home.name in ('Shared', 'Guest') or user_home.name.startswith('.') or not user_home.is_dir():
                continue
            home_bases.append(user_home)
    else:
        home_bases.append(Path.home())
    for user_home in home_bases:
        for sub in ('Applications', 'Downloads', 'Desktop'):
            d = user_home / sub
            if d.is_dir() and d not in seen:
                seen.add(d)
                dirs.append(d)
    return dirs


def auto_embed_installed_apps(
    hp: dict | None = None,
    min_age_sec: float = 0.5,
    scan_cache: dict | None = None,
    pending_stamps: dict[str, tuple[tuple, float]] | None = None,
) -> list[dict]:
    hp = hp or find_hao_paths()
    if not (hp.get('embed_path') and hp.get('stub_path') and hp.get('stub_obj_path') and hp.get('clang_path')):
        return []
    cache_owned = scan_cache is None
    if cache_owned:
        scan_cache = _load_scan_cache()
    cache_dirty = False
    results: list[dict] = []
    now_mono = time.monotonic()

    for base in _embed_scan_dirs():
        if not base.is_dir():
            continue
        try:
            entries = sorted(base.glob('*.app'))
        except OSError:
            continue
        for app in entries:
            if app.is_symlink() or app == PREPARED_APPS_DIR or 'Reims ARM64 Apps' in app.parts:
                continue
            if not os.access(app, os.W_OK):
                continue
            key = str(app)
            stamp = _bundle_stamp(app)
            if stamp is None:
                continue
            stamp_list = list(stamp)
            if scan_cache.get(key) == stamp_list:
                continue
            if _should_skip_known_universal_heavy(app):
                scan_cache[key] = stamp_list
                cache_dirty = True
                continue
            if pending_stamps is not None:
                prev = pending_stamps.get(key)
                if prev is None or prev[0] != stamp:
                    pending_stamps[key] = (stamp, now_mono)
                    continue
                if now_mono - prev[1] < min_age_sec:
                    continue
            elif not _bundle_is_copy_stable(app, min_age_sec=min_age_sec):
                continue

            execs = _scan_arm64_only_executables(app)
            if not execs:
                scan_cache[key] = stamp_list
                cache_dirty = True
                if pending_stamps is not None:
                    pending_stamps.pop(key, None)
                continue
            try:
                res = embed_arm64_app_in_place(app, hp)
                results.append(res)
                new_stamp = _bundle_stamp(app)
                if new_stamp is not None:
                    scan_cache[key] = list(new_stamp)
                    cache_dirty = True
                if pending_stamps is not None:
                    pending_stamps.pop(key, None)
            except Exception as exc:
                results.append({'schema': 1, 'ok': False, 'path': key, 'error': str(exc)})
    if cache_owned and cache_dirty:
        _save_scan_cache(scan_cache)
    elif not cache_owned and cache_dirty:
        _save_scan_cache(scan_cache)
    return results


def run_watch_embed_loop() -> int:
    hp = find_hao_paths()
    scan_cache = _load_scan_cache()
    pending_stamps: dict[str, tuple[tuple, float]] = {}
    last_refresh = time.monotonic()
    while True:
        try:
            now_mono = time.monotonic()
            if now_mono - last_refresh >= 15.0:
                hp = find_hao_paths()
                last_refresh = now_mono
            res = auto_embed_installed_apps(
                hp=hp,
                min_age_sec=0.4,
                scan_cache=scan_cache,
                pending_stamps=pending_stamps,
            )
            if res:
                print(json.dumps({'schema': 1, 'results': res}, ensure_ascii=False), flush=True)
        except Exception as exc:
            print(json.dumps({'schema': 1, 'watch_error': str(exc)}, ensure_ascii=False), flush=True)
        time.sleep(0.25 if pending_stamps else 0.5)


def sync_hao_watch_once(hp: dict | None = None, directory: Path | None = None, set_arm_name: str | None = None) -> tuple[int, str, str]:
    hp = hp or find_hao_paths()
    if not hp['watch_apps_path'] or not hp['stub_path']:
        return 1, '', 'Hao ARM64 tools are not installed in this VM.'
    scan_dir = directory or Path('/Applications')
    if not scan_dir.is_dir():
        return 0, '', ''
    PREPARED_APPS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(PREPARED_APPS_DIR, 0o700)
    cmd = [hp['python_path'], '-I', hp['watch_apps_path'], str(scan_dir), '--output', str(PREPARED_APPS_DIR), '--stub', hp['stub_path']]
    if set_arm_name:
        cmd.extend(['--set-arm', set_arm_name])
    res = subprocess.run(cmd, capture_output=True, text=True, env=_tool_env(), timeout=180)
    return res.returncode, res.stdout, res.stderr


def prepare_arm64_app(app_path_str: str, force_arm: bool = False) -> dict:
    app = Path(app_path_str.strip()).expanduser()
    if not app.is_dir() or app.suffix != '.app':
        raise FileNotFoundError(f'macOS .app bundle not found: {app_path_str}')
    hp = find_hao_paths()
    runtime_available = bool(hp['hao_cli_path'] and hp['dylib_path'])
    embed_ready = bool(hp['embed_path'] and hp['stub_path'] and hp['stub_obj_path'] and hp['clang_path'])
    app_wrapper_available = bool(hp['watch_apps_path'] and hp['stub_path'])
    if not runtime_available and not embed_ready and not app_wrapper_available:
        raise RuntimeError('Golden Gate Hao ARM64 tools are missing in this VM.')

    arches = _app_architectures(app)
    has_arm = any(a in ('arm64', 'arm64e') for a in arches)
    has_x64 = any(a in ('x86_64', 'x86_64h') for a in arches)
    pending_nested = _scan_arm64_only_executables(app) if embed_ready else []
    if has_x64 and not force_arm and not pending_nested:
        return {'schema': 1, 'ok': True, 'prepared_path': str(app), 'mode': 'native_x86_64', 'arches': arches}

    last_err = ''
    if embed_ready and not (has_x64 and force_arm):
        try:
            return embed_arm64_app_in_place(app, hp)
        except Exception as exc:
            last_err = str(exc)

    if app_wrapper_available:
        _strip_quarantine_and_perms(app)
        set_arm = app.name if (force_arm or has_x64) else None
        rc, out, err = sync_hao_watch_once(hp, app.parent, set_arm_name=set_arm)
        prep = PREPARED_APPS_DIR / app.name
        if rc == 0 and prep.exists():
            return {'schema': 1, 'ok': True, 'prepared_path': str(prep), 'mode': 'hao_watch_apps', 'arches': arches}
        last_err = (err or out).strip() or last_err

    if runtime_available and _app_executable(app) and (has_arm or not arches):
        res = {
            'schema': 1,
            'ok': True,
            'prepared_path': str(app),
            'mode': 'hao_direct',
            'arches': arches,
            'needs_clt': not bool(hp['clang_path']),
        }
        if last_err:
            res['wrapper_warning'] = last_err
        return res

    if not hp['clang_path']:
        raise RuntimeError(
            f'hao-embed/hao-watch-apps failed ({last_err or "wrapper tools unavailable"}). '
            '署名・entitlement 付き ARM64 専用 .app の再リンクには macOS 側で Command Line Tools (x86_64 clang/ld) が必要です。'
        )
    raise RuntimeError(f'ARM64 app preparation failed: {last_err}')


def run_arm64_app(app_path_str: str, force_arm: bool = False) -> dict:
    prep_res = prepare_arm64_app(app_path_str, force_arm=force_arm)
    target = prep_res['prepared_path']
    if prep_res.get('mode') == 'hao_direct':
        hp = find_hao_paths()
        exe = _app_executable(Path(target))
        if not hp['hao_cli_path'] or not exe:
            raise RuntimeError(f'Hao CLI or executable not found for direct launch: {target}')
        subprocess.Popen(
            [hp['hao_cli_path'], str(exe)],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return {**prep_res, 'launched': True}
    open_res = subprocess.run(['/usr/bin/open', target], capture_output=True, text=True, timeout=15)
    if open_res.returncode != 0:
        raise RuntimeError(f'open failed ({open_res.returncode}): {open_res.stderr.strip() or open_res.stdout.strip()}')
    return {**prep_res, 'launched': True}


def load_config() -> dict:
    if not CONFIG_PATH.is_file():
        return {}
    return json.loads(CONFIG_PATH.read_text(encoding='utf-8'))


def http_req(url: str, token: str, method: str = 'GET', data: bytes | None = None,
             headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
    hdrs = {'Authorization': f'Bearer {token}'}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    opener = _NO_PROXY_OPENER if (url.startswith('http://10.0.2.2') or url.startswith('http://127.0.0.1')) else urllib.request.build_opener()
    try:
        with opener.open(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def get_guest_text() -> str | None:
    try:
        res = subprocess.run(['/usr/bin/pbpaste'], capture_output=True, timeout=2)
        if res.returncode == 0 and res.stdout:
            return res.stdout.decode('utf-8', errors='replace')
    except Exception:
        pass
    return None


def set_guest_text(text: str) -> None:
    subprocess.run(['/usr/bin/pbcopy'], input=text.encode('utf-8'), check=False, timeout=2)


def get_guest_png() -> bytes | None:
    # Fast osascript check for PNGf clipboard class; falls back gracefully when text-only.
    jxa = """
ObjC.import('AppKit');
var pb = $.NSPasteboard.generalPasteboard;
var png = pb.dataForType('public.png');
if (!png || png.isNil()) {
  var tiff = pb.dataForType('public.tiff');
  if (tiff && !tiff.isNil()) {
    var rep = $.NSBitmapImageRep.imageRepWithData(tiff);
    if (rep && !rep.isNil()) png = rep.representationUsingTypeProperties($.NSBitmapImageFileTypePNG, $());
  }
}
if (png && !png.isNil()) png.base64EncodedStringWithOptions(0).js; else '';
"""
    try:
        res = subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', '-e', jxa],
                             capture_output=True, text=True, timeout=4)
        b64 = res.stdout.strip()
        if res.returncode == 0 and b64:
            return base64.b64decode(b64)
    except Exception:
        pass
    return None


def set_guest_png(png_bytes: bytes) -> None:
    with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as tf:
        tf.write(png_bytes)
        tmp = tf.name
    try:
        jxa = f"""
ObjC.import('AppKit');
var data = $.NSData.dataWithContentsOfFile({json.dumps(tmp)});
if (data && !data.isNil()) {{
  var pb = $.NSPasteboard.generalPasteboard;
  pb.clearContents;
  pb.setDataForType(data, 'public.png');
}}
"""
        subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', '-e', jxa],
                       capture_output=True, timeout=4, check=False)
    finally:
        Path(tmp).unlink(missing_ok=True)


def mount_webdav_shares(base_url: str, token: str, vm_id: str, shares: list[str]) -> None:
    mount_root = Path.home() / 'ReimsShared'
    mount_root.mkdir(parents=True, exist_ok=True)
    parsed = urllib.parse.urlsplit(base_url)
    host_port = parsed.netloc
    for name in shares:
        safe_name = name.replace('/', '_')
        mp = mount_root / safe_name
        mp.mkdir(parents=True, exist_ok=True)
        if os.path.ismount(str(mp)):
            continue
        dav_url = f'{parsed.scheme}://reims:{urllib.parse.quote(token, safe="")}@{host_port}/dav/{urllib.parse.quote(vm_id, safe="")}/{urllib.parse.quote(name, safe="")}/'
        subprocess.run(['/sbin/mount_webdav', '-S', dav_url, str(mp)],
                       capture_output=True, check=False, timeout=8)


def run_loop() -> int:
    last_text_sha = ''
    last_png_sha = ''
    last_host_text_etag = ''
    last_host_png_etag = ''
    last_mount = 0.0
    last_hao_sync = 0.0

    while True:
        now = time.monotonic()
        if now - last_hao_sync > 20.0:
            try:
                auto_embed_installed_apps()
            except Exception:
                pass
            try:
                sync_hao_watch_once()
            except Exception:
                pass
            last_hao_sync = now

        cfg = load_config()
        url = (cfg.get('url') or '').rstrip('/')
        token = cfg.get('token') or ''
        vm_id = cfg.get('vm_id') or ''
        if not url or not token or not vm_id:
            time.sleep(2.0)
            continue

        if now - last_mount > 15.0:
            try:
                mount_webdav_shares(url, token, vm_id, cfg.get('mount_paths') or [])
            except Exception:
                pass
            last_mount = now

        try:
            # 1. Check guest PNG clipboard first (captures screenshots / rich copies)
            g_png = get_guest_png()
            if g_png:
                g_sha = hashlib.sha256(g_png).hexdigest()
                if g_sha != last_png_sha:
                    st, _, _ = http_req(f'{url}/v1/clipboard/image', token, 'POST', g_png,
                                        {'Content-Type': 'image/png'})
                    if st == 200:
                        last_png_sha = g_sha
                        last_host_png_etag = f'"{g_sha}"'

            # 2. Check guest UTF-8 text clipboard
            g_txt = get_guest_text()
            if g_txt is not None:
                raw_txt = g_txt.encode('utf-8')
                t_sha = hashlib.sha256(raw_txt).hexdigest()
                if t_sha != last_text_sha:
                    st, _, _ = http_req(f'{url}/v1/clipboard/text', token, 'POST', raw_txt,
                                        {'Content-Type': 'text/plain; charset=utf-8'})
                    if st == 200:
                        last_text_sha = t_sha
                        last_host_text_etag = f'"{t_sha}"'

            # 3. Poll host text if changed
            hdrs = {'If-None-Match': last_host_text_etag} if last_host_text_etag else None
            st, rh, body = http_req(f'{url}/v1/clipboard/text', token, 'GET', headers=hdrs)
            if st == 200 and body:
                etag = rh.get('etag', '')
                last_host_text_etag = etag
                t_sha = hashlib.sha256(body).hexdigest()
                if t_sha != last_text_sha:
                    set_guest_text(body.decode('utf-8', errors='replace'))
                    last_text_sha = t_sha

            # 4. Poll host PNG if changed
            hdrs = {'If-None-Match': last_host_png_etag} if last_host_png_etag else None
            st, rh, body = http_req(f'{url}/v1/clipboard/image', token, 'GET', headers=hdrs)
            if st == 200 and body:
                etag = rh.get('etag', '')
                last_host_png_etag = etag
                p_sha = hashlib.sha256(body).hexdigest()
                if p_sha != last_png_sha:
                    set_guest_png(body)
                    last_png_sha = p_sha
        except Exception:
            pass

        time.sleep(0.8)


def install_launchagent(script_dest: Path) -> None:
    agents = Path.home() / 'Library' / 'LaunchAgents'
    agents.mkdir(parents=True, exist_ok=True)
    plist_path = agents / f'{AGENT_LABEL}.plist'
    uid = os.getuid()
    py_exe = pick_python_executable()
    plist_obj = {
        'Label': AGENT_LABEL,
        'ProgramArguments': [py_exe, str(script_dest)],
        'RunAtLoad': True,
        'KeepAlive': True,
        'StandardOutPath': '/tmp/reims-guesttools.out.log',
        'StandardErrorPath': '/tmp/reims-guesttools.err.log',
    }
    plist_path.write_bytes(plistlib.dumps(plist_obj))
    subprocess.run(['/bin/launchctl', 'bootout', f'gui/{uid}/{AGENT_LABEL}'], capture_output=True, check=False)
    subprocess.run(['/bin/launchctl', 'bootstrap', f'gui/{uid}', str(plist_path)], capture_output=True, check=False)


def _read_arm64_request(args: list[str]) -> tuple[str, bool]:
    force_arm = '--force-arm' in args
    if '--stdin-json' in args:
        obj = json.loads(sys.stdin.read() or '{}')
        return str(obj.get('app_path') or ''), bool(obj.get('force_arm', force_arm))
    pos = [a for a in args if not a.startswith('--')]
    return (pos[0] if pos else ''), force_arm


def install_embed_daemon(script_dest: Path | None = None) -> dict:
    tools_dir = Path('/private/var/db/reims-arm64-tools')
    dest = script_dest or (tools_dir / 'guest-tools-agent.py')
    if os.geteuid() != 0:
        raise PermissionError('install_embed_daemon requires root privileges')
    tools_dir.mkdir(parents=True, exist_ok=True)
    src_bytes = _self_source_bytes()
    self_file = globals().get('__file__')
    same_path = bool(self_file and Path(self_file).resolve() == dest.resolve())
    if src_bytes and not same_path:
        dest.write_bytes(src_bytes)
        os.chmod(dest, 0o755)
    elif dest.is_file():
        os.chmod(dest, 0o755)
    py_exe = pick_python_executable()
    watch_paths = ['/Applications']
    for user_home in sorted(Path('/Users').iterdir()):
        if user_home.is_symlink() or user_home.name in ('Shared', 'Guest') or user_home.name.startswith('.') or not user_home.is_dir():
            continue
        for sub in ('Applications', 'Downloads', 'Desktop'):
            p = user_home / sub
            if p.is_dir():
                watch_paths.append(str(p))
    plist_obj = {
        'Label': EMBED_DAEMON_LABEL,
        'ProgramArguments': [py_exe, str(dest), '--watch-embed'],
        'WatchPaths': watch_paths,
        'RunAtLoad': True,
        'KeepAlive': True,
        'StandardOutPath': '/var/log/reims-hao-embedd.log',
        'StandardErrorPath': '/var/log/reims-hao-embedd.log',
    }
    EMBED_DAEMON_PLIST.parent.mkdir(parents=True, exist_ok=True)
    EMBED_DAEMON_PLIST.write_bytes(plistlib.dumps(plist_obj))
    os.chmod(EMBED_DAEMON_PLIST, 0o644)
    subprocess.run(['/bin/launchctl', 'bootout', f'system/{EMBED_DAEMON_LABEL}'], capture_output=True, check=False)
    subprocess.run(['/bin/launchctl', 'bootstrap', 'system', str(EMBED_DAEMON_PLIST)], capture_output=True, check=False)
    return {'schema': 1, 'installed': True, 'daemon': EMBED_DAEMON_LABEL, 'watch_paths': watch_paths}


def main() -> int:
    argv = sys.argv[1:]
    if '--install-embed-daemon' in argv:
        print(json.dumps(install_embed_daemon(), ensure_ascii=False))
        return 0
    if '--install' in argv:
        app_dir = CONFIG_PATH.parent
        app_dir.mkdir(parents=True, exist_ok=True)
        cfg_json = sys.stdin.read()
        if cfg_json.strip():
            CONFIG_PATH.write_text(cfg_json, encoding='utf-8')
            os.chmod(CONFIG_PATH, 0o600)
        dest = app_dir / 'guest-tools-agent.py'
        src_bytes = _self_source_bytes()
        self_file = globals().get('__file__')
        same_path = bool(self_file and Path(self_file).resolve() == dest.resolve())
        if src_bytes and not same_path:
            dest.write_bytes(src_bytes)
            os.chmod(dest, 0o755)
        try:
            if os.geteuid() == 0 and Path('/private/var/db/reims-arm64-tools').is_dir():
                install_embed_daemon()
            sync_hao_watch_once()
        except Exception:
            pass
        install_launchagent(dest)
        hao_info = detect_hao_status()
        print(json.dumps({'schema': 1, 'installed': True, 'agent': AGENT_LABEL, 'hao_available': hao_info['available'], 'arch_label': hao_info['arch_label']}))
        return 0
    if '--hao-status' in argv:
        print(json.dumps(detect_hao_status(), ensure_ascii=False))
        return 0
    if '--auto-embed' in argv:
        print(json.dumps({'schema': 1, 'results': auto_embed_installed_apps()}, ensure_ascii=False))
        return 0
    if '--watch-embed' in argv:
        return run_watch_embed_loop()
    if '--prepare-arm64' in argv:
        app_path, force_arm = _read_arm64_request(argv)
        print(json.dumps(prepare_arm64_app(app_path, force_arm=force_arm), ensure_ascii=False))
        return 0
    if '--run-arm64' in argv:
        app_path, force_arm = _read_arm64_request(argv)
        print(json.dumps(run_arm64_app(app_path, force_arm=force_arm), ensure_ascii=False))
        return 0
    return run_loop()


if __name__ == '__main__':
    raise SystemExit(main())
