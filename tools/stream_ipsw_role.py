#!/usr/bin/env python3
"""Stream a single role DMG (e.g. filesystem or rosetta) from a remote or local IPSW.

Uses hao-patcher's pipeline/unpack/ranged.py for HTTP Range zip reads and streams
AEA-encrypted members directly into /usr/bin/aea decrypt without writing an extra
11+ GiB duplicate .aea spool file on disk.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import plistlib
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import zipfile

KEY_PREFIX = 4 << 20
CHUNK_SIZE = 4 << 20


def _resolve_role_member(patcher_dir: Path, zf: zipfile.ZipFile, board: str, role: str) -> str:
    make_mod = runpy.run_path(str(patcher_dir / 'patches' / 'golden-gate-userspace' / 'build' / 'make'))
    roles = make_mod['ROLES']
    if role not in roles:
        raise ValueError(f'Unknown IPSW role {role!r}; expected one of {sorted(roles)}')
    manifest = plistlib.loads(zf.read('BuildManifest.plist'))
    identity = make_mod['select_identity'](manifest, board)
    return identity['Manifest'][roles[role]]['Info']['Path']


def _extract_aea_key(ipsw_tool: Path, zf: zipfile.ZipFile, member: str) -> str:
    with tempfile.NamedTemporaryFile(prefix='ipsw-aea-prefix-', suffix='.aea', delete=False) as tf:
        prefix_path = Path(tf.name)
        try:
            with zf.open(member, 'r') as src:
                remaining = KEY_PREFIX
                while remaining > 0:
                    chunk = src.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    tf.write(chunk)
                    remaining -= len(chunk)
        except BaseException:
            prefix_path.unlink(missing_ok=True)
            raise
    try:
        res = subprocess.run(
            [str(ipsw_tool), 'fw', 'aea', '-k', str(prefix_path)],
            capture_output=True,
            text=True,
        )
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        key = lines[-1] if res.returncode == 0 and lines else ''
        if not key.startswith('base64:'):
            detail = (res.stderr or res.stdout).strip()[:300]
            raise RuntimeError(f'Failed to obtain AEA decryption key for {member}: {detail}')
        return key
    finally:
        prefix_path.unlink(missing_ok=True)


def stream_role(
    patcher_dir: Path,
    ipsw: str,
    board: str,
    role: str,
    ipsw_tool: Path,
    out_path: Path,
) -> dict:
    unpack_dir = str(patcher_dir / 'pipeline' / 'unpack')
    if unpack_dir not in sys.path:
        sys.path.insert(0, unpack_dir)
    import ranged  # type: ignore[import-not-found]

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        out_path.unlink()

    src = ranged.open_source(ipsw)
    zf = zipfile.ZipFile(src.reader())
    member = _resolve_role_member(patcher_dir, zf, board, role)
    print(f'==> Streaming IPSW role {role}: {member} -> {out_path}', flush=True)

    h = hashlib.sha256()
    total = 0
    try:
        if member.endswith('.aea'):
            key = _extract_aea_key(ipsw_tool, zf, member)
            with tempfile.TemporaryFile() as err_file:
                proc = subprocess.Popen(
                    ['/usr/bin/aea', 'decrypt', '-key-value', key],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=err_file,
                )
                assert proc.stdin is not None and proc.stdout is not None
                pump_err: list[BaseException] = []

                def _pump() -> None:
                    try:
                        with zf.open(member, 'r') as zstream:
                            while True:
                                blk = zstream.read(CHUNK_SIZE)
                                if not blk:
                                    break
                                proc.stdin.write(blk)
                    except BaseException as exc:
                        pump_err.append(exc)
                    finally:
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass

                writer = threading.Thread(target=_pump, daemon=True)
                writer.start()
                try:
                    with out_path.open('wb') as dst:
                        while True:
                            blk = proc.stdout.read(CHUNK_SIZE)
                            if not blk:
                                break
                            dst.write(blk)
                            h.update(blk)
                            total += len(blk)
                finally:
                    proc.stdout.close()
                    writer.join()
                    rc = proc.wait()
                if pump_err:
                    raise pump_err[0]
                if rc != 0:
                    err_file.seek(0)
                    msg = err_file.read().decode('utf-8', errors='replace').strip()[:400]
                    raise RuntimeError(f'/usr/bin/aea decrypt failed for {member} (exit {rc}): {msg}')
        else:
            with zf.open(member, 'r') as zstream, out_path.open('wb') as dst:
                while True:
                    blk = zstream.read(CHUNK_SIZE)
                    if not blk:
                        break
                    dst.write(blk)
                    h.update(blk)
                    total += len(blk)
    except BaseException:
        out_path.unlink(missing_ok=True)
        raise

    return {'role': role, 'member': member, 'size': total, 'sha256': h.hexdigest(), 'out': str(out_path)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--patcher', type=Path, required=True, help='Path to hao-patcher checkout')
    ap.add_argument('--ipsw', required=True, help='IPSW file path or http(s) URL')
    ap.add_argument('--board', required=True, help='Board DeviceClass, e.g. j293ap')
    ap.add_argument('--role', required=True, choices=('filesystem', 'os', 'app', 'rosetta'))
    ap.add_argument('--ipsw-tool', type=Path, required=True, help='Path to blacktop/ipsw binary')
    ap.add_argument('--out', type=Path, required=True, help='Destination .dmg path')
    args = ap.parse_args(argv)
    info = stream_role(args.patcher, args.ipsw, args.board, args.role, args.ipsw_tool, args.out)
    print(f"==> Streamed {info['role']} ({info['size']} bytes, sha256={info['sha256'][:16]}...)", flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
