import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import struct
import tempfile
import unittest
from unittest import mock
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / 'tools'
import sys
sys.path.insert(0, str(TOOLS))

import gpt_fat32  # noqa: E402
import oc_extract  # noqa: E402
import ipsw_builder  # noqa: E402
import ci_package_engine_win  # noqa: E402
import guest_assemble_driver  # noqa: E402
import make_bootstrap_kc  # noqa: E402


class GoldenGateTests(unittest.TestCase):
    def test_pins_manifest_has_expected_fields(self) -> None:
        pins = json.loads((ROOT / 'manifest/pins.json').read_text(encoding='utf-8'))
        self.assertEqual(pins['schema'], 1)
        self.assertEqual(pins['release_repository'], 'tqmane/reims-golden-gate')
        self.assertEqual(pins['golden_gate']['build'], '26B131')
        self.assertEqual(pins['golden_gate']['darwin_version'], '27.2.0')
        self.assertEqual(len(pins['golden_gate']['ipsw_sha256']), 64)
        self.assertEqual(pins['sources']['hao_runtime']['repository'], 'https://github.com/tqmane/hao-runtime')
        self.assertEqual(pins['sources']['hao_runtime']['branch'], 'reims-golden-gate-electron')
        self.assertEqual(pins['sources']['hao_runtime']['commit'], '8555009fd253fbe92178e68d237aa790cc99fe72')
        self.assertIn('third_party_downloads', pins)
        self.assertEqual(len(pins['third_party_downloads']['python_site_wheels']), 13)
        for kext in ('Lilu', 'RestrictEvents', 'CryptexFixup'):
            self.assertEqual(len(pins['kexts'][kext]['sha256']), 64)

        sha_re = re.compile(r'^[a-f0-9]{64}$')
        checked = 0

        def walk(obj, path: str) -> None:
            nonlocal checked
            if isinstance(obj, dict):
                for k, v in obj.items():
                    sub = f'{path}.{k}' if path else k
                    if 'sha256' in k.lower() and isinstance(v, str):
                        self.assertRegex(v, sha_re, f'Invalid SHA-256 at {sub}: {v!r}')
                        checked += 1
                    else:
                        walk(v, sub)
            elif isinstance(obj, list):
                for idx, item in enumerate(obj):
                    walk(item, f'{path}[{idx}]')

        walk(pins, '')
        for fname, digest in pins['firmware']['files'].items():
            self.assertRegex(digest, sha_re, f'Invalid firmware SHA-256 for {fname}: {digest!r}')
            checked += 1
        self.assertGreaterEqual(checked, 25)

    def test_fetch_apple_recovery_image_protocol(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            seen_requests = []

            class FakeResp:
                def __init__(self, data: bytes) -> None:
                    self._data = data

                def read(self) -> bytes:
                    return self._data

            class FakeOpener:
                def open(self, req, timeout=30):
                    seen_requests.append(req)
                    if isinstance(req, str):
                        return FakeResp(b'OK')
                    return FakeResp(
                        b'AU: https://oscdn.apple.com/BaseSystem.dmg\n'
                        b'AT: asset-token-dmg\n'
                        b'CU: https://oscdn.apple.com/BaseSystem.chunklist\n'
                        b'CT: asset-token-cl\n'
                    )

            dl_calls = []

            def fake_dl(url, dest, expected_sha256=None, label=None, pct_start=None, pct_end=None, extra_headers=None):
                dl_calls.append((url, dest, extra_headers))
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(b'placeholder')
                return dest

            with mock.patch.object(urllib.request, 'build_opener', return_value=FakeOpener()), \
                 mock.patch.object(ipsw_builder, 'download_resumable', side_effect=fake_dl), \
                 mock.patch.object(ipsw_builder, 'verify_chunklist', return_value=None):
                dmg, cl = ipsw_builder.fetch_apple_recovery_image(cache)

            self.assertEqual(dmg, cache / 'recovery' / 'BaseSystem.dmg')
            self.assertEqual(cl, cache / 'recovery' / 'BaseSystem.chunklist')
            post_req = seen_requests[1]
            body = post_req.data.decode('ascii')
            self.assertIn('\nos=latest\n', body)
            self.assertNotIn('&', body)
            self.assertNotIn('os=default', body)
            self.assertEqual(len(dl_calls), 2)
            self.assertEqual(dl_calls[0][0], 'https://oscdn.apple.com/BaseSystem.chunklist')
            self.assertEqual(dl_calls[0][2], {'User-Agent': 'InternetRecovery/1.0', 'Cookie': 'AssetToken=asset-token-cl'})
            self.assertEqual(dl_calls[1][0], 'https://oscdn.apple.com/BaseSystem.dmg')
            self.assertEqual(dl_calls[1][2], {'User-Agent': 'InternetRecovery/1.0', 'Cookie': 'AssetToken=asset-token-dmg'})

    def test_parse_gpt_partitions_and_kernel_patches(self) -> None:
        header = bytearray(512)
        header[:8] = oc_extract.GPT_SIGNATURE
        struct.pack_into('<QII', header, 72, 2, 4, 128)
        table = bytearray(512)
        table[:16] = oc_extract.EFI_SYSTEM_GUID_LE
        struct.pack_into('<QQ', table, 32, 40, 409639)
        table[56:56 + 6] = 'EFI'.encode('utf-16-le')

        blocks = {1: bytes(header), 2: bytes(table)}
        parts = oc_extract.parse_gpt_partitions(lambda lba, cnt: b''.join(blocks.get(lba + i, b'\x00' * 512) for i in range(cnt)))
        self.assertEqual(len(parts), 1)
        self.assertTrue(parts[0]['is_esp'])
        self.assertEqual(parts[0]['first_lba'], 40)
        self.assertEqual(parts[0]['sector_count'], 409600)

        plist_bytes = plistlib.dumps({
            'Kernel': {
                'Patch': [
                    {
                        'Arch': 'x86_64',
                        'Comment': 'Initialize early VM range before reservation',
                        'Enabled': True,
                        'Find': b'\x48\xc7\x05',
                        'Replace': b'\x50\x48\x8d',
                        'Identifier': 'kernel',
                        'MinKernel': '27.2.0',
                        'MaxKernel': '27.2.0',
                    },
                    {
                        'Arch': 'x86_64',
                        'Comment': 'Fix getattrlist ENOTTY for HFS+ disk images on QEMU (Darwin 27)',
                        'Enabled': True,
                        'Find': bytes.fromhex('48c785b0fcffff000000006641837e72107555488d95b0fcffffbe21412040'),
                        'Replace': bytes.fromhex('48c785b0fcffff000000006641837e7210eb55488d95b0fcffffbe21412040'),
                        'Identifier': 'kernel',
                        'MinKernel': '27.0.0',
                        'MaxKernel': '27.99.99',
                    },
                    {
                        'Arch': 'x86_64',
                        'Comment': 'Unrelated Tahoe patch',
                        'Enabled': True,
                        'Find': b'\x90\x90',
                        'Replace': b'\xc3\x90',
                        'Identifier': 'kernel',
                        'MinKernel': '25.0.0',
                        'MaxKernel': '25.99.99',
                    },
                ]
            }
        })
        extracted = oc_extract.extract_kernel_patches_from_plist(plist_bytes)
        self.assertEqual(len(extracted), 2)
        self.assertEqual(extracted[0]['Find'], '48c705')
        self.assertEqual(extracted[0]['Replace'], '50488d')
        self.assertIn('getattrlist ENOTTY', extracted[1]['Comment'])

    def test_validate_ipsw_and_http_range_server(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ipsw = tmp / 'test_26B131.ipsw'
            payload_data = b'0123456789ABCDEF' * 16
            with zipfile.ZipFile(ipsw, 'w') as zf:
                zf.writestr('Restore.plist', plistlib.dumps({
                    'ProductVersion': '27.2.1',
                    'ProductBuildVersion': '26B131',
                }))
                zf.writestr('dummy.bin', payload_data)

            meta = ipsw_builder.validate_ipsw(ipsw)
            self.assertEqual(meta['product_build'], '26B131')

            upload_dest = tmp / 'uploaded.tgz'
            no_proxy_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with ipsw_builder.IPSWBridgeServer({'/source.ipsw': ipsw}, upload_dest) as srv:
                req = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/source.ipsw',
                    headers={'Range': 'bytes=0-15'},
                )
                with no_proxy_opener.open(req, timeout=10) as resp:
                    self.assertEqual(resp.status, 206)
                    self.assertEqual(len(resp.read()), 16)

                post = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/upload-oc',
                    data=b'hello-oc',
                    method='POST',
                )
                with no_proxy_opener.open(post, timeout=10) as resp2:
                    self.assertEqual(resp2.status, 200)
                self.assertEqual(upload_dest.read_bytes(), b'hello-oc')

    def test_collect_dlls_allows_windows_drv_imports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sys_dir = tmp / 'System32'
            sys_dir.mkdir()
            (sys_dir / 'winspool.drv').write_bytes(b'')
            (sys_dir / 'kernel32.dll').write_bytes(b'')

            # Minimal PE32+ image importing winspool.drv and kernel32.dll
            section_rva = 0x1000
            names = b'winspool.drv\x00kernel32.dll\x00'
            desc = struct.pack('<IIIII', 0, 0, 0, section_rva + 60, 0)
            desc += struct.pack('<IIIII', 0, 0, 0, section_rva + 60 + 13, 0)
            desc += b'\x00' * 20
            section_data = (desc + names).ljust(0x200, b'\x00')

            pe_off = 0x80
            opt_size = 0xf0
            sec_off = pe_off + 24 + opt_size
            file_off = 0x200
            buf = bytearray(file_off + len(section_data))
            buf[0:2] = b'MZ'
            struct.pack_into('<I', buf, 0x3c, pe_off)
            buf[pe_off:pe_off + 4] = b'PE\0\0'
            struct.pack_into('<HH', buf, pe_off + 4, 0x8664, 1)
            struct.pack_into('<H', buf, pe_off + 20, opt_size)
            struct.pack_into('<H', buf, pe_off + 24, 0x20b)
            struct.pack_into('<II', buf, pe_off + 24 + 112 + 8, section_rva, 60)
            struct.pack_into('<IIII', buf, sec_off + 8, len(section_data), section_rva, len(section_data), file_off)
            buf[file_off:] = section_data

            pe_path = tmp / 'sample.dll'
            pe_path.write_bytes(bytes(buf))
            self.assertEqual(ci_package_engine_win.pe_imports(pe_path), {'winspool.drv', 'kernel32.dll'})

            out_dir = tmp / 'out'
            out_dir.mkdir()
            collected = ci_package_engine_win.collect_dlls([pe_path], out_dir, [], sys_dir)
            self.assertEqual(collected, ['sample.dll'])

    def test_gpt_fat32_build_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / 'esp'
            (src / 'EFI' / 'BOOT').mkdir(parents=True)
            (src / 'EFI' / 'BOOT' / 'BOOTx64.efi').write_bytes(b'MZ' + b'\x00' * 4096)
            (src / 'EFI' / 'BOOT' / '.contentVisibility').write_bytes(b'Disabled')
            (src / 'com.apple.recovery.boot').mkdir(parents=True)
            (src / 'com.apple.recovery.boot' / 'BaseSystem.dmg').write_bytes(b'dmg-payload' * 256)
            img = tmp / 'recovery.img'
            stats = gpt_fat32.build_gpt_fat32(src, img, volume_label='RECOVERY', min_bytes=64 * 1024 * 1024)
            self.assertGreaterEqual(stats['data_clusters'], 65536)
            info = gpt_fat32.verify_gpt_fat32_header(img)
            self.assertEqual(info['volume_label'], 'RECOVERY')
            self.assertGreaterEqual(info['part_start'], 2048)

    def test_verify_chunklist_and_bridge_progress_and_sha_routes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            dmg = tmp / 'BaseSystem.dmg'
            c1 = b'A' * 1024
            c2 = b'B' * 512
            dmg.write_bytes(c1 + c2)
            cl = tmp / 'BaseSystem.chunklist'
            header = struct.pack('<4sIBBBxQQQ', b'CNKL', 36, 1, 1, 1, 2, 36, 36 + 72)
            entries = (
                struct.pack('<I32s', len(c1), hashlib.sha256(c1).digest()) +
                struct.pack('<I32s', len(c2), hashlib.sha256(c2).digest())
            )
            cl.write_bytes(header + entries)
            ipsw_builder.verify_chunklist(dmg, cl)

            sha = hashlib.sha256(c1 + c2).hexdigest()
            upload_dest = tmp / 'up.tgz'
            no_proxy_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with ipsw_builder.IPSWBridgeServer({f'/sha256/{sha}': dmg}, upload_dest) as srv:
                req = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/sha256/{sha}',
                    headers={'Range': 'bytes=1024-1535'},
                )
                with no_proxy_opener.open(req, timeout=10) as resp:
                    self.assertEqual(resp.status, 206)
                    self.assertEqual(resp.read(), c2)

                prog_req = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/progress',
                    data=json.dumps({'pct': 55, 'message': 'testing'}).encode('utf-8'),
                    method='POST',
                    headers={'Content-Type': 'application/json'},
                )
                with no_proxy_opener.open(prog_req, timeout=10) as resp2:
                    self.assertEqual(resp2.status, 200)
                self.assertTrue(srv.bridge_active.is_set())

    def test_ppm_menubar_detector(self) -> None:
        w, h = 800, 600
        black = bytearray(w * h * 3)
        self.assertFalse(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(black)))
        # Solid WindowServer light-gray splash must NOT trigger
        solid_gray = bytearray([191] * (w * h * 3))
        self.assertFalse(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(solid_gray)))
        # Light-mode menu bar over dark body
        white_bar = bytearray(w * h * 3)
        for x in range(80, 600):
            off = (10 * w + x) * 3
            white_bar[off:off + 3] = b'\xeb\xeb\xeb'
        self.assertTrue(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(white_bar)))
        # Dark-mode Tahoe Recovery menu bar (#1e1e1e bar + crisp bright glyphs at x=16..360)
        dark_rec = bytearray([30] * (w * h * 3))
        for y in range(10, 18):
            for x in range(20, 70):
                off = (y * w + x) * 3
                dark_rec[off:off + 3] = b'\xf0\xf0\xf0'
        self.assertTrue(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(dark_rec)))

    def test_hao_patch_and_guest_agent(self) -> None:
        patch_path = ROOT / 'patches/hao-runtime-electron.patch'
        self.assertFalse(patch_path.exists(), 'hao-runtime-electron.patch should be removed in favor of direct fork pin')
        ci_text = (ROOT / 'tools/ci_build_kit_macos.sh').read_text(encoding='utf-8')
        self.assertNotIn('hao-runtime-electron.patch', ci_text)
        import py_compile
        agent_path = ROOT / 'tools/guest-tools-agent.py'
        self.assertTrue(agent_path.is_file())
        py_compile.compile(str(agent_path), doraise=True)

    def test_prepare_recovery_boot_image_clean_opencore_plist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cache = tmp / 'cache'
            work = tmp / 'work'
            work.mkdir()
            dmg = cache / 'recovery' / 'BaseSystem.dmg'
            cl = cache / 'recovery' / 'BaseSystem.chunklist'
            dmg.parent.mkdir(parents=True)
            dmg.write_bytes(b'basesystem-dmg' * 128)
            cl.write_bytes(b'CNKL-stub')

            sample = {
                '#WARNING - 1': 'strip me',
                '#WARNING - 2': 'strip me too',
                'ACPI': {'Add': [{'Path': 'SSDT-PLUG.aml'}], 'Delete': [{'Comment': 'x'}], 'Patch': [{'Comment': 'y'}]},
                'Booter': {'MmioWhitelist': [{'Address': 1}], 'Patch': [{'Comment': 'p'}], 'Quirks': {'EnableWriteUnprotector': True, 'RebuildAppleMemoryMap': False, 'SyncRuntimePermissions': False, 'ResizeAppleGpuBars': 0}},
                'DeviceProperties': {'Add': {'PciRoot(0x0)/Pci(0x1b,0x0)': {'layout-id': b'\x01'}}, 'Delete': {'a': ['b']}},
                'Kernel': {
                    'Add': [{'BundlePath': 'Fake.kext'}],
                    'Block': [{'Identifier': 'x'}],
                    'Emulate': {'DummyPowerManagement': False},
                    'Force': [{'BundlePath': 'y'}],
                    'Patch': [{'Comment': 'sample'}],
                    'Quirks': {'AppleXcpmExtraMsrs': False, 'DisableIoMapper': False, 'XhciPortLimit': False},
                },
                'Misc': {
                    'Boot': {'ShowPicker': True, 'Timeout': 5},
                    'Debug': {'AppleDebug': True, 'ApplePanic': False, 'DisableWatchDog': False, 'Target': 67},
                    'Entries': [{'Path': 'x'}],
                    'Security': {'AllowSetDefault': False, 'DmgLoading': 'Signed', 'ScanPolicy': 17760515, 'SecureBootModel': 'Default', 'Vault': 'Secure'},
                    'Tools': [{'Path': 'OpenShell.efi'}],
                },
                'NVRAM': {'Add': {'7C436110-AB2A-4BBB-A880-FE41995C9F82': {}}, 'Delete': {'7C436110-AB2A-4BBB-A880-FE41995C9F82': []}},
                'PlatformInfo': {'Generic': {'SystemProductName': 'iMac19,1', 'SystemUUID': '', 'ROM': b'\x11\x22\x33\x44\x55\x66'}},
                'UEFI': {
                    'APFS': {'EnableJumpstart': False, 'HideVerbose': False, 'MinDate': -1, 'MinVersion': -1},
                    'Drivers': [{'Arguments': '', 'Comment': 'rt', 'Enabled': True, 'LoadEarly': False, 'Path': 'OpenRuntime.efi'}],
                    'Output': {'Resolution': 'Max'},
                    'Quirks': {'ReleaseUsbOwnership': False, 'UnblockFsConnect': True},
                },
            }

            oc_zip = tmp / 'OpenCore.zip'
            with zipfile.ZipFile(oc_zip, 'w') as zf:
                zf.writestr('X64/EFI/BOOT/BOOTx64.efi', b'MZboot')
                zf.writestr('X64/EFI/OC/OpenCore.efi', b'MZoc')
                zf.writestr('X64/EFI/OC/Drivers/OpenRuntime.efi', b'MZrt')
                zf.writestr('X64/EFI/OC/Drivers/OpenPartitionDxe.efi', b'MZpart')
                zf.writestr('Docs/Sample.plist', plistlib.dumps(sample))

            hfs_efi = tmp / 'HfsPlus.efi'
            hfs_efi.write_bytes(b'MZhfs')

            def make_kext_zip(name: str) -> Path:
                zp = tmp / f'{name}.zip'
                with zipfile.ZipFile(zp, 'w') as zf:
                    zf.writestr(f'{name}.kext/Contents/Info.plist', b'<plist/>')
                    zf.writestr(f'{name}.kext/Contents/MacOS/{name}', b'\xcf\xfa\xed\xfe')
                return zp

            lilu_zip = make_kext_zip('Lilu')
            vsmc_zip = make_kext_zip('VirtualSMC')

            pins = {
                'opencore': {'url': 'https://example/oc.zip', 'sha256': '1' * 64},
                'kexts': {'Lilu': {'url': 'https://example/lilu.zip', 'sha256': '2' * 64}},
                'third_party_downloads': {
                    'ocbinarydata_hfsplus': {'url': 'https://example/hfs.efi', 'sha256': '3' * 64},
                    'virtualsmc_1_3_8': {'url': 'https://example/vsmc.zip', 'sha256': '4' * 64},
                },
            }
            dl_map = {
                '1' * 64: oc_zip,
                '2' * 64: lilu_zip,
                '3' * 64: hfs_efi,
                '4' * 64: vsmc_zip,
            }

            def fake_dl(url, dest, expected_sha256=None, **kw):
                return dl_map[expected_sha256]

            with mock.patch.object(ipsw_builder, 'fetch_apple_recovery_image', return_value=(dmg, cl)), \
                 mock.patch.object(ipsw_builder, 'download_resumable', side_effect=fake_dl):
                img = ipsw_builder.prepare_recovery_boot_image(pins, cache, work)

            self.assertTrue(img.is_file())
            cfg = plistlib.loads((work / 'recovery-esp-src/EFI/OC/config.plist').read_bytes())
            self.assertFalse(any(str(k).startswith('#WARNING') for k in cfg.keys()))
            self.assertEqual(cfg['ACPI']['Add'], [])
            self.assertEqual(cfg['Kernel']['Patch'], [])
            self.assertEqual(cfg['Misc']['Tools'], [])
            self.assertEqual(cfg['Misc']['Entries'], [])
            self.assertFalse(cfg['Booter']['Quirks']['EnableWriteUnprotector'])
            self.assertTrue(cfg['Booter']['Quirks']['RebuildAppleMemoryMap'])
            self.assertTrue(cfg['Booter']['Quirks']['SyncRuntimePermissions'])
            self.assertTrue(cfg['Kernel']['Emulate']['DummyPowerManagement'])
            self.assertTrue(cfg['Kernel']['Quirks']['AppleXcpmExtraMsrs'])
            apple_nv = cfg['NVRAM']['Add']['7C436110-AB2A-4BBB-A880-FE41995C9F82']
            self.assertEqual(apple_nv['prev-lang:kbd'], b'en:252')
            drv_paths = [d['Path'] for d in cfg['UEFI']['Drivers']]
            self.assertEqual(drv_paths, ['OpenRuntime.efi', 'OpenPartitionDxe.efi', 'HfsPlus.efi'])
            self.assertEqual(cfg['UEFI']['Output']['Resolution'], '1280x800')

    def test_donor_sudo_failure_falls_back_to_zero_donor_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ipsw_p = tmp / 'test.ipsw'
            with zipfile.ZipFile(ipsw_p, 'w') as zf:
                zf.writestr('Restore.plist', plistlib.dumps({'ProductVersion': '27.2.1', 'ProductBuildVersion': '26B131'}))
            pins_p = ROOT / 'manifest/pins.json'
            fake_qemu = tmp / 'qemu-system-x86_64.exe'
            fake_img = tmp / 'qemu-img.exe'
            fake_kit = tmp / 'kit.tgz'
            fake_fw = tmp / 'OVMF_VARS.fd'
            for p in (fake_qemu, fake_img, fake_kit, fake_fw):
                p.write_bytes(b'stub')
            out_disk = tmp / 'out.qcow2'
            out_oc = tmp / 'out.gg-oc'

            donor = {
                'vm_dir': str(tmp / 'donor'),
                'config': {
                    'firmware_code': str(fake_fw),
                    'firmware_vars': str(fake_fw),
                    'opencore': str(fake_fw),
                    'active_disk': str(fake_fw),
                },
                'guest': {'user': 'nonroot'},
                'key': str(fake_fw),
                'qemu': str(fake_qemu),
            }

            class FakeProc:
                def poll(self):
                    return None
                def terminate(self):
                    pass
                def wait(self, timeout=None):
                    return 0

            def fake_subproc_run(cmd, *a, **kw):
                if str(fake_img) in str(cmd[0]):
                    if len(cmd) >= 5:
                        Path(cmd[4]).write_bytes(b'qcow2')
                    return mock.Mock(returncode=0, stdout='', stderr='')
                if 'echo' in cmd:
                    return mock.Mock(returncode=0, stdout='READY\n', stderr='')
                # Passwordless sudo check fails
                return mock.Mock(returncode=1, stdout='', stderr='sudo: a password is required')

            args = ipsw_builder.argparse.Namespace(
                ipsw=ipsw_p,
                out_qcow2=out_disk,
                out_oc_dir=out_oc,
                disk_gib=100,
                donor_vm_dir=None,
                zero_donor=False,
                qemu_exe=fake_qemu,
                qemu_img=fake_img,
                kit=fake_kit,
                cache_dir=tmp / 'cache',
                pins=pins_p,
                dry_run=False,
            )

            with mock.patch.object(ipsw_builder, 'discover_donor_vm', return_value=donor), \
                 mock.patch.object(ipsw_builder, 'stage_host_mirror_assets', return_value=({}, {})), \
                 mock.patch.object(ipsw_builder.subprocess, 'Popen', return_value=FakeProc()), \
                 mock.patch.object(ipsw_builder.subprocess, 'run', side_effect=fake_subproc_run), \
                 mock.patch.object(ipsw_builder, 'run_zero_donor_recovery_build', return_value=0) as zd_mock:
                rc = ipsw_builder.run_build(args)
            self.assertEqual(rc, 0)
            zd_mock.assert_called_once()

    def test_make_bootstrap_kc_valid_fileset(self) -> None:
        def build_thin_x64(segs: list[tuple[str, int, int, bytes]], uuid_bytes: bytes) -> bytes:
            # First pass: compute header size
            hdr_size = 32 + len(segs) * 72 + 24
            data_start = 0x1000
            assert hdr_size <= data_start
            buf = bytearray(data_start)
            cmds = []
            for idx, (name, vmaddr, vmsize, payload) in enumerate(segs):
                if idx == 0:
                    fileoff = 0
                    filesize = data_start + len(payload)
                    buf.extend(payload)
                else:
                    fileoff = len(buf)
                    filesize = len(payload)
                    buf.extend(payload)
                cmds.append(
                    struct.pack('<II', 0x19, 72)
                    + name.encode('ascii').ljust(16, b'\0')
                    + struct.pack('<QQQQiiII', vmaddr, max(vmsize, filesize), fileoff, filesize, 7, 5, 0, 0)
                )
            cmds.append(struct.pack('<II', 0x1B, 24) + uuid_bytes)
            blob = b''.join(cmds)
            header = struct.pack('<8I', 0xFEEDFACF, 0x01000007, 3, 2, len(cmds), len(blob), 0, 0)
            buf[: len(header) + len(blob)] = header + blob
            return bytes(buf)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            k_uuid = bytes(range(0x10, 0x20))
            io_uuid = bytes(range(0x20, 0x30))
            sb_uuid = bytes(range(0x30, 0x40))

            kern_p = tmp / 'kernel'
            io_p = tmp / 'IOSurface'
            sb_p = tmp / 'Sandbox'
            out_kc = tmp / 'BootKernelExtensions.kc'

            kern_p.write_bytes(
                build_thin_x64(
                    [
                        ('__TEXT', 0xFFFFFF8000200000, 0x4000, b'\x90' * 0x400 + b'Darwin Kernel Version 27.2.0: test\0'),
                        ('__DATA', 0xFFFFFF8000300000, 0x2000, b'\xAA' * 0x1000),
                    ],
                    k_uuid,
                )
            )
            io_p.write_bytes(build_thin_x64([('__TEXT', 0x0, 0x4000, b'\x55\x48\x89\xe5' + b'\xCC' * 0x100)], io_uuid))
            sb_p.write_bytes(build_thin_x64([('__TEXT', 0x0, 0x4000, b'\x55\x48\x89\xe5' + b'\xDD' * 0x100)], sb_uuid))

            rec = make_bootstrap_kc.build_bootstrap_kc(kern_p, io_p, sb_p, out_kc)
            data = out_kc.read_bytes()

            magic, cputype, _sub, filetype, ncmds, sizeofcmds, _, _ = struct.unpack_from('<8I', data, 0)
            self.assertEqual((magic, cputype, filetype), (0xFEEDFACF, 0x01000007, 12))

            pos = 32
            outer_uuid = None
            outer_segs = {}
            fileset_entries = {}
            prelink_blob = None
            for _ in range(ncmds):
                cmd, cmdsize = struct.unpack_from('<II', data, pos)
                if cmd == 0x1B:
                    outer_uuid = data[pos + 8 : pos + 24]
                elif cmd == 0x19:
                    sname = data[pos + 8 : pos + 24].split(b'\0', 1)[0].decode('ascii')
                    va, vsz, foff, fsz, _, _, nsects, _ = struct.unpack_from('<QQQQiiII', data, pos + 24)
                    outer_segs[sname] = (va, vsz, foff, fsz)
                    if sname == '__PRELINK_INFO':
                        self.assertEqual(nsects, 1)
                        sec_pos = pos + 72
                        sectname = data[sec_pos : sec_pos + 16].split(b'\0', 1)[0]
                        self.assertEqual(sectname, b'__info')
                        _sa, sec_sz, sec_off = struct.unpack_from('<QQI', data, sec_pos + 32)
                        prelink_blob = data[sec_off : sec_off + sec_sz]
                elif cmd == 0x80000035:
                    va, foff, name_off = struct.unpack_from('<QQI', data, pos + 8)
                    ename = data[pos + name_off : pos + cmdsize].split(b'\0', 1)[0].decode('ascii')
                    fileset_entries[ename] = (va, foff)
                pos += cmdsize
            self.assertEqual(pos, 32 + sizeofcmds)

            self.assertIsNotNone(outer_uuid)
            self.assertEqual(outer_uuid.hex(), rec['outer_uuid'])
            self.assertEqual(
                set(fileset_entries),
                {'com.apple.kernel', 'com.apple.iokit.IOSurface', 'com.apple.security.sandbox'},
            )
            # Standalone kernel keeps exact VA (vm_slide = 0); kexts sit in 0xffffff... non-overlapping space
            k_va, k_off = fileset_entries['com.apple.kernel']
            io_va, io_off = fileset_entries['com.apple.iokit.IOSurface']
            sb_va, sb_off = fileset_entries['com.apple.security.sandbox']
            self.assertEqual(k_va, 0xFFFFFF8000200000)
            self.assertGreaterEqual(io_va, 0xFFFFFF8040000000)
            self.assertGreater(sb_va, io_va)

            # Verify inner member segments shifted fileoff to member_off and outer segments mirror them
            self.assertIn('__TEXT', outer_segs)
            self.assertEqual(outer_segs['__TEXT'][0], 0xFFFFFF8000200000)
            self.assertEqual(outer_segs['__TEXT'][2], k_off)
            for _name, (m_va, m_off) in fileset_entries.items():
                self.assertEqual(struct.unpack_from('<II', data, m_off), (0xFEEDFACF, 0x01000007))
                # First LC_SEGMENT_64 must map header_va -> m_off
                inner_cmd, _ = struct.unpack_from('<II', data, m_off + 32)
                self.assertEqual(inner_cmd, 0x19)
                ivm, _ivsz, ifoff, ifsz = struct.unpack_from('<QQQQ', data, m_off + 32 + 24)
                self.assertEqual(ivm, m_va)
                self.assertEqual(ifoff, m_off)
                self.assertGreater(ifsz, 0)

            self.assertIsNotNone(prelink_blob)
            prelink = plistlib.loads(prelink_blob)
            self.assertEqual(prelink['_PrelinkKCID'], outer_uuid)
            ids = [e['CFBundleIdentifier'] for e in prelink['_PrelinkInfoDictionary']]
            self.assertEqual(ids, ['com.apple.kernel', 'com.apple.iokit.IOSurface', 'com.apple.security.sandbox'])

    def test_stage_ci_ours_artifacts_seals_kernel_repairs_and_rejects_missing(self) -> None:
        minimal_lock_py = '''import hashlib, json, os, re, stat
TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HASH_SCOPE = re.compile(r'^#\\s*hash:\\s*release-files(\\s|$)')

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        h.update(f.read())
    return h.hexdigest()

def in_scope(rel, only):
    rel = rel.replace(os.sep, '/')
    return any(rel == o or rel.startswith(o.rstrip('/') + '/') or o.startswith(rel + '/') for o in only)

def content_sha256(top, only=None):
    h = hashlib.sha256()
    for d, dirs, files in os.walk(top):
        dirs.sort()
        for f in sorted(files + dirs):
            p = os.path.join(d, f)
            rel = os.path.relpath(p, top)
            if only is not None and not in_scope(rel, only):
                continue
            st = os.lstat(p)
            body = 'dir' if stat.S_ISDIR(st.st_mode) else ('file ' + sha256(p))
            h.update(('%s %04o %s\\n' % (rel, stat.S_IMODE(st.st_mode), body)).encode())
    return h.hexdigest()

def scope(lock, name):
    f = os.path.join(lock, name)
    if not os.path.isfile(f):
        return None
    with open(f, encoding='utf-8') as fh:
        if not any(HASH_SCOPE.match(l.rstrip('\\n')) for l in fh):
            return None
    with open(os.path.join(TOP, 'pipeline', 'release-classes.json'), encoding='utf-8') as rc:
        entry = json.load(rc)['rows'][name]
    return list(entry['include'])

def row_hash(lock, name, p):
    if os.path.isdir(p):
        return content_sha256(p, scope(lock, name))
    return sha256(p)
'''

        def make_fixture(root: Path):
            patcher = root / 'hao-patcher'
            kit = root / 'kit'
            inputs_common = patcher / 'pipeline' / 'inputs' / 'common'
            inputs_donor = patcher / 'pipeline' / 'inputs' / '25G342'
            inputs_golden = patcher / 'pipeline' / 'inputs' / 'golden' / '26B131'
            for d in (inputs_common, inputs_donor, inputs_golden):
                d.mkdir(parents=True)
            (patcher / 'pipeline' / 'lock.py').write_text(minimal_lock_py, encoding='utf-8')
            (patcher / 'pipeline' / 'release-classes.json').write_text(
                json.dumps({'rows': {'kernel_repair_binding': {'include': ['metadata-review.json', 'profile.json']}}}),
                encoding='utf-8',
            )
            # Pre-populate upstream stale lock rows pointing into nonexistent store/artifacts/...
            (inputs_golden / 'kernel_repair_efi').write_text(
                '# upstream\n' + '0' * 64 + ' store/artifacts/kernel-repairs-26B131-r44\n', encoding='utf-8'
            )
            (inputs_golden / 'kernel_repair_binding').write_text(
                '# hash: release-files\n' + '0' * 64 + ' store/artifacts/kernel-binding-26B131-r44\n', encoding='utf-8'
            )
            (inputs_golden / 'intel_commpage_abi').write_text(
                '# upstream\n' + '0' * 64 + ' store/artifacts/commpage-26B131-r42/build/commpage_abi.hpp\n',
                encoding='utf-8',
            )

            ours = kit / 'ours'
            files_to_create = {
                ours / 'display_state_shim' / 'built' / 'dss_shim.dylib': b'dss',
                ours / 'ws' / 'built' / 'windowserver_filter.dylib': b'ws',
                ours / 'cs' / 'built' / 'corespotlight_compat.dylib': b'cs',
                ours / 'corewifi' / 'corewifi_compat.dylib': b'cw',
                ours / 'codeid' / 'codeid-carrier-1' / 'carrier.o': b'cid',
                ours / 'fl' / 'fl': b'fl',
                ours / 'ripatch' / 'built' / 'ripatch': b'rp',
                ours / 'oclp_source' / 'built' / 'oclp-source.tar': b'oclp',
                ours / 'kernel_repair_efi' / 'build.json': b'{"inputs":{}}',
                ours / 'kernel_repair_efi' / 'EFI' / 'OC' / 'config.plist': b'<plist/>',
                ours / 'kernel_repair_efi' / 'EFI' / 'OC' / 'Kexts' / 'IntelCommpage.kext' / 'Contents' / 'MacOS' / 'IntelCommpage': b'\xcf\xfa\xed\xfe',
                ours / 'kernel_repair_binding' / 'profile.json': b'{"schema":2}',
                ours / 'kernel_repair_binding' / 'metadata-review.json': b'[]',
                ours / 'kernel_repair_binding' / 'extra_ignored.txt': b'ignored-by-release-files',
                ours / 'commpage' / 'build' / 'commpage_abi.hpp': b'static constexpr uintptr_t addr_kernel_header = 0xffffff8000200000ULL;\n',
            }
            for p, content in files_to_create.items():
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content)
            return patcher, kit, inputs_common, inputs_donor, inputs_golden

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            patcher, kit, ic, idonor, igolden = make_fixture(tmp / 'ok')
            sealed = guest_assemble_driver.stage_ci_ours_artifacts(patcher, kit, ic, idonor, igolden)
            self.assertIn('kernel_repair_efi', sealed)
            self.assertIn('kernel_repair_binding', sealed)
            self.assertIn('intel_commpage_abi', sealed)

            import runpy
            lock_mod = runpy.run_path(str(patcher / 'pipeline' / 'lock.py'))
            for row in ('kernel_repair_efi', 'kernel_repair_binding', 'intel_commpage_abi'):
                lines = [ln for ln in (igolden / row).read_text(encoding='utf-8').splitlines() if ln.strip() and not ln.startswith('#')]
                self.assertEqual(len(lines), 1)
                digest, rel = lines[0].split()
                self.assertTrue(rel.startswith(f'store/ours/{row}/'), f'{row}: unexpected lock path {rel}')
                self.assertNotIn('store/artifacts/', rel)
                staged_path = patcher / rel
                self.assertTrue(staged_path.exists())
                self.assertEqual(digest, lock_mod['row_hash'](str(igolden), row, str(staged_path)))

            # Verify `# hash: release-files` preserved on kernel_repair_binding and extra file excluded from hash
            binding_text = (igolden / 'kernel_repair_binding').read_text(encoding='utf-8')
            self.assertIn('# hash: release-files', binding_text)
            binding_dir = patcher / 'store' / 'ours' / 'kernel_repair_binding' / 'kernel_repair_binding'
            (binding_dir / 'extra_ignored.txt').write_bytes(b'mutated-outside-scope')
            b_digest = [ln for ln in binding_text.splitlines() if ln.strip() and not ln.startswith('#')][0].split()[0]
            self.assertEqual(b_digest, lock_mod['row_hash'](str(igolden), 'kernel_repair_binding', str(binding_dir)))

            # Missing any of the 3 kernel repair artifacts must raise FileNotFoundError (no silent skip)
            import shutil
            for missing_row, rel_to_remove in (
                ('kernel_repair_efi', Path('ours/kernel_repair_efi')),
                ('kernel_repair_binding', Path('ours/kernel_repair_binding')),
                ('intel_commpage_abi', Path('ours/commpage/build/commpage_abi.hpp')),
            ):
                p2, k2, ic2, id2, ig2 = make_fixture(tmp / f'miss-{missing_row}')
                target = k2 / rel_to_remove
                if target.is_dir():
                    shutil.rmtree(target)
                else:
                    target.unlink()
                with self.assertRaises(FileNotFoundError) as ctx:
                    guest_assemble_driver.stage_ci_ours_artifacts(p2, k2, ic2, id2, ig2)
                self.assertIn(missing_row, str(ctx.exception))

    def test_release_workflow_and_ci_kit_script_build_kernel_repairs(self) -> None:
        wf = (ROOT / '.github/workflows/release.yml').read_text(encoding='utf-8')
        self.assertRegex(wf, r"BUILD_KERNEL_REPAIRS:\s*['\"]?1['\"]?")

        ci_raw = (ROOT / 'tools/ci_build_kit_macos.sh').read_bytes()
        self.assertNotIn(b'\r', ci_raw, 'ci_build_kit_macos.sh must use LF line endings')
        ci = ci_raw.decode('utf-8')
        self.assertIn('make_bootstrap_kc.py', ci)
        self.assertIn('stream_ipsw_role.py', ci)
        self.assertIn('KernelDebugKit.pkg', ci)
        self.assertIn('pkgutil --expand-full', ci)
        self.assertIn('rm -rf "$APPLE_TMP/kdk.dmg" "$APPLE_TMP/kdk-exp"', ci)
        self.assertLess(
            ci.index('rm -rf "$APPLE_TMP/kdk.dmg" "$APPLE_TMP/kdk-exp"'),
            ci.index('--role rosetta'),
            'KDK package must be expanded and cleaned before streaming rosetta.dmg',
        )
        self.assertNotIn('--roles filesystem,rosetta', ci)
        self.assertNotIn("find \"$APPLE_TMP/mnt-sys\" -maxdepth 5 -path '*/System/Library/KernelCollections/BootKernelExtensions.kc'", ci)
        self.assertNotRegex(ci, r'repair_binding\.py" profile[\s\S]{0,400}\|\|\s*true')
        self.assertIn('kc_bind.py', ci)
        for req in (
            'ours/commpage/build/commpage_abi.hpp',
            'ours/kernel_repair_efi/EFI/OC/config.plist',
            'ours/kernel_repair_efi/EFI/OC/Kexts/IntelCommpage.kext/Contents/MacOS/IntelCommpage',
            'ours/kernel_repair_binding/profile.json',
            'tools/rgfx_pointer_fix.py',
        ):
            self.assertIn(req, ci)
        self.assertIn('import rgfx_pointer_fix', (ROOT / 'tools/ci_package_engine_win.py').read_text(encoding='utf-8'))
        self.assertIn('ensure_rgfx_pointer_fix_kext', (ROOT / 'tools/ci_package_engine_win.py').read_text(encoding='utf-8'))

    def test_rgfx_pointer_fix_bundle_and_export_bound_opencore(self) -> None:
        import shutil
        import tarfile
        import rgfx_pointer_fix

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            kit = tmp / 'kit'
            kexts = kit / 'reims-graphics' / 'kexts'
            for gk in ('Graft.kext', 'ReimsGraphics.kext', 'RgfxGate.kext'):
                (kexts / gk / 'Contents').mkdir(parents=True)
            rgfx_pointer_fix.ensure_rgfx_pointer_fix_kext(kexts)

            macho = (kexts / 'RgfxPointerFix.kext' / 'Contents' / 'MacOS' / 'RgfxPointerFix').read_bytes()
            magic, cputype, _, filetype = struct.unpack_from('<IIII', macho, 0)
            self.assertEqual((magic, cputype, filetype), (0xFEEDFACF, 0x01000007, 11))

            cfg = {'Kernel': {'Add': [{'BundlePath': 'RgfxGate.kext', 'Enabled': True}]}}
            self.assertTrue(rgfx_pointer_fix.ensure_config_plist_entry(cfg))
            self.assertFalse(rgfx_pointer_fix.ensure_config_plist_entry(cfg))
            self.assertEqual([e['BundlePath'] for e in cfg['Kernel']['Add']], ['RgfxGate.kext', 'RgfxPointerFix.kext'])

            # Verify export_bound_opencore copies RgfxPointerFix.kext & updates oc_src/config.plist
            mnt = tmp / 'mnt'
            fixture_oc = mnt / 'EFI' / 'OC'
            (fixture_oc / 'Drivers').mkdir(parents=True)
            (fixture_oc / 'Drivers' / 'apfs.efi').write_bytes(b'apfs')
            (fixture_oc / 'Kexts' / 'HaoExec.kext' / 'Contents').mkdir(parents=True)
            (fixture_oc / 'config.plist').write_bytes(plistlib.dumps({
                'Kernel': {
                    'Add': [{'BundlePath': 'HaoExec.kext', 'Enabled': True}],
                    'Patch': [],
                },
            }))
            out_tar = tmp / 'gg-oc.tar.gz'
            captured_oc = tmp / 'captured_oc'

            def fake_run(cmd, **_kwargs):
                if cmd[:3] == ['diskutil', 'mount', '-mountPoint']:
                    shutil.copytree(fixture_oc, Path(cmd[3]) / 'EFI' / 'OC')
                return ''

            def fake_unmount(cmd, **_kwargs):
                if len(cmd) >= 3 and cmd[:2] == ['diskutil', 'unmount']:
                    src = Path(cmd[2]) / 'EFI' / 'OC'
                    if src.is_dir():
                        shutil.copytree(src, captured_oc, dirs_exist_ok=True)

            from unittest.mock import patch
            with patch.object(guest_assemble_driver, 'run', side_effect=fake_run), \
                 patch.object(guest_assemble_driver.subprocess, 'run', side_effect=fake_unmount):
                guest_assemble_driver.export_bound_opencore('disk9', kit, out_tar)

            updated_cfg = plistlib.loads((captured_oc / 'config.plist').read_bytes())
            self.assertIn('RgfxPointerFix.kext', [e['BundlePath'] for e in updated_cfg['Kernel']['Add']])
            self.assertTrue((captured_oc / 'Kexts' / 'RgfxPointerFix.kext' / 'Contents' / 'MacOS' / 'RgfxPointerFix').is_file())
            with tarfile.open(out_tar, 'r:gz') as tf:
                names = set(tf.getnames())
            self.assertIn('Kexts/RgfxPointerFix.kext/Contents/MacOS/RgfxPointerFix', names)
            self.assertIn('Kexts/RgfxPointerFix.kext/Contents/Info.plist', names)


if __name__ == '__main__':
    unittest.main()
