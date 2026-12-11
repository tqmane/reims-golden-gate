#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINS="${PINS_PATH:-$ROOT/manifest/pins.json}"
OUT_DIR="${OUT_DIR:-$ROOT/artifacts/kit}"
WORK="${RUNNER_TEMP:-$ROOT/.work}/gg-kit-build"
BUILD_KERNEL_REPAIRS="${BUILD_KERNEL_REPAIRS:-0}"

rm -rf "$WORK"
mkdir -p "$WORK" "$OUT_DIR"

py_get() {
  python3 - "$PINS" "$1" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1], encoding='utf-8').read())
for part in sys.argv[2].split('.'):
    d = d[part]
print(d)
PY
}

fetch_checked() {
  local url="$1" sha="$2" dest="$3"
  echo "==> Fetching $url"
  curl -fsSL --retry 3 -o "$dest.part" "$url"
  mv "$dest.part" "$dest"
  local actual
  actual="$(shasum -a 256 "$dest" | awk '{print $1}')"
  if [[ "$actual" != "$sha" ]]; then
    echo "SHA256 mismatch for $dest: expected $sha, got $actual" >&2
    exit 1
  fi
}

REIMS_REPO="$(py_get sources.reims.repository)"
REIMS_COMMIT="$(py_get sources.reims.commit)"
PATCHER_REPO="$(py_get sources.hao_patcher.repository)"
PATCHER_COMMIT="$(py_get sources.hao_patcher.commit)"
RUNTIME_REPO="$(py_get sources.hao_runtime.repository)"
RUNTIME_COMMIT="$(py_get sources.hao_runtime.commit)"
RUNTIME_PUB_URL="$(py_get sources.hao_runtime.public_archive_url)"
RUNTIME_PUB_SHA="$(py_get sources.hao_runtime.public_archive_sha256)"

checkout_pinned() {
  local url="$1" commit="$2" dest="$3"
  git init -q "$dest"
  git -C "$dest" remote add origin "$url"
  git -C "$dest" fetch --depth=1 -q origin "$commit" || git -C "$dest" fetch -q origin "$commit"
  git -C "$dest" checkout -q --detach FETCH_HEAD
  if [[ "$(git -C "$dest" rev-parse HEAD)" != "$commit" ]]; then
    echo "Commit mismatch for $dest" >&2
    exit 1
  fi
}

checkout_pinned "$REIMS_REPO" "$REIMS_COMMIT" "$WORK/reims"
checkout_pinned "$PATCHER_REPO" "$PATCHER_COMMIT" "$WORK/hao-patcher"
checkout_pinned "$RUNTIME_REPO" "$RUNTIME_COMMIT" "$WORK/hao-runtime"

echo "==> Building HaoExec.kext and hao userspace runtime/tools from hao-runtime@$RUNTIME_COMMIT"
bash "$WORK/hao-runtime/kext/build.sh" "$WORK/built-kexts" 13.0
[[ -d "$WORK/built-kexts/HaoExec.kext/Contents/MacOS" ]]
make -C "$WORK/hao-runtime" B="$WORK/hao-runtime/build-27" HAO_LIBDIR="/usr/lib/hao" all

mkdir -p "$WORK/downloads"
LILU_URL="$(py_get kexts.Lilu.url)"
LILU_SHA="$(py_get kexts.Lilu.sha256)"
LILU_FILE="$(py_get kexts.Lilu.file)"
fetch_checked "$LILU_URL" "$LILU_SHA" "$WORK/downloads/$LILU_FILE"

RE_URL="$(py_get kexts.RestrictEvents.url)"
RE_SHA="$(py_get kexts.RestrictEvents.sha256)"
RE_FILE="$(py_get kexts.RestrictEvents.file)"
fetch_checked "$RE_URL" "$RE_SHA" "$WORK/downloads/$RE_FILE"

CF_URL="$(py_get kexts.CryptexFixup.url)"
CF_SHA="$(py_get kexts.CryptexFixup.sha256)"
CF_FILE="$(py_get kexts.CryptexFixup.file)"
fetch_checked "$CF_URL" "$CF_SHA" "$WORK/downloads/$CF_FILE"

RUNTIME_PUB_TGZ="$WORK/downloads/hao-runtime-26B131-public.tar.gz"
fetch_checked "$RUNTIME_PUB_URL" "$RUNTIME_PUB_SHA" "$RUNTIME_PUB_TGZ"

unpack_kext() {
  local zip="$1" name="$2" dest="$3"
  local tmp="$WORK/unpack-$name"
  rm -rf "$tmp"
  mkdir -p "$tmp"
  ditto -x -k "$zip" "$tmp"
  local found
  found="$(find "$tmp" -maxdepth 3 -name "$name.kext" -type d | head -n1)"
  [[ -n "$found" ]] || { echo "Kext $name.kext missing in $zip" >&2; exit 1; }
  ditto --norsrc --noextattr --noacl "$found" "$dest/$name.kext"
}

echo "==> Staging GoldenGateOpenCorePack (open-source kexts + kc-binder + ReimsGraphics overlay)"
OC_PACK="$WORK/oc-pack"
mkdir -p "$OC_PACK/kexts" "$OC_PACK/kc-binder" "$OC_PACK/tools"

ditto --norsrc --noextattr --noacl "$WORK/built-kexts/HaoExec.kext" "$OC_PACK/kexts/HaoExec.kext"
cp "$WORK/hao-runtime/kext/stamp_identity.py" "$OC_PACK/tools/stamp_identity.py"
unpack_kext "$WORK/downloads/$LILU_FILE" "Lilu" "$OC_PACK/kexts"
unpack_kext "$WORK/downloads/$RE_FILE" "RestrictEvents" "$OC_PACK/kexts"
unpack_kext "$WORK/downloads/$CF_FILE" "CryptexFixup" "$OC_PACK/kexts"

for gk in Graft.kext ReimsGraphics.kext RgfxGate.kext; do
  ditto --norsrc --noextattr --noacl "$WORK/reims/guest/prebuilt/$gk" "$OC_PACK/kexts/$gk"
done
python3 -I "$ROOT/tools/rgfx_pointer_fix.py" --kexts-dir "$OC_PACK/kexts"

ditto "$WORK/hao-patcher/tools/kc-binder/src" "$OC_PACK/kc-binder/src"
ditto "$WORK/hao-patcher/tools/kc-binder/recipes" "$OC_PACK/kc-binder/recipes"
ditto "$WORK/hao-patcher/tools/kc-binder/blobs" "$OC_PACK/kc-binder/blobs"
mkdir -p "$OC_PACK/kc-binder/profiles/26B131"
cp "$WORK/hao-patcher/tools/kernel-fixes/profiles/26B131/kc-recipe.json" "$OC_PACK/kc-binder/profiles/26B131/kc-recipe.json"
cp "$WORK/hao-patcher/patches/hao-opencore/src/repairs.py" "$OC_PACK/kc-binder/repairs.py"
cp "$WORK/hao-patcher/patches/hao-opencore/src/amfi_dyld.py" "$OC_PACK/kc-binder/amfi_dyld.py"

python3 - "$OC_PACK" "$PINS" <<'PY'
import hashlib, json, sys
from pathlib import Path
root = Path(sys.argv[1])
pins = json.loads(Path(sys.argv[2]).read_text())
files = {
    p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
    for p in sorted(root.rglob('*')) if p.is_file()
}
manifest = {
    'schema': 1,
    'id': pins['id'],
    'build': pins['golden_gate']['build'],
    'darwin_version': pins['golden_gate']['darwin_version'],
    'sources': {
        'hao_runtime': pins['sources']['hao_runtime'],
        'hao_patcher': pins['sources']['hao_patcher'],
        'reims': pins['sources']['reims'],
    },
    'files': files,
}
(root / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
PY

OC_ZIP_NAME="$(py_get oc_pack_asset)"
(cd "$OC_PACK" && ditto -c -k --norsrc --noextattr "$OC_PACK" "$OUT_DIR/$OC_ZIP_NAME")
(cd "$OUT_DIR" && shasum -a 256 "$OC_ZIP_NAME" > "$OC_ZIP_NAME.sha256")

echo "==> Building open-source ours artifacts in hao-patcher"
BUILD_STORE="$WORK/ours-artifacts"
mkdir -p "$BUILD_STORE" "$BUILD_STORE/display_state_shim" "$BUILD_STORE/ws" "$BUILD_STORE/cs" "$BUILD_STORE/codeid" "$BUILD_STORE/ripatch" "$BUILD_STORE/oclp_source" "$WORK/ours-bin"
python3 -I "$WORK/hao-patcher/tools/display-state-shim/display-state-shim" --out "$BUILD_STORE/display_state_shim/built"
python3 -I "$WORK/hao-patcher/patches/golden-gate-windowserver-filter/make" "$BUILD_STORE/ws"
python3 -I "$WORK/hao-patcher/patches/golden-gate-corespotlight-compat/make" "$BUILD_STORE/cs"
python3 - "$WORK/hao-patcher/patches/golden-gate-userspace/src/corewifi" "$BUILD_STORE/corewifi" <<'PY'
import runpy, sys
from pathlib import Path
mod = runpy.run_path(str(Path(sys.argv[1]) / 'make'))
out = Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)
mod['build'](out)
PY
python3 -I "$WORK/hao-patcher/patches/golden-gate-userspace/src/codeid/make" "$BUILD_STORE/codeid" --hao-runtime "$WORK/hao-runtime"
python3 -I "$WORK/hao-patcher/pipeline/unpack/pristine-tools/build-fl" "$BUILD_STORE/fl"
python3 -I "$WORK/hao-patcher/pipeline/unpack/build-tools" ripatch "$BUILD_STORE/ripatch/built"
OCLP_UPSTREAM="https://github.com/dortania/OpenCore-Legacy-Patcher"
python3 -I "$WORK/hao-patcher/pipeline/unpack/build-tools" oclp-source-rebuild "$BUILD_STORE/oclp_source/built" --upstream "$OCLP_UPSTREAM"

if [[ "$BUILD_KERNEL_REPAIRS" != "0" ]]; then
  echo "==> Streaming temporary Apple 26B131/25G342 inputs to compile open-source IntelCommpage.kext (deleted before packing)"
  APPLE_TMP="$WORK/apple-tmp"
  mkdir -p "$APPLE_TMP" "$APPLE_TMP/mnt-sys" "$APPLE_TMP/mnt-ros" "$APPLE_TMP/mnt-kdk"
  cleanup_apple_tmp() {
    hdiutil detach "$APPLE_TMP/mnt-sys" >/dev/null 2>&1 || true
    hdiutil detach "$APPLE_TMP/mnt-ros" >/dev/null 2>&1 || true
    hdiutil detach "$APPLE_TMP/mnt-kdk" >/dev/null 2>&1 || true
  }
  trap cleanup_apple_tmp EXIT

  IPSW_URL="$(py_get golden_gate.ipsw_url)"
  KDK_URL="$(py_get golden_gate.donor_kdk_url)"
  KDK_SHA="$(py_get golden_gate.donor_kdk_sha256)"
  IPSW_TOOL_URL="$(py_get ipsw_tool.macos.url)"
  IPSW_TOOL_SHA="$(py_get ipsw_tool.macos.sha256)"
  fetch_checked "$IPSW_TOOL_URL" "$IPSW_TOOL_SHA" "$APPLE_TMP/ipsw.tar.gz"
  tar -xzf "$APPLE_TMP/ipsw.tar.gz" -C "$APPLE_TMP" ipsw
  export PATH="$APPLE_TMP:$PATH"

  # Stream filesystem.dmg first, copy only the thin x86_64 kernel, verify its SHA-256, and free the ~11 GiB DMG immediately
  python3 -I "$ROOT/tools/stream_ipsw_role.py" \
    --patcher "$WORK/hao-patcher" \
    --ipsw "$IPSW_URL" \
    --board j293ap \
    --role filesystem \
    --ipsw-tool "$APPLE_TMP/ipsw" \
    --out "$APPLE_TMP/filesystem.dmg"
  hdiutil attach -readonly -nobrowse -mountpoint "$APPLE_TMP/mnt-sys" "$APPLE_TMP/filesystem.dmg"
  FOUND_KERN="$(find "$APPLE_TMP/mnt-sys" -maxdepth 5 -path '*/System/Library/Kernels/kernel' | head -n1)"
  [[ -n "$FOUND_KERN" && -f "$FOUND_KERN" ]] || { echo "Missing System/Library/Kernels/kernel in filesystem.dmg" >&2; exit 1; }
  SYS_KERN="$APPLE_TMP/kernel"
  cp "$FOUND_KERN" "$SYS_KERN"
  hdiutil detach "$APPLE_TMP/mnt-sys"
  rm -f "$APPLE_TMP/filesystem.dmg"

  EXPECTED_KERN_SHA="$(python3 -c "import json, sys; print(json.load(open(sys.argv[1]))['kernel']['sha256'])" "$WORK/hao-patcher/tools/kernel-fixes/profiles/26B131/profile.json")"
  ACTUAL_KERN_SHA="$(shasum -a 256 "$SYS_KERN" | awk '{print $1}')"
  if [[ "$ACTUAL_KERN_SHA" != "$EXPECTED_KERN_SHA" ]]; then
    echo "Kernel SHA256 mismatch: expected $EXPECTED_KERN_SHA, got $ACTUAL_KERN_SHA" >&2
    exit 1
  fi

  # Fetch and expand Tahoe 25G342 KDK before streaming ~6.5 GiB rosetta.dmg to minimize peak runner disk usage
  fetch_checked "$KDK_URL" "$KDK_SHA" "$APPLE_TMP/kdk.dmg"
  hdiutil attach -readonly -nobrowse -mountpoint "$APPLE_TMP/mnt-kdk" "$APPLE_TMP/kdk.dmg"
  KDK_DIR="$(find "$APPLE_TMP/mnt-kdk" -maxdepth 4 -type d -name '*.kdk' | head -n1 || true)"
  if [[ -z "$KDK_DIR" ]]; then
    KDK_PKG="$APPLE_TMP/mnt-kdk/KernelDebugKit.pkg"
    if [[ ! -f "$KDK_PKG" ]]; then
      KDK_PKG="$(find "$APPLE_TMP/mnt-kdk" -maxdepth 2 -type f -name '*.pkg' | head -n1 || true)"
    fi
    [[ -n "$KDK_PKG" && -f "$KDK_PKG" ]] || { echo "Missing *.kdk or *.pkg in kdk.dmg" >&2; exit 1; }
    echo "==> Expanding KDK package $(basename "$KDK_PKG")"
    df -h "$APPLE_TMP"
    pkgutil --expand-full "$KDK_PKG" "$APPLE_TMP/kdk-exp"
    hdiutil detach "$APPLE_TMP/mnt-kdk"
    rm -f "$APPLE_TMP/kdk.dmg"
    if [[ -d "$APPLE_TMP/kdk-exp/KDK.pkg/Payload/System/Library/Extensions" ]]; then
      KDK_DIR="$APPLE_TMP/kdk-exp/KDK.pkg/Payload"
    else
      KDK_EXT="$(find "$APPLE_TMP/kdk-exp" -maxdepth 6 -type d -path '*/System/Library/Extensions' | head -n1 || true)"
      [[ -n "$KDK_EXT" ]] || { echo "Missing System/Library/Extensions in expanded KDK pkg" >&2; exit 1; }
      KDK_DIR="$(cd "$KDK_EXT/../../.." && pwd)"
    fi
  fi

  python3 -I "$WORK/hao-patcher/tools/kernel-fixes/kernel-fixes" kdk-donors "$KDK_DIR" "$APPLE_TMP/kdk-donors" --build 25G342
  hdiutil detach "$APPLE_TMP/mnt-kdk" >/dev/null 2>&1 || true
  rm -rf "$APPLE_TMP/kdk.dmg" "$APPLE_TMP/kdk-exp"

  # Stream rosetta.dmg for the x86_64 dyld shared cache
  python3 -I "$ROOT/tools/stream_ipsw_role.py" \
    --patcher "$WORK/hao-patcher" \
    --ipsw "$IPSW_URL" \
    --board j293ap \
    --role rosetta \
    --ipsw-tool "$APPLE_TMP/ipsw" \
    --out "$APPLE_TMP/rosetta.dmg"
  hdiutil attach -readonly -nobrowse -mountpoint "$APPLE_TMP/mnt-ros" "$APPLE_TMP/rosetta.dmg"
  ROS_DSC="$(find "$APPLE_TMP/mnt-ros" -maxdepth 5 -path '*/dyld_shared_cache_x86_64' | head -n1)"
  [[ -n "$ROS_DSC" && -f "$ROS_DSC" ]] || { echo "Missing dyld_shared_cache_x86_64 in rosetta.dmg" >&2; exit 1; }

  # Build a minimal valid x86_64 MH_FILESET bootstrap BootKC wrapping the 26B131 kernel + Tahoe 25G342 IOSurface & Sandbox
  BOOT_KC="$APPLE_TMP/bootstrap-BootKernelExtensions.kc"
  python3 -I "$ROOT/tools/make_bootstrap_kc.py" \
    --kernel "$SYS_KERN" \
    --iosurface "$APPLE_TMP/kdk-donors/IOSurface" \
    --sandbox "$APPLE_TMP/kdk-donors/Sandbox" \
    --out "$BOOT_KC"

  python3 -I "$WORK/hao-patcher/tools/kernel-fixes/kernel-fixes" complete-profile \
    --profile "$WORK/hao-patcher/tools/kernel-fixes/profiles/26B131" \
    --kernel "$SYS_KERN" --boot-kc "$BOOT_KC" --dyld-cache "$ROS_DSC" \
    --donor-sandbox "$APPLE_TMP/kdk-donors/Sandbox" \
    --donor-iosurface "$APPLE_TMP/kdk-donors/IOSurface" \
    --out "$APPLE_TMP/profile-26B131"
  python3 -I "$WORK/hao-patcher/tools/kernel-fixes/kernel-fixes" commpage-kext \
    --profile "$APPLE_TMP/profile-26B131" \
    --kernel "$SYS_KERN" --boot-kc "$BOOT_KC" --dyld-cache "$ROS_DSC" \
    --donor-amfi "$APPLE_TMP/kdk-donors/AppleMobileFileIntegrity" \
    --donor-sandbox "$APPLE_TMP/kdk-donors/Sandbox" \
    --donor-endpoint "$APPLE_TMP/kdk-donors/EndpointSecurity" \
    --out "$BUILD_STORE/commpage"
  python3 -I "$WORK/hao-patcher/tools/kernel-fixes/kernel-fixes" build-repairs \
    --capture "$APPLE_TMP/profile-26B131/early-vm.json" \
    --boot-kc "$BOOT_KC" \
    --commpage-artifact "$BUILD_STORE/commpage" \
    --output "$BUILD_STORE/kernel_repair_efi"
  python3 -I "$WORK/hao-patcher/patches/hao-opencore/src/repair_binding.py" profile \
    --artifact "$BUILD_STORE/kernel_repair_efi" \
    --boot-kc "$BOOT_KC" \
    --metadata-kc "$BOOT_KC" \
    --abi-header "$BUILD_STORE/commpage/build/commpage_abi.hpp" \
    --output "$BUILD_STORE/kernel_repair_binding"

  # Self-check both binder and binder-only (guest kc-binder fallback) modes before packing
  echo "==> Verifying kernel repairs with hao-opencore repair_binding.py + kc_bind.py"
  python3 -I "$WORK/hao-patcher/tools/kc-binder/src/stage.py" "$APPLE_TMP/kc-binder-stage"
  python3 -I "$WORK/hao-patcher/patches/hao-opencore/src/repair_binding.py" bind \
    --profile "$BUILD_STORE/kernel_repair_binding/profile.json" \
    --artifact "$BUILD_STORE/kernel_repair_efi" \
    --boot-kc "$BOOT_KC" \
    --output "$APPLE_TMP/row-bound"
  python3 -I "$WORK/hao-patcher/patches/hao-opencore/src/kc_bind.py" \
    --binder "$APPLE_TMP/kc-binder-stage" \
    --boot-kc "$BOOT_KC" \
    --row "$BUILD_STORE/kernel_repair_efi" \
    --profile "$BUILD_STORE/kernel_repair_binding/profile.json" \
    --abi-header "$BUILD_STORE/commpage/build/commpage_abi.hpp" \
    --row-bound "$APPLE_TMP/row-bound" \
    --out "$APPLE_TMP/kc-bound" \
    --record "$APPLE_TMP/kc-binder.json"
  python3 -I "$WORK/hao-patcher/patches/hao-opencore/src/kc_bind.py" \
    --binder "$APPLE_TMP/kc-binder-stage" \
    --boot-kc "$BOOT_KC" \
    --row "$BUILD_STORE/kernel_repair_efi" \
    --profile "$BUILD_STORE/kernel_repair_binding/profile.json" \
    --abi-header "$BUILD_STORE/commpage/build/commpage_abi.hpp" \
    --row-bound "" \
    --out "$APPLE_TMP/kc-bound-only" \
    --record "$APPLE_TMP/kc-binder-only.json"

  # Strip runner-local build metadata & object intermediates before staging into public kit
  rm -f "$BUILD_STORE/kernel_repair_binding/build.json"
  COMMPAGE_ABI_KEEP="$APPLE_TMP/commpage_abi.hpp"
  cp "$BUILD_STORE/commpage/build/commpage_abi.hpp" "$COMMPAGE_ABI_KEEP"
  rm -rf "$BUILD_STORE/commpage"
  mkdir -p "$BUILD_STORE/commpage/build"
  cp "$COMMPAGE_ABI_KEEP" "$BUILD_STORE/commpage/build/commpage_abi.hpp"

  cleanup_apple_tmp
  trap - EXIT
  rm -rf "$APPLE_TMP"
fi

echo "==> Staging GoldenGateKit-macos.tar.gz (zero proprietary Apple files)"
KIT="$WORK/kit"
mkdir -p "$KIT/hao-patcher" "$KIT/hao-runtime" "$KIT/hao-runtime-tools" "$KIT/reims-graphics/kexts" "$KIT/downloads" "$KIT/ours"
rsync -a --exclude='.git' --exclude='store' "$WORK/hao-patcher/" "$KIT/hao-patcher/"
printf '{"commit": "%s", "source": "%s"}\n' "$PATCHER_COMMIT" "$PATCHER_REPO" > "$KIT/hao-patcher/.hao-source"

rsync -a --exclude='.git' --exclude='build' --exclude='build-27' "$WORK/hao-runtime/" "$KIT/hao-runtime/"
ditto --norsrc --noextattr --noacl "$WORK/built-kexts/HaoExec.kext" "$KIT/hao-runtime/prebuilt/HaoExec.kext"

# Stage compiled runtime + third-party arm64 app launcher helpers (hao-watch-apps / hao-embed)
mkdir -p "$KIT/hao-runtime-tools/bin/front" "$KIT/hao-runtime-tools/lib" "$KIT/hao-runtime-tools/tools"
for f in libhao.dylib libhao_identity.dylib libhao_swift_compat.dylib hao hao-stub; do
  if [[ -f "$WORK/hao-runtime/build-27/$f" ]]; then
    cp -p "$WORK/hao-runtime/build-27/$f" "$KIT/hao-runtime-tools/bin/$f"
  fi
done
if [[ -f "$WORK/hao-runtime/build-27/front/stub.o" ]]; then
  cp -p "$WORK/hao-runtime/build-27/front/stub.o" "$KIT/hao-runtime-tools/bin/front/stub.o"
  cp -p "$WORK/hao-runtime/build-27/front/stub.o" "$KIT/hao-runtime-tools/bin/stub.o"
fi
rsync -a --exclude='__pycache__' "$WORK/hao-runtime/tools/" "$KIT/hao-runtime-tools/tools/"
if [[ -f "$ROOT/tools/guest-tools-agent.py" ]]; then
  install -m 0755 "$ROOT/tools/guest-tools-agent.py" "$KIT/hao-runtime-tools/guest-tools-agent.py"
fi

# Extract sanitized public hao-runtime archive (Apple bytes zeroed) for hao_runtime pipeline row
mkdir -p "$KIT/ours/hao_runtime_public"
tar -xzf "$RUNTIME_PUB_TGZ" -C "$KIT/ours/hao_runtime_public" --strip-components=1

cp -R "$BUILD_STORE/"* "$KIT/ours/"

if [[ "$BUILD_KERNEL_REPAIRS" != "0" ]]; then
  for req in \
    "ours/commpage/build/commpage_abi.hpp" \
    "ours/kernel_repair_efi/EFI/OC/config.plist" \
    "ours/kernel_repair_efi/EFI/OC/Kexts/IntelCommpage.kext/Contents/MacOS/IntelCommpage" \
    "ours/kernel_repair_efi/build.json" \
    "ours/kernel_repair_binding/profile.json" \
    "ours/kernel_repair_binding/metadata-review.json"
  do
    if [[ ! -f "$KIT/$req" ]]; then
      echo "Missing required kernel repair artifact in kit: $req" >&2
      exit 1
    fi
  done
fi

cp "$WORK/reims/firmware/prebuilt/ReimsGraphics.rom" "$KIT/reims-graphics/ReimsGraphics.rom"
cp "$WORK/reims/guest/prebuilt/set.toml" "$KIT/reims-graphics/set.toml"
for gk in Graft.kext ReimsGraphics.kext RgfxGate.kext; do
  ditto --norsrc --noextattr --noacl "$WORK/reims/guest/prebuilt/$gk" "$KIT/reims-graphics/kexts/$gk"
done
python3 -I "$ROOT/tools/rgfx_pointer_fix.py" --kexts-dir "$KIT/reims-graphics/kexts"
cp "$ROOT/tools/rgfx_pointer_fix.py" "$KIT/reims-graphics/rgfx_pointer_fix.py"
cp "$WORK/downloads/"*.zip "$KIT/downloads/"
cp "$PINS" "$KIT/pins.json"

# Guard against accidental Apple payloads
if find "$KIT" "$OC_PACK" -iname 'apfs.efi' -o -iname '*.ipsw' -o -iname 'BootKernelExtensions*' -o -iname 'InstallAssistant*' -o -iname '*.dmg' | grep -q .; then
  echo "Refusing to package proprietary Apple files in public release!" >&2
  exit 1
fi

KIT_NAME="$(py_get kit_asset)"
tar -C "$KIT" -czf "$OUT_DIR/$KIT_NAME" .
(cd "$OUT_DIR" && shasum -a 256 "$KIT_NAME" > "$KIT_NAME.sha256")

ls -lh "$OUT_DIR"
