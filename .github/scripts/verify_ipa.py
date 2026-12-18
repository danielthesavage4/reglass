#!/usr/bin/env python3
"""Verify an unsigned ReGlass IPA before it is handed to Sideloadly.

Checks structure, bundle IDs, the iOS 27 deployment target, the widget extension, the permission strings and
background modes, that every Mach-O is an arm64 *device* binary for iOS (not the simulator) with the right minimum
OS, that nothing is cryptographically signed, and that NO credentials or signing material are inside.
Exits non-zero if anything fails; prints a summary either way.

Usage: verify_ipa.py ReGlass-unsigned.ipa --bundle-id com.yourname.reglass
Standard library only, so it also runs on Windows.
"""
import argparse
import hashlib
import plistlib
import struct
import sys
import zipfile

REQUIRED_BACKGROUND_MODES = {"audio", "bluetooth-central", "remote-notification"}
REQUIRED_USAGE_KEYS = [
    "NSBluetoothAlwaysUsageDescription",
    "NSAlarmKitUsageDescription",
    "NSCalendarsFullAccessUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSSpeechRecognitionUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSAppleMusicUsageDescription",
]
META_TOKEN_KEYS = ["ReGlassMetaHwToken", "ReGlassMetaArToken", "ReGlassMetaFrlToken"]
FORBIDDEN_SUFFIXES = ("embedded.mobileprovision", "bloks-functions.txt", "secrets.xcconfig", "local.xcconfig")

# Mach-O constants
CPU_ARM64 = 0x0100000C
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
MH_EXECUTE = 2
LC_CODE_SIGNATURE = 0x1D
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_IPHONEOS = 0x25
LEGACY_NON_IOS_MIN = {0x24: "macOS", 0x2F: "tvOS", 0x30: "watchOS"}
PLATFORM_IOS = 2
PLATFORM_NAMES = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS", 6: "Mac Catalyst",
                  7: "iOS Simulator", 8: "tvOS Simulator", 9: "watchOS Simulator", 11: "visionOS"}
# Code signature SuperBlob
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ENTITLEMENTS = 5
CSSLOT_DER_ENTITLEMENTS = 7
CSSLOT_SIGNATURESLOT = 0x10000  # CMS blob: 8 bytes when empty (ad hoc), larger when really signed
CS_ADHOC = 0x2
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_BLOBWRAPPER = 0xFADE0B01


MAX_FAT_ARCHS = 8


def macho_slices(data: bytes):
    """Return [(cpu_type, slice_bytes)] for a thin or fat Mach-O, [] if not Mach-O.
    Raises ValueError for a structurally invalid fat header (too many archs, slice outside the file)."""
    if len(data) < 8:
        return []
    if data[:4] == struct.pack("<I", MH_MAGIC_64):
        return [(struct.unpack_from("<I", data, 4)[0], data)]
    if data[:4] == struct.pack(">I", FAT_MAGIC):
        count = struct.unpack_from(">I", data, 4)[0]
        if count == 0 or count > MAX_FAT_ARCHS:
            raise ValueError(f"fat header declares {count} architectures (allowed 1-{MAX_FAT_ARCHS})")
        if 8 + 20 * count > len(data):
            raise ValueError("fat header runs past the end of the file")
        out = []
        for i in range(count):
            cpu, _sub, off, size, _align = struct.unpack_from(">IIIII", data, 8 + 20 * i)
            if size < 32 or off < 8 + 20 * count or off + size > len(data):
                raise ValueError(f"fat slice {i} lies outside the file")
            out.append((cpu, data[off:off + size]))
        return out
    return []


def inspect_slice(b: bytes):
    """File type, platform, full minimum OS (packed x.y.z) and code-signature facts of one 64-bit LE Mach-O slice."""
    info = {"filetype": struct.unpack_from("<I", b, 12)[0], "platform": None, "minos": None, "sig": None,
            "legacy": None}
    ncmds = struct.unpack_from("<I", b, 16)[0]
    off = 32
    for _ in range(min(ncmds, 4096)):
        if off + 8 > len(b):
            break
        cmd, size = struct.unpack_from("<II", b, off)
        if size < 8 or off + size > len(b):
            break
        if cmd == LC_BUILD_VERSION and size >= 20:
            platform, minos = struct.unpack_from("<II", b, off + 8)
            info["platform"], info["minos"] = platform, minos
        elif cmd == LC_VERSION_MIN_IPHONEOS and size >= 16:
            info["legacy"] = "iOS"
            info["minos"] = struct.unpack_from("<I", b, off + 8)[0]
        elif cmd in LEGACY_NON_IOS_MIN:
            info["legacy"] = LEGACY_NON_IOS_MIN[cmd]
        elif cmd == LC_CODE_SIGNATURE and size >= 16:
            dataoff, datasize = struct.unpack_from("<II", b, off + 8)
            info["sig"] = parse_signature(b[dataoff:dataoff + datasize])
        off += size
    return info


def parse_signature(blob: bytes):
    """Structurally validate an embedded-signature SuperBlob. `valid` is False on ANY structural problem
    (bad magic, declared length beyond the data, slot or sub-blob out of bounds, wrong CodeDirectory/CMS magic,
    duplicate slots), so malformed signatures can never be mistaken for ad hoc ones."""
    sig = {"adhoc": False, "cms_len": 0, "entitlements": False, "valid": False, "has_cd": False, "why": ""}
    if len(blob) < 12 or struct.unpack_from(">I", blob, 0)[0] != CSMAGIC_EMBEDDED_SIGNATURE:
        sig["why"] = "bad SuperBlob magic or size"
        return sig
    total, count = struct.unpack_from(">II", blob, 4)
    if total < 12 or total > len(blob):
        sig["why"] = "declared length outside the data"
        return sig
    if count > 32 or 12 + 8 * count > total:
        sig["why"] = "slot table outside the SuperBlob"
        return sig
    seen = set()
    for i in range(count):
        slot, offset = struct.unpack_from(">II", blob, 12 + 8 * i)
        if slot in seen:
            sig["why"] = f"duplicate slot {slot:#x}"
            return sig
        seen.add(slot)
        if offset < 12 + 8 * count or offset + 8 > total:
            sig["why"] = f"slot {slot:#x} starts outside the SuperBlob"
            return sig
        magic, length = struct.unpack_from(">II", blob, offset)
        if length < 8 or offset + length > total:
            sig["why"] = f"slot {slot:#x} runs outside the SuperBlob"
            return sig
        if slot == CSSLOT_CODEDIRECTORY:
            if magic != CSMAGIC_CODEDIRECTORY or length < 16:
                sig["why"] = "CodeDirectory has the wrong magic or is too short"
                return sig
            sig["has_cd"] = True
            sig["adhoc"] = bool(struct.unpack_from(">I", blob, offset + 12)[0] & CS_ADHOC)
        elif slot == CSSLOT_SIGNATURESLOT:
            if magic != CSMAGIC_BLOBWRAPPER:
                sig["why"] = "CMS slot has the wrong magic"
                return sig
            sig["cms_len"] = length
        elif slot in (CSSLOT_ENTITLEMENTS, CSSLOT_DER_ENTITLEMENTS):
            sig["entitlements"] = True
    sig["valid"] = True
    return sig


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("ipa")
    ap.add_argument("--bundle-id", required=True)
    ap.add_argument("--min-os", default="27.0")
    args = ap.parse_args()
    return run(args.ipa, args.bundle_id, args.min_os)


def run(ipa, bundle_id, min_os):
    failures, warnings, notes = [], [], []
    fail = failures.append
    parts = [int(x) for x in min_os.split(".")] + [0, 0]
    expected_minos = (parts[0] << 16) | (parts[1] << 8) | parts[2]  # packed like LC_BUILD_VERSION's minos

    with open(ipa, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()

    z = zipfile.ZipFile(ipa)
    bad = z.testzip()
    if bad:
        fail(f"corrupt zip member: {bad}")
    names = z.namelist()

    apps = sorted({n.split("/")[1] for n in names if n.startswith("Payload/") and n.split("/")[1].endswith(".app")})
    if len(apps) != 1:
        fail(f"expected exactly one Payload/*.app, found {apps}")
        return report(failures, warnings, notes, digest)
    app = f"Payload/{apps[0]}"
    if any(n.startswith("__MACOSX") for n in names):
        fail("__MACOSX entries present")
    if any(not n.startswith("Payload/") for n in names):
        fail("entries outside Payload/")

    lower = [n.lower() for n in names]
    for suffix in FORBIDDEN_SUFFIXES:
        hits = [n for n in lower if n.endswith(suffix)]
        if hits:
            fail(f"forbidden file inside IPA: {hits}")
    sig_dirs = sorted({n.split("_codesignature")[0] + "_CodeSignature" for n in lower if "/_codesignature/" in n})
    if sig_dirs:
        fail(f"signing material (_CodeSignature) present in: {sig_dirs}")

    def load_plist(path):
        """The plist as a non-empty dict, or None (after recording why): never an empty stand-in."""
        try:
            raw = z.read(path)
        except KeyError:
            fail(f"missing {path}")
            return None
        try:
            d = plistlib.loads(raw)
        except Exception as exc:  # malformed plist of any kind
            fail(f"{path}: unparseable plist ({type(exc).__name__})")
            return None
        if not isinstance(d, dict) or not d:
            fail(f"{path}: empty or non-dictionary plist")
            return None
        return d

    def ver(v):
        return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"

    # Every Mach-O in the IPA: arm64 device build for iOS, not signed.
    main_executables = {}

    def check_macho(member, label, main=False):
        try:
            slices = macho_slices(z.read(member))
        except ValueError as exc:
            fail(f"{label}: invalid fat Mach-O: {exc}")
            return
        if not slices:
            fail(f"{label}: {member} is not a Mach-O 64-bit binary")
            return
        for idx, (cpu, data) in enumerate(slices):
            tag = label if len(slices) == 1 else f"{label} (slice {idx})"
            if cpu != CPU_ARM64:
                fail(f"{tag}: cpu type {hex(cpu)} is not arm64")  # every slice must be arm64, no stowaways
                continue
            if data[:4] != struct.pack("<I", MH_MAGIC_64):
                fail(f"{tag}: slice is not a 64-bit little-endian Mach-O")
                continue
            if struct.unpack_from("<I", data, 4)[0] != cpu:
                fail(f"{tag}: the slice's own header CPU {hex(struct.unpack_from('<I', data, 4)[0])} "
                     f"disagrees with the fat header ({hex(cpu)})")
                continue
            try:
                info = inspect_slice(data)
            except struct.error:
                fail(f"{tag}: truncated or malformed Mach-O header")
                continue
            if main and info["filetype"] != MH_EXECUTE:
                fail(f"{tag}: Mach-O file type {info['filetype']} is not an executable (MH_EXECUTE)")
            if info["platform"] is not None:
                if info["platform"] != PLATFORM_IOS:
                    fail(f"{tag}: Mach-O platform is {PLATFORM_NAMES.get(info['platform'], info['platform'])}, "
                         "not iOS device")
            elif info["legacy"] != "iOS":
                fail(f"{tag}: no iOS platform load command (legacy: {info['legacy']})")
            minos = info["minos"]
            if minos is None:
                fail(f"{tag}: no minimum OS in the binary")
            elif main and minos != expected_minos:
                fail(f"{tag}: binary minimum OS {ver(minos)} != {min_os}")
            elif not main and minos > expected_minos:
                fail(f"{tag}: binary minimum OS {ver(minos)} is newer than {min_os}")
            sig = info["sig"]
            if sig is None:
                notes.append(f"{tag}: arm64 iOS device binary, no signature")
                continue
            if not sig["valid"]:
                fail(f"{tag}: malformed code signature ({sig['why']})")
            elif not sig["has_cd"]:
                fail(f"{tag}: code signature has no CodeDirectory")
            elif sig["cms_len"] > 8:
                fail(f"{tag}: binary is cryptographically signed (CMS {sig['cms_len']} bytes)")
            elif not sig["adhoc"]:
                fail(f"{tag}: code signature is not ad hoc")
            else:
                notes.append(f"{tag}: arm64 iOS device binary, ad hoc/linker signature only"
                             + (" (carries entitlements)" if sig["entitlements"] else ""))

    def check_bundle_executable(bundle_path, plist, label):
        exe = plist.get("CFBundleExecutable")
        if not exe:
            fail(f"{label}: no CFBundleExecutable")
            return
        member = f"{bundle_path}/{exe}"
        try:
            info = z.getinfo(member)
        except KeyError:
            fail(f"{label}: executable {member} missing")
            return
        if not (info.external_attr >> 16) & 0o111:
            fail(f"{label}: executable bit lost in the zip")
        main_executables[member] = label
        check_macho(member, label, main=True)

    def check_platform_keys(plist, label):
        if plist.get("DTPlatformName") != "iphoneos":
            fail(f"{label}: DTPlatformName {plist.get('DTPlatformName')!r} is not iphoneos")
        if not str(plist.get("DTSDKName", "")).startswith("iphoneos"):
            fail(f"{label}: DTSDKName {plist.get('DTSDKName')!r} is not an iphoneos SDK")
        if "iPhoneOS" not in plist.get("CFBundleSupportedPlatforms", []):
            fail(f"{label}: CFBundleSupportedPlatforms {plist.get('CFBundleSupportedPlatforms')!r} lacks iPhoneOS")

    # --- the app
    p = load_plist(f"{app}/Info.plist")
    if p is None:
        return report(failures, warnings, notes, digest)
    if p.get("CFBundleIdentifier") != bundle_id:
        fail(f"app bundle id {p.get('CFBundleIdentifier')!r} != {bundle_id!r}")
    if str(p.get("MinimumOSVersion")) != min_os:
        fail(f"MinimumOSVersion {p.get('MinimumOSVersion')!r} != {min_os!r} (deployment target must stay as in the repo)")
    check_platform_keys(p, "app")
    if p.get("UIDeviceFamily") != [1]:
        warnings.append(f"UIDeviceFamily {p.get('UIDeviceFamily')!r}")
    modes = set(p.get("UIBackgroundModes", []))
    missing_modes = REQUIRED_BACKGROUND_MODES - modes
    if missing_modes:
        fail(f"missing background modes: {sorted(missing_modes)}")
    notes.append(f"background modes: {sorted(modes)}")
    for key in REQUIRED_USAGE_KEYS:
        if not str(p.get(key, "")).strip():
            fail(f"missing or empty permission string {key}")
    if p.get("NSSupportsLiveActivities") is not True:
        fail("NSSupportsLiveActivities is not true")
    for key in META_TOKEN_KEYS:
        if str(p.get(key, "")).strip():
            fail(f"{key} holds a value: credentials must not be baked into the CI build")
    check_bundle_executable(app, p, "app")

    # --- the widget extension
    appex = f"{app}/PlugIns/ReGlassWidgets.appex"
    w = load_plist(f"{appex}/Info.plist")
    if w is not None:
        if w.get("CFBundleIdentifier") != f"{bundle_id}.widgets":
            fail(f"widget bundle id {w.get('CFBundleIdentifier')!r} != {bundle_id + '.widgets'!r}")
        if w.get("NSExtension", {}).get("NSExtensionPointIdentifier") != "com.apple.widgetkit-extension":
            fail("widget extension point is not com.apple.widgetkit-extension")
        if str(w.get("MinimumOSVersion")) != min_os:
            fail(f"widget MinimumOSVersion {w.get('MinimumOSVersion')!r}")
        check_platform_keys(w, "widget")
        check_bundle_executable(appex, w, "widget")
    other_appex = sorted({n.split(".appex")[0] + ".appex" for n in names if ".appex/" in n} - {appex})
    if other_appex:
        warnings.append(f"unexpected extra extensions: {other_appex}")

    # --- any other Mach-O files (frameworks, dylibs) get the same platform/signature checks
    for member in names:
        if member.endswith("/") or member in main_executables:
            continue
        head = z.read(member)[:4]
        if head in (struct.pack("<I", MH_MAGIC_64), struct.pack(">I", FAT_MAGIC)):
            check_macho(member, f"extra Mach-O {member.removeprefix(app + '/')}")

    return report(failures, warnings, notes, digest)


def report(failures, warnings, notes, digest):
    print(f"sha256 {digest}")
    for n in notes:
        print(f"  ok    {n}")
    for w in warnings:
        print(f"  WARN  {w}")
    for f in failures:
        print(f"  FAIL  {f}")
    print("RESULT:", "FAILED" if failures else "PASSED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
