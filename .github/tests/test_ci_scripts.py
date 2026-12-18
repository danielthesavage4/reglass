#!/usr/bin/env python3
"""Self-tests for verify_ipa.py and check_build_settings.py. Standard library only; run directly:

    python3 .github/tests/test_ci_scripts.py

Builds tiny but structurally real Mach-O binaries (build-version and code-signature load commands) and synthetic
IPAs, then checks that the good IPA passes and every deliberately broken one fails for the right reason.
"""
import contextlib
import importlib.util
import io
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


verify = load("verify_ipa")
settings_check = load("check_build_settings")

BID = "com.test.reglass"
ARM64 = 0x0100000C
X86_64 = 0x01000007


# ---------------------------------------------------------------- Mach-O and signature builders
def signature(kind):
    """kind: None | 'linker' (ad hoc, empty CMS) | 'adhoc_ents' | 'real' (non-empty CMS) | 'garbage' (not a
    SuperBlob) | 'nocd' (SuperBlob without CodeDirectory) | 'notadhoc' (CodeDirectory without the ad hoc flag)."""
    if kind is None:
        return b""
    if kind == "garbage":
        return b"\x00" * 64

    def blob(magic, payload):
        return struct.pack(">II", magic, 8 + len(payload)) + payload

    flags = 0x20002 if kind in ("linker", "adhoc_ents") else 0
    code_dir = struct.pack(">IIII", 0xFADE0C02, 44, 0x20400, flags) + b"\0" * 28
    if kind == "badcdmagic":
        code_dir = b"\xde\xad\xbe\xef" + code_dir[4:]
    slots = [] if kind == "nocd" else [(0, code_dir)]
    if kind == "dupcd":
        slots.append((0, code_dir))
    if kind == "slotoob":
        slots.append((3, None))  # a slot whose offset points far outside the blob
    if kind == "adhoc_ents":
        slots.append((7, blob(0xFADE7172, b"\0" * 8)))
    slots.append((0x10000, blob(0xFADE0B01, b"\xAA" * 64 if kind == "real" else b"")))
    head = 12 + 8 * len(slots)
    index, body, pos = b"", b"", head
    for slot, data in slots:
        if data is None:
            index += struct.pack(">II", slot, 99999)
            continue
        index += struct.pack(">II", slot, pos)
        body += data
        pos += len(data)
    declared = head + len(body) + (100 if kind == "lenmismatch" else 0)
    return struct.pack(">III", 0xFADE0CC0, declared, len(slots)) + index + body


def macho(cpu=ARM64, platform=2, minos_major=27, minos_minor=0, sig=None, legacy=None, filetype=2):
    cmds = b""
    minos = (minos_major << 16) | (minos_minor << 8)
    if legacy:  # LC_VERSION_MIN_IPHONEOS instead of LC_BUILD_VERSION
        cmds += struct.pack("<IIII", 0x25, 16, minos, minos)
    else:
        cmds += struct.pack("<IIIIII", 0x32, 24, platform, minos, minos, 0)
    sig_bytes = signature(sig)
    ncmds = 1 + (1 if sig_bytes else 0)
    sig_off = 32 + len(cmds) + (16 if sig_bytes else 0)
    if sig_bytes:
        cmds += struct.pack("<IIII", 0x1D, 16, sig_off, len(sig_bytes))
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cpu, 0, filetype, ncmds, len(cmds), 0, 0)
    return header + cmds + sig_bytes


def fat(*slices):
    head = struct.pack(">II", 0xCAFEBABE, len(slices))
    off = 8 + 20 * len(slices)
    body = b""
    for cpu, data in slices:
        head += struct.pack(">IIIII", cpu, 0, off + len(body), len(data), 14)
        body += data
    return head + body


# ---------------------------------------------------------------- IPA builder
PERMS = ["NSBluetoothAlwaysUsageDescription", "NSAlarmKitUsageDescription", "NSCalendarsFullAccessUsageDescription",
         "NSMicrophoneUsageDescription", "NSSpeechRecognitionUsageDescription", "NSLocationWhenInUseUsageDescription",
         "NSLocationAlwaysAndWhenInUseUsageDescription", "NSAppleMusicUsageDescription"]


def app_plist(**over):
    d = {"CFBundleIdentifier": BID, "CFBundleExecutable": "ReGlass", "MinimumOSVersion": "27.0",
         "DTPlatformName": "iphoneos", "DTSDKName": "iphoneos27.0", "CFBundleSupportedPlatforms": ["iPhoneOS"],
         "UIDeviceFamily": [1], "UIBackgroundModes": ["audio", "bluetooth-central", "remote-notification"],
         "NSSupportsLiveActivities": True, "ReGlassMetaHwToken": "", "ReGlassMetaArToken": "", "ReGlassMetaFrlToken": ""}
    d.update({k: "x" for k in PERMS})
    d.update(over)
    return {k: v for k, v in d.items() if v is not None}


def widget_plist(**over):
    d = {"CFBundleIdentifier": BID + ".widgets", "CFBundleExecutable": "ReGlassWidgets", "MinimumOSVersion": "27.0",
         "DTPlatformName": "iphoneos", "DTSDKName": "iphoneos27.0", "CFBundleSupportedPlatforms": ["iPhoneOS"],
         "NSExtension": {"NSExtensionPointIdentifier": "com.apple.widgetkit-extension"}}
    d.update(over)
    return d


def make_ipa(path, app=None, widget=None, app_bin=None, widget_bin=None, extra=(), noexec=False, widget_present=True):
    z = zipfile.ZipFile(path, "w")

    def add(name, data, mode=0o755):
        i = zipfile.ZipInfo(name)
        i.external_attr = (0o100000 | mode) << 16
        z.writestr(i, data)

    add("Payload/ReGlass.app/Info.plist", plistlib.dumps(app if app is not None else app_plist(), fmt=plistlib.FMT_BINARY), 0o644)
    add("Payload/ReGlass.app/ReGlass", app_bin if app_bin is not None else macho(), 0o644 if noexec else 0o755)
    if widget_present:
        base = "Payload/ReGlass.app/PlugIns/ReGlassWidgets.appex/"
        add(base + "Info.plist", plistlib.dumps(widget if widget is not None else widget_plist()), 0o644)
        add(base + "ReGlassWidgets", widget_bin if widget_bin is not None else macho())
    for name, data in extra:
        add(name, data)
    z.close()


class VerifyIpa(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ipa = str(Path(self.tmp.name) / "t.ipa")

    def tearDown(self):
        self.tmp.cleanup()

    def result(self, **kw):
        make_ipa(self.ipa, **kw)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = verify.run(self.ipa, BID, "27.0")
        return code, buf.getvalue()

    def assertFails(self, needle, **kw):
        code, out = self.result(**kw)
        self.assertEqual(code, 1, out)
        self.assertIn(needle, out)

    # --- passes
    def test_good_ipa_passes(self):
        code, out = self.result()
        self.assertEqual(code, 0, out)

    def test_linker_signed_binaries_pass(self):
        code, out = self.result(app_bin=macho(sig="linker"), widget_bin=macho(sig="linker"))
        self.assertEqual(code, 0, out)

    def test_adhoc_with_entitlements_passes(self):
        code, out = self.result(app_bin=macho(sig="adhoc_ents"))
        self.assertEqual(code, 0, out)

    def test_fat_binary_of_clean_arm64_slices_passes(self):
        code, out = self.result(app_bin=fat((ARM64, macho()), (ARM64, macho(sig="linker"))))
        self.assertEqual(code, 0, out)

    def test_legacy_ios_version_min_passes(self):
        code, out = self.result(widget_bin=macho(legacy=True))
        self.assertEqual(code, 0, out)

    # --- original negatives
    def test_wrong_min_os_plist(self):
        self.assertFails("MinimumOSVersion", app=app_plist(MinimumOSVersion="26.0"))

    def test_token_baked_in(self):
        self.assertFails("credentials must not be baked", app=app_plist(ReGlassMetaHwToken="HW|abc"))

    def test_bloks_table_inside(self):
        self.assertFails("forbidden file", extra=[("Payload/ReGlass.app/bloks-functions.txt", b"x")])

    def test_provisioning_profile_inside(self):
        self.assertFails("forbidden file", extra=[("Payload/ReGlass.app/embedded.mobileprovision", b"x")])

    def test_widget_missing(self):
        self.assertFails("missing", widget_present=False)

    def test_widget_wrong_bundle_id(self):
        self.assertFails("widget bundle id", widget=widget_plist(CFBundleIdentifier=BID + ".widget"))

    def test_x86_binary(self):
        self.assertFails("is not arm64", app_bin=macho(cpu=X86_64))

    def test_executable_bit_lost(self):
        self.assertFails("executable bit", noexec=True)

    def test_missing_permission_string(self):
        self.assertFails("NSBluetoothAlwaysUsageDescription", app=app_plist(NSBluetoothAlwaysUsageDescription=None))

    def test_missing_bluetooth_background_mode(self):
        self.assertFails("bluetooth-central", app=app_plist(UIBackgroundModes=["audio", "remote-notification"]))

    # --- new negatives from the Codex review
    def test_missing_remote_notification_mode(self):
        self.assertFails("remote-notification", app=app_plist(UIBackgroundModes=["audio", "bluetooth-central"]))

    def test_signed_widget_binary(self):
        self.assertFails("cryptographically signed", widget_bin=macho(sig="real"))

    def test_signed_app_binary(self):
        self.assertFails("cryptographically signed", app_bin=macho(sig="real"))

    def test_codesignature_directory_in_widget(self):
        self.assertFails("_CodeSignature",
                         extra=[("Payload/ReGlass.app/PlugIns/ReGlassWidgets.appex/_CodeSignature/CodeResources", b"x")])

    def test_simulator_app_binary(self):
        self.assertFails("iOS Simulator", app_bin=macho(platform=7))

    def test_simulator_widget_binary(self):
        self.assertFails("iOS Simulator", widget_bin=macho(platform=7))

    def test_macos_platform_binary(self):
        self.assertFails("not iOS device", app_bin=macho(platform=1))

    def test_widget_simulator_plist(self):
        self.assertFails("DTPlatformName",
                         widget=widget_plist(DTPlatformName="iphonesimulator", DTSDKName="iphonesimulator27.0"))

    def test_binary_minimum_os_mismatch(self):
        self.assertFails("binary minimum OS 26", widget_bin=macho(minos_major=26))

    def test_extra_simulator_framework(self):
        self.assertFails("iOS Simulator",
                         extra=[("Payload/ReGlass.app/Frameworks/X.framework/X", macho(platform=7))])


    # --- regressions from Codex review 2
    def test_fat_second_slice_signed(self):
        self.assertFails("cryptographically signed", app_bin=fat((ARM64, macho()), (ARM64, macho(sig="real"))))

    def test_fat_second_slice_simulator(self):
        self.assertFails("iOS Simulator", app_bin=fat((ARM64, macho()), (ARM64, macho(platform=7))))

    def test_fat_with_x86_stowaway(self):
        self.assertFails("is not arm64", app_bin=fat((ARM64, macho()), (X86_64, macho(cpu=X86_64))))

    def test_malformed_signature_rejected(self):
        self.assertFails("malformed code signature", app_bin=macho(sig="garbage"))

    def test_signature_without_codedirectory(self):
        self.assertFails("no CodeDirectory", widget_bin=macho(sig="nocd"))

    def test_signature_not_adhoc(self):
        self.assertFails("not ad hoc", widget_bin=macho(sig="notadhoc"))

    def test_empty_widget_plist_rejected(self):
        self.assertFails("empty or non-dictionary plist", widget={})

    def test_garbage_widget_plist_rejected(self):
        make_ipa(self.ipa, extra=[])
        # rewrite the widget plist with garbage bytes
        import shutil
        src, dst = self.ipa, self.ipa + ".2"
        with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename.endswith("ReGlassWidgets.appex/Info.plist"):
                    data = b"not a plist"
                zout.writestr(item, data)
        shutil.move(dst, src)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = verify.run(self.ipa, BID, "27.0")
        self.assertEqual(code, 1)
        self.assertIn("unparseable plist", buf.getvalue())

    def test_binary_minor_version_newer(self):
        self.assertFails("27.1.0 != 27.0", app_bin=macho(minos_major=27, minos_minor=1))

    def test_widget_binary_minor_version_newer(self):
        self.assertFails("27.1.0 != 27.0", widget_bin=macho(minos_major=27, minos_minor=1))

    def test_dylib_masquerading_as_app_executable(self):
        self.assertFails("MH_EXECUTE", app_bin=macho(filetype=6))

    def test_dylib_masquerading_as_widget_executable(self):
        self.assertFails("MH_EXECUTE", widget_bin=macho(filetype=6))

    def test_extra_framework_may_be_dylib(self):
        code, out = self.result(extra=[("Payload/ReGlass.app/Frameworks/X.framework/X", macho(filetype=6))])
        self.assertEqual(code, 0, out)


    # --- regressions from Codex review 3
    def test_fat_with_too_many_archs(self):
        self.assertFails("declares 9 architectures", app_bin=fat(*[(ARM64, macho())] * 9))

    def test_fat_slice_header_cpu_mismatch(self):
        self.assertFails("disagrees with the fat header", app_bin=fat((ARM64, macho(cpu=X86_64))))

    def test_fat_slice_outside_file(self):
        bad = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", ARM64, 0, 4096, 4096, 14) + b"\0" * 64
        self.assertFails("lies outside the file", app_bin=bad)

    def test_signature_wrong_codedirectory_magic(self):
        self.assertFails("CodeDirectory has the wrong magic", app_bin=macho(sig="badcdmagic"))

    def test_signature_slot_outside_blob(self):
        self.assertFails("starts outside the SuperBlob", app_bin=macho(sig="slotoob"))

    def test_signature_declared_length_beyond_data(self):
        self.assertFails("declared length outside the data", widget_bin=macho(sig="lenmismatch"))

    def test_signature_duplicate_codedirectory(self):
        self.assertFails("duplicate slot", widget_bin=macho(sig="dupcd"))


SETTINGS_APP = """Build settings for action build and target ReGlass:
    CODE_SIGN_ENTITLEMENTS = ReGlass/ReGlass.entitlements
    IPHONEOS_DEPLOYMENT_TARGET = 27.0
    PLATFORM_NAME = iphoneos
    PRODUCT_BUNDLE_IDENTIFIER = com.test.reglass
    REGLASS_ICLOUD = NO
    SDKROOT = /Applications/Xcode_27.app/Contents/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS27.0.sdk
    TARGETED_DEVICE_FAMILY = 1
"""
SETTINGS_WIDGET = SETTINGS_APP.replace("ReGlass/ReGlass.entitlements", "").replace(
    "com.test.reglass", "com.test.reglass.widgets")


class BuildSettings(unittest.TestCase):
    def problems(self, text, kind="app"):
        return settings_check.check(settings_check.parse(text), kind, BID)

    def test_good_app_and_widget(self):
        self.assertEqual(self.problems(SETTINGS_APP), [])
        self.assertEqual(self.problems(SETTINGS_WIDGET, "widget"), [])

    def test_widget_suffix_must_be_exact(self):
        bad = SETTINGS_WIDGET.replace(".widgets", ".widget")
        self.assertTrue(any("PRODUCT_BUNDLE_IDENTIFIER" in p for p in self.problems(bad, "widget")))

    def test_widget_inherits_wrong_id(self):
        self.assertTrue(any("PRODUCT_BUNDLE_IDENTIFIER" in p for p in self.problems(SETTINGS_APP, "widget")))

    def test_icloud_must_be_off(self):
        self.assertTrue(any("REGLASS_ICLOUD" in p for p in self.problems(SETTINGS_APP.replace("= NO", "= YES"))))

    def test_deployment_target_must_stay(self):
        self.assertTrue(any("IPHONEOS_DEPLOYMENT_TARGET" in p
                            for p in self.problems(SETTINGS_APP.replace("27.0", "26.0").replace("iPhoneOS26", "x"))))

    def test_icloud_entitlements_file_rejected(self):
        bad = SETTINGS_APP.replace("ReGlass.entitlements", "ReGlass-iCloud.entitlements")
        self.assertTrue(any("CODE_SIGN_ENTITLEMENTS" in p for p in self.problems(bad)))

    def test_empty_input(self):
        self.assertEqual(settings_check.parse("nothing here"), {})


if __name__ == "__main__":
    unittest.main(verbosity=1)
