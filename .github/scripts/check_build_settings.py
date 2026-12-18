#!/usr/bin/env python3
"""Check the EFFECTIVE Xcode build settings of one target before archiving.

Feed it the output of `xcodebuild -showBuildSettings -project ReGlass.xcodeproj -target <T> -configuration Release
-sdk iphoneos REGLASS_ICLOUD=NO` on stdin. Fails if the settings are not what the unsigned build expects:
bundle ID (the widget must be exactly "<app id>.widgets"), the repo's iOS 27.0 deployment target, iCloud off,
iPhone only, and for the app the non-iCloud entitlements file.

Usage: check_build_settings.py --target app|widget --bundle-id com.yourname.reglass < settings.txt
"""
import argparse
import re
import sys


def parse(text):
    settings = {}
    for line in text.splitlines():
        m = re.match(r"^\s+([A-Z0-9_]+) = (.*)$", line)
        if m and m.group(1) not in settings:
            settings[m.group(1)] = m.group(2).strip()
    return settings


def check(settings, kind, bundle_id, min_os="27.0"):
    expected_id = bundle_id if kind == "app" else f"{bundle_id}.widgets"
    expected = {
        "PRODUCT_BUNDLE_IDENTIFIER": expected_id,
        "IPHONEOS_DEPLOYMENT_TARGET": min_os,
        "REGLASS_ICLOUD": "NO",
        "TARGETED_DEVICE_FAMILY": "1",
        "PLATFORM_NAME": "iphoneos",  # SDKROOT is shown as a full path, so test the platform name instead
    }
    if kind == "app":
        expected["CODE_SIGN_ENTITLEMENTS"] = "ReGlass/ReGlass.entitlements"
    problems = []
    for key, want in expected.items():
        got = settings.get(key)
        if got != want:
            problems.append(f"{key} = {got!r}, expected {want!r}")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=["app", "widget"], required=True)
    ap.add_argument("--bundle-id", required=True)
    ap.add_argument("--min-os", default="27.0")
    args = ap.parse_args()
    settings = parse(sys.stdin.read())
    if not settings:
        print("No build settings found on stdin.")
        return 1
    problems = check(settings, args.target, args.bundle_id, args.min_os)
    for key in ("PRODUCT_BUNDLE_IDENTIFIER", "IPHONEOS_DEPLOYMENT_TARGET", "REGLASS_ICLOUD", "CODE_SIGN_ENTITLEMENTS"):
        print(f"  {args.target}: {key} = {settings.get(key)!r}")
    for p in problems:
        print(f"  FAIL  {args.target}: {p}")
    print(f"RESULT ({args.target}):", "FAILED" if problems else "PASSED")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
