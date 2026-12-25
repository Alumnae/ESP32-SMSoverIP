import os
import re

Import("env")


def bump_firmware_version():
    cfg_path = os.path.join(env.subst("$PROJECT_DIR"), "include", "config.h")
    if not os.path.exists(cfg_path):
        print("[bump_version] include/config.h not found")
        return

    with open(cfg_path, "r", encoding="utf-8") as f:
        content = f.read()

    pattern = r'(#define\s+FIRMWARE_VERSION\s+")(\d+)\.(\d+)\.(\d+)(")'
    match = re.search(pattern, content)
    if not match:
        print("[bump_version] FIRMWARE_VERSION macro not found")
        return

    major, minor, patch = int(match.group(2)), int(match.group(3)), int(match.group(4))
    new_ver = f"{major}.{minor}.{patch + 1}"
    old_ver = f"{major}.{minor}.{patch}"
    updated = content[: match.start()] + f"{match.group(1)}{new_ver}{match.group(5)}" + content[match.end() :]

    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write(updated)

    print(f"[bump_version] FIRMWARE_VERSION: {old_ver} -> {new_ver}")


if "upload" in COMMAND_LINE_TARGETS:
    bump_firmware_version()
