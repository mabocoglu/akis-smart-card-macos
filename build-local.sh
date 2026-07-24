#!/bin/zsh

set -euo pipefail

if [[ -z "${DEVELOPMENT_TEAM:-}" || -z "${CODE_SIGN_IDENTITY:-}" ]]; then
    print "Set DEVELOPMENT_TEAM and CODE_SIGN_IDENTITY to a valid Apple Development identity."
    exit 1
fi

project_dir="${0:A:h}"
derived_data="$project_dir/.build"
app_path="$derived_data/Build/Products/Debug/AKISTokenApp.app"
extension_path="$app_path/Contents/PlugIns/AKISToken.appex"

xcodegen generate --spec "$project_dir/project.yml"
xcodebuild \
    -project "$project_dir/AKISToken.xcodeproj" \
    -scheme AKISTokenApp \
    -configuration Debug \
    -derivedDataPath "$derived_data" \
    DEVELOPMENT_TEAM="$DEVELOPMENT_TEAM" \
    CODE_SIGN_STYLE=Manual \
    CODE_SIGN_IDENTITY="$CODE_SIGN_IDENTITY" \
    build

codesign --verify --deep --strict --verbose=2 "$app_path"
/usr/bin/pluginkit -a "$extension_path"
/usr/bin/pluginkit -m -v -p com.apple.ctk-tokens
