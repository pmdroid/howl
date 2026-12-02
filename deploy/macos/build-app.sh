set -euo pipefail

cd "$(dirname "$0")/../.."
app=${1:-"$PWD/target/Howl.app"}
binary_dir=${CARGO_TARGET_DIR:-"$PWD/target"}/debug
dest="$app/Contents/MacOS"
mkdir -p "$dest"
cargo build --locked -p howl --bin howl
install -m 755 "$binary_dir/howl" "$dest/howl-cli"
swiftc -swift-version 6 -parse-as-library -warnings-as-errors \
  -target "$(uname -m)-apple-macosx14.0" apps/macos/*.swift -o "$dest/Howl"
install -m 644 apps/macos/Info.plist "$app/Contents/Info.plist"
codesign --force --sign - "$app"
