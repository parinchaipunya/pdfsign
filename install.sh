#!/usr/bin/env bash
# Installer for pdfsign (Arch Linux; works on other distros if you install the
# equivalents of: python, tk, poppler, libsecret).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}/pdfsign"
BIN="$HOME/.local/bin"
APPS="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

if command -v pacman >/dev/null; then
  need=()
  for p in python tk poppler libsecret; do pacman -Qi "$p" >/dev/null 2>&1 || need+=("$p"); done
  if ((${#need[@]})); then
    echo ">> Installing system packages: ${need[*]}"
    sudo pacman -S --needed "${need[@]}"
  fi
fi

python3 -c "import tkinter" 2>/dev/null || { echo "!! Tkinter missing (install 'tk')"; exit 1; }
command -v pdftoppm >/dev/null || { echo "!! poppler missing (install 'poppler')"; exit 1; }

echo ">> Creating virtualenv in $PREFIX"
mkdir -p "$PREFIX" "$BIN" "$APPS"
python3 -m venv --system-site-packages "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install -q --upgrade pip
"$PREFIX/venv/bin/pip" install -q "pyhanko[image-support]>=0.25"
install -m 755 "$HERE/pdfsign.py" "$PREFIX/pdfsign.py"

cat > "$BIN/pdfsign" <<EOF
#!/bin/sh
exec "$PREFIX/venv/bin/python" "$PREFIX/pdfsign.py" "\$@"
EOF
chmod +x "$BIN/pdfsign"

cat > "$APPS/pdfsign.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=PDF Sign
GenericName=Digitally sign PDF
Comment=Sign PDF files with a .p12 / .pfx certificate
Exec=$BIN/pdfsign %f
Icon=document-edit-sign
Terminal=false
Categories=Office;Utility;
MimeType=application/pdf;
EOF
command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" 2>/dev/null || true

echo
echo "Installed."
echo "  GUI : run 'pdfsign', pick 'PDF Sign' from your app menu, or right-click a PDF → Open With → PDF Sign"
echo "  CLI : pdfsign sign file.pdf --p12 ~/cert.p12 --page -1 --corner br"
case ":$PATH:" in *":$BIN:"*) ;; *) echo "  NOTE: add $BIN to your PATH";; esac
