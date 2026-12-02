# pdfsign

Digitally sign PDFs on Linux with your `.p12` / `.pfx` certificate — a small desktop app plus a command-line tool, both in a single script (`pdfsign.py`). Signing is done by [pyHanko](https://github.com/MatthiasValvekens/pyHanko) (PAdES, SHA-256, incremental update), so documents signed by others keep their existing signatures valid, and the result opens as signed in Adobe Reader, Foxit, Okular, etc.

## Requirements

- Python 3 with Tkinter (`tk`)
- poppler (`pdftoppm`, `pdfinfo`) for the page preview and page geometry
- libsecret (`secret-tool`), optional, for remembering passwords in GNOME Keyring / KWallet
- `pyhanko[image-support] >= 0.25` (installed into a private venv by `install.sh`)

## Install

### Arch

```bash
cd pdfsign
./install.sh        # pulls python, tk, poppler, libsecret via pacman; pyHanko into a private venv
```

### Other distros

Install the equivalents of `python`, `tk`, `poppler` and `libsecret` yourself (e.g. Debian/Ubuntu: `python3-tk poppler-utils libsecret-tools python3-venv`), then run `./install.sh`. It skips the pacman step when pacman isn't there.

The installer puts:

| What | Where |
|---|---|
| venv + script | `~/.local/share/pdfsign/` |
| launcher | `~/.local/bin/pdfsign` (make sure `~/.local/bin` is on your `PATH`) |
| desktop entry | `~/.local/share/applications/pdfsign.desktop` (adds *PDF Sign* to the app menu and *Open With* for PDFs) |

Uninstall: `rm -rf ~/.local/share/pdfsign ~/.local/bin/pdfsign ~/.local/share/applications/pdfsign.desktop ~/.config/pdfsign`

### Without installing

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install "pyhanko[image-support]>=0.25"
.venv/bin/python pdfsign.py            # GUI
.venv/bin/python pdfsign.py sign ...   # CLI
```

## Desktop app

`pdfsign` or `pdfsign file.pdf` (or **PDF Sign** in the app menu, or *Open With → PDF Sign* on a PDF).

1. Choose your `.p12` once; the app remembers it. Tick *Remember in system keyring* in the password prompt and you won't be asked again (stored via `secret-tool`, never in a plain file). *Unlock / check* shows whose certificate it is and when it expires.
2. Open a PDF. It starts on the last page. Drag a box where the signature goes (a single click drops a 260×80 box), or pick *Invisible (no stamp)*.
3. **Sign & Save…** writes `name_signed.pdf` next to the original (`name_signed2.pdf`, … if that already exists).

Optional settings in the sidebar: reason, location, stamp text, a handwritten-signature PNG/JPG (with or without text), and an RFC 3161 timestamp server (DigiCert, Sectigo and FreeTSA are preset). **Verify** checks the signatures in the open PDF.

Shortcuts: `Ctrl+O` open, `Ctrl+S` sign, `PgUp` / `PgDn` change page, `Ctrl +` / `Ctrl -` or `Ctrl+wheel` zoom.

## Command line

```bash
# last page, bottom-right corner (uses the .p12 remembered by the GUI)
pdfsign sign contract.pdf --page -1 --corner br --reason "Approved"

# exact box in PDF points (origin bottom-left), with a signature image
pdfsign sign form.pdf --p12 ~/me.p12 --page 2 --box 350,60,560,130 --image ~/sig.png

# fill an existing empty signature field
pdfsign sign form.pdf --field "Signature1"

# invisible signature (no --box/--corner), overwrite the file, trusted timestamp
pdfsign sign report.pdf --in-place --tsa http://timestamp.digicert.com

# batch-sign a folder (save the password to the keyring once, then no prompts)
pdfsign sign a.pdf --p12 ~/me.p12 --save-password
for f in *.pdf; do pdfsign sign "$f" --page -1 --corner br; done

# non-interactive (CI / scripts)
PDFSIGN_PW=secret pdfsign sign doc.pdf --p12 ~/me.p12 --password-env PDFSIGN_PW

pdfsign verify contract_signed.pdf   # integrity / coverage / signer / time
pdfsign info ~/me.p12                # who the certificate belongs to, expiry
pdfsign forget-password ~/me.p12     # remove the stored password from the keyring
```

### `pdfsign sign` options

| Option | Meaning |
|---|---|
| `--p12 FILE` | Certificate. Defaults to the one last used in the GUI. |
| `-o, --output FILE` | Output path (default `<name>_signed.pdf`). |
| `--in-place` | Overwrite the input file. |
| `--page N` | 1-based page; `-1` = last page. Default `1`. |
| `--box x1,y1,x2,y2` | Visible signature rectangle in PDF points, origin bottom-left. |
| `--corner bl\|br\|tl\|tr` | Visible 260×80 pt box in a page corner (36 pt margin). |
| `--field NAME` | Fill this existing empty signature field, or give the new field this name. |
| `--reason`, `--location`, `--contact` | Signature metadata. |
| `--text TEXT` | Stamp text. Placeholders: `%(signer)s`, `%(ts)s`, `%(reason)s`, `%(location)s`; `\n` = newline. Default: `Digitally signed by %(signer)s\nDate: %(ts)s`. |
| `--image FILE` | Signature image (PNG/JPG) drawn in the box. |
| `--image-only` | Show only the image, no text. |
| `--tsa URL` | RFC 3161 timestamp server, e.g. `http://timestamp.digicert.com`. |
| `--certify` | Certification (author) signature instead of an approval signature. |
| `--save-password` | Store the password in the system keyring. |
| `--password-env VAR` / `--password-stdin` | Read the password from an env var / stdin. |

Without `--box`, `--corner` or a `--field` that already has a box, the signature is invisible.

Password sources, in order: `--password-env VAR`, `--password-stdin`, system keyring, interactive prompt. `info` accepts the same password options.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (for `verify`: all signatures intact) |
| 1 | Signing failed / `verify` found no signatures |
| 2 | Bad arguments (no `.p12`, malformed `--box`) |
| 3 | Wrong or missing `.p12` password |
| 4 | `verify`: at least one signature is broken |

## Configuration

GUI settings (certificate path, placement mode, reason, location, stamp text, image, timestamp server) are saved in `~/.config/pdfsign/config.json` (respects `$XDG_CONFIG_HOME`). Passwords are never written there; they live only in the system keyring if you choose to save them.

## Notes

- *Trusted* in `verify` means "chains to a root known here". For university/government certs Adobe may show it as trusted even if this tool says "no"; integrity is what this check is for.
- Encrypted (password-protected) PDFs aren't supported. Remove the open-password first (`qpdf --decrypt in.pdf out.pdf`).
- Stamps are drawn upright on rotated (scanned) pages.
- Signing a field that is already signed is refused; a new field is created instead when you don't name one (`Signature1`, `Signature2`, …).
