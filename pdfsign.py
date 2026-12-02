#!/usr/bin/env python3
"""
pdfsign — sign PDFs with a PKCS#12 (.p12 / .pfx) certificate on Linux.

  GUI:  pdfsign [file.pdf]
  CLI:  pdfsign sign file.pdf --p12 cert.p12 [--page 1 --box x1,y1,x2,y2] ...
        pdfsign verify file.pdf
        pdfsign info cert.p12

Signing is done by pyHanko (incremental update, so existing signatures stay
valid).  Page preview uses poppler's `pdftoppm` / `pdfinfo`.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

APP = "pdfsign"
VERSION = "1.0"
CONFIG_PATH = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / APP / "config.json"

DEFAULT_BOX = (260, 80)  # default visible-signature size in points (w, h)
DEFAULT_STAMP = "Digitally signed by %(signer)s\nDate: %(ts)s"


# --------------------------------------------------------------------------
# Config (never stores passwords; those go to the system keyring if asked)
# --------------------------------------------------------------------------
def load_config() -> dict:
    try:
        return json.loads(CONFIG_PATH.read_text())
    except Exception:
        return {}


def save_config(cfg: dict) -> None:
    try:
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2))
    except Exception as e:  # config is a convenience, never fatal
        print(f"{APP}: could not save config: {e}", file=sys.stderr)


# --------------------------------------------------------------------------
# Keyring via libsecret's `secret-tool` (GNOME Keyring / KWallet bridge)
# --------------------------------------------------------------------------
def keyring_available() -> bool:
    return shutil.which("secret-tool") is not None


def keyring_get(p12_path: str) -> str | None:
    if not keyring_available():
        return None
    try:
        r = subprocess.run(
            ["secret-tool", "lookup", "app", APP, "p12", str(Path(p12_path).resolve())],
            capture_output=True, text=True, timeout=10,
        )
        return r.stdout if r.returncode == 0 and r.stdout else None
    except Exception:
        return None


def keyring_set(p12_path: str, password: str) -> bool:
    if not keyring_available():
        return False
    try:
        r = subprocess.run(
            ["secret-tool", "store", f"--label={APP}: {Path(p12_path).name}",
             "app", APP, "p12", str(Path(p12_path).resolve())],
            input=password, text=True, capture_output=True, timeout=30,
        )
        return r.returncode == 0
    except Exception:
        return False


def keyring_clear(p12_path: str) -> None:
    if keyring_available():
        subprocess.run(["secret-tool", "clear", "app", APP, "p12", str(Path(p12_path).resolve())],
                       capture_output=True)


# --------------------------------------------------------------------------
# PDF page geometry (via poppler's pdfinfo, which resolves inherited boxes)
# --------------------------------------------------------------------------
@dataclass
class PageGeom:
    crop: tuple[float, float, float, float]  # x0, y0, x1, y1 in PDF user space
    rotate: int                              # 0 / 90 / 180 / 270

    @property
    def display_size(self) -> tuple[float, float]:
        w = self.crop[2] - self.crop[0]
        h = self.crop[3] - self.crop[1]
        return (h, w) if self.rotate in (90, 270) else (w, h)

    def to_pdf(self, u: float, v: float) -> tuple[float, float]:
        """Displayed point (points, origin top-left of what you see) -> PDF user space."""
        x0, y0, x1, y1 = self.crop
        r = self.rotate
        if r == 90:
            return x0 + v, y0 + u
        if r == 180:
            return x1 - u, y0 + v
        if r == 270:
            return x1 - v, y1 - u
        return x0 + u, y1 - v

    def from_pdf(self, x: float, y: float) -> tuple[float, float]:
        x0, y0, x1, y1 = self.crop
        r = self.rotate
        if r == 90:
            return y - y0, x - x0
        if r == 180:
            return x1 - x, y - y0
        if r == 270:
            return y1 - y, x1 - x
        return x - x0, y1 - y


def require_poppler() -> None:
    for tool in ("pdfinfo", "pdftoppm"):
        if not shutil.which(tool):
            raise RuntimeError(f"'{tool}' not found. Install poppler:  sudo pacman -S poppler")


def pdf_page_geometry(pdf: str) -> list[PageGeom]:
    require_poppler()
    out = subprocess.run(["pdfinfo", pdf], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "pdfinfo failed")
    m = re.search(r"^Pages:\s+(\d+)", out.stdout, re.M)
    n = int(m.group(1)) if m else 0
    if n == 0:
        raise RuntimeError("PDF has no pages (or is encrypted)")
    out = subprocess.run(["pdfinfo", "-f", "1", "-l", str(n), "-box", pdf], capture_output=True, text=True)
    rot, crop = {}, {}
    for line in out.stdout.splitlines():
        mr = re.match(r"Page\s+(\d+)\s+rot:\s+(-?\d+)", line)
        if mr:
            rot[int(mr.group(1))] = int(mr.group(2)) % 360
        mc = re.match(r"Page\s+(\d+)\s+CropBox:\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)\s+([-\d.]+)", line)
        if mc:
            crop[int(mc.group(1))] = tuple(float(mc.group(i)) for i in range(2, 6))
    return [PageGeom(crop.get(i, (0, 0, 612, 792)), rot.get(i, 0)) for i in range(1, n + 1)]


def render_page_png(pdf: str, page: int, dpi: float, out_png: str) -> None:
    """Render 1-based page to PNG (rotation applied, i.e. as a viewer shows it)."""
    require_poppler()
    base = out_png[:-4] if out_png.endswith(".png") else out_png
    r = subprocess.run(["pdftoppm", "-f", str(page), "-l", str(page), "-r", f"{dpi:.2f}",
                        "-png", "-singlefile", pdf, base], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "pdftoppm failed")


# --------------------------------------------------------------------------
# Signing core (pyHanko)
# --------------------------------------------------------------------------
def _import_pyhanko():
    try:
        from pyhanko.sign import signers, fields  # noqa: F401
    except ImportError as e:
        raise RuntimeError(
            f"pyHanko is not installed ({e}). Run the installer, or: pip install 'pyhanko[image-support]'"
        )


def load_p12(p12_path: str, password: str | None):
    """Return a pyHanko signer, raising a friendly error on bad password."""
    _import_pyhanko()
    from pyhanko.sign import signers
    from cryptography.hazmat.primitives.serialization import pkcs12

    data = Path(p12_path).read_bytes()
    pw = password.encode() if password else None
    # Try decoding first so we can give a clean "wrong password" message
    try:
        pkcs12.load_key_and_certificates(data, pw)
    except ValueError:
        if pw is None:
            raise PermissionError("This .p12 file needs a password")
        raise PermissionError("Wrong password for the .p12 file")
    signer = signers.SimpleSigner.load_pkcs12(p12_path, passphrase=pw)
    if signer is None:
        raise PermissionError("Could not read key/certificate from the .p12 file")
    return signer


def cert_summary(signer) -> dict:
    c = signer.signing_cert
    subj = c.subject.native
    iss = c.issuer.native
    return {
        "name": subj.get("common_name") or subj.get("organization_name") or c.subject.human_friendly,
        "subject": c.subject.human_friendly,
        "issuer": iss.get("common_name") or c.issuer.human_friendly,
        "email": subj.get("email_address", ""),
        "valid_from": c.not_valid_before.strftime("%Y-%m-%d"),
        "valid_to": c.not_valid_after.strftime("%Y-%m-%d"),
        "expired": c.not_valid_after < _dt.datetime.now(_dt.timezone.utc),
        "self_signed": c.self_signed != "no",
    }


def existing_sig_fields(pdf: str) -> list[tuple[str, bool]]:
    """[(field_name, is_signed)]"""
    _import_pyhanko()
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.fields import enumerate_sig_fields
    with open(pdf, "rb") as f:
        r = PdfFileReader(f, strict=False)
        return [(name, value is not None) for name, value, _ in enumerate_sig_fields(r)]


@dataclass
class SignOptions:
    page: int = 1                        # 1-based
    box: tuple[float, float, float, float] | None = None  # PDF user space; None = invisible
    reason: str = ""
    location: str = ""
    contact: str = ""
    stamp_text: str = DEFAULT_STAMP
    image: str | None = None             # PNG/JPG signature image
    image_only: bool = False             # draw just the image, no text
    tsa_url: str = ""                    # RFC 3161 timestamp server
    field_name: str | None = None        # existing empty field to fill, or new name
    certify: bool = False                # certification (DocMDP) signature
    extra: dict = field(default_factory=dict)


def sign_pdf(in_pdf: str, out_pdf: str, signer, opts: SignOptions) -> str:
    """Sign in_pdf -> out_pdf. Returns the signature field name used."""
    _import_pyhanko()
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields, signers
    from pyhanko.stamp import TextStampStyle
    from pyhanko.pdf_utils.text import TextBoxStyle
    from pyhanko.pdf_utils import layout

    existing = existing_sig_fields(in_pdf)
    names = {n for n, _ in existing}
    empty = [n for n, signed in existing if not signed]

    name = opts.field_name
    new_field = None
    if name and name in names:
        if name not in empty:
            raise RuntimeError(f"Field '{name}' is already signed")
    else:
        if not name:
            i = 1
            while f"Signature{i}" in names:
                i += 1
            name = f"Signature{i}"
        if opts.box is not None:
            x1, y1, x2, y2 = opts.box
            box = (int(round(min(x1, x2))), int(round(min(y1, y2))),
                   int(round(max(x1, x2))), int(round(max(y1, y2))))
            if box[2] - box[0] < 4 or box[3] - box[1] < 4:
                raise RuntimeError("Signature box is too small")
            new_field = fields.SigFieldSpec(sig_field_name=name, on_page=opts.page - 1, box=box)
        else:
            new_field = fields.SigFieldSpec(sig_field_name=name, on_page=opts.page - 1)  # invisible

    meta = signers.PdfSignatureMetadata(
        field_name=name,
        reason=opts.reason or None,
        location=opts.location or None,
        contact_info=opts.contact or None,
        certify=opts.certify,
        subfilter=fields.SigSeedSubFilter.PADES,
        md_algorithm="sha256",
    )

    # Appearance
    stamp_style = None
    if opts.box is not None or (name in empty):
        bg = None
        if opts.image:
            from pyhanko.pdf_utils.images import PdfImage
            bg = PdfImage(opts.image)
        if opts.image_only and bg is not None:
            stamp_style = TextStampStyle(
                stamp_text=" ", background=bg, background_opacity=1.0, border_width=0,
                background_layout=layout.SimpleBoxLayoutRule(
                    x_align=layout.AxisAlignment.ALIGN_MID,
                    y_align=layout.AxisAlignment.ALIGN_MID,
                    margins=layout.Margins.uniform(2),
                    inner_content_scaling=layout.InnerScaling.SHRINK_TO_FIT,
                ),
            )
        else:
            stamp_style = TextStampStyle(
                stamp_text=opts.stamp_text or DEFAULT_STAMP,
                text_box_style=TextBoxStyle(font_size=8),
                background=bg,
                background_opacity=0.5 if bg is not None else 0.6,
                border_width=1,
                timestamp_format="%Y-%m-%d %H:%M:%S %z",
            )

    if stamp_style is not None and new_field is not None and opts.box is not None:
        try:
            rot = pdf_page_geometry(in_pdf)[opts.page - 1].rotate
        except Exception:
            rot = 0
        if rot in (90, 180, 270):
            stamp_style = _rotated_style(stamp_style, rot)

    timestamper = None
    if opts.tsa_url:
        from pyhanko.sign.timestamps import HTTPTimeStamper
        timestamper = HTTPTimeStamper(opts.tsa_url)

    text_params = {
        "reason": opts.reason, "location": opts.location, "contact": opts.contact, **opts.extra,
    }

    pdf_signer = signers.PdfSigner(
        meta, signer=signer, timestamper=timestamper,
        stamp_style=stamp_style, new_field_spec=new_field,
    )

    tmp_out = out_pdf + ".part"
    try:
        with open(in_pdf, "rb") as inf:
            w = IncrementalPdfFileWriter(inf, strict=False)
            with open(tmp_out, "wb") as outf:
                pdf_signer.sign_pdf(w, output=outf, appearance_text_params=text_params)
        os.replace(tmp_out, out_pdf)
    finally:
        if os.path.exists(tmp_out):
            os.unlink(tmp_out)
    return name


def _rotated_style(inner_style, rotate: int):
    """Wrap a pyHanko stamp style so the stamp appears upright on a page with /Rotate."""
    from pyhanko.pdf_utils.layout import BoxConstraints
    from pyhanko.pdf_utils.writer import init_xobject_dictionary

    class RotatedStyle:
        def __getattr__(self, item):
            return getattr(inner_style, item)

        def create_stamp(self, writer, box, text_params):
            w, h = box.width, box.height
            ib = BoxConstraints(width=h, height=w) if rotate in (90, 270) else BoxConstraints(width=w, height=h)
            stamp = inner_style.create_stamp(writer, ib, text_params)
            cm = {90: b"0 1 -1 0 %g 0 cm" % w,
                  180: b"-1 0 0 -1 %g %g cm" % (w, h),
                  270: b"0 -1 1 0 0 %g cm" % h}[rotate]

            def as_form_xobject():
                return init_xobject_dictionary(
                    command_stream=b"q " + cm + b" " + stamp.render() + b" Q",
                    box_width=w, box_height=h,
                    resources=stamp._resources.as_pdf_object(),
                )
            stamp.as_form_xobject = as_form_xobject
            return stamp

    return RotatedStyle()


def default_output(in_pdf: str) -> str:
    p = Path(in_pdf)
    out = p.with_name(p.stem + "_signed.pdf")
    i = 2
    while out.exists():
        out = p.with_name(f"{p.stem}_signed{i}.pdf")
        i += 1
    return str(out)


# --------------------------------------------------------------------------
# Verification (integrity + who signed; trust depends on your CA roots)
# --------------------------------------------------------------------------
def verify_pdf(pdf: str) -> list[dict]:
    _import_pyhanko()
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext
    import logging
    logging.getLogger("pyhanko").setLevel(logging.CRITICAL)  # untrusted-cert tracebacks are expected

    results = []
    with open(pdf, "rb") as f:
        r = PdfFileReader(f, strict=False)
        for emb in r.embedded_signatures:
            info = {"field": emb.field_name}
            try:
                st = validate_pdf_signature(emb, ValidationContext(allow_fetching=False))
                c = st.signing_cert
                info.update(
                    signer=c.subject.human_friendly,
                    intact=bool(st.intact and st.valid),
                    trusted=bool(st.trusted),
                    covers_whole_doc=str(st.coverage).endswith("ENTIRE_FILE"),
                    modified_after=str(st.coverage).endswith("ENTIRE_REVISION"),
                    signing_time=str(st.signer_reported_dt or ""),
                    timestamped=st.timestamp_validity is not None,
                )
            except Exception as e:
                info.update(error=str(e), intact=False)
            results.append(info)
    return results


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _get_password_cli(p12: str, args) -> str | None:
    if args.password_env:
        return os.environ.get(args.password_env, "")
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    pw = keyring_get(p12)
    if pw is not None:
        return pw
    return getpass.getpass(f"Password for {Path(p12).name}: ")


def cli_sign(args) -> int:
    cfg = load_config()
    p12 = args.p12 or cfg.get("p12")
    if not p12:
        print("No .p12 given (use --p12, or set one once in the GUI)", file=sys.stderr)
        return 2
    pw = _get_password_cli(p12, args)
    try:
        signer = load_p12(p12, pw)
    except PermissionError as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    if args.save_password and pw:
        print("password saved to keyring" if keyring_set(p12, pw) else "could not save to keyring",
              file=sys.stderr)

    box = None
    if args.box:
        box = tuple(float(v) for v in args.box.split(","))
        if len(box) != 4:
            print("--box needs x1,y1,x2,y2", file=sys.stderr)
            return 2
    elif args.corner:
        geoms = pdf_page_geometry(args.pdf)
        page_ix = (len(geoms) if args.page == -1 else args.page) - 1
        g = geoms[page_ix]
        W, H = g.display_size
        (bw, bh), m = DEFAULT_BOX, 36
        u = {"bl": m, "tl": m, "br": W - m - bw, "tr": W - m - bw}[args.corner]
        v = {"bl": H - m - bh, "br": H - m - bh, "tl": m, "tr": m}[args.corner]
        p1, p2 = g.to_pdf(u, v), g.to_pdf(u + bw, v + bh)
        box = (p1[0], p1[1], p2[0], p2[1])

    page = args.page
    if page == -1:
        page = len(pdf_page_geometry(args.pdf))

    opts = SignOptions(
        page=page, box=box, reason=args.reason, location=args.location, contact=args.contact,
        stamp_text=(args.text.replace("\\n", "\n") if args.text else DEFAULT_STAMP),
        image=args.image, image_only=args.image_only, tsa_url=args.tsa or "",
        field_name=args.field, certify=args.certify,
    )
    out = args.output or (args.pdf if args.in_place else default_output(args.pdf))
    try:
        if args.in_place:
            tmp = args.pdf + ".orig-tmp"
            shutil.copy2(args.pdf, tmp)
            try:
                name = sign_pdf(tmp, out, signer, opts)
            finally:
                os.unlink(tmp)
        else:
            name = sign_pdf(args.pdf, out, signer, opts)
    except Exception as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"Signed ({name}) -> {out}")
    return 0


def cli_verify(args) -> int:
    res = verify_pdf(args.pdf)
    if not res:
        print("No signatures found.")
        return 1
    ok = True
    for r in res:
        if "error" in r:
            print(f"[{r['field']}]  ERROR: {r['error']}")
            ok = False
            continue
        print(f"[{r['field']}]  {r['signer']}")
        print(f"    integrity : {'OK' if r['intact'] else 'BROKEN'}")
        print(f"    trusted   : {'yes' if r['trusted'] else 'no (signer cert not in a trusted root store here)'}")
        cov = "whole document" if r["covers_whole_doc"] else (
            "earlier revision (document was changed/signed again after this)" if r["modified_after"] else "partial")
        print(f"    covers    : {cov}")
        if r["signing_time"]:
            print(f"    time      : {r['signing_time']}{'  (timestamped)' if r['timestamped'] else ''}")
        ok &= r["intact"]
    return 0 if ok else 4


def cli_info(args) -> int:
    pw = _get_password_cli(args.p12, args)
    try:
        s = cert_summary(load_p12(args.p12, pw))
    except PermissionError as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    for k, v in s.items():
        print(f"{k:11}: {v}")
    return 0


def build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=APP, description="Sign PDFs with a .p12 certificate.")
    p.add_argument("--version", action="version", version=f"{APP} {VERSION}")
    sub = p.add_subparsers(dest="cmd")

    def pw_opts(sp):
        sp.add_argument("--password-env", metavar="VAR", help="read .p12 password from env var VAR")
        sp.add_argument("--password-stdin", action="store_true", help="read .p12 password from stdin")

    s = sub.add_parser("sign", help="sign a PDF")
    s.add_argument("pdf")
    s.add_argument("--p12", help="certificate (.p12/.pfx); defaults to the one remembered by the GUI")
    s.add_argument("-o", "--output", help="output file (default: <name>_signed.pdf)")
    s.add_argument("--in-place", action="store_true", help="overwrite the input file")
    s.add_argument("--page", type=int, default=1, help="1-based page; -1 = last page (default 1)")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--box", help="visible signature rect in PDF points: x1,y1,x2,y2 (origin bottom-left)")
    g.add_argument("--corner", choices=["bl", "br", "tl", "tr"], help="place a 200x60pt box in a page corner")
    s.add_argument("--field", help="fill this existing empty signature field (or name the new one)")
    s.add_argument("--reason", default="")
    s.add_argument("--location", default="")
    s.add_argument("--contact", default="")
    s.add_argument("--text", help=r"stamp text; %%(signer)s %%(ts)s %%(reason)s %%(location)s, \n = newline")
    s.add_argument("--image", help="signature image (PNG/JPG) for the visible box")
    s.add_argument("--image-only", action="store_true", help="show only the image, no text")
    s.add_argument("--tsa", help="RFC 3161 timestamp server URL, e.g. http://timestamp.digicert.com")
    s.add_argument("--certify", action="store_true", help="certification signature (author signature)")
    s.add_argument("--save-password", action="store_true", help="store the password in the system keyring")
    pw_opts(s)
    s.set_defaults(func=cli_sign)

    v = sub.add_parser("verify", help="check signatures in a PDF")
    v.add_argument("pdf")
    v.set_defaults(func=cli_verify)

    i = sub.add_parser("info", help="show certificate details from a .p12")
    i.add_argument("p12")
    pw_opts(i)
    i.set_defaults(func=cli_info)

    k = sub.add_parser("forget-password", help="remove a stored password from the keyring")
    k.add_argument("p12")
    k.set_defaults(func=lambda a: (keyring_clear(a.p12), print("removed"), 0)[2])
    return p


# --------------------------------------------------------------------------
# GUI (Tkinter)
# --------------------------------------------------------------------------
def run_gui(initial_pdf: str | None = None) -> int:
    try:
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox, simpledialog
    except ImportError:
        print("Tkinter missing. Install it:  sudo pacman -S tk", file=sys.stderr)
        return 1

    cfg = load_config()

    class PasswordDialog(simpledialog.Dialog):
        def __init__(self, parent, p12name):
            self.p12name, self.pw, self.remember = p12name, None, False
            super().__init__(parent, "Certificate password")

        def body(self, master):
            ttk.Label(master, text=f"Password for {self.p12name}:").grid(row=0, column=0, sticky="w", pady=(0, 4))
            self.e = ttk.Entry(master, show="•", width=34)
            self.e.grid(row=1, column=0, sticky="we")
            self.rv = tk.BooleanVar(value=False)
            cb = ttk.Checkbutton(master, text="Remember in system keyring", variable=self.rv)
            cb.grid(row=2, column=0, sticky="w", pady=(6, 0))
            if not keyring_available():
                cb.state(["disabled"])
            return self.e

        def apply(self):
            self.pw, self.remember = self.e.get(), self.rv.get()

    class App:
        ZOOMS = [0.5, 0.67, 0.8, 1.0, 1.25, 1.5, 2.0]

        def __init__(self, root):
            self.root = root
            root.title(f"PDF Sign")
            root.geometry(cfg.get("geometry", "1150x850"))
            try:
                ttk.Style().theme_use("clam")
            except tk.TclError:
                pass
            self.pdf = None
            self.geoms: list[PageGeom] = []
            self.page = 1
            self.zoom = cfg.get("zoom", 1.0)
            self.boxes: dict[int, tuple] = {}  # page -> PDF-space box (only one is used: current)
            self.box_page = None
            self.box_pdf = None
            self.drag_start = None
            self.rect_id = None
            self.photo = None
            self.signer = None
            self.signer_p12 = None
            self.tmpdir = tempfile.mkdtemp(prefix="pdfsign-")
            self.render_cache = {}

            self._build()
            root.protocol("WM_DELETE_WINDOW", self.on_close)
            if initial_pdf:
                root.after(50, lambda: self.open_pdf(initial_pdf))

        # ---- layout -----------------------------------------------------
        def _build(self):
            root = self.root
            tb = ttk.Frame(root, padding=(8, 6))
            tb.pack(side="top", fill="x")
            ttk.Button(tb, text="Open PDF…", command=self.choose_pdf).pack(side="left")
            ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=8)
            ttk.Button(tb, text="◀", width=3, command=lambda: self.goto(self.page - 1)).pack(side="left")
            self.page_var = tk.StringVar(value="—")
            pe = ttk.Entry(tb, textvariable=self.page_var, width=5, justify="center")
            pe.pack(side="left", padx=2)
            pe.bind("<Return>", lambda e: self._goto_entry())
            self.npages_lbl = ttk.Label(tb, text="/ —")
            self.npages_lbl.pack(side="left")
            ttk.Button(tb, text="▶", width=3, command=lambda: self.goto(self.page + 1)).pack(side="left", padx=(2, 0))
            ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=8)
            ttk.Button(tb, text="−", width=3, command=lambda: self.zoom_step(-1)).pack(side="left")
            self.zoom_lbl = ttk.Label(tb, text=f"{int(self.zoom*100)}%", width=5, anchor="center")
            self.zoom_lbl.pack(side="left")
            ttk.Button(tb, text="+", width=3, command=lambda: self.zoom_step(1)).pack(side="left")
            self.sign_btn = ttk.Button(tb, text="Sign & Save…", command=self.do_sign)
            self.sign_btn.pack(side="right")
            ttk.Button(tb, text="Verify", command=self.do_verify).pack(side="right", padx=6)

            body = ttk.Frame(root)
            body.pack(fill="both", expand=True)

            # sidebar
            side = ttk.Frame(body, padding=10, width=300)
            side.pack(side="left", fill="y")
            side.pack_propagate(False)

            lf = ttk.LabelFrame(side, text="Certificate (.p12 / .pfx)", padding=8)
            lf.pack(fill="x")
            self.p12_var = tk.StringVar(value=cfg.get("p12", ""))
            row = ttk.Frame(lf); row.pack(fill="x")
            ttk.Entry(row, textvariable=self.p12_var).pack(side="left", fill="x", expand=True)
            ttk.Button(row, text="…", width=3, command=self.choose_p12).pack(side="left", padx=(4, 0))
            self.cert_lbl = ttk.Label(lf, text="", wraplength=260, foreground="#555", justify="left")
            self.cert_lbl.pack(fill="x", pady=(6, 0))
            ttk.Button(lf, text="Unlock / check", command=lambda: self.ensure_signer(force=True)).pack(anchor="w", pady=(6, 0))

            lf2 = ttk.LabelFrame(side, text="Placement", padding=8)
            lf2.pack(fill="x", pady=(10, 0))
            self.visible_var = tk.BooleanVar(value=cfg.get("visible", True))
            ttk.Radiobutton(lf2, text="Visible — drag a box on the page", variable=self.visible_var,
                            value=True, command=self.redraw_box).pack(anchor="w")
            ttk.Radiobutton(lf2, text="Invisible (no stamp)", variable=self.visible_var,
                            value=False, command=self.redraw_box).pack(anchor="w")
            self.box_lbl = ttk.Label(lf2, text="No box yet", foreground="#555", wraplength=260)
            self.box_lbl.pack(anchor="w", pady=(4, 0))
            ttk.Button(lf2, text="Clear box", command=self.clear_box).pack(anchor="w", pady=(4, 0))

            lf3 = ttk.LabelFrame(side, text="Details (optional)", padding=8)
            lf3.pack(fill="x", pady=(10, 0))
            self.reason_var = tk.StringVar(value=cfg.get("reason", ""))
            self.loc_var = tk.StringVar(value=cfg.get("location", ""))
            for lbl, var in (("Reason", self.reason_var), ("Location", self.loc_var)):
                ttk.Label(lf3, text=lbl).pack(anchor="w")
                ttk.Entry(lf3, textvariable=var).pack(fill="x", pady=(0, 4))
            ttk.Label(lf3, text="Stamp text  (%(signer)s, %(ts)s, %(reason)s)").pack(anchor="w")
            self.text_box = tk.Text(lf3, height=3, width=30, font=("TkDefaultFont", 9), wrap="word")
            self.text_box.insert("1.0", cfg.get("stamp_text", DEFAULT_STAMP))
            self.text_box.pack(fill="x", pady=(0, 4))

            ttk.Label(lf3, text="Signature image (PNG/JPG)").pack(anchor="w")
            self.img_var = tk.StringVar(value=cfg.get("image", ""))
            row = ttk.Frame(lf3); row.pack(fill="x")
            ttk.Entry(row, textvariable=self.img_var).pack(side="left", fill="x", expand=True)
            ttk.Button(row, text="…", width=3, command=self.choose_image).pack(side="left", padx=(4, 0))
            self.imgonly_var = tk.BooleanVar(value=cfg.get("image_only", False))
            ttk.Checkbutton(lf3, text="Image only (no text)", variable=self.imgonly_var).pack(anchor="w", pady=(2, 4))

            ttk.Label(lf3, text="Timestamp server (blank = none)").pack(anchor="w")
            self.tsa_var = tk.StringVar(value=cfg.get("tsa", ""))
            ttk.Combobox(lf3, textvariable=self.tsa_var, values=[
                "", "http://timestamp.digicert.com", "http://timestamp.sectigo.com",
                "https://freetsa.org/tsr"]).pack(fill="x")

            self.status = ttk.Label(side, text="Open a PDF to begin.", wraplength=270, foreground="#333")
            self.status.pack(side="bottom", anchor="w", fill="x")

            # canvas
            cf = ttk.Frame(body)
            cf.pack(side="left", fill="both", expand=True)
            self.canvas = tk.Canvas(cf, background="#6b6f76", highlightthickness=0, cursor="crosshair")
            vs = ttk.Scrollbar(cf, orient="vertical", command=self.canvas.yview)
            hs = ttk.Scrollbar(cf, orient="horizontal", command=self.canvas.xview)
            self.canvas.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
            vs.pack(side="right", fill="y")
            hs.pack(side="bottom", fill="x")
            self.canvas.pack(fill="both", expand=True)
            self.canvas.bind("<ButtonPress-1>", self.on_press)
            self.canvas.bind("<B1-Motion>", self.on_drag)
            self.canvas.bind("<ButtonRelease-1>", self.on_release)
            self.canvas.bind("<Button-4>", lambda e: self._wheel(e, -1))
            self.canvas.bind("<Button-5>", lambda e: self._wheel(e, 1))
            self.canvas.bind("<MouseWheel>", lambda e: self._wheel(e, -1 if e.delta > 0 else 1))
            self.canvas.bind("<Configure>", lambda e: self.center_page())

            root.bind("<Control-o>", lambda e: self.choose_pdf())
            root.bind("<Control-s>", lambda e: self.do_sign())
            root.bind("<Prior>", lambda e: self.goto(self.page - 1))
            root.bind("<Next>", lambda e: self.goto(self.page + 1))
            root.bind("<Control-plus>", lambda e: self.zoom_step(1))
            root.bind("<Control-equal>", lambda e: self.zoom_step(1))
            root.bind("<Control-minus>", lambda e: self.zoom_step(-1))

            if self.p12_var.get():
                self.cert_lbl.config(text="Locked — will ask for password when signing.")

        def set_status(self, msg, color="#333"):
            self.status.config(text=msg, foreground=color)
            self.root.update_idletasks()

        # ---- file choosers ------------------------------------------------
        def choose_pdf(self):
            f = filedialog.askopenfilename(title="Open PDF", initialdir=cfg.get("last_dir") or str(Path.home()),
                                           filetypes=[("PDF", "*.pdf *.PDF"), ("All", "*")])
            if f:
                self.open_pdf(f)

        def choose_p12(self):
            f = filedialog.askopenfilename(title="Choose certificate",
                                           filetypes=[("PKCS#12", "*.p12 *.pfx *.P12 *.PFX"), ("All", "*")])
            if f:
                self.p12_var.set(f)
                self.signer = None
                self.ensure_signer(force=True)

        def choose_image(self):
            f = filedialog.askopenfilename(title="Signature image",
                                           filetypes=[("Images", "*.png *.jpg *.jpeg"), ("All", "*")])
            if f:
                self.img_var.set(f)

        # ---- PDF view -----------------------------------------------------
        def open_pdf(self, path):
            try:
                self.geoms = pdf_page_geometry(path)
            except Exception as e:
                messagebox.showerror("Cannot open PDF", str(e))
                return
            self.pdf = path
            cfg["last_dir"] = str(Path(path).parent)
            self.render_cache.clear()
            self.box_pdf, self.box_page = None, None
            self.root.title(f"PDF Sign — {Path(path).name}")
            self.npages_lbl.config(text=f"/ {len(self.geoms)}")
            self.box_lbl.config(text="Drag on the page to place the signature.")
            # default: last page is where people usually sign
            self.goto(len(self.geoms) if cfg.get("start_last_page", True) else 1)
            try:
                flds = existing_sig_fields(path)
                signed = [n for n, s in flds if s]
                msg = f"{len(self.geoms)} page(s)."
                if signed:
                    msg += f" Already has {len(signed)} signature(s) — they stay valid."
                self.set_status(msg)
            except Exception:
                self.set_status(f"{len(self.geoms)} page(s).")

        def _goto_entry(self):
            try:
                self.goto(int(self.page_var.get()))
            except ValueError:
                self.page_var.set(str(self.page))

        def goto(self, n):
            if not self.pdf:
                return
            n = max(1, min(len(self.geoms), n))
            self.page = n
            self.page_var.set(str(n))
            self.render()

        def zoom_step(self, d):
            i = min(range(len(self.ZOOMS)), key=lambda k: abs(self.ZOOMS[k] - self.zoom))
            i = max(0, min(len(self.ZOOMS) - 1, i + d))
            self.zoom = self.ZOOMS[i]
            self.zoom_lbl.config(text=f"{int(self.zoom*100)}%")
            self.render()

        def _wheel(self, e, d):
            if e.state & 0x4:  # Ctrl
                self.zoom_step(-d)
            else:
                self.canvas.yview_scroll(d * 3, "units")

        def scale(self):
            return self.zoom * 96 / 72.0  # px per PDF point

        def render(self):
            if not self.pdf:
                return
            key = (self.page, self.zoom)
            png = self.render_cache.get(key)
            if not png:
                png = os.path.join(self.tmpdir, f"p{self.page}_{int(self.zoom*100)}.png")
                try:
                    render_page_png(self.pdf, self.page, 96 * self.zoom, png)
                except Exception as e:
                    messagebox.showerror("Render failed", str(e))
                    return
                self.render_cache[key] = png
            self.photo = tk.PhotoImage(file=png)
            self.canvas.delete("all")
            self.page_img = self.canvas.create_image(0, 0, image=self.photo, anchor="nw", tags="page")
            self.center_page()
            self.redraw_box()

        def center_page(self):
            if not self.photo:
                return
            cw, ch = self.canvas.winfo_width(), self.canvas.winfo_height()
            iw, ih = self.photo.width(), self.photo.height()
            pad = 20
            self.ox = max(pad, (cw - iw) // 2)
            self.oy = pad
            self.canvas.coords(self.page_img, self.ox, self.oy)
            self.canvas.configure(scrollregion=(0, 0, max(cw, iw + 2 * pad), ih + 2 * pad))
            self.redraw_box()

        # ---- box drawing --------------------------------------------------
        def _canvas_to_pts(self, cx, cy):
            s = self.scale()
            W, H = self.geoms[self.page - 1].display_size
            u = (cx - self.ox) / s
            v = (cy - self.oy) / s
            return max(0, min(W, u)), max(0, min(H, v))

        def on_press(self, e):
            if not self.pdf:
                return
            if not self.visible_var.get():
                self.visible_var.set(True)
            cx, cy = self.canvas.canvasx(e.x), self.canvas.canvasy(e.y)
            self.drag_start = self._canvas_to_pts(cx, cy)
            self.canvas.delete("sigbox")

        def on_drag(self, e):
            if not self.drag_start:
                return
            cx, cy = self.canvas.canvasx(e.x), self.canvas.canvasy(e.y)
            u2, v2 = self._canvas_to_pts(cx, cy)
            self._draw_rect(self.drag_start, (u2, v2))

        def on_release(self, e):
            if not self.drag_start:
                return
            cx, cy = self.canvas.canvasx(e.x), self.canvas.canvasy(e.y)
            u1, v1 = self.drag_start
            u2, v2 = self._canvas_to_pts(cx, cy)
            self.drag_start = None
            if abs(u2 - u1) < 15 or abs(v2 - v1) < 8:
                # a click: drop a default-size box centered there
                bw, bh = DEFAULT_BOX
                W, H = self.geoms[self.page - 1].display_size
                u1 = max(0, min(W - bw, u1 - bw / 2)); v1 = max(0, min(H - bh, v1 - bh / 2))
                u2, v2 = u1 + bw, v1 + bh
            g = self.geoms[self.page - 1]
            p1, p2 = g.to_pdf(u1, v1), g.to_pdf(u2, v2)
            self.box_pdf = (min(p1[0], p2[0]), min(p1[1], p2[1]), max(p1[0], p2[0]), max(p1[1], p2[1]))
            self.box_page = self.page
            cfg["last_box"] = {"display": [min(u1, u2), min(v1, v2), max(u1, u2), max(v1, v2)]}
            self.redraw_box()

        def _draw_rect(self, a, b, color="#1a73e8"):
            s = self.scale()
            self.canvas.delete("sigbox")
            x1, y1 = self.ox + a[0] * s, self.oy + a[1] * s
            x2, y2 = self.ox + b[0] * s, self.oy + b[1] * s
            self.canvas.create_rectangle(x1, y1, x2, y2, outline=color, width=2, dash=(6, 3), tags="sigbox")
            self.canvas.create_rectangle(x1, y1, x2, y2, outline="", fill=color, stipple="gray12", tags="sigbox")
            self.canvas.create_text(min(x1, x2) + 4, min(y1, y2) + 3, anchor="nw", text="Signature",
                                    fill=color, font=("TkDefaultFont", 9, "bold"), tags="sigbox")

        def redraw_box(self):
            self.canvas.delete("sigbox")
            if not self.pdf or not self.visible_var.get():
                if not self.visible_var.get():
                    self.box_lbl.config(text="Invisible signature on page 1 (no stamp drawn).")
                return
            if self.box_pdf and self.box_page:
                b = self.box_pdf
                self.box_lbl.config(text=f"Page {self.box_page}:  ({b[0]:.0f}, {b[1]:.0f}) – ({b[2]:.0f}, {b[3]:.0f}) pt")
                if self.box_page == self.page:
                    g = self.geoms[self.page - 1]
                    self._draw_rect(g.from_pdf(b[0], b[1]), g.from_pdf(b[2], b[3]))
            else:
                self.box_lbl.config(text="Drag (or click) on the page to place the signature.")

        def clear_box(self):
            self.box_pdf = self.box_page = None
            self.redraw_box()

        # ---- signer -------------------------------------------------------
        def ensure_signer(self, force=False):
            p12 = self.p12_var.get().strip()
            if not p12:
                messagebox.showwarning("No certificate", "Choose your .p12 / .pfx file first.")
                return None
            if not os.path.isfile(p12):
                messagebox.showerror("Not found", f"Certificate file not found:\n{p12}")
                return None
            if self.signer is not None and self.signer_p12 == p12 and not force:
                return self.signer
            pw = keyring_get(p12)
            remember = False
            for attempt in range(3):
                if pw is None:
                    d = PasswordDialog(self.root, Path(p12).name)
                    if d.pw is None:
                        return None
                    pw, remember = d.pw, d.remember
                try:
                    signer = load_p12(p12, pw)
                    break
                except PermissionError as e:
                    if keyring_get(p12) == pw:
                        keyring_clear(p12)
                    messagebox.showerror("Certificate", str(e))
                    pw = None
                except Exception as e:
                    messagebox.showerror("Certificate", f"Could not load certificate:\n{e}")
                    return None
            else:
                return None
            if remember and pw:
                keyring_set(p12, pw)
            self.signer, self.signer_p12 = signer, p12
            cfg["p12"] = p12
            s = cert_summary(signer)
            warn = "  ⚠ EXPIRED" if s["expired"] else ""
            self.cert_lbl.config(
                text=f"✓ {s['name']}\nIssuer: {s['issuer']}\nValid until {s['valid_to']}{warn}",
                foreground="#b00020" if s["expired"] else "#1b5e20")
            return signer

        # ---- actions ------------------------------------------------------
        def _collect_opts(self):
            visible = self.visible_var.get()
            if visible and not self.box_pdf:
                messagebox.showinfo("Place the signature",
                                    "Drag a box on the page where the signature should go,\n"
                                    "or choose “Invisible”.")
                return None
            img = self.img_var.get().strip() or None
            if img and not os.path.isfile(img):
                messagebox.showerror("Image", f"Image not found:\n{img}")
                return None
            return SignOptions(
                page=self.box_page if visible else 1,
                box=self.box_pdf if visible else None,
                reason=self.reason_var.get().strip(),
                location=self.loc_var.get().strip(),
                stamp_text=self.text_box.get("1.0", "end").rstrip("\n") or DEFAULT_STAMP,
                image=img if visible else None,
                image_only=self.imgonly_var.get(),
                tsa_url=self.tsa_var.get().strip(),
            )

        def do_sign(self):
            if not self.pdf:
                self.choose_pdf()
                return
            opts = self._collect_opts()
            if not opts:
                return
            signer = self.ensure_signer()
            if not signer:
                return
            out = filedialog.asksaveasfilename(
                title="Save signed PDF as", initialdir=str(Path(self.pdf).parent),
                initialfile=Path(default_output(self.pdf)).name, defaultextension=".pdf",
                filetypes=[("PDF", "*.pdf")])
            if not out:
                return
            same = os.path.abspath(out) == os.path.abspath(self.pdf)
            self.set_status("Signing…" + (" (contacting timestamp server)" if opts.tsa_url else ""))
            self.root.config(cursor="watch")
            try:
                src = self.pdf
                if same:
                    src = os.path.join(self.tmpdir, "source.pdf")
                    shutil.copy2(self.pdf, src)
                name = sign_pdf(src, out, signer, opts)
            except Exception as e:
                self.set_status("Signing failed.", "#b00020")
                messagebox.showerror("Signing failed", str(e))
                return
            finally:
                self.root.config(cursor="")
            self._remember_settings()
            self.set_status(f"✓ Signed as “{name}” → {Path(out).name}", "#1b5e20")
            if messagebox.askyesno("Signed", f"Saved:\n{out}\n\nOpen the signed file here?"):
                self.open_pdf(out)

        def do_verify(self):
            if not self.pdf:
                return
            try:
                res = verify_pdf(self.pdf)
            except Exception as e:
                messagebox.showerror("Verify", str(e))
                return
            if not res:
                messagebox.showinfo("Signatures", "This PDF has no signatures.")
                return
            lines = []
            for r in res:
                if "error" in r:
                    lines.append(f"• {r['field']}: ERROR {r['error']}")
                    continue
                cov = "covers whole document" if r["covers_whole_doc"] else "later changes/signatures added"
                lines.append(f"• {r['field']}: {r['signer']}\n"
                             f"   integrity {'OK' if r['intact'] else 'BROKEN'}, {cov}"
                             f"{', timestamped' if r['timestamped'] else ''}")
            messagebox.showinfo("Signatures", "\n\n".join(lines) +
                                "\n\n(Trust in the signer's CA is not checked here.)")

        def _remember_settings(self):
            cfg.update(reason=self.reason_var.get(), location=self.loc_var.get(),
                       stamp_text=self.text_box.get("1.0", "end").rstrip("\n"),
                       image=self.img_var.get(), image_only=self.imgonly_var.get(),
                       tsa=self.tsa_var.get(), visible=self.visible_var.get(),
                       zoom=self.zoom)
            save_config(cfg)

        def on_close(self):
            cfg["geometry"] = self.root.geometry()
            self._remember_settings()
            shutil.rmtree(self.tmpdir, ignore_errors=True)
            self.root.destroy()

    root = tk.Tk()
    App(root)
    root.mainloop()
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or (len(argv) == 1 and not argv[0].startswith("-") and argv[0] not in
                    ("sign", "verify", "info", "forget-password")):
        return run_gui(argv[0] if argv else None)
    p = build_cli()
    args = p.parse_args(argv)
    if not getattr(args, "func", None):
        p.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
