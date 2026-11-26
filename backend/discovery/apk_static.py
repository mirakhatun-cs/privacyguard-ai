"""Static, read-only APK inspection: binary manifest, DEX class definitions, signing cert.

Nothing from the APK is executed. Pure-Python parsers; uses `cryptography` only
to read the signing certificate.
"""

from __future__ import annotations

import hashlib
import struct
import zipfile
from collections import Counter

ANDROID_NAME_RES = 0x01010003
ANDROID_ATTR_RES = {0x01010003: "name", 0x0101021B: "versionCode", 0x0101021C: "versionName",
                    0x01010271: "maxSdkVersion", 0x0101020C: "minSdkVersion", 0x01010270: "targetSdkVersion",
                    0x01010024: "value", 0x01010006: "permission", 0x01010010: "exported"}


# ---------------- binary AndroidManifest.xml ----------------

def _string_pool(buf, off):
    _t, hsize, _size, count, _styles, flags, str_start, _sty_start = struct.unpack_from("<HHIIIIII", buf, off)
    utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", buf, off + hsize)
    base = off + str_start
    out = []
    for o in offsets:
        p = base + o
        if utf8:
            n = buf[p]; p += 2 if n & 0x80 else 1          # utf16 length, skip
            n = buf[p]
            if n & 0x80:
                n = ((n & 0x7F) << 8) | buf[p + 1]; p += 2
            else:
                p += 1
            out.append(buf[p:p + n].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", buf, p)[0]; p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]; p += 2
            out.append(buf[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def parse_axml(buf: bytes) -> list[dict]:
    """Return a flat list of elements: {tag, depth, attrs{name: value}}."""
    off = 8
    strings, resmap, elements, depth = [], [], [], 0
    while off < len(buf):
        ctype, hsize, csize = struct.unpack_from("<HHI", buf, off)
        if csize == 0:
            break
        if ctype == 0x0001:
            strings = _string_pool(buf, off)
        elif ctype == 0x0180:
            resmap = list(struct.unpack_from(f"<{(csize - hsize) // 4}I", buf, off + hsize))
        elif ctype == 0x0102:
            name_idx = struct.unpack_from("<I", buf, off + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", buf, off + 24)
            attrs = {}
            a = off + 16 + attr_start
            for i in range(attr_count):
                _ns, aname, raw, _sz, _r, dtype, data = struct.unpack_from("<IIIHBBI", buf, a + i * attr_size)
                key = strings[aname] if aname < len(strings) else ""
                if (not key) and aname < len(resmap):
                    key = ANDROID_ATTR_RES.get(resmap[aname], hex(resmap[aname]))
                if raw != 0xFFFFFFFF and raw < len(strings):
                    val = strings[raw]
                elif dtype == 0x03 and data < len(strings):
                    val = strings[data]
                elif dtype == 0x12:
                    val = data != 0
                else:
                    val = data
                attrs[key] = val
            elements.append({"tag": strings[name_idx], "depth": depth, "attrs": attrs})
            depth += 1
        elif ctype == 0x0103:
            depth -= 1
        off += csize
    return elements


def manifest_summary(elements: list[dict]) -> dict:
    root = next(e for e in elements if e["tag"] == "manifest")
    sdk = next((e["attrs"] for e in elements if e["tag"] == "uses-sdk"), {})
    s = {"package": root["attrs"].get("package"),
         "versionCode": root["attrs"].get("versionCode"),
         "versionName": root["attrs"].get("versionName"),
         "minSdk": sdk.get("minSdkVersion"), "targetSdk": sdk.get("targetSdkVersion"),
         "uses_permission": [], "declared_permission": [], "components": [], "meta_data_names": []}
    for e in elements:
        t, a = e["tag"], e["attrs"]
        if t in ("uses-permission", "uses-permission-sdk-23"):
            s["uses_permission"].append({"name": a.get("name"), "maxSdkVersion": a.get("maxSdkVersion")})
        elif t == "permission":
            s["declared_permission"].append(a.get("name"))
        elif t in ("activity", "activity-alias", "service", "receiver", "provider"):
            s["components"].append({"type": t, "name": a.get("name")})
        elif t == "meta-data":
            s["meta_data_names"].append(a.get("name"))     # names only, never values
    return s


# ---------------- DEX class definitions ----------------

def _uleb(buf, p):
    r = s = 0
    while True:
        b = buf[p]; p += 1
        r |= (b & 0x7F) << s; s += 7
        if not b & 0x80:
            return r, p


def dex_defined_classes(buf: bytes) -> list[str]:
    if not buf.startswith(b"dex\n"):
        raise ValueError("not a dex file")
    sid_size, sid_off, tid_size, tid_off = struct.unpack_from("<IIII", buf, 0x38)
    cd_size, cd_off = struct.unpack_from("<II", buf, 0x60)

    def string(i):
        p = struct.unpack_from("<I", buf, sid_off + 4 * i)[0]
        _n, p = _uleb(buf, p)
        end = buf.index(b"\x00", p)
        return buf[p:end].decode("utf-8", "replace")

    out = []
    for i in range(cd_size):
        type_idx = struct.unpack_from("<I", buf, cd_off + 32 * i)[0]
        desc_idx = struct.unpack_from("<I", buf, tid_off + 4 * type_idx)[0]
        d = string(desc_idx)
        if d.startswith("L") and d.endswith(";"):
            out.append(d[1:-1].replace("/", "."))
    return out


# ---------------- APK signing certificate (v2/v3 block, else v1) ----------------

def _lp(buf, p):
    n = struct.unpack_from("<I", buf, p)[0]
    return buf[p + 4:p + 4 + n], p + 4 + n


def signing_certs(apk: bytes) -> dict:
    from cryptography import x509
    eocd = apk.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", apk, eocd + 16)[0]
    result = {"schemes": [], "certs": []}
    if apk[cd_off - 16:cd_off] == b"APK Sig Block 42":
        size = struct.unpack_from("<Q", apk, cd_off - 24)[0]
        p, end = cd_off - size - 8 + 8, cd_off - 24
        while p < end:
            n, bid = struct.unpack_from("<QI", apk, p)
            value = apk[p + 12:p + 8 + n]
            p += 8 + n
            scheme = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}.get(bid)
            if not scheme:
                continue
            result["schemes"].append(scheme)
            signers, _ = _lp(value, 0)
            signer, _ = _lp(signers, 0)
            signed_data, _ = _lp(signer, 0)
            _digests, q = _lp(signed_data, 0)
            certs, _ = _lp(signed_data, q)
            der, _ = _lp(certs, 0)
            c = x509.load_der_x509_certificate(der)
            entry = {"scheme": scheme, "subject": c.subject.rfc4514_string(),
                     "issuer": c.issuer.rfc4514_string(),
                     "sha256": hashlib.sha256(der).hexdigest(),
                     "not_before": c.not_valid_before_utc.isoformat(),
                     "not_after": c.not_valid_after_utc.isoformat()}
            if entry["sha256"] not in {x["sha256"] for x in result["certs"]}:
                result["certs"].append(entry)
    return result


MAX_ENTRY_BYTES = 200_000_000


def _read(z: zipfile.ZipFile, name: str) -> bytes:
    if z.getinfo(name).file_size > MAX_ENTRY_BYTES:
        raise ValueError(f"{name} is too large to scan")
    return z.read(name)


def scan_apk_bytes(raw: bytes) -> dict:
    import io
    z = zipfile.ZipFile(io.BytesIO(raw))
    elements = parse_axml(_read(z, "AndroidManifest.xml"))
    manifest = manifest_summary(elements)
    classes = []
    dex_files = sorted(n for n in z.namelist() if n.startswith("classes") and n.endswith(".dex"))
    for n in dex_files:
        classes += dex_defined_classes(_read(z, n))
    return {"apk_sha256": hashlib.sha256(raw).hexdigest(), "manifest": manifest,
            "dex_files": dex_files, "class_count": len(classes), "classes": classes,
            "signing": signing_certs(raw), "elements": elements}


def namespace_counts(classes: list[str], depth: int = 3) -> Counter:
    return Counter(".".join(c.split(".")[:depth]) for c in classes if c.count(".") >= 1)
