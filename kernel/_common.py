"""Shared path resolution for the kernel tools."""
import os
import sys

KC_REL = ".ipswlab/extracted/iPhone8,4/19H422/kernelcache/kernelcache.release.iPhone8,4"
CM_REL = ".ipswlab/containermanagerd.extracted"
DSC_REL = "ipswlab_ro/System/Library/Caches/com.apple.dyld"


def kc_path():
    p = os.environ.get("KC") or os.path.expanduser("~/" + KC_REL)
    if not os.path.isfile(p):
        sys.exit(f"kernelcache not found: {p}\nset KC to a decrypted kernelcache")
    return p


def index_path():
    d = os.environ.get("LATHE_CACHE") or os.path.expanduser("~/.cache/lathe")
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, "kc_index.pkl")


def cm_path():
    p = os.environ.get("CM") or os.path.expanduser("~/" + CM_REL)
    if not os.path.isfile(p):
        sys.exit(f"containermanagerd not found: {p}\nset CM to an extracted binary")
    return p


def dsc_dir():
    p = os.environ.get("DSC_DIR") or os.path.join("/tmp", DSC_REL)
    if not os.path.isdir(p):
        sys.exit(f"dyld shared cache dir not found: {p}\nset DSC_DIR")
    return p
