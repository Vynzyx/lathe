import ctypes, os, sys
mp, name = sys.argv[1], sys.argv[2].encode()
libc = ctypes.CDLL("/usr/lib/libSystem.dylib", use_errno=True)
f = libc.fs_snapshot_create
f.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]; f.restype = ctypes.c_int
fd = os.open(mp, os.O_RDONLY)
r = f(fd, name, 0); e = ctypes.get_errno(); os.close(fd)
print(f"fs_snapshot_create rc={r} errno={e} ({os.strerror(e) if e else 'OK'})")
sys.exit(0 if r==0 else 1)
