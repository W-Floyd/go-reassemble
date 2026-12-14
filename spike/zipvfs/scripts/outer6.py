# Does stock zlib -6 reproduce every page image of a ZIPVFS file? usage: python3 -I outer6.py FILE
import sys, struct, zlib, collections
d = open(sys.argv[1], 'rb').read()
n = struct.unpack('>q', d[140:148])[0] // struct.unpack('>i', d[172:176])[0]
st = collections.Counter()
for p in range(n):
    v = struct.unpack('>Q', d[200+8*p:208+8*p])[0]
    off, size = v >> 24, (v >> 7) & 0x1ffff
    img = d[off+6:off+6+size]
    plain = zlib.decompress(img)
    st[zlib.compress(plain, 6) == img] += 1
print(dict(st))
