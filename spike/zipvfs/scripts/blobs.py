# Inflates every md.DataBlob (4-byte LE size + zlib) of a decompressed UFI_MD.db, in key
# order, into OUT, and pickles a sha256 per row key; probes zlib -6/-9/-1 recompression.
# usage: python3 -I blobs.py DB OUT
import sqlite3, zlib, struct, sys, hashlib, collections
db, out = sys.argv[1], sys.argv[2]
c = sqlite3.connect('file:%s?mode=ro' % db, uri=True)
st = collections.Counter(); hs = {}
lv = collections.Counter()
with open(out, 'wb') as f:
    for x, y, z, t, md5, b in c.execute('select X,Y,Z,Type,MD5,DataBlob from md order by X,Y,Z,Type'):
        n = struct.unpack('<I', b[:4])[0]
        try:
            d = zlib.decompressobj(); p = d.decompress(b[4:])
            ok = d.eof and not d.unused_data and len(p) == n
        except zlib.error:
            ok = False
        if not ok:
            st['bad'] += 1; p = b
        else:
            st['ok'] += 1; st['plain'] += len(p); st['blob'] += len(b)
            if st['ok'] % 50 == 0:  # recompression probe on a sample
                for L in (6, 9, 1):
                    if zlib.compress(p, L) == b[4:]:
                        lv[L] += 1; break
                else:
                    lv['none'] += 1
        st['md5=plain'] += hashlib.md5(p).digest() == md5
        st['md5=blob'] += hashlib.md5(b).digest() == md5
        hs[(x, y, z, t)] = hashlib.sha256(p).digest()
        f.write(p)
print(dict(st), 'recompress probe', dict(lv))
import pickle; pickle.dump(hs, open(out + '.pkl', 'wb'))
