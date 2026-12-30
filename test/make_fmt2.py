#!/usr/bin/env python3
"""Encode an Address Library 'format 2' .bin from id/offset pairs, exercising a
variety of delta encodings so the C++ decoder's branches all get tested.
Reads the local custom-format dump and re-encodes a subset as format 2."""
import struct, sys

def load_custom(path):
    out = {}
    with open(path, "rb") as f:
        (count,) = struct.unpack("<q", f.read(8))
        for _ in range(count):
            i, off = struct.unpack("<qq", f.read(16))
            out[i] = off
    return out

def enc_field(buf_parts, prev, val, is_offset, ptr):
    """Return (lo_or_hi_nibble, bytes) encoding val as a delta from prev."""
    # choose encoding to exercise branches; mirror real-tool logic loosely
    if is_offset and prev != 0 and val % ptr == 0 and (val // ptr) == (prev // ptr) + 1:
        return 0x08 | 0x01, b""             # hi: pointer-scaled +1
    d = val - prev
    if d == 1:
        return 0x01, b""
    if 0 <= d <= 0xFF:
        return 0x02, struct.pack("<B", d)
    if -0xFF <= d < 0:
        return 0x03, struct.pack("<B", -d)
    if 0 <= d <= 0xFFFF:
        return 0x04, struct.pack("<H", d)
    if -0xFFFF <= d < 0:
        return 0x05, struct.pack("<H", -d)
    if 0 <= val <= 0xFFFF:
        return 0x06, struct.pack("<H", val)
    if 0 <= val <= 0xFFFFFFFF:
        return 0x07, struct.pack("<I", val)
    return 0x00, struct.pack("<Q", val)

def encode(pairs, out_path, ptr=8):
    pairs = sorted(pairs.items())
    body = bytearray()
    pvid = 0
    poff = 0
    for vid, off in pairs:
        lo, lob = enc_field(None, pvid, vid, False, ptr)
        hi, hib = enc_field(None, poff, off, True, ptr)
        typ = (hi << 4) | (lo & 0x0F)
        body += struct.pack("<B", typ) + lob + hib
        pvid = vid
        poff = off
    name = b"Fallout4.exe"
    with open(out_path, "wb") as f:
        f.write(struct.pack("<i", 2))                 # format
        f.write(struct.pack("<iiii", 1, 11, 191, 0))  # version
        f.write(struct.pack("<i", len(name)))
        f.write(name)
        f.write(struct.pack("<i", ptr))               # pointer size
        f.write(struct.pack("<i", len(pairs)))        # address count
        f.write(body)
    print("wrote %s (%d entries)" % (out_path, len(pairs)))

if __name__ == "__main__":
    src = sys.argv[1]
    out = sys.argv[2]
    db = load_custom(src)
    # take a manageable subset plus the four NG ids we care about
    keep = {2192321, 2192326, 2192344, 2192489}
    sub = {k: db[k] for k in list(db)[:5000]}
    for k in keep:
        if k in db:
            sub[k] = db[k]
    encode(sub, out)
    for k in sorted(keep):
        print("  expect id %d -> 0x%X" % (k, db.get(k, 0)))
