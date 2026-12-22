"""UniFi inform (TNBU) packet codec.

Header (40 bytes, big-endian):
  0  4  magic "TNBU"
  4  4  packet version (1)
  8  6  device MAC
 14  2  flags: 0x01 encrypted, 0x02 zlib, 0x04 snappy, 0x08 AES-GCM
 16 16  IV
 32  4  data version (1)
 36  4  payload length (GCM: includes the 16-byte tag)
GCM: AAD = the 40-byte header, tag appended to the ciphertext.
CBC: PKCS#7 padding.
"""
import struct
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

F_ENC, F_ZLIB, F_SNAPPY, F_GCM = 0x01, 0x02, 0x04, 0x08


def header_info(raw):
    if len(raw) < 40 or raw[:4] != b"TNBU":
        raise ValueError("bad magic / too short")
    ver, = struct.unpack(">I", raw[4:8])
    mac = ":".join(f"{b:02x}" for b in raw[8:14])
    flags, = struct.unpack(">H", raw[14:16])
    iv = raw[16:32]
    dver, plen = struct.unpack(">II", raw[32:40])
    return {"ver": ver, "mac": mac, "flags": flags, "iv": iv, "dver": dver, "len": plen}


def decode(raw, key_hex):
    h = header_info(raw)
    payload = raw[40:40 + h["len"]]
    key = bytes.fromhex(key_hex)
    flags = h["flags"]
    if flags & F_ENC:
        if flags & F_GCM:
            payload = AESGCM(key).decrypt(h["iv"], payload, raw[:40])
        else:
            d = Cipher(algorithms.AES(key), modes.CBC(h["iv"])).decryptor()
            payload = d.update(payload) + d.finalize()
            # controller sometimes sends CBC without valid padding check; strip PKCS7 leniently
            pad = payload[-1]
            if 1 <= pad <= 16 and payload[-pad:] == bytes([pad]) * pad:
                payload = payload[:-pad]
    if flags & F_SNAPPY:
        import snappy
        payload = snappy.decompress(payload)
    elif flags & F_ZLIB:
        payload = zlib.decompress(payload)
    return h, payload
