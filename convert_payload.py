#!/usr/bin/env python3
"""Convert a NAC payload blob (gadgetfs format) to a C header for the RP2040 build.

Usage: python convert_payload.py <blob_file> [output.h]

The blob file format (written by lab/gen_blob.py):
    u32(0)  |  config_descriptor  |  device_descriptor(18B)
"""
import struct, sys, os

if len(sys.argv) < 2:
    sys.exit(f'usage: {sys.argv[0]} <blob_file> [output.h]')

blob_path = sys.argv[1]
header_path = sys.argv[2] if len(sys.argv) > 2 else 'payload.h'

with open(blob_path, 'rb') as f:
    data = f.read()

dev = data[-18:]
cfg = data[4:-18]
assert dev[0] == 18 and dev[1] == 1, 'bad device descriptor'
assert cfg[1] == 2, 'bad config descriptor'
total = struct.unpack('<H', cfg[2:4])[0]
assert total == len(cfg), f'config wTotalLength {total} != actual {len(cfg)}'

name = os.path.splitext(os.path.basename(blob_path))[0]

with open(header_path, 'w') as f:
    f.write(f'/* Auto-generated from {os.path.basename(blob_path)} by convert_payload.py */\n')
    f.write('#pragma once\n#include <stdint.h>\n\n')
    f.write(f'static const uint8_t payload_blob[{len(data)}] = {{\n')
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        f.write('    ' + ', '.join(f'0x{b:02x}' for b in chunk) + ',\n')
    f.write('};\n')
    f.write(f'static const uint16_t payload_blob_len = sizeof(payload_blob);\n')

vid, pid = struct.unpack('<HH', dev[8:12])
print(f'{blob_path} -> {header_path}: {len(data)} bytes, '
      f'{vid:04x}:{pid:04x}, cfg {len(cfg)} B')
