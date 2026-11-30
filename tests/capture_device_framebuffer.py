#!/usr/bin/env python3
"""Read the device framebuffer over SSH and save a visual layout check."""
import argparse
import io
from pathlib import Path
import subprocess

REMOTE = r'''
import array, fcntl, json, struct, sys
with open('/dev/fb0', 'rb', buffering=0) as fb:
    variable = bytearray(160)
    fcntl.ioctl(fb.fileno(), 0x4600, variable, True)
    values = struct.unpack_from('40I', variable)
    fixed = bytearray(80)
    fcntl.ioctl(fb.fileno(), 0x4602, fixed, True)
    width, height, bits = values[0], values[1], values[6]
    stride = struct.unpack_from('I', fixed, 48)[0]
    print(json.dumps(dict(width=width,height=height,bits=bits,stride=stride,
        red=values[8:11],green=values[11:14],blue=values[14:17])), flush=True)
    sys.stdout.buffer.write(fb.read(stride * height))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--device', required=True)
    parser.add_argument('--control-path', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    raw = subprocess.check_output(['ssh', '-o', 'ControlPath='+args.control_path,
                                   args.device, 'python3', '-'], input=REMOTE.encode())
    header, data = raw.split(b'\n', 1)
    import json
    from PIL import Image
    info = json.loads(header)
    import numpy as np
    pixels = np.frombuffer(data, dtype='<u2' if info['bits'] == 16 else '<u4').reshape(
        info['height'], info['stride'] // (info['bits'] // 8))[:, :info['width']]
    rgb = []
    for channel in ('red', 'green', 'blue'):
        offset, count, _ = info[channel]
        mask = (1 << count) - 1
        rgb.append((((pixels >> offset) & mask).astype('uint32') * 255 // mask).astype('uint8'))
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    Image.fromarray(np.stack(rgb, axis=-1)).save(path)
    print(path)


if __name__ == '__main__':
    main()
