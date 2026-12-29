"""Render the split H mark as a multi-size, 32-bit Windows icon."""
import struct

def render(file):
    sizes = (16, 24, 32, 48, 64, 128)
    header = struct.pack('<HHH', 0, 1, len(sizes))
    frames = bytearray()
    for n in sizes:
        image = bytearray(struct.pack('<IiiHHIIiiII', 40, n, 2*n, 1, 32, 0, n*n*4, 0, 0, 0, 0))
        for y in reversed(range(n)):
            for x in range(n):
                i, j = x*16//n, y*16//n
                mark = (3 <= i < 6 or 10 <= i < 13) and 3 <= j < 13
                bar = 6 <= i < 10 and 7 <= j < 9
                image.extend((255,255,255,255) if mark else (98,83,255,255) if bar else (57,43,31,255))
        image.extend(bytes(((n+31)//32)*4*n))
        header += struct.pack('<BBBBHHII', n,n,0,0,1,32,len(image),6+16*len(sizes)+len(frames))
        frames.extend(image)
    file.write_bytes(header+frames)
