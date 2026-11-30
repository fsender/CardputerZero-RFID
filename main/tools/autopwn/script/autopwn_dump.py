"""Render the exported image without hiding unreadable blocks behind padding."""
import sys

RESET = '\033[0m'
COLORS = {'title': '\033[1;36m', 'index': '\033[36m',
          'key': '\033[92m', 'access': '\033[95m',
          'zero': '\033[90m', 'data': '\033[37m', 'error': '\033[91m'}


def render_dump(payload, missing=(), stream=None, transcript=None):
    """Display every block; payload includes recovered keys as in the export."""
    if len(payload) % 16:
        raise ValueError('Dump size must be a multiple of 16 bytes')
    stream = stream or sys.stdout
    missing = set(missing)

    def emit(line):
        print(line, file=stream, flush=True)
        if transcript is not None and transcript is not stream:
            print(line, file=transcript, flush=True)

    def paint(kind, text):
        return COLORS[kind] + text + RESET

    def cell(block):
        sector = block // 4 if block < 128 else 32 + (block - 128) // 16
        label = f'S{sector:02d} {block:03d} '
        if block in missing:
            return paint('index', label) + paint('error', '<UNREADABLE>'.ljust(32))
        data = payload[block * 16:(block + 1) * 16]
        trailer = (block + 1) % (4 if block < 128 else 16) == 0
        if trailer:
            value = (paint('key', data[:6].hex().upper()) +
                     paint('access', data[6:10].hex().upper()) +
                     paint('key', data[10:].hex().upper()))
        else:
            value = ''.join(paint('zero' if part == bytes(4) else 'data', part.hex().upper())
                             for part in (data[i:i+4] for i in range(0, 16, 4)))
        return paint('index', label) + value

    count = len(payload) // 16
    emit('\n' + paint('title', f'CARD DUMP  ·  {count - len(missing)}/{count} blocks read  ·  {len(payload)} bytes'))
    emit('  ' + paint('key', 'Key A / Key B') + '   ' + paint('access', 'Access + GPB') +
         '   ' + paint('zero', 'Zero data') + '   ' + paint('error', 'Unreadable'))
    emit('  Known keys restored in trailers; unreadable blocks are marked explicitly.')
    emit(paint('zero', '─' * 87))
    half = (count + 1) // 2
    for block in range(half):
        right = block + half
        emit('  ' + cell(block) + ('  │  ' + cell(right) if right < count else ''))
    emit(paint('zero', '─' * 87))
