# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regenerate the SHRINCS diagrams, projected sizes and verification timing chart."""

import csv
from pathlib import Path
from statistics import median
from typing import NamedTuple
from xml.sax.saxutils import escape


OUT = Path(__file__).resolve().parent / 'figures'
INK, MUTED, GRID = '#122d4e', '#415a74', '#d2deeb'
BLUE, TEAL, PAPER = '#245db7', '#007467', '#f1f6fc'


class Spend(NamedTuple):
    """Lengths of the serialized witness items and the destination script."""
    name: str
    signature: int
    key: int
    tag: int = 0
    script: int = 34


COMPACT = Spend('SHRINCS minimum', 548, 48)
RECOVERY = Spend('SHRINCS stateless', 5777, 48)
SCHEMES = [
    Spend('SegWit v0 P2WPKH', 71, 33, script=22),
    Spend('Taproot key path', 64, 0),
    Spend('SQIsign level I', 200, 83, tag=1),
    COMPACT,
    Spend('Falcon-512 padded', 666, 897, tag=1),
    Spend('ML-DSA-44', 2420, 1312, tag=1),
    Spend('SHRINCS stateful max.', 4619, 48),
    RECOVERY,
]


def item_size(size):
    """Include the CompactSize prefix of a witness item."""
    assert 0 < size <= 65535
    return size + (1 if size < 253 else 3)


def sizes(spend, inputs=1, recipients=1, change=0):
    """Model native witness inputs, one signature per input and no MWEB data."""
    assert 1 <= inputs < 253 and 1 <= recipients + change < 253
    base = 10 + 41 * inputs + (9 + spend.script) * (recipients + change)
    witness = 1 + item_size(spend.signature)
    if spend.key:
        witness += item_size(spend.key + spend.tag)
    extra = 2 + inputs * witness  # Include the marker and flag exactly once.
    weight = 4 * base + extra
    return base, extra, base + extra, weight, (weight + 3) // 4


class Figure:
    """Write self-contained SVGs with selectable labels and a text alternative."""

    def __init__(self, height, title, caption, description):
        self.svg = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="1120" height="{height}" viewBox="0 0 1120 {height}"'
            ' role="img" aria-labelledby="title description" font-family="Arial, Liberation Sans, sans-serif">',
            f'<title id="title">{escape(title)}</title>',
            f'<desc id="description">{escape(description)}</desc>',
        ]
        self.box(0, 0, 1120, height, '#ffffff')
        self.box(44, 36, 7, 64, BLUE)
        self.label(70, 61, title, 32, bold=True)
        self.label(70, 97, caption, 21, MUTED)

    def box(self, x, y, width, height, color, radius=0):
        self.svg.append(f'<rect x="{x}" y="{y}" width="{width:g}" height="{height}" rx="{radius}" fill="{color}"/>')

    def label(self, x, y, value, size=20, color=INK, anchor='start', bold=False):
        self.svg.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" text-anchor="{anchor}" '
                        f'font-weight="{700 if bold else 400}">{escape(value)}</text>')

    def path(self, points, color=GRID, width=1.5, dashed=False):
        dash = ' stroke-dasharray="10 7"' if dashed else ''
        self.svg.append(f'<path d="{points}" stroke="{color}" stroke-width="{width}" fill="none"{dash}/>')

    def arrow(self, x, y):
        self.svg.append(f'<path d="M{x} {y} l-13 -8 v16 Z" fill="{MUTED}"/>')

    def save(self, stem):
        (OUT / (stem + '.svg')).write_bytes(('\n'.join(self.svg) + '\n</svg>\n').encode())


def spend_size(data):
    """Compare the weight of the same transaction shape across schemes."""
    fig = Figure(688, 'Block space for a single spend',
                 'Model  /  One input, one output, no change. Each witness contains one signature.',
                 'The minimum SHRINCS spend costs 245 virtual bytes. Stateless signing raises that to 1,552.')
    for x, color, name in [(44, INK, 'Base transaction'), (292, BLUE, 'Witness, marker and flag')]:
        fig.box(x, 135, 18, 18, color)
        fig.label(x + 29, 151, name, 19)
    fig.label(972, 151, 'Weight (WU)', 19, MUTED, 'end', True)
    fig.label(1074, 151, 'Size (vB)', 19, MUTED, 'end', True)
    scale = 560 / 6400
    for tick in range(0, 6401, 1600):
        x = 292 + round(scale * tick)
        fig.path(f'M{x} 180 V596')
        fig.label(x, 625, f'{tick:,}', 18, MUTED, 'middle')
    for i, spend in enumerate(SCHEMES):
        base, extra, raw, weight, vsize = sizes(spend)
        data.writerow([*spend, 1, 1, 0, base, extra, raw, weight, vsize])
        y = 206 + i * 52
        fig.label(44, y + 7, spend.name, bold=spend in (COMPACT, RECOVERY))
        base_width = round(4 * base * scale, 3)
        fig.box(292, y - 11, base_width, 22, INK)
        fig.box(292 + base_width, y - 11, extra * scale, 22, BLUE)
        fig.label(972, y + 7, f'{weight:,}', 20, MUTED, 'end')
        fig.label(1074, y + 7, f'{vsize:,}', 21, INK, 'end', True)
    fig.label(572, 662, 'Transaction weight (WU)', 19, MUTED, 'middle')
    fig.save('spend-size')


def batching(data):
    """Compare batches funded with one input or one input per recipient."""
    fig = Figure(610, 'How much does batching save?',
                 'Model  /  Minimum SHRINCS signatures, one output per recipient and one change output.',
                 'For ten recipients the cost per payment is 67.5 vB with a shared input and 239.6 vB with ten inputs.')
    fig.label(44, 151, 'Virtual bytes per recipient', 19, MUTED, bold=True)
    for tick in range(0, 301, 50):
        y = 508 - tick * 1.1
        fig.path(f'M95 {y} H817')
        fig.label(78, y + 6, str(tick), 19, MUTED, 'end')
    for n in (1, 5, 10, 15, 20):
        x = 95 + (n - 1) * 38
        fig.label(x, 542, str(n), 19, MUTED, 'middle')
    fig.label(456, 582, 'Recipients per transaction', 19, MUTED, 'middle')
    for shared, color, label in [(False, TEAL, 'One input each'), (True, BLUE, 'One shared input')]:
        points = []
        for n in range(1, 21):
            inputs = 1 if shared else n
            row = sizes(COMPACT, inputs, n, 1)
            if shared or n > 1:
                data.writerow([*COMPACT, inputs, n, 1, *row])
            per_recipient = row[-1] / n
            x = 95 + (n - 1) * 38
            y = round(508 - per_recipient * 1.1, 2)
            points.append(f'{x} {y}')
            if n in (1, 5, 10, 15, 20):
                fig.svg.append(f'<circle cx="{x}" cy="{y}" r="5" fill="{color}"/>')
            if n == 10:
                fig.label(x, y - 17, f'{per_recipient:g}', 22, color, 'middle', True)
        fig.path('M' + ' L'.join(points), color, 4, dashed=not shared)
        fig.label(846, y - 5, label, 21, color, bold=True)
        fig.label(846, y + 24, f'{per_recipient:g} vB per payment', 19, MUTED)
    fig.save('batching')


def migration():
    """Separate the funding, signing and verification steps on regtest."""
    fig = Figure(554, 'One commitment, two ways to sign',
                 'Regtest  /  Both paths authorize the same 32-byte transaction digest.',
                 'An existing key authorizes a transfer to a witness v3 output. The next spend supplies a SHRINCS '
                 'signature and public key. An upgraded node checks both the key commitment and signature.')
    for x, text in [(44, '01   Fund'), (398, '02   Sign a later spend'), (796, '03   Verify')]:
        fig.label(x, 164, text, 22, MUTED, bold=True)
    fig.box(44, 201, 278, 94, PAPER, 10)
    fig.label(63, 238, 'Existing coin', 23, bold=True)
    fig.label(63, 270, 'Sign with its current key.', 19)
    fig.path('M183 295 V352', MUTED, 2)
    fig.svg.append(f'<path d="M183 363 l-8 -13 h16 Z" fill="{MUTED}"/>')
    fig.box(44, 367, 278, 128, INK, 10)
    fig.label(63, 402, 'Native SegWit v3', 23, '#ffffff', bold=True)
    fig.label(63, 436, 'OP_3  0x20', 20, '#ffffff')
    fig.label(63, 465, '32-byte tagged key hash', 19, '#ffffff')
    fig.path('M322 431 H360 V265 H384 M360 431 H384', MUTED, 2)
    for y, color, name, condition, length in [
        (201, BLUE, 'Stateful signature', 'Counter safely advanced', '548 to 4,619 bytes'),
        (367, TEAL, 'Stateless signature', 'Counter lost or exhausted', '5,777 bytes'),
    ]:
        fig.arrow(394, y + 64)
        fig.box(398, y, 316, 128, PAPER, 10)
        fig.label(418, y + 35, name, 23, color, bold=True)
        fig.label(418, y + 69, condition, 19)
        fig.label(418, y + 98, length, 19, MUTED)
    fig.path('M714 265 H754 V431 H714 M754 348 H782', MUTED, 2)
    fig.arrow(792, 348)
    fig.box(796, 201, 280, 294, PAPER, 10)
    fig.label(816, 238, 'Witness', 23, bold=True)
    fig.label(816, 274, 'Signature and raw', 20)
    fig.label(816, 301, '48-byte public key', 20)
    fig.path('M816 331 H1056')
    fig.label(816, 372, 'Upgraded node', 23, bold=True)
    fig.label(816, 409, 'Check the key hash.', 20)
    fig.label(816, 439, 'Verify the signature', 20)
    fig.label(816, 466, 'over the digest.', 20)
    fig.save('migration')


def verification():
    """Plot the median and range of the measured batch means."""
    with (OUT / 'verification.csv').open(encoding='utf-8', newline='') as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 21
    fig = Figure(526, 'Time to verify one SHRINCS signature',
                 'Measured  /  Intel Xeon E3-1245 v5  ·  MSVC x64  ·  standard SHA-256  ·  one thread',
                 'The bars show the median of 21 batch means. Whiskers cover the full range of batch means.')
    fig.label(44, 158, 'Signature', 19, MUTED, bold=True)
    fig.label(252, 158, 'Microseconds per verification', 19, MUTED, bold=True)
    fig.label(850, 158, 'Median (µs)', 19, MUTED, 'end', True)
    fig.label(1074, 158, 'Min to max (µs)', 19, MUTED, 'end', True)
    scale = 480 / 800
    for tick in range(0, 801, 200):
        x = 252 + round(tick * scale)
        fig.path(f'M{x} 180 V394')
        fig.label(x, 421, str(tick), 18, MUTED, 'middle')
    for i, (mode, size) in enumerate([('Stateful', 548), ('Stateful', 677), ('Stateless', 5777)]):
        column = f'{mode.lower()}_{size}B_us'
        values = [float(row[column]) for row in rows]
        low, center, high = min(values), median(values), max(values)
        assert 0 < low <= high <= 800
        y = 214 + 73 * i
        fig.label(44, y + 7, f'{mode} · {size:,} B', 20, bold=True)
        fig.box(252, y - 11, center * scale, 22, BLUE)
        left, right = (round(252 + t * scale, 2) for t in (low, high))
        fig.path(f'M{left} {y} H{right} M{left} {y-16} v32 M{right} {y-16} v32', INK, 2.5)
        fig.label(850, y + 7, f'{center:.3f}', 21, INK, 'end', True)
        fig.label(1074, y + 7, f'{low:.3f} – {high:.3f}', 20, MUTED, 'end')
    fig.label(44, 465, 'Each fixed, valid signature had 100 warmup checks, then 21 batches of 250 verifications.', 19)
    fig.label(44, 496, 'Bars show the median of the batch means. Whiskers show their full range.', 19, MUTED)
    fig.save('verification')


if __name__ == '__main__':
    OUT.mkdir(exist_ok=True)
    with (OUT / 'model.csv').open('w', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(['scheme', 'signature_B', 'witness_key_B', 'tag_B', 'script_B', 'inputs', 'recipients',
                         'change_outputs', 'base_B', 'witness_with_marker_flag_B', 'raw_B', 'weight_WU', 'size_vB'])
        spend_size(writer)
        batching(writer)
    migration()
    verification()
