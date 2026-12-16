# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regenerate the regtest figures, size models and timing summaries."""

import csv
from math import log10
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
    Spend('SHRINCS stateful max.', 4615, 48),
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
        (201, BLUE, 'Stateful signature', 'Counter safely advanced', '548 to 4,615 bytes'),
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


# Regtest v4 comparisons and verification baselines from the same executable.
NAMES = {
    'SQIsign-p324-3': 'SQIsign I',
    'SQIsign-p324-3+Schnorr': 'SQIsign I + Schnorr',
    'SHRINCS-depth1': 'SHRINCS depth 1',
    'SHRINCS-depth9': 'SHRINCS depth 9',
    'Falcon-padded-512': 'Falcon-512',
    'Falcon-padded-512+Schnorr': 'Falcon-512 + Schnorr',
    'ML-DSA-44': 'ML-DSA-44',
    'ML-DSA-44+Schnorr': 'ML-DSA-44 + Schnorr',
    'SHRINCS-stateless': 'SHRINCS stateless',
}


def series_color(name):
    if name.startswith('SHRINCS'):
        return MUTED
    return TEAL if name.endswith('+Schnorr') else BLUE


def read_spends():
    """Check all transaction shapes and policy sizes before rendering."""
    singles = {'SHRINCS-depth1': (245, 245), 'SHRINCS-stateless': (1552, 1552)}
    with (OUT / 'pq-spends.csv').open(encoding='ascii') as stream:
        samples = list(csv.DictReader(stream))
    assert len(samples) == 19
    seen = set()
    for row in samples:
        name = row['scheme']
        inputs, outputs, raw, weight, size, cost, policy = map(int, list(row.values())[1:])
        assert weight == 3 * (10 + 41 * inputs + 43 * outputs) + raw
        assert size == (weight + 3) // 4 and policy == max(size, 5 * cost)
        seen.add((name, inputs, outputs))
        if (inputs, outputs) == (1, 1):
            singles[name] = (size, policy)
    expected = {(name, i, o) for name in NAMES if not name.startswith('SHRINCS')
                for i, o in ((1, 1), (2, 1), (1, 11))}
    assert seen == expected | {('Mixed', 6, 1)}
    return singles


def summarize_batches():
    """Keep the original elapsed times, with exactly one observation per numbered batch."""
    batches = {}
    with (OUT / 'pq-batches.csv').open(encoding='ascii') as stream:
        for name, operation, batch, count, elapsed in list(csv.reader(stream))[1:]:
            group = batches.setdefault((name, operation), [])
            assert int(batch) == len(group) + 1 and int(count) > 0 and int(elapsed) > 0
            group.append((int(count), int(elapsed) / int(count) / 1000))
    assert len(batches) == 21
    results = {}
    with (OUT / 'pq-summary.csv').open('w', encoding='ascii', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(['scheme', 'operation', 'batches', 'iterations', 'min_us', 'median_us', 'max_us'])
        for name in NAMES:
            for op in ('keygen', 'sign', 'verify'):
                if name.startswith('SHRINCS') and op != 'verify':
                    continue
                group = batches[name, op]
                assert len(group) == 21 and len({n for n, _ in group}) == 1
                values = [time for _, time in group]
                stats = min(values), median(values), max(values)
                results[name, op] = stats
                writer.writerow([name, op, len(group), group[0][0], *(f'{x:.3f}' for x in stats)])
    return results


def pq_space(singles):
    """Show the provisional relay floor separately from actual block weight."""
    fig = Figure(665, 'How the fee estimate differs from weight',
                 'Regtest  /  One input, one output. The pale extension shows the extra size charged by policy.',
                 'SQIsign is the smallest by weight. Falcon is the smallest counter-free option under this fee policy.')
    fig.label(44, 155, 'Signing mode', 19, MUTED, bold=True)
    fig.label(318, 155, 'Weight-based size and policy extension', 19, MUTED, bold=True)
    fig.label(932, 155, 'Size (vB)', 19, MUTED, 'end', True)
    fig.label(1074, 155, 'Policy (vB)', 19, MUTED, 'end', True)
    for i, name in enumerate(n for n in NAMES if n in singles):
        y = 201 + 51 * i
        size, policy = singles[name]
        fig.label(44, y + 7, NAMES[name], 20, bold=True)
        fig.box(318, y - 11, policy * .32, 22, '#c2d7ec')
        fig.box(318, y - 11, size * .32, 22, series_color(name))
        fig.label(932, y + 7, f'{size:,}', 21, INK, 'end', True)
        fig.label(1074, y + 7, f'{policy:,}', 21, INK, 'end', True)
    fig.path('M44 596 H1074')
    fig.label(44, 636, 'For SQIsign the experimental CPU allowance determines the fee estimate. This choice is adjustable.', 19)
    fig.save('pq-space')


def pq_times(stats):
    """Use a log axis to keep the slowest and fastest verifiers visible together."""
    def position(value):
        return round(310 + 175 * (log10(value) - 1), 2)

    fig = Figure(723, 'Verification time across nine cases',
                 'One thread  /  The dot marks the median of 21 batch means. The line spans the full range.',
                 'SQIsign takes several milliseconds. The other measured verifiers take less than one millisecond.')
    fig.label(44, 151, 'Signing mode', 19, MUTED, bold=True)
    fig.label(310, 151, 'Time per check in microseconds, log scale', 19, MUTED, bold=True)
    fig.label(1074, 151, 'Median (µs)', 19, MUTED, 'end', True)
    for us in (10, 100, 1000, 10000):
        x = position(us)
        fig.path(f'M{x} 174 V634')
        fig.label(x, 666, f'{us:,}', 20, MUTED, 'middle')
    for i, name in enumerate(NAMES):
        y = 198 + i * 51
        low, center, high = stats[name, 'verify']
        left, x, right = map(position, (low, center, high))
        color = series_color(name)
        fig.label(44, y + 7, NAMES[name], 20, bold=True)
        fig.path(f'M{left} {y} H{right} M{left} {y-8} v16 M{right} {y-8} v16', color, 3)
        fig.svg.append(f'<circle cx="{x}" cy="{y}" r="8" fill="{color}" stroke="white" stroke-width="1.5"/>')
        fig.label(1074, y + 7, f'{center:,.3f}', 21, INK, 'end', True)
    fig.label(44, 702, 'Each major step represents a tenfold increase in time. Measurements exclude script and transaction hashing.', 18)
    fig.save('pq-times')


def pq_hybrid():
    """Explain how the output commits to both checks before signing."""
    fig = Figure(478, 'Two signatures, one spending condition',
                 'Native witness v4  /  Hybrid mode commits to the suite and both public keys.',
                 'The node checks the output commitment and requires both signatures on the same spend digest.')
    for x, y, w, h, color in [(44, 163, 300, 204, INK), (415, 128, 300, 116, PAPER),
                              (415, 286, 300, 116, PAPER), (790, 163, 286, 204, INK)]:
        fig.box(x, y, w, h, color, 11)
    for y, line in [(207, 'Committed output'), (247, 'Suite + PQ public key'), (278, '+ x-only Schnorr key'), (330, '32-byte tagged hash')]:
        fig.label(194, y, line, 22 if y == 207 else 20, '#ffffff', 'middle', y == 207)
    for y, label, caption, color in [(186, 'Post-quantum', 'Verify selected scheme', BLUE),
                                     (344, 'Schnorr', 'Verify BIP340 signature', TEAL)]:
        fig.label(565, y - 7, label, 23, color, 'middle', True)
        fig.label(565, y + 26, caption, 19, INK, 'middle')
        fig.path(f'M344 265 H378 V{y} H401', MUTED, 2)
        fig.arrow(413, y)
        fig.path(f'M715 {y} H750 V265 H775', MUTED, 2)
    fig.arrow(788, 265)
    fig.label(933, 232, 'Both must pass', 24, '#ffffff', 'middle', True)
    fig.label(933, 278, 'No fallback to a', 21, '#ffffff', 'middle')
    fig.label(933, 307, 'single signature', 21, '#ffffff', 'middle')
    fig.label(44, 451, 'Both signatures cover the same digest. Changing the mode changes the committed output.', 20, MUTED)
    fig.save('pq-hybrid')


def block_measurements():
    """Check both block runs against the measured input sizes and sigop charges."""
    costs = {'Taproot': (162, 444, 0)}
    with (OUT / 'pq-spends.csv').open(encoding='ascii') as stream:
        for row in csv.DictReader(stream):
            if row['inputs'] == row['outputs'] == '1':
                costs[row['scheme']] = tuple(int(row[k]) for k in ('raw_B', 'weight_WU', 'sigops'))
    patterns = {name: [name] for name in costs}
    patterns['Mixed'] = [item for name in costs if name != 'Taproot' for item in ('Taproot', name)]
    groups = {name: [] for name in patterns}
    hashes = set()
    for file in ('pq-blocks-initial.csv', 'pq-blocks.csv'):
        with (OUT / file).open(encoding='ascii') as stream:
            rows = list(csv.DictReader(stream))
        assert len(rows) == 24
        assert {(r['scheme'], int(r['round'])) for r in rows} == {(n, i) for n in patterns for i in range(1, 4)}
        for height, row in enumerate(rows, start=125):
            name = row['scheme']
            count = int(row['payments'])
            pattern = patterns[name]
            assert 0 < count <= 4000000 // 444
            order = (pattern * (1 + count // len(pattern)))[:count]
            assert order.count('Taproot') == int(row['taproot'])
            size, weight, cost = (sum(costs[n][i] for n in order) for i in range(3))
            # The height in the coinbase script grows by one byte at height 128.
            extra = int(height >= 128)
            assert int(row['bytes']) == size + 229 + extra
            assert int(row['weight_WU']) == weight + 808 + 4 * extra
            assert cost == int(row['sigops']) <= 80000
            weight = int(row['weight_WU'])
            assert weight <= 4000000
            _, next_weight, next_cost = costs[pattern[count % len(pattern)]]
            if row['limit'] == 'weight':
                assert weight + next_weight > 4000000
            else:
                assert row['limit'] == 'sigops' and cost + next_cost > 80000
            assert row['block_hash'] not in hashes
            hashes.add(row['block_hash'])
            assert float(row['par1_ms']) > 0 and float(row['par4_ms']) > 0
            groups[name].append(row)
    return groups


def block_costs():
    """Show how the two block limits affect payment counts and measured connection time."""
    groups = block_measurements()
    fig = Figure(608, 'What limits each block?',
                 'Six blocks per row  /  Bars show the share of each budget used. Times are medians in milliseconds.',
                 'SQIsign reaches the provisional sigop limit at about 5% of the weight budget. '
                 'Falcon and ML-DSA fill the weight budget first.')
    fig.label(42, 149, 'Spending mode', 19, MUTED, bold=True)
    for x, label in ((404, 'Payments'), (935, '1 thread'), (1076, '4 threads')):
        fig.label(x, 149, label, 19, MUTED, 'end', True)
    fig.label(437, 149, 'Weight', 19, BLUE, bold=True)
    fig.label(636, 149, 'Sigops', 19, TEAL, bold=True)
    for i, (name, rows) in enumerate(groups.items()):
        y = 188 + 47 * i
        assert len({row['payments'] for row in rows}) == 1
        fig.label(42, y + 7, NAMES.get(name, name), 20, bold=True)
        fig.label(404, y + 7, f"{int(rows[0]['payments']):,}", 20, INK, 'end', True)
        for x, key, limit, color in [(437, 'weight_WU', 4000000, BLUE), (636, 'sigops', 80000, TEAL)]:
            share = median(int(r[key]) for r in rows) / limit
            fig.box(x, y - 9, 110, 18, '#e3ecf4')
            if share:
                fig.box(x, y - 9, share * 110, 18, color)
            fig.label(x + 169, y + 6, f'{share:.0%}', 18, MUTED, 'end')
        for x, field in [(935, 'par1_ms'), (1076, 'par4_ms')]:
            elapsed = median(float(r[field]) for r in rows)
            fig.label(x, y + 7, f'{elapsed:,.1f}', 20, INK, 'end', True)
    fig.path('M42 547 H1076')
    fig.label(42, 581, 'Shares rounded. A zero sigop charge for Taproot still requires a signature check.', 19)
    fig.save('pq-blocks')


def falcon_recovery():
    """Compare the same six signatures with two sources of public keys."""
    fig = Figure(460, 'One backup, two ways to obtain the verifying key',
                 'Falcon-512 + Schnorr  /  Three receive paths and three change paths  /  One public backup',
                 'Bouncy Castle reproduced all six funded keys. Go verified all six signatures with the supplied '
                 'keys and rejected all six with the Falcon keys it regenerated from the backup.')
    fig.label(42, 153, 'Check', 19, MUTED, bold=True)
    for i in range(6):
        fig.label(510 + 81 * i, 153, ('R' if i < 3 else 'C') + str(i % 3), 19, MUTED, 'middle', True)
    fig.label(1076, 153, 'Pass', 19, MUTED, 'end', True)
    rows = [
        ('Bouncy Castle restores the funded key', True),
        ('Go verifies with the supplied key', True),
        ('Go verifies with its stock-derived key', False),
    ]
    for i, (label, passed) in enumerate(rows):
        y = 199 + 62 * i
        fig.label(42, y + 7, label, 21, bold=True)
        color, ink = ('#d8f3ec', TEAL) if passed else ('#fce9d9', '#883b08')
        for j in range(6):
            x = 510 + 81 * j
            fig.box(x - 34, y - 22, 68, 44, color, 5)
            fig.label(x, y + 7, 'Yes' if passed else 'No', 20, ink, 'middle', True)
        fig.label(1076, y + 8, '6 / 6' if passed else '0 / 6', 24, ink, 'end', True)
    fig.path('M42 367 H1076')
    fig.label(42, 400, 'The same digest and Falcon signature were used in both Go checks. Only the public key changed.', 20)
    fig.label(42, 432, 'R = receive. C = change. All six Schnorr keys matched across all three implementations.', 19, MUTED)
    fig.save('pq-falcon-recovery')


def falcon_profile():
    """Plot all recovery attempts, including the three rounding discrepancies."""
    with (OUT / 'falcon-profile.csv').open(encoding='ascii') as stream:
        rows = list(csv.DictReader(stream))
    assert [r['set'] for r in rows] == ['development', 'validation', 'both']
    first, second, total = rows
    for key in total.keys() - {'set', 'size_vB'}:
        assert int(total[key]) == int(first[key]) + int(second[key])
    n = int(total['paths'])
    assert n == 8192 and int(total['confirmed']) == 3 * n
    assert all(int(total[k]) == n for k in ('liboqs', 'bouncy_castle', 'go'))
    fig = Figure(480, 'Which Go changes reproduced the funded keys?',
                 '128 public backups  /  32 indices per branch  /  4,096 receive and 4,096 change paths',
                 'Stock Go and the input length change alone matched zero keys. The sampler matched 7,673. '
                 'The solver matched 8,189. Correcting arithmetic order brought the total to 8,192.')
    fig.label(42, 149, 'Key generation procedure', 19, MUTED, bold=True)
    fig.label(448, 149, 'Share of programs recovered', 19, MUTED, bold=True)
    fig.label(926, 149, 'Matched', 19, MUTED, 'end', True)
    fig.label(1076, 149, 'Missed', 19, MUTED, 'end', True)
    stages = [('Stock Go', 'stock_go'), ('48-byte input only', 'width_only'),
              ('Add the original sampler', 'sampler'), ('Match the solver schedule', 'before_rounding_fix'),
              ('Preserve arithmetic order', 'go')]
    for i, (label, key) in enumerate(stages):
        y = 188 + 52 * i
        matched = int(total[key])
        assert 0 <= matched <= n
        color = TEAL if matched == n else BLUE
        fig.label(42, y + 7, label, 22, INK, bold=True)
        fig.box(448, y - 10, 335, 20, '#e3ecf4')
        fig.box(448, y - 10, 335 * matched / n, 20, color)
        fig.label(926, y + 8, f'{matched:,}', 23, color, 'end', True)
        fig.label(1076, y + 8, f'{n - matched:,}', 23, INK, 'end', True)
    fig.path('M42 429 H1076')
    fig.label(42, 459, 'Each row adds one change. The three remaining misses are too small to see at chart scale.', 19)
    fig.save('pq-falcon-profile')


def discovery():
    """Compare stopping rules on the same sparse set of unspent outputs."""
    with (OUT / 'pq-discovery.csv').open(encoding='utf-8') as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 6 and all(int(row['total']) == 16 for row in rows)
    fig = Figure(460, 'Outputs found after restoring the same keys',
                 'Two hybrid schemes  /  receive and change  /  16 outputs across 14 scripts',
                 'A gap of 20 found two outputs using unspent coins and four using history. '
                 'Scanning indices zero through 255 found all 16 outputs in this fixture.')
    fig.label(42, 149, 'Search per branch and scheme', 20, MUTED, bold=True)
    fig.label(475, 149, 'Share of outputs found', 20, MUTED, bold=True)
    fig.label(960, 149, 'Found', 20, MUTED, 'end', True)
    fig.label(1076, 149, 'Missed', 20, MUTED, 'end', True)
    for i, row in enumerate(rows):
        found, total = int(row['found']), int(row['total'])
        assert 0 <= found <= total
        color = TEAL if found == total else BLUE
        y = 189 + i * 46
        fig.label(42, y + 7, row['search'], 22, INK, bold=True)
        fig.box(475, y - 10, 365, 20, '#e3ecf4')
        fig.box(475, y - 10, 365 * found / total, 20, color)
        fig.label(960, y + 8, str(found), 23, color, 'end', True)
        fig.label(1076, y + 8, str(total - found), 23, INK, 'end', True)
    fig.save('pq-discovery')


def reconstructed_falcon():
    """Plot size savings beside the measured full-block connection cost."""
    with (OUT / 'pq-reconstruction.csv').open(encoding='ascii') as stream:
        rows = list(csv.DictReader(stream))
    sizes = [r for r in rows if r['metric'] == 'vsize_vB']
    timing = [r for r in rows if r['metric'] == 'connect_ms']
    assert [int(r['case']) for r in sizes] == [1, 2, 4, 8, 16, 32]
    assert [r['case'] for r in timing] == ['1', '4']
    fig = Figure(490, 'Falcon public-key reconstruction has a node cost',
                 'Six independent-key transaction shapes  /  48 paired blocks per thread setting',
                 'The compact proof saves 14 to 16 percent of transaction bytes. Median block connection '
                 'rises from 8.52 to 13.65 milliseconds with one verifier thread.')
    fig.label(42, 149, 'Independent inputs', 19, MUTED, bold=True)
    fig.label(360, 149, 'Full key', 19, MUTED, bold=True)
    fig.label(700, 149, 'Recovered key', 19, MUTED, bold=True)
    for i, row in enumerate(sizes):
        y = 188 + i * 41
        fig.label(42, y + 7, row['case'], 22, INK, bold=True)
        full = int(row['full_median'])
        recovered = int(row['recover_median'])
        fig.box(357, y - 10, 200, 18, '#e3ecf4')
        fig.box(357, y - 10, 200 * full / 14718, 18, BLUE)
        fig.box(697, y - 10, 200, 18, '#e3ecf4')
        fig.box(697, y - 10, 200 * recovered / 14718, 18, TEAL)
        fig.label(642, y + 7, f'{full:,}', 19, BLUE, 'end', True)
        fig.label(1074, y + 7, f'{recovered:,}', 19, TEAL, 'end', True)
    fig.label(42, 447, 'Block connection medians', 19, MUTED, bold=True)
    fig.label(360, 447, '1 thread: 8.52 to 13.65 ms', 19, INK)
    fig.label(700, 447, '4 threads: 3.50 to 5.01 ms', 19, INK)
    fig.save('pq-reconstruction')


def grouped_spends():
    """Compare v4 and v5 across existing deposits, holding the output shape fixed."""
    with (OUT / 'pq-groups.csv').open(encoding='utf-8') as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 18
    fig = Figure(460, 'Eight inputs, one output, different key layouts',
                 'Virtual bytes per transaction  /  same scale for both hybrid schemes',
                 'With one script ML-DSA falls from 8,058 to 1,343 vB and Falcon from 3,720 to 801 vB. '
                 'With eight different scripts neither scheme saves space.')
    fig.label(42, 149, 'Spending rule and input order', 20, MUTED, bold=True)
    for x, scheme in ((440, 'ML-DSA-44'), (785, 'Falcon-padded-512')):
        group = {r['shape']: r for r in rows if r['scheme'] == scheme and int(r['inputs']) == 8}
        assert len(group) == 4 and len({r['v4_vB'] for r in group.values()}) == 1
        fig.label(x, 149, scheme + ' + Schnorr', 20, MUTED, bold=True)
        for i, (name, shape) in enumerate((('v4   Individual proofs', 'same'), ('v5   Eight different scripts', 'distinct'),
                                           ('v5   Two scripts, alternating', 'alternating'),
                                           ('v5   Two runs of four', 'two runs'), ('v5   One repeated script', 'same'))):
            row = group[shape]
            value = int(row['v5_vB' if i else 'v4_vB'])
            color = TEAL if value < int(row['v4_vB']) else BLUE
            y = 194 + i * 53
            if x == 440:
                fig.label(42, y + 7, name, 22, INK, bold=True)
            fig.box(x, y - 10, 214, 20, '#e3ecf4')
            fig.box(x, y - 10, 214 * value / 8058, 20, color)
            fig.label(x + 298, y + 8, f'{value:,}', 22, color, 'end', True)
    fig.save('pq-groups')


def signer_memory():
    """Compare complete review builds against the same RAM target."""
    with (OUT / 'signer-memory.csv').open(encoding='utf-8') as stream:
        rows = {r['scheme']: r for r in csv.DictReader(stream) if r['inputs'] == '8'}
    falcon = rows['Falcon-padded-512 + Schnorr']
    ml = rows['ML-DSA-44 + Schnorr']
    fig = Figure(404, 'RAM for transaction review and signing',
                 'Cortex-M4 emulation   /   Eight inputs, one output, one approval. Both signatures required.',
                 'Falcon with the smaller sampler passed at 28 KiB. Both reference builds required more than 48 KiB.')
    left, width = 326, 586
    for i, (name, value, color) in enumerate([
            ('Falcon, smaller sampler', falcon['compact_review_B'], TEAL),
            ('Falcon, original sampler', falcon['pqclean_review_B'], BLUE),
            ('ML-DSA-44', ml['pqclean_review_B'], BLUE)]):
        y = 172 + 68 * i
        fig.label(44, y + 8, name, 22, INK, bold=True)
        fig.box(left, y - 17, width, 34, PAPER)
        fig.box(left, y - 17, width * int(value) / 65536, 34, color)
        fig.label(1074, y + 8, f'{int(value):,} B', 24, color, 'end', True)
    mid = left + width // 2
    fig.box(mid - 1, 150, 3, 184, INK)
    fig.label(mid, 139, '32 KiB target', 19, INK, 'middle', True)
    fig.label(left, 366, '0', 20, MUTED)
    fig.label(left + width, 366, '64 KiB', 20, MUTED, 'end')
    fig.save('signer-memory')


def recovery_costs():
    """Compare final spend sizes after the same interruption on three fresh chains."""
    events = ['clean', 'before_commit', 'after_commit', 'after_sign', 'old_snapshot', 'backup_only', 'second_copy']
    suites = ['shrincs', 'falcon512', 'mldsa44']
    sizes = {}
    with (OUT / 'recovery.csv').open(encoding='ascii') as stream:
        for row in csv.DictReader(stream):
            key = row['event'], row['suite']
            size = int(row['size_vB'])
            assert size == (int(row['weight_WU']) + 3) // 4
            assert int(row['fee_litoshi']) == 10 * size
            runs = sizes.setdefault(key, {})
            assert row['run'] not in runs
            runs[row['run']] = size
    assert set(sizes) == {(event, suite) for event in events for suite in suites}
    for runs in sizes.values():
        assert set(runs) == {'1', '2', '3'} and len(set(runs.values())) == 1
    fig = Figure(416, 'The cost of losing signing history',
                 'One input and one output   /   Payment size in virtual bytes on Litecoin regtest',
                 'SHRINCS rises from 245 to 1,552 vB after a restore. Both hybrid sizes stay constant.')
    for x, color, label in [(44, BLUE, 'First payment'), (361, TEAL, 'After backup restore')]:
        fig.box(x, 126, 19, 19, color)
        fig.label(x + 28, 143, label, 21, MUTED)
    labels = ['SHRINCS', 'Falcon-512 + Schnorr', 'ML-DSA-44 + Schnorr']
    for i, (suite, label) in enumerate(zip(suites, labels)):
        y = 201 + i * 75
        fig.label(44, y + 7, label, 22, bold=True)
        for event, dy, color in [('clean', -15, BLUE), ('backup_only', 15, TEAL)]:
            size = sizes[event, suite]['1']
            width = round(665 * size / 1600)
            fig.box(318, y + dy - 11, width, 22, color, 3)
            fig.label(330 + width, y + dy + 7, f'{size:,}', 21, color, bold=True)
    fig.save('recovery')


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
    pq_hybrid()
    pq_space(read_spends())
    pq_times(summarize_batches())
    block_costs()
    falcon_recovery()
    falcon_profile()
    discovery()
    grouped_spends()
    reconstructed_falcon()
    signer_memory()
    recovery_costs()
