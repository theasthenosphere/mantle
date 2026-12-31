#!/usr/bin/env python3
"""Compare bounded ASCII decimal parsing with Python integers."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle


def oracle(data, n):
    if not 1 <= n <= 1100 or n > len(data):
        return None
    active = data[:n]
    if any(c < 48 or c > 57 for c in active):
        return None
    value = int(active)
    return value if value < 1 << 64 else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', type=Path, required=True)
    args = parser.parse_args()
    rng = random.Random(731)
    samples = [b'', b'0', b'00000', b'18446744073709551615',
               b'18446744073709551616', b'99999999999999999999',
               b'+1', b'-1', b' 1', b'1 ', b'1.0', b'1e2', b'12\x003',
               b'\xff', b'\xc2\xb2']
    for power in range(20):
        for delta in (-1, 0, 1):
            samples.append(str(10 ** power + delta).encode())
    for _ in range(150):
        samples.append(str(rng.randrange(1 << 65)).encode())
        samples.append(bytes(rng.randrange(256) for _ in range(rng.randrange(1, 24))))
    # Exhaust every byte at the beginning, middle and end of an active input.
    for byte in range(256):
        for pos in range(3):
            data = bytearray(b'123')
            data[pos] = byte
            samples.append(bytes(data))
    # Exercise the final accumulation step on both sides of the u64 limit.
    for value in range((1 << 64) - 12, (1 << 64) + 12):
        samples.append(str(value).encode())
    cases = [(s, len(s)) for s in samples]
    cases += [(b'123x', 3), (b'123', 0), (b'123', 2)]
    # Pack short inputs into three little-endian words for the native driver.
    words, lengths, valid, values = [], [], [], []
    for data, n in cases:
        assert len(data) <= 24
        padded = data.ljust(24, b'\0')
        words.extend(int.from_bytes(padded[i:i+8], 'little') for i in (0, 8, 16))
        value = oracle(data, n)
        lengths.append(n)
        valid.append(int(value is not None))
        values.append(value if value is not None else 0x12345678)

    def array(name, ty, items):
        return f'let {name}: [{ty}; {len(items)}] = [' + ','.join(
            f'{v}u64' if ty == 'u64' else str(v) for v in items) + '];'

    # Describe long inputs as a zero prefix plus a short suffix. Python's
    # integer conversion supplies the expected result independently.
    long_cases = []
    for n in (19, 20, 21, 1099, 1100):
        for suffix in (b'0', b'9', b'18446744073709551615',
                       b'18446744073709551616', b'99999999999999999999'):
            if len(suffix) <= n:
                long_cases.append((n, suffix, -1, 0))
        for pos in (0, n // 2, n - 1):
            for byte in (0, 47, 58, 255):
                long_cases.append((n, b'1', pos, byte))
    long_n, long_len, long_words, long_pos, long_byte, long_ok, long_out = ([] for _ in range(7))
    for n, suffix, pos, byte in long_cases:
        data = bytearray(b'0' * (n - len(suffix)) + suffix)
        if pos >= 0:
            data[pos] = byte
        value = oracle(data, n)
        long_n.append(n)
        long_len.append(len(suffix))
        padded = suffix.ljust(24, b'\0')
        long_words.extend(int.from_bytes(padded[i:i+8], 'little') for i in (0, 8, 16))
        long_pos.append(pos + 1)
        long_byte.append(byte)
        long_ok.append(int(value is not None))
        long_out.append(value if value is not None else 0x12345678)

    entry = f'''
fn main() -> i32 {{
    {array('words', 'u64', words)}
    {array('lengths', 'usize', lengths)}
    {array('valid', 'u8', valid)}
    {array('values', 'u64', values)}
    {array('long_n', 'usize', long_n)}
    {array('long_len', 'usize', long_len)}
    {array('long_words', 'u64', long_words)}
    {array('long_pos', 'usize', long_pos)}
    {array('long_byte', 'u8', long_byte)}
    {array('long_ok', 'u8', long_ok)}
    {array('long_out', 'u64', long_out)}
    let mut bytes: [u8; 1100] = [0; 1100];
    let mut j: usize = 0;
    while j < {len(cases)} {{
        let mut k: usize = 0;
        while k < 24 {{
            let word = words[j * 3 + k / 8];
            bytes[k] = (word >> ((k % 8) * 8)) as u8;
            k = k + 1;
        }}
        let mut out: u64 = 0x12345678;
        let ok = native_numeric::decimal_parse_u64(&mut out, &bytes, lengths[j]);
        if (ok && valid[j] == 0) || (!ok && valid[j] != 0) || out != values[j] {{ return 1; }}
        if ok {{
            let mut digits: [u8; 1100] = [9; 1100];
            let count = native_numeric::decimal_set_u64(&mut digits, out);
            let mut start: usize = 0;
            while start + 1 < lengths[j] && bytes[start] == 48 {{ start = start + 1; }}
            if count != lengths[j] - start {{ return 6; }}
            k = 0;
            while k < count {{
                if digits[k] != bytes[lengths[j] - 1 - k] - 48 {{ return 7; }}
                k = k + 1;
            }}
            while k < 1100 {{ if digits[k] != 0 {{ return 8; }} k = k + 1; }}
        }}
        j = j + 1;
    }}
    j = 0;
    while j < {len(long_cases)} {{
        let mut k: usize = 0;
        while k < long_n[j] {{ bytes[k] = 48; k = k + 1; }}
        k = 0;
        while k < long_len[j] {{
            let word = long_words[j * 3 + k / 8];
            bytes[long_n[j] - long_len[j] + k] = (word >> ((k % 8) * 8)) as u8;
            k = k + 1;
        }}
        if long_pos[j] != 0 {{ bytes[long_pos[j] - 1] = long_byte[j]; }}
        let mut result: u64 = 0x12345678;
        let ok = native_numeric::decimal_parse_u64(&mut result, &bytes, long_n[j]);
        if (ok && long_ok[j] == 0) || (!ok && long_ok[j] != 0) || result != long_out[j] {{ return 5; }}
        j = j + 1;
    }}
    let mut k: usize = 0;
    while k < 1100 {{ bytes[k] = 48; k = k + 1; }}
    bytes[1099] = 57;
    let mut out: u64 = 77;
    if !native_numeric::decimal_parse_u64(&mut out, &bytes, 1100) || out != 9 {{ return 2; }}
    if native_numeric::decimal_parse_u64(&mut out, &bytes, 1101) || out != 9 {{ return 3; }}
    bytes[0] = 49;
    if native_numeric::decimal_parse_u64(&mut out, &bytes, 1100) || out != 9 {{ return 4; }}
    0
}}
'''
    with tempfile.TemporaryDirectory() as tmp:
        source, binary = Path(tmp) / 'test.ub', Path(tmp) / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print(f'Passed {len(cases)} short and {len(long_cases)} long Python oracle cases and 3 capacity checks')


if __name__ == '__main__':
    main()
