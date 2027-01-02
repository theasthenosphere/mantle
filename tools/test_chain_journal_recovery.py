#!/usr/bin/env python3
"""Independent oracle, crash-injection, and persistence tests for native chain journals."""
import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import ROOT, bundle
from test_chain_epoch_finality_advance import digest, epoch_vote
from test_chain_finality_certificate import declarations, key, set_digest, sign
from test_chain_replay_ed25519 import block_hash, root
from test_chain_rotation_consumption import active
from test_chain_snapshot_range import snapshot
from test_chain_validator_rotation import rotation
from test_native_modules import words

CHAIN_ID = 77
SUPPLY = 100
MAX_TS = 200
MAX_STEP = 1


def lp(data: bytes) -> bytes:
    return struct.pack(">Q", len(data)) + data


def make_tx_record(height, ts, nonce, parent, state_root, sender, recipient, tx_nonce, amount, sk, pk):
    payload = b"UBEL-XFER-v1\0" + struct.pack(">QQQQQ", CHAIN_ID, sender, recipient, tx_nonce, amount)
    sig = sign(sk, payload)
    rec = (struct.pack(">QQQ", height, ts, nonce) + parent + state_root
           + struct.pack(">QQQQ", sender, recipient, tx_nonce, amount) + pk + sig)
    assert len(rec) == 216
    return rec


def oracle_init(root_state: bytes, root_anchor: bytes):
    hdr = b"MANTLE-JOURNAL-v1\0" + struct.pack(">Q", CHAIN_ID) + root_state + lp(root_anchor)
    h = digest(hdr)
    return hdr + h, h


def oracle_entry(seq: int, prev_digest: bytes, kind: int, body: bytes):
    payload = struct.pack(">Q", seq) + prev_digest + bytes([kind]) + body
    frame_body = b"MANTLE-JENTRY-v1\0" + struct.pack(">Q", len(payload)) + payload
    h = digest(frame_body)
    return frame_body + h, h


def epoch_pending(old: bytes, epoch: int, activation: int, validators: bytes, height: int, auth: bytes) -> bytes:
    assert len(old) == 112 and old[71] == 0
    return (old[:71] + b"\2" + old[72:] + struct.pack(">QQ", epoch, activation)
            + validators + struct.pack(">Q", height) + auth)


def fixtures():
    acct_sks = [bytes([10]) * 32, bytes([20]) * 32, bytes([30]) * 32]
    acct_pks = [key(sk) for sk in acct_sks]
    registry = b"".join(acct_pks)

    old_pairs = [(key(bytes([1]) * 32), bytes([1]) * 32)]
    new_pairs = sorted((key(bytes([i]) * 32), bytes([i]) * 32) for i in (2, 3))
    val_old = b"".join(k for k, _ in old_pairs)
    val_new = b"".join(k for k, _ in new_pairs)
    old_vd = set_digest(CHAIN_ID, [k for k, _ in old_pairs])
    new_vd = set_digest(CHAIN_ID, [k for k, _ in new_pairs])

    def cert(pairs, message):
        return b"".join(bytes([i]) + sign(sk, message) for i, (_, sk) in enumerate(pairs))

    parent = bytes(range(32))
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 1, parent, r1)
    first = make_tx_record(1, 101, 1, parent, r1, 0, 1, 0, 25, acct_sks[0], acct_pks[0])

    r2 = root([75, 15, 10], [1, 1, 0])
    choices = [(block_hash(2, 102, n, h1, r2), n) for n in range(32)]
    low_hash, low_nonce = min(choices)
    high_hash, high_nonce = max(choices)
    assert low_hash < high_hash
    low_wire = make_tx_record(2, 102, low_nonce, h1, r2, 1, 2, 0, 10, acct_sks[1], acct_pks[1])
    high_wire = make_tx_record(2, 102, high_nonce, h1, r2, 1, 2, 0, 10, acct_sks[1], acct_pks[1])

    r3 = root([70, 15, 15], [2, 1, 0])
    h3 = block_hash(3, 103, 1, low_hash, r3)
    third = make_tx_record(3, 103, 1, low_hash, r3, 0, 2, 1, 5, acct_sks[0], acct_pks[0])

    start = snapshot(0, 100, parent, [100, 0, 0], [0, 0, 0], registry)
    mid = snapshot(1, 101, h1, [75, 25, 0], [1, 0, 0], registry)
    high = snapshot(2, 102, high_hash, [75, 15, 10], [1, 1, 0], registry)
    low = snapshot(2, 102, low_hash, [75, 15, 10], [1, 1, 0], registry)
    act = snapshot(3, 103, h3, [70, 15, 15], [2, 1, 0], registry)

    root_state = active(3, 0, old_vd, 0, digest(start))
    state_h1 = active(3, 0, old_vd, 1, digest(mid))
    state_h2 = active(3, 0, old_vd, 2, digest(low))
    state_sched = epoch_pending(state_h2, 4, 3, new_vd, 2, digest(low))
    state_e4 = active(4, 3, new_vd, 3, digest(act))

    cert_old_h1 = cert(old_pairs, epoch_vote(CHAIN_ID, 3, 0, 1, digest(mid), old_vd))
    cert_old_h2 = cert(old_pairs, epoch_vote(CHAIN_ID, 3, 0, 2, digest(low), old_vd))
    rot_cert = cert(old_pairs, rotation(CHAIN_ID, 3, 0, 4, 3, 2, digest(low), old_vd, new_vd))
    cert_new_h3 = cert(new_pairs, epoch_vote(CHAIN_ID, 4, 3, 3, digest(act), new_vd))

    j0, d0 = oracle_init(root_state, start)
    e1, d1 = oracle_entry(
        1, d0, 1,
        struct.pack(">Q", 0) + lp(start) + lp(b"") + lp(b"") + lp(first + high_wire) + digest(high),
    )
    j1 = j0 + e1
    e2, d2 = oracle_entry(
        2, d1, 1,
        struct.pack(">Q", 1) + lp(mid) + lp(first) + lp(high_wire) + lp(low_wire) + digest(low),
    )
    j2 = j1 + e2
    e3, d3 = oracle_entry(
        3, d2, 2,
        lp(val_old) + lp(mid) + lp(cert_old_h1) + lp(first) + lp(low_wire)
        + digest(state_h1) + digest(low),
    )
    j3 = j2 + e3
    e4, d4 = oracle_entry(
        4, d3, 2,
        lp(val_old) + lp(low) + lp(cert_old_h2) + lp(low_wire) + lp(b"")
        + digest(state_h2) + digest(low),
    )
    j4 = j3 + e4
    e5, d5 = oracle_entry(
        5, d4, 3,
        lp(val_old) + lp(cert_old_h2) + struct.pack(">QQ", 4, 3)
        + lp(val_new) + lp(rot_cert) + digest(state_sched),
    )
    j5 = j4 + e5
    e6, d6 = oracle_entry(
        6, d5, 4,
        lp(act) + lp(val_new) + lp(cert_new_h3) + lp(third)
        + digest(state_e4) + digest(act),
    )
    j6 = j5 + e6
    jc, _ = oracle_init(state_e4, act)

    bad_low_sig = low_wire[:184] + bytes([low_wire[184] ^ 1]) + low_wire[185:]
    e3_bad1 = j2 + oracle_entry(
        3, d2, 2,
        lp(val_old) + lp(mid) + lp(cert_old_h1) + lp(first) + lp(b"x")
        + digest(state_h1) + digest(low),
    )[0]
    e3_bad217 = j2 + oracle_entry(
        3, d2, 2,
        lp(val_old) + lp(mid) + lp(cert_old_h1) + lp(first) + lp(low_wire + b"x")
        + digest(state_h1) + digest(low),
    )[0]
    e3_badsig = j2 + oracle_entry(
        3, d2, 2,
        lp(val_old) + lp(mid) + lp(cert_old_h1) + lp(first) + lp(bad_low_sig)
        + digest(state_h1) + digest(low),
    )[0]
    e3_bad_inner_len = j2 + oracle_entry(
        3, d2, 2,
        lp(val_old) + lp(mid) + lp(cert_old_h1) + lp(first) + struct.pack(">Q", 55296) + b"x"
        + digest(state_h1) + digest(low),
    )[0]

    # Second compact linear chain for the filesystem crash-injection CLI harness.
    f1, fd1 = oracle_entry(
        1, d0, 2,
        lp(val_old) + lp(mid) + lp(cert_old_h1) + lp(first) + lp(b"")
        + digest(state_h1) + digest(mid),
    )
    fj1 = j0 + f1
    f2, _ = oracle_entry(
        2, fd1, 2,
        lp(val_old) + lp(low) + lp(cert_old_h2) + lp(low_wire) + lp(b"")
        + digest(state_h2) + digest(low),
    )
    fj2 = fj1 + f2

    return dict(
        start=start, mid=mid, high=high, low=low, act=act,
        first=first, low_wire=low_wire, high_wire=high_wire,
        ext_high=first + high_wire, third=third,
        val_old=val_old, val_new=val_new,
        cert_old_h1=cert_old_h1, cert_old_h2=cert_old_h2,
        rot_cert=rot_cert, cert_new_h3=cert_new_h3,
        root_state=root_state, state_h1=state_h1, state_h2=state_h2,
        state_sched=state_sched, state_e4=state_e4,
        j0=j0, j1=j1, j2=j2, j3=j3, j4=j4, j5=j5, j6=j6, e6=e6, jc=jc,
        e3_bad1=e3_bad1, e3_bad217=e3_bad217, e3_badsig=e3_badsig,
        e3_bad_inner_len=e3_bad_inner_len, bad_low_sig=bad_low_sig,
        fj1=fj1, fj2=fj2, f2=f2,
    )


def generate_matrix(f):
    names = (
        "start", "mid", "high", "low", "act",
        "first", "low_wire", "high_wire", "ext_high", "third",
        "val_old", "val_new",
        "cert_old_h1", "cert_old_h2", "rot_cert", "cert_new_h3",
        "root_state", "state_h1", "state_h2", "state_sched", "state_e4",
        "j0", "j1", "j2", "j3", "j4", "j5", "j6", "e6", "jc",
        "e3_bad1", "e3_bad217", "e3_badsig", "e3_bad_inner_len", "bad_low_sig",
    )
    helpers = "\n".join(declarations(n, f[n]) for n in names)
    hashes = "\n".join(
        f"let {n}_hash: [u32; 8] = {words(digest(f[n]))};"
        for n in ("root_state", "j0", "j1", "j2", "j3", "j4", "j5", "j6")
    )
    return f"""
fn append_word(out: &mut Vec<u8>, word: u64) {{
    let mut i: usize = 0;
    while i < 8 {{ out.push(((word >> (8 * i)) & 255) as u8); i = i + 1; }}
}}
fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool {{
    if a.len() != b.len() {{ return false; }}
    let mut i: usize = 0;
    while i < a.len() {{ if a[i] != b[i] {{ return false; }} i = i + 1; }}
    true
}}
fn prefix_slice(src: &Vec<u8>, count: usize) -> Vec<u8> {{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < count {{ out.push(src[i]); i = i + 1; }}
    out
}}
fn concat(a: &Vec<u8>, b: &Vec<u8>) -> Vec<u8> {{
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < a.len() {{ out.push(a[i]); i = i + 1; }}
    i = 0;
    while i < b.len() {{ out.push(b[i]); i = i + 1; }}
    out
}}
fn recover_reject(journal: &Vec<u8>, root_hash: &[u32; 8], min_seq: u64, allow_torn: bool) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    let mut s: Vec<u8> = Vec::new();
    let mut a: Vec<u8> = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut c: Vec<u8> = Vec::new();
    match native_chain::chain_journal_recover(journal, {CHAIN_ID}, root_hash, &target,
        {SUPPLY}, {MAX_TS}, {MAX_STEP}, min_seq, allow_torn, &mut s, &mut a, &mut t, &mut c) {{
        Some(_) => false,
        None => s.len() == 0 && a.len() == 0 && t.len() == 0 && c.len() == 0,
    }}
}}
fn recover_expect(journal: &Vec<u8>, root_hash: &[u32; 8], min_seq: u64, allow_torn: bool,
    exp_seq: u64, exp_disc: u64, exp_s: &Vec<u8>, exp_a: &Vec<u8>,
    exp_t: &Vec<u8>, exp_c: &Vec<u8>) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    let mut s: Vec<u8> = Vec::new();
    let mut a: Vec<u8> = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut c: Vec<u8> = Vec::new();
    match native_chain::chain_journal_recover(journal, {CHAIN_ID}, root_hash, &target,
        {SUPPLY}, {MAX_TS}, {MAX_STEP}, min_seq, allow_torn, &mut s, &mut a, &mut t, &mut c) {{
        Some(m) => m[0] == exp_seq && m[1] == exp_disc && same(&s, exp_s) &&
            same(&a, exp_a) && same(&t, exp_t) && same(&c, exp_c),
        None => false,
    }}
}}
fn write_u64_be(buf: &mut Vec<u8>, off: usize, val: u64) {{
    let mut i: usize = 0;
    while i < 8 {{
        buf[off + i] = ((val >> ((7 - i) * 8)) & 255) as u8;
        i = i + 1;
    }}
}}
{helpers}
fn main() -> i32 {{
    {hashes}
    let target: [u32; 8] = [4294967295u32; 8];
    let wrong: [u32; 8] = [0u32; 8];
    let empty: Vec<u8> = Vec::new();

    let start = make_start(); let mid = make_mid(); let high = make_high();
    let low = make_low(); let act = make_act();
    let first = make_first(); let low_wire = make_low_wire();
    let high_wire = make_high_wire(); let ext_high = make_ext_high();
    let third = make_third();
    let val_old = make_val_old(); let val_new = make_val_new();
    let cert_old_h1 = make_cert_old_h1(); let cert_old_h2 = make_cert_old_h2();
    let rot_cert = make_rot_cert(); let cert_new_h3 = make_cert_new_h3();
    let root_state = make_root_state(); let state_h1 = make_state_h1();
    let state_h2 = make_state_h2(); let state_sched = make_state_sched();
    let state_e4 = make_state_e4();
    let ej0 = make_j0(); let ej1 = make_j1(); let ej2 = make_j2(); let ej3 = make_j3();
    let ej4 = make_j4(); let ej5 = make_j5(); let ej6 = make_j6(); let e6 = make_e6();
    let ejc = make_jc();

    // Full oracle round-trip across all 7 public journal APIs.
    let j0 = match native_chain::chain_journal_initialize({CHAIN_ID}, &root_state,
        &root_state_hash, &start, {SUPPLY}, {MAX_TS}) {{
        Some(v) => v, None => {{ return 1; }},
    }};
    if !same(&j0, &ej0) {{ return 2; }}

    let j1 = match native_chain::chain_journal_append_tip_adoption(&j0, &j0_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP}, 0,
        &start, &empty, &empty, &ext_high) {{
        Some(v) => v, None => {{ return 3; }},
    }};
    if !same(&j1, &ej1) {{ return 4; }}

    let j2 = match native_chain::chain_journal_append_tip_adoption(&j1, &j1_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP}, 1,
        &mid, &first, &high_wire, &low_wire) {{
        Some(v) => v, None => {{ return 5; }},
    }};
    if !same(&j2, &ej2) {{ return 6; }}

    let j3 = match native_chain::chain_journal_append_finality_advance(&j2, &j2_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &mid, &cert_old_h1, &first, &low_wire) {{
        Some(v) => v, None => {{ return 7; }},
    }};
    if !same(&j3, &ej3) {{ return 8; }}

    let j4 = match native_chain::chain_journal_append_finality_advance(&j3, &j3_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &low, &cert_old_h2, &low_wire, &empty) {{
        Some(v) => v, None => {{ return 9; }},
    }};
    if !same(&j4, &ej4) {{ return 10; }}

    let j5 = match native_chain::chain_journal_append_epoch_schedule(&j4, &j4_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &cert_old_h2, 4, 3, &val_new, &rot_cert) {{
        Some(v) => v, None => {{ return 11; }},
    }};
    if !same(&j5, &ej5) {{ return 12; }}

    let j6 = match native_chain::chain_journal_append_epoch_activate(&j5, &j5_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &act, &val_new, &cert_new_h3, &third) {{
        Some(v) => v, None => {{ return 13; }},
    }};
    if !same(&j6, &ej6) {{ return 14; }}

    let jc = match native_chain::chain_journal_compact(&j6, &j6_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP}) {{
        Some(v) => v, None => {{ return 15; }},
    }};
    if !same(&jc, &ejc) {{ return 16; }}

    // Recover full journals and compacted journal.
    if !recover_expect(&j6, &root_state_hash, 6, false, 6, 0, &state_e4, &act, &act, &j6) {{
        return 17;
    }}
    if !recover_expect(&j6, &root_state_hash, 6, true, 6, 0, &state_e4, &act, &act, &j6) {{
        return 18;
    }}
    let e4_state_hash = native_ledger::sha256(&state_e4);
    if !recover_expect(&jc, &e4_state_hash, 0, false, 0, 0, &state_e4, &act, &act, &jc) {{
        return 19;
    }}

    // CAS mismatch rejected across all 4 append APIs and compact.
    if native_chain::chain_journal_append_tip_adoption(&j0, &wrong, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP}, 0,
        &start, &empty, &empty, &ext_high).is_some() ||
       native_chain::chain_journal_append_finality_advance(&j2, &wrong, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &mid, &cert_old_h1, &first, &low_wire).is_some() ||
       native_chain::chain_journal_append_epoch_schedule(&j4, &wrong, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &cert_old_h2, 4, 3, &val_new, &rot_cert).is_some() ||
       native_chain::chain_journal_append_epoch_activate(&j5, &wrong, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &act, &val_new, &cert_new_h3, &third).is_some() ||
       native_chain::chain_journal_compact(&j6, &wrong, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP}).is_some() {{
        return 20;
    }}

    // Compaction rejected when tip != anchor (j3) or rotation pending (j5).
    if native_chain::chain_journal_compact(&j3, &j3_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP}).is_some() ||
       native_chain::chain_journal_compact(&j5, &j5_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP}).is_some() {{
        return 21;
    }}

    // Anti-rollback min_sequence enforcement.
    if !recover_reject(&j6, &root_state_hash, 7, false) ||
       !recover_reject(&j6, &root_state_hash, 7, true) {{
        return 22;
    }}

    // Torn-tail cuts across every envelope boundary of entry 6.
    let mut cuts: Vec<usize> = Vec::new();
    cuts.push(1); cuts.push(17); cuts.push(24); cuts.push(25);
    cuts.push(40); cuts.push(70); cuts.push(e6.len() - 1);
    let mut ci: usize = 0;
    while ci < cuts.len() {{
        let cut = cuts[ci];
        let torn = concat(&j5, &prefix_slice(&e6, cut));
        if !recover_reject(&torn, &root_state_hash, 0, false) {{ return 23; }}
        if !recover_expect(&torn, &root_state_hash, 5, true, 5, cut as u64,
            &state_sched, &low, &low, &j5) {{ return 24; }}
        if !recover_reject(&torn, &root_state_hash, 6, true) {{ return 25; }}
        ci = ci + 1;
    }}

    // Spliced partial tails must fail closed even with allow_torn_tail == true.
    let mut bad_seq = prefix_slice(&e6, 70);
    write_u64_be(&mut bad_seq, 25, 7);
    let mut bad_prev = prefix_slice(&e6, 70);
    bad_prev[33] = bad_prev[33] ^ 1u8;
    let mut bad_kind0 = prefix_slice(&e6, 70);
    bad_kind0[65] = 0u8;
    let mut bad_kind5 = prefix_slice(&e6, 70);
    bad_kind5[65] = 5u8;
    let mut bad_len_lo = prefix_slice(&e6, 25);
    write_u64_be(&mut bad_len_lo, 17, 72);
    let mut bad_len_hi = prefix_slice(&e6, 25);
    write_u64_be(&mut bad_len_hi, 17, 3400001);
    let mut bad_magic0 = prefix_slice(&e6, 17);
    bad_magic0[0] = bad_magic0[0] ^ 1u8;
    let mut bad_magic16 = prefix_slice(&e6, 17);
    bad_magic16[16] = 1u8;
    if !recover_reject(&concat(&j5, &bad_seq), &root_state_hash, 0, true) ||
       !recover_reject(&concat(&j5, &bad_prev), &root_state_hash, 0, true) ||
       !recover_reject(&concat(&j5, &bad_kind0), &root_state_hash, 0, true) ||
       !recover_reject(&concat(&j5, &bad_kind5), &root_state_hash, 0, true) ||
       !recover_reject(&concat(&j5, &bad_len_lo), &root_state_hash, 0, true) ||
       !recover_reject(&concat(&j5, &bad_len_hi), &root_state_hash, 0, true) ||
       !recover_reject(&concat(&j5, &bad_magic0), &root_state_hash, 0, true) ||
       !recover_reject(&concat(&j5, &bad_magic16), &root_state_hash, 0, true) {{
        return 26;
    }}

    // Header, mid-journal, and complete final-entry corruption fail closed.
    let mut flip_hdr = make_j6(); flip_hdr[50] = flip_hdr[50] ^ 1u8;
    let mut flip_e1 = make_j6(); flip_e1[ej0.len() + 30] = flip_e1[ej0.len() + 30] ^ 1u8;
    let mut flip_e6_payload = make_j6(); flip_e6_payload[j5.len() + 40] = flip_e6_payload[j5.len() + 40] ^ 1u8;
    let mut flip_e6_digest = make_j6(); flip_e6_digest[ej6.len() - 1] = flip_e6_digest[ej6.len() - 1] ^ 1u8;
    if !recover_reject(&flip_hdr, &root_state_hash, 0, true) ||
       !recover_reject(&flip_e1, &root_state_hash, 0, true) ||
       !recover_reject(&flip_e6_payload, &root_state_hash, 0, true) ||
       !recover_reject(&flip_e6_digest, &root_state_hash, 0, true) {{
        return 27;
    }}

    // Reject initialize with wrong trusted root or pending state.
    if native_chain::chain_journal_initialize({CHAIN_ID}, &root_state, &wrong, &start, {SUPPLY}, {MAX_TS}).is_some() ||
       native_chain::chain_journal_initialize({CHAIN_ID}, &state_sched, &native_ledger::sha256(&state_sched), &low, {SUPPLY}, {MAX_TS}).is_some() {{
        return 28;
    }}

    // Reject initialize with mismatched supply or anchor height/timestamp.
    if native_chain::chain_journal_initialize({CHAIN_ID}, &root_state, &root_state_hash, &start, 99, {MAX_TS}).is_some() ||
       native_chain::chain_journal_initialize({CHAIN_ID}, &root_state, &root_state_hash, &mid, {SUPPLY}, {MAX_TS}).is_some() ||
       native_chain::chain_journal_initialize({CHAIN_ID}, &root_state, &root_state_hash, &start, {SUPPLY}, 99).is_some() {{
        return 29;
    }}

    // Issue #36: reject min_sequence > 64 up front on both base and populated journals.
    if !recover_reject(&j0, &root_state_hash, 65, false) ||
       !recover_reject(&j0, &root_state_hash, 65, true) ||
       !recover_reject(&j6, &root_state_hash, 65, false) ||
       !recover_reject(&j6, &root_state_hash, 65, true) ||
       !recover_reject(&j0, &root_state_hash, 18446744073709551615u64, false) ||
       !recover_reject(&j6, &root_state_hash, 18446744073709551615u64, true) {{
        return 30;
    }}

    // Issue #36: shared kind == 2 tip replay validation parity on append and recover.
    let mut rec_1: Vec<u8> = Vec::new(); rec_1.push(120u8);
    let mut rec_217 = make_low_wire(); rec_217.push(120u8);
    let mut rec_oversize: Vec<u8> = Vec::new();
    let mut oi: usize = 0;
    while oi < 216 * 257 {{ rec_oversize.push(0u8); oi = oi + 1; }}
    let bad_low_sig = make_bad_low_sig();
    if native_chain::chain_journal_append_finality_advance(&j2, &j2_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &mid, &cert_old_h1, &first, &rec_1).is_some() ||
       native_chain::chain_journal_append_finality_advance(&j2, &j2_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &mid, &cert_old_h1, &first, &rec_217).is_some() ||
       native_chain::chain_journal_append_finality_advance(&j2, &j2_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &mid, &cert_old_h1, &first, &rec_oversize).is_some() ||
       native_chain::chain_journal_append_finality_advance(&j2, &j2_hash, {CHAIN_ID},
        &root_state_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
        &val_old, &mid, &cert_old_h1, &first, &bad_low_sig).is_some() {{
        return 31;
    }}
    if !recover_reject(&make_e3_bad1(), &root_state_hash, 0, false) ||
       !recover_reject(&make_e3_bad1(), &root_state_hash, 0, true) ||
       !recover_reject(&make_e3_bad217(), &root_state_hash, 0, false) ||
       !recover_reject(&make_e3_bad217(), &root_state_hash, 0, true) ||
       !recover_reject(&make_e3_badsig(), &root_state_hash, 0, false) ||
       !recover_reject(&make_e3_badsig(), &root_state_hash, 0, true) ||
       !recover_reject(&make_e3_bad_inner_len(), &root_state_hash, 0, false) ||
       !recover_reject(&make_e3_bad_inner_len(), &root_state_hash, 0, true) {{
        return 32;
    }}
    0
}}
"""


def generate_cli(f):
    names = ("start", "mid", "low", "first", "low_wire", "val_old",
             "cert_old_h1", "cert_old_h2", "root_state")
    helpers = "\n".join(declarations(n, f[n]) for n in names)
    root_hash = words(digest(f["root_state"]))
    return f"""
use std::alloc;

fn append_word(out: &mut Vec<u8>, word: u64) {{
    let mut i: usize = 0;
    while i < 8 {{ out.push(((word >> (8 * i)) & 255) as u8); i = i + 1; }}
}}
{helpers}
fn make_cstr(path: &str) -> *mut u8 {{
    if path.len() == 0 || path.len() > 4090 {{ return 0 as *mut u8; }}
    let buf: *mut u8 = alloc::alloc(path.len() + 1);
    if (buf as usize) == 0 {{ return buf; }}
    let base: usize = buf as usize;
    let bytes = path.as_bytes();
    let mut i: usize = 0;
    while i < path.len() {{
        if bytes[i] == 0u8 {{ alloc::free(buf); return 0 as *mut u8; }}
        *((base + i) as *mut u8) = bytes[i];
        i = i + 1;
    }}
    *((base + i) as *mut u8) = 0u8;
    buf
}}
fn make_parent_dir(path: &str) -> *mut u8 {{
    let bytes = path.as_bytes();
    let mut slash: usize = path.len();
    let mut i: usize = 0;
    while i < path.len() {{
        if bytes[i] == 47u8 {{ slash = i; }}
        i = i + 1;
    }}
    if slash == path.len() {{
        let d: *mut u8 = alloc::alloc(2);
        if (d as usize) == 0 {{ return d; }}
        *((d as usize) as *mut u8) = 46u8;
        *(((d as usize) + 1) as *mut u8) = 0u8;
        return d;
    }}
    if slash == 0 {{
        let d: *mut u8 = alloc::alloc(2);
        if (d as usize) == 0 {{ return d; }}
        *((d as usize) as *mut u8) = 47u8;
        *(((d as usize) + 1) as *mut u8) = 0u8;
        return d;
    }}
    let d: *mut u8 = alloc::alloc(slash + 1);
    if (d as usize) == 0 {{ return d; }}
    i = 0;
    while i < slash {{
        *(((d as usize) + i) as *mut u8) = bytes[i];
        i = i + 1;
    }}
    *(((d as usize) + slash) as *mut u8) = 0u8;
    d
}}
fn read_journal(path: &str) -> Option<Vec<u8>> {{
    let cpath = make_cstr(path);
    if (cpath as usize) == 0 {{ return None; }}
    // O_RDONLY | O_NONBLOCK | O_CLOEXEC = 526336 on Linux x86-64.
    let fd: i64 = native_system::syscall3(2, cpath as usize, 526336, 0) as i64;
    alloc::free(cpath);
    if fd < 0 {{ return None; }}
    let st: *mut u8 = alloc::alloc(144);
    if (st as usize) == 0 {{
        native_system::syscall3(3, fd as usize, 0, 0);
        return None;
    }}
    if (native_system::syscall3(5, fd as usize, st as usize, 0) as i64) < 0 {{
        alloc::free(st);
        native_system::syscall3(3, fd as usize, 0, 0);
        return None;
    }}
    let mode = *(((st as usize) + 24) as *const u32);
    alloc::free(st);
    if (mode & 61440u32) != 32768u32 {{
        native_system::syscall3(3, fd as usize, 0, 0);
        return None;
    }}
    let max_bytes: usize = 65536;
    let buf: *mut u8 = alloc::alloc(max_bytes + 1);
    if (buf as usize) == 0 {{
        native_system::syscall3(3, fd as usize, 0, 0);
        return None;
    }}
    let addr: usize = buf as usize;
    let mut total: usize = 0;
    while total < max_bytes + 1 {{
        let got: i64 = native_system::syscall3(0, fd as usize, addr + total, (max_bytes + 1) - total) as i64;
        if got < 0 {{
            alloc::free(buf);
            native_system::syscall3(3, fd as usize, 0, 0);
            return None;
        }}
        if got == 0 {{ total = total; break; }}
        total = total + (got as usize);
    }}
    native_system::syscall3(3, fd as usize, 0, 0);
    if total > max_bytes {{
        alloc::free(buf);
        return None;
    }}
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < total {{
        out.push(*((addr + i) as *const u8));
        i = i + 1;
    }}
    alloc::free(buf);
    Some(out)
}}
fn write_atomic(path: &str, data: &Vec<u8>) -> bool {{
    if path.len() == 0 || path.len() > 4090 || data.len() == 0 {{ return false; }}
    let dst = make_cstr(path);
    if (dst as usize) == 0 {{ return false; }}
    let tmp: *mut u8 = alloc::alloc(path.len() + 5);
    if (tmp as usize) == 0 {{ alloc::free(dst); return false; }}
    let bytes = path.as_bytes();
    let mut i: usize = 0;
    while i < path.len() {{
        *(((tmp as usize) + i) as *mut u8) = bytes[i];
        i = i + 1;
    }}
    *(((tmp as usize) + i) as *mut u8) = 46u8;
    *(((tmp as usize) + i + 1) as *mut u8) = 116u8;
    *(((tmp as usize) + i + 2) as *mut u8) = 109u8;
    *(((tmp as usize) + i + 3) as *mut u8) = 112u8;
    *(((tmp as usize) + i + 4) as *mut u8) = 0u8;
    // O_WRONLY | O_CREAT | O_EXCL = 193, mode 0600 = 384.
    let fd: i64 = native_system::syscall3(2, tmp as usize, 193, 384) as i64;
    if fd < 0 {{
        alloc::free(tmp);
        alloc::free(dst);
        return false;
    }}
    let buf: *mut u8 = alloc::alloc(data.len());
    if (buf as usize) == 0 {{
        native_system::syscall3(3, fd as usize, 0, 0);
        native_system::syscall3(87, tmp as usize, 0, 0);
        alloc::free(tmp);
        alloc::free(dst);
        return false;
    }}
    i = 0;
    while i < data.len() {{
        *(((buf as usize) + i) as *mut u8) = data[i];
        i = i + 1;
    }}
    let mut sent: usize = 0;
    let mut ok: bool = true;
    while sent < data.len() && ok {{
        let rc: i64 = native_system::syscall3(1, fd as usize, (buf as usize) + sent, data.len() - sent) as i64;
        if rc <= 0 {{ ok = false; }} else {{ sent = sent + (rc as usize); }}
    }}
    alloc::free(buf);
    if ok && (native_system::syscall3(74, fd as usize, 0, 0) as i64) != 0 {{ ok = false; }}
    native_system::syscall3(3, fd as usize, 0, 0);
    if !ok {{
        native_system::syscall3(87, tmp as usize, 0, 0);
        alloc::free(tmp);
        alloc::free(dst);
        return false;
    }}
    let renamed = (native_system::syscall3(82, tmp as usize, dst as usize, 0) as i64) >= 0;
    if !renamed {{
        native_system::syscall3(87, tmp as usize, 0, 0);
        alloc::free(tmp);
        alloc::free(dst);
        return false;
    }}
    alloc::free(tmp);
    alloc::free(dst);
    let parent = make_parent_dir(path);
    if (parent as usize) == 0 {{ return false; }}
    // O_RDONLY | O_DIRECTORY | O_CLOEXEC = 589824 on Linux x86-64.
    let dfd: i64 = native_system::syscall3(2, parent as usize, 589824, 0) as i64;
    alloc::free(parent);
    if dfd < 0 {{ return false; }}
    let synced = (native_system::syscall3(74, dfd as usize, 0, 0) as i64) == 0;
    native_system::syscall3(3, dfd as usize, 0, 0);
    synced
}}
fn main() -> i32 {{
    let args = std::env::args();
    if args.len() < 3 {{ return 1; }}
    let mode = args[1].as_str();
    let path = args[2].as_str();
    let root_hash: [u32; 8] = {root_hash};
    let target: [u32; 8] = [4294967295u32; 8];
    let empty: Vec<u8> = Vec::new();
    if mode == "init" {{
        let j0 = match native_chain::chain_journal_initialize({CHAIN_ID}, &make_root_state(),
            &root_hash, &make_start(), {SUPPLY}, {MAX_TS}) {{
            Some(v) => v, None => {{ return 10; }},
        }};
        if !write_atomic(path, &j0) {{ return 11; }}
        println!("INIT_OK seq=0");
        return 0;
    }}
    if mode == "advance" {{
        if args.len() != 4 {{ return 20; }}
        let step = args[3].as_str();
        let cur = match read_journal(path) {{ Some(v) => v, None => {{ return 21; }}, }};
        let cas = native_ledger::sha256(&cur);
        let next = if step == "1" {{
            match native_chain::chain_journal_append_finality_advance(&cur, &cas, {CHAIN_ID},
                &root_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
                &make_val_old(), &make_mid(), &make_cert_old_h1(), &make_first(), &empty) {{
                Some(v) => v, None => {{ return 22; }},
            }}
        }} else if step == "2" {{
            match native_chain::chain_journal_append_finality_advance(&cur, &cas, {CHAIN_ID},
                &root_hash, &target, {SUPPLY}, {MAX_TS}, {MAX_STEP},
                &make_val_old(), &make_low(), &make_cert_old_h2(), &make_low_wire(), &empty) {{
                Some(v) => v, None => {{ return 23; }},
            }}
        }} else {{
            return 24;
        }};
        if !write_atomic(path, &next) {{ return 25; }}
        if step == "1" {{ println!("ADVANCE_OK seq=1"); }} else {{ println!("ADVANCE_OK seq=2"); }}
        return 0;
    }}
    if mode == "recover" {{
        let cur = match read_journal(path) {{ Some(v) => v, None => {{ return 30; }}, }};
        let mut s: Vec<u8> = Vec::new();
        let mut a: Vec<u8> = Vec::new();
        let mut t: Vec<u8> = Vec::new();
        let mut clean: Vec<u8> = Vec::new();
        let meta = match native_chain::chain_journal_recover(&cur, {CHAIN_ID}, &root_hash,
            &target, {SUPPLY}, {MAX_TS}, {MAX_STEP}, 0, true, &mut s, &mut a, &mut t, &mut clean) {{
            Some(m) => m, None => {{ return 31; }},
        }};
        if meta[1] != 0 && !write_atomic(path, &clean) {{ return 32; }}
        println!("RECOVER_OK seq={{}} discarded={{}}", meta[0], meta[1]);
        return 0;
    }}
    2
}}
"""


def run_cmd(cmd, *, timeout=60):
    return subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    args = p.parse_args()
    compiler = args.compiler.resolve()
    f = fixtures()
    with tempfile.TemporaryDirectory() as tmp:
        root_dir = Path(tmp)

        # Suite 1: Independent Python oracle + native vector & adversarial matrix.
        m_src, m_bin = root_dir / "matrix.ub", root_dir / "matrix.elf"
        m_src.write_text(generate_matrix(f), encoding="utf-8")
        m_src.write_text(bundle(m_src), encoding="utf-8")
        res = run_cmd([str(compiler), str(m_src), str(m_bin)], timeout=120)
        if res.returncode:
            raise RuntimeError(f"Matrix compile failed ({res.returncode}): {res.stderr or res.stdout}")
        m_bin.chmod(0o700)
        res = run_cmd([str(m_bin)], timeout=180)
        if res.returncode:
            raise RuntimeError(f"Matrix execution failed ({res.returncode}): {res.stderr or res.stdout}")

        # Suite 2: Persisted filesystem crash-injection & process-restart harness.
        c_src, c_bin = root_dir / "journal_node.ub", root_dir / "journal_node.elf"
        c_src.write_text(generate_cli(f), encoding="utf-8")
        c_src.write_text(bundle(c_src), encoding="utf-8")
        res = run_cmd([str(compiler), str(c_src), str(c_bin)], timeout=120)
        if res.returncode:
            raise RuntimeError(f"CLI compile failed ({res.returncode}): {res.stderr or res.stdout}")
        c_bin.chmod(0o700)

        journal_path = root_dir / "validator.journal"
        r = run_cmd([str(c_bin), "init", str(journal_path)], timeout=30)
        if r.returncode or "INIT_OK seq=0" not in r.stdout or journal_path.read_bytes() != f["j0"]:
            raise RuntimeError(f"CLI init mismatch: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        r = run_cmd([str(c_bin), "advance", str(journal_path), "1"], timeout=30)
        if r.returncode or "ADVANCE_OK seq=1" not in r.stdout or journal_path.read_bytes() != f["fj1"]:
            raise RuntimeError(f"CLI advance 1 mismatch: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        # Simulate a torn write of seq 2 and recover from a fresh subprocess.
        torn_prefix = f["f2"][:42]
        journal_path.write_bytes(f["fj1"] + torn_prefix)
        r = run_cmd([str(c_bin), "recover", str(journal_path)], timeout=30)
        if (r.returncode or f"RECOVER_OK seq=1 discarded={len(torn_prefix)}" not in r.stdout
                or journal_path.read_bytes() != f["fj1"]):
            raise RuntimeError(f"CLI torn recovery failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        r = run_cmd([str(c_bin), "advance", str(journal_path), "2"], timeout=30)
        if r.returncode or "ADVANCE_OK seq=2" not in r.stdout or journal_path.read_bytes() != f["fj2"]:
            raise RuntimeError(f"CLI advance 2 mismatch: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        r = run_cmd([str(c_bin), "recover", str(journal_path)], timeout=30)
        if r.returncode or "RECOVER_OK seq=2 discarded=0" not in r.stdout:
            raise RuntimeError(f"CLI clean restart failed: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

        # Mid-file corruption must fail closed without altering disk state.
        corrupt_path = root_dir / "corrupt.journal"
        corrupt = bytearray(f["fj2"])
        corrupt[50] ^= 1
        corrupt_path.write_bytes(bytes(corrupt))
        r = run_cmd([str(c_bin), "recover", str(corrupt_path)], timeout=30)
        if r.returncode == 0 or corrupt_path.read_bytes() != bytes(corrupt):
            raise RuntimeError("CLI failed to reject corrupted journal safely")

        # Existing .tmp staging file collision must fail closed without clobbering either file.
        staging_path = root_dir / "staging.journal"
        staging_tmp = root_dir / "staging.journal.tmp"
        staging_path.write_bytes(f["fj1"])
        staging_tmp.write_bytes(b"existing temporary")
        r = run_cmd([str(c_bin), "advance", str(staging_path), "2"], timeout=30)
        if (r.returncode == 0 or staging_path.read_bytes() != f["fj1"]
                or staging_tmp.read_bytes() != b"existing temporary"):
            raise RuntimeError("CLI staging collision altered existing files")

        # Non-regular FIFO path must fail closed without blocking.
        fifo_path = root_dir / "journal.fifo"
        os.mkfifo(fifo_path)
        r = run_cmd([str(c_bin), "recover", str(fifo_path)], timeout=3)
        if r.returncode == 0 or not fifo_path.is_fifo():
            raise RuntimeError("CLI failed to reject FIFO path safely")

        # Suite 3: Confirm freestanding --os target bundling compiles cleanly.
        os_src, os_bin = root_dir / "os_smoke.ub", root_dir / "os_smoke.elf"
        os_src.write_text(
            "fn main() -> i32 {\n"
            "    let j: Vec<u8> = Vec::new();\n"
            "    let r: [u32; 8] = [0u32; 8];\n"
            "    if native_chain::chain_journal_compact(&j, &r, 77, &r, &r, 0, 0, 1).is_some() { 1 } else { 0 }\n"
            "}\n",
            encoding="utf-8",
        )
        os_src.write_text(bundle(os_src, os_target=True), encoding="utf-8")
        res = run_cmd([str(compiler), str(os_src), str(os_bin), "--os"], timeout=120)
        if res.returncode or not os_bin.is_file():
            raise RuntimeError(f"--os smoke compile failed ({res.returncode}): {res.stderr or res.stdout}")

    print("Chain journal recovery, crash-injection, and --os checks passed")


if __name__ == "__main__":
    main()
