# Authenticated validator state journal

`mantle_primitives/native_chain/state.ub` provides a pure, freestanding
hash-chained transition journal for validator state, finalized anchors, and
fork-adopted tips. It performs no syscalls or storage writes; callers own
filesystem persistence and trust-anchor provisioning.

## Wire format

All integer fields and SHA-256 digest words are big-endian. Dynamic byte slices
are encoded as a `u64` length followed by raw bytes.

### Header (`sequence = 0`)

- `[0..18)`: ASCII `MANTLE-JOURNAL-v1\0`
- `[18..26)`: `chain_id` (`u64`)
- `[26..138)`: active `root_state` (`UBEL-VSTATE-v1\0`, 112 bytes, tag `0`)
- `[138..146)`: `root_anchor_len` (`u64`, `98 <= len <= 3145826`)
- `[146..146+len)`: `root_anchor` (`UBEL-SNAP-v1\0`)
- trailing 32 bytes: `header_digest = SHA-256(journal[0..146+len])`

### Entry frame (`sequence = 1..64`)

- `[0..17)`: ASCII `MANTLE-JENTRY-v1\0`
- `[17..25)`: `payload_len` (`u64`, `73 <= len <= 3400000`)
- `[25..25+len)`: `payload`:
  - `sequence` (`u64`, strictly `prev_sequence + 1`)
  - `prev_digest` (32 bytes, equal to the prior header or entry digest)
  - `kind` (`u8`):
    - `1` (`AdoptTip`): `max_depth`, `ancestor`, `anchor_to_ancestor_records`,
      `ancestor_to_current_records`, `ancestor_to_candidate_records`,
      `expected_tip_digest`
    - `2` (`AdvanceFinality`): `validators`, `new_anchor`, `certificate`,
      `anchor_to_new_anchor_records`, `new_anchor_to_tip_records`,
      `expected_state_digest`, `expected_tip_digest`
    - `3` (`ScheduleEpochRotation`): `old_validators`, `finality_certificate`,
      `new_epoch`, `new_activation`, `new_validators`, `rotation_certificate`,
      `expected_state_digest`
    - `4` (`ActivateEpochRotation`): `activation_snapshot`, `new_validators`,
      `finality_certificate`, `auth_to_activation_records`,
      `expected_state_digest`, `expected_tip_digest`
- trailing 32 bytes: `entry_digest = SHA-256(frame[0..25+len])`

Bounds: at most 64 entries, 3,145,826-byte snapshots, 55,296-byte (256-block)
record paths, 2,048-byte validator sets, 4,160-byte certificates, 3,400,000-byte
entry payloads, and 16,777,216-byte (16 MiB) total journal files.

## Public API

- `chain_journal_initialize`: creates a base `sequence = 0` journal from a
  caller-authenticated active `UBEL-VSTATE-v1\0` state and matching anchor.
- `chain_journal_recover`: replays and authenticates the full journal against
  `trusted_root_state`, `target`, `expected_supply`, `max_timestamp`, and
  `max_step`, enforces `min_sequence`, optionally discards a single truncated
  final frame (`allow_torn_tail = true`), and leaves all output vectors empty
  on rejection.
- `chain_journal_append_tip_adoption`: CAS-checks `expected_journal_digest`,
  replays cleanly, validates `chain_validator_state_adopt_fork`, and appends a
  `kind = 1` frame while keeping `anchor_to_ancestor || ancestor_to_candidate`
  within the 256-block segmented bound.
- `chain_journal_append_finality_advance`: CAS-checks `expected_journal_digest`,
  validates `chain_validator_state_advance_finality`, verifies any
  `new_anchor_to_tip_records` replay, and appends a `kind = 2` frame.
- `chain_journal_append_epoch_schedule`: CAS-checks `expected_journal_digest`,
  validates `chain_validator_state_schedule_epoch_finality` using the current
  tip as the authorization snapshot, and appends a `kind = 3` frame.
- `chain_journal_append_epoch_activate`: CAS-checks `expected_journal_digest`,
  validates `chain_validator_state_activate_epoch_finality`, and appends a
  `kind = 4` frame resetting `anchor = tip = activation_snapshot`.
- `chain_journal_compact`: CAS-checks `expected_journal_digest`, requires an
  active state with no pending rotation (`state[71] == 0`) and `tip == anchor`,
  and emits a fresh `sequence = 0` journal rooted at that state and anchor.

## Recovery, CAS, and persistence assumptions

- Every `append_*` and `compact` call verifies
  `SHA-256(journal) == expected_journal_digest` before modifying state.
- When `allow_torn_tail` is `true`, only a single truncated final frame whose
  present prefix matches `MANTLE-JENTRY-v1\0`, valid payload bounds,
  `current_seq + 1`, `current_head_digest`, and `kind in 1..4` may be discarded.
  Any bad magic byte, out-of-range length, wrong sequence/link, mid-journal
  corruption, or complete-frame failure rejects the entire journal.
- `min_sequence` rejects journals older than a caller-persisted monotonic floor.
- When persisting journals to disk, callers should open reads with
  `O_RDONLY | O_NONBLOCK | O_CLOEXEC` and verify `S_IFREG`, stage writes via an
  exclusive sibling (`O_WRONLY | O_CREAT | O_EXCL`), `fsync` the file, `rename`
  into place, and `fsync` the parent directory. After compaction, persist the
  new trusted root state digest atomically alongside the compacted journal.

## Limitations

This implements local deterministic validation and crash-recoverable state
transition journaling only. It does not provide distributed consensus, network
availability, peer discovery, production key custody, or hardware monotonic
anti-rollback counters.

## Verification

```sh
python3 tools/test_chain_journal_recovery.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
```
