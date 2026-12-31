# Advancing a validator's finalized anchor

`chain_validator_state_advance_finality` takes an authenticated active
validator state, its anchor snapshot, a candidate snapshot, a signed block
path and a quorum certificate. It returns a new canonical validator state after
checking the candidate's exact ancestry, fixed registry, supply, time policy,
work and epoch-bound quorum. The path must contain 1–256 consecutive blocks.
The epoch, activation height and validator set stay unchanged. Pending
rotations are rejected.

Each certificate entry is one index byte and a 64-byte Ed25519 signature.
Indices must be strictly increasing. More than two thirds of the active set
must sign, and every validator key must be a canonical nonidentity
prime-order point. The signed bytes are ASCII `MANTLE-EPOCHFINAL-v1`, a zero
byte, then four big-endian u64 values (chain ID, epoch, activation height and
candidate height), the 32-byte candidate snapshot digest and the 32-byte
validator-set digest. The latter uses the existing `UBEL-VALSET-v1` encoding.
These votes are distinct from fixed-set `UBEL-FINAL-v1` and rotation votes.

The caller must authenticate the current state digest, target, supply and time
policy. Persist the returned state's digest with an atomic compare-and-swap
against the current trusted digest. Supplying an old digest to the API can
still validate an old state. The function performs no storage writes and does
not itself provide durable rollback protection or network consensus.

Run the independent native-vector test with
`python3 tools/test_chain_epoch_finality_advance.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed`.
