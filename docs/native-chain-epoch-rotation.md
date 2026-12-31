# Epoch-bound validator rotation

The opt-in `chain_validator_state_schedule_epoch_finality` and
`chain_validator_state_activate_epoch_finality` APIs use
`MANTLE-EPOCHFINAL-v1` votes as specified in
`docs/native-chain-epoch-finality.md`. Scheduling authenticates the
authorization snapshot with the old epoch's quorum, verifies the old set's
rotation certificate and validates the new keys. Activation requires the new
epoch's quorum and a signed path from authorization to the exact activation
height. Both paths are bounded to 256 blocks.

The scheduled state uses tag 2 at byte 71. Legacy scheduled state uses tag 1.
Each activation API rejects the other tag. Active state retains the existing
112-byte encoding. Operators must choose the epoch-bound APIs consistently
and persist state digests using atomic compare-and-swap. The APIs perform
no durable writes and do not establish network agreement.

Run the independent native-vector test with
`python3 tools/test_chain_epoch_rotation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed`.
