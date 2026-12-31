# Fork adoption from a validator's finalized anchor

`chain_validator_state_adopt_fork` reads the finalized snapshot digest and
height from an authenticated active validator state. It verifies the supplied
anchor against both, then verifies the anchor-to-ancestor, ancestor-to-current
and ancestor-to-candidate paths. Each nonempty path is limited to 256 signed
blocks. The candidate must win the existing height and hash fork choice, and
the common ancestor must respect the finalized floor and rollback-depth limit.
Pending rotations are rejected.

The caller authenticates the validator-state digest, the current tip digest,
chain ID, target, supply, time policy and depth limit. The returned snapshot
does not change the finalized anchor. Installing it requires an atomic
compare-and-swap against the current tip digest. This API does not persist
state or independently establish network consensus. Use the epoch-bound
validator APIs consistently when maintaining the trusted state.

Run the independent signed-vector test with
`python3 tools/test_chain_validator_state_fork.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed`.
