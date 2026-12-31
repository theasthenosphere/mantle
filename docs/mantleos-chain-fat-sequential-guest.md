# Sequential signed replay from FAT

The opt-in probe loads two linked, independently signed 216-byte blocks
from one FAT file using syscall 30. It checks the loaded bytes against an
independently computed SHA-256 before replay. Each block is passed separately
to the native chain replay API using the same caller-owned balances, nonces
and head. The valid case checks state after each block. The corrupted case
changes only the second signature's scalar on disk and checks that rejection
preserves the first block's committed state.

The pinned compiler's OS runtime has a bounded bump allocator. The fixture
uses a test-only checkpoint around each replay. Caller vectors, their backing
storage, heads, target and input records are allocated before the checkpoint.
The replay implementation copies scalar values into the existing caller
storage and returns owned height/time metadata. The fixture consumes that
metadata before clearing and rewinding the temporary range. It checks the
bump bounds, alignment and empty free-list before rewinding. The host verifies
the allocator symbols and runtime initialization instructions in the
compiled ELF. This protocol relies on the pinned compiler and current replay
implementation having no escaping pointers into the temporary range. It is
not a general allocator API. Revisit this fixture if the replay API or runtime
allocation behavior changes.

Run the host tests with
`python3 tools/test_mantleos_chain_fat_sequential_guest.py`.

Build the pinned FAT syscall kernel as described in
`docs/mantleos-chain-fat-signed-guest.md`. Run the probe with
`python3 tools/probe_mantleos_chain_fat_sequential_guest.py --os-root <OS_CHECKOUT> --kernel <PINNED_KERNEL_ELF> --out <NEW_OUTPUT_DIR>`.
The output contains generated source, ELF and disk images, commands, serial
logs and hashes. The guest is a directly compiled OS ELF with the checked
heap adjustment described in the preceding document. The host requires
distinct exit markers, zero faults, kernel resumption and shell liveness
for both cases. The fixture exercises sequential calls, and does not claim
atomicity for a multi-record batch or persistent storage.
