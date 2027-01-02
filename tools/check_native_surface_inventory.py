#!/usr/bin/env python3
"""Require new public native APIs to have a named test call."""
import json
from pathlib import Path
import re

from build_native_modules import MODULES, ROOT


def main():
    modules = MODULES
    baseline = json.loads((ROOT/"mantle_primitives/native_surface_baseline.json").read_text())
    tests = "\n".join(p.read_text() for p in (
        ROOT/"tools/test_native_system.py",
        ROOT/"tools/test_native_modules.py", ROOT/"tools/test_native_numeric.py", ROOT/"tools/test_native_bfloat16.py", ROOT/"tools/test_native_decimal.py", ROOT/"tools/test_native_decimal_cmp.py", ROOT/"tools/test_native_decimal_shift.py", ROOT/"tools/test_native_decimal_set.py", ROOT/"tools/test_native_decimal_mul.py", ROOT/"tools/test_native_decimal_add.py", ROOT/"tools/test_native_decimal_sub.py", ROOT/"tools/test_native_decimal_inc.py", ROOT/"tools/test_native_format_special.py", ROOT/"tools/test_native_binary64_parts.py", ROOT/"tools/test_native_format_binary_interval.py", ROOT/"tools/test_native_decimal_zero.py", ROOT/"tools/test_native_format_decimal.py", ROOT/"tools/test_native_format_interval.py", ROOT/"tools/test_native_decimal_candidate.py", ROOT/"tools/test_north_star_modules.py",
        ROOT/"tools/test_native_decimal_parse.py",
        ROOT/"tools/test_dinnerbell_widen.py",
        ROOT/"tools/test_chain_replay_headers.py",
        ROOT/"tools/test_chain_replay_bindings.py",
        ROOT/"tools/test_chain_replay_endpoint.py",
        ROOT/"tools/test_chain_proposal_preflight.py",
        ROOT/"tools/test_chain_proposal_state.py",
        ROOT/"tools/test_chain_replay_state.py",
        ROOT/"tools/test_chain_epoch_finality_advance.py",
        ROOT/"tools/test_chain_epoch_rotation.py",
        ROOT/"tools/test_chain_validator_state_fork.py",
        ROOT/"tools/test_chain_journal_recovery.py",
        ROOT/"tools/test_chain_reorg_depth.py", ROOT/"tools/test_log_probabilities.py", ROOT/"tools/test_llama2_candidates.py", ROOT/"tools/test_dinnerbell_round.py", ROOT/"tools/test_mom_register_cmpxchg.py", ROOT/"tools/test_mom_cbw_cwd.py",
        ROOT/"tools/test_native_format_runtime_adapter.py",
        ROOT/"tools/test_north_star_extensions.py", ROOT/"tools/test_inference_topk.py",
        ROOT/"tools/test_q8_mixed_slice.py", ROOT/"tools/test_chain_linked_block.py",
        ROOT/"tools/test_chain_linked_ed25519.py", ROOT/"tools/test_chain_linked_rsa.py",
        ROOT/"tools/test_chain_registered_ed25519.py", ROOT/"tools/test_chain_replay_ed25519.py",
        ROOT/"tools/test_q8_generation.py", ROOT/"tools/test_q8_quantize_validation.py", ROOT/"tools/test_q8_gqa_reference.py", ROOT/"tools/test_chain_checkpoint_replay_ed25519.py", ROOT/"tools/test_i8_dot4.py", ROOT/"tools/test_i8_network.py", ROOT/"tools/test_i8_trusted_network.py", ROOT/"tools/test_i8_blob_network.py", ROOT/"tools/test_i8_checked_network.py", ROOT/"tools/test_i8_packed_network.py",
        ROOT/"tools/test_chain_fork_adoption.py", ROOT/"tools/test_llama2_topk_sampling.py",
        ROOT/"tools/test_chain_snapshot.py", ROOT/"tools/test_llama2_scoring.py",
        ROOT/"tools/test_chain_snapshot_replay.py", ROOT/"tools/test_llama2_continuation.py",
        ROOT/"tools/test_chain_snapshot_fork.py", ROOT/"tools/test_chain_anchored_fork.py", ROOT/"tools/test_chain_proven_fork.py", ROOT/"tools/test_chain_checkpoint_finality.py", ROOT/"tools/test_chain_segmented_range.py", ROOT/"tools/test_chain_finality_certificate.py", ROOT/"tools/test_chain_certified_adoption.py", ROOT/"tools/test_chain_validator_rotation.py", ROOT/"tools/test_chain_rotation_consumption.py", ROOT/"tools/test_chain_segmented_fork_paths.py", ROOT/"tools/test_chain_segmented_finality.py", ROOT/"tools/test_q8_scoring.py",
        ROOT/"tools/test_chain_header_work.py", ROOT/"tools/test_q8_slice_bounds.py",
        ROOT/"tools/test_chain_proposal.py", ROOT/"tools/test_rmsnorm_stability.py",
        ROOT/"tools/test_chain_proposal_batch.py", ROOT/"tools/test_softmax_stability.py",
        ROOT/"tools/test_chain_snapshot_range.py", ROOT/"tools/test_top_p_stability.py",
        ROOT/"tools/test_chain_time_policy.py", ROOT/"tools/test_llama2_output_validation.py",
        ROOT/"tools/test_chain_snapshot_range_time_policy.py", ROOT/"tools/test_q8_mixed_finite.py", ROOT/"tools/test_q8_dense_oracle.py",
        ROOT/"tools/test_chain_proposal_batch_time_policy.py", ROOT/"tools/test_top_p_sort.py",
        ROOT/"tools/test_chain_snapshot_fork_time_policy.py", ROOT/"tools/test_rope_head_reuse.py",
        ROOT/"tools/test_chain_snapshot_supply.py", ROOT/"tools/test_llama2_load_validation.py",
        ROOT/"tools/test_chain_snapshot_fork_supply.py", ROOT/"tools/test_layer_norm_stability.py",
        ROOT/"tools/test_dense_finite.py", ROOT/"tools/test_rope_finite.py",
        ROOT/"tools/test_silu_stability.py",
        ROOT/"tools/test_attention_finite.py",
        ROOT/"tools/test_dense_accumulation.py",
        ROOT/"tools/test_transformer_finite.py",
        ROOT/"tools/test_last_logits_stability.py",
        ROOT/"tools/test_argmax_finite.py", ROOT/"tools/test_logprob_stability.py",
    ))
    errors = []
    for name, files in modules.items():
        source = "\n".join((ROOT/f).read_text() for f in files)
        public = set(re.findall(r"\bpub\s+fn\s+(\w+)\s*\(", source))
        previous = set(baseline.get(name, []))
        for fn in sorted(previous - public):
            errors.append(f"removed public API {name}::{fn}")
        for fn in sorted(public - previous):
            if not re.search(r"\b" + re.escape(name + "::" + fn) + r"\s*\(", tests):
                errors.append(f"new public API lacks a named test call: {name}::{fn}")
    for name in sorted(set(baseline) - set(modules)):
        errors.append(f"baseline module missing from bundle: {name}")
    if errors:
        raise SystemExit("NATIVE-INVENTORY: FAIL\n" + "\n".join(errors))
    print(f"NATIVE-INVENTORY: {len(modules)} modules checked")


if __name__ == "__main__":
    main()
