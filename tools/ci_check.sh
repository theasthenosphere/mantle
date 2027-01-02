#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" == proof && ${MANTLE_PROOF_JOBS+x} ]]; then
  : "${MANTLE_PROOF_LOG_DIR:?set MANTLE_PROOF_LOG_DIR to a new log directory}"
  exec python3 tools/proof_parallel.py --jobs "$MANTLE_PROOF_JOBS" --out "$MANTLE_PROOF_LOG_DIR"
fi
case "${1:-}" in
  inventory)
    python3 tools/test_corpus_inventory.py
    python3 -m unittest tools.test_anvil_check
    python3 -m unittest tools.test_topk_independent_oracle
    python3 tools/test_proof_parallel.py
    python3 tools/test_benchmark_proof.py
    python3 mantle_primitives/self_compiler/bootstrap/tests/selfhost_corpus/check_inventory.py --require-git-tracked
    python3 tools/check_native_surface_inventory.py
    python3 tools/check_release_contract.py
    ;;
  proof)
    python3 tools/test_rope_finite.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_node_sync.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_trusted_sync.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_dense_finite.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_numeric.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_bfloat16.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_cmp.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_shift.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_set.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_mul.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_add.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_sub.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_inc.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_parse.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_format_special.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_zero.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_format_decimal.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_format_runtime_adapter.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_format_interval.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_format_search.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_binary64_parts.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_format_binary_interval.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_interval_layout.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_decimal_candidate.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_ubeloer_antt.py
    python3 tools/test_annotated_verifier.py
    python3 tools/test_mantle_package_compat.py
    python3 tools/test_ubeloer_compile.py
    python3 tools/test_ubeloer_build.py
    python3 tools/test_language_contract.py
    python3 tools/test_checked_value_ordering.py
    python3 tools/test_integer_inference.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_native_system.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_north_star_extensions.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_f16_roundtrip.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_inference_topk.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_checkpoint_validation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_transition_boundaries.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_tip_order.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_mixed_slice.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_half_decode.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_cached_scales.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_mom_native_locals.py
    python3 tools/test_mom_native_umod.py
    python3 tools/test_mom_native_alloca.py
    python3 tools/test_mom_native_mod.py
    python3 tools/test_mom_native_statics.py
    python3 tools/test_mom_native_indirect.py
    python3 tools/test_mom_native_atomic_word.py
    python3 tools/test_mom_native_atomic_byte.py
    python3 tools/test_mom_string_pool.py
    python3 tools/test_mom_movbe.py
    python3 tools/test_mom_crc32.py
    python3 tools/test_mom_neg_flags.py
    python3 tools/test_mom_cbw_cwd.py
    python3 tools/test_mom_popcnt16.py
    python3 tools/test_elf_strip.py
    python3 tools/test_mantleos_dropin_guest.py
    python3 tools/test_mantleos_fat_exec.py
    python3 tools/test_mantleos_chain_signed_guest.py
    python3 tools/test_mantleos_chain_fat_signed_guest.py
    python3 tools/test_mantleos_chain_fat_sequential_guest.py
    python3 tools/test_mantleos_mom_fat_source_abi.py
    python3 tools/test_mantleos_fragmented_exec_guest.py
    python3 tools/test_mantleos_chain_persist_guest.py
    python3 tools/test_mantleos_i8_batch_guest.py
    python3 tools/test_mantleos_i8_batch16_guest.py
    python3 tools/test_mantleos_i8_ensemble_guest.py
    python3 tools/test_mantleos_i8_weighted_guest.py
    python3 tools/test_mantleos_elf_admission_recovery.py
    python3 tools/test_mantleos_bss_reset_guest.py
    python3 tools/test_mantleos_exec_size_boundary.py
    python3 tools/test_mantle_intrinsic_aliases.py
    python3 tools/test_mantle_module_build.py
    python3 tools/test_native_entry_and_movsx.py
    python3 tools/test_native_layout_optimizations.py
    python3 tools/test_mantleos_mom_fat_lifecycle.py
    python3 tools/test_mantleos_chain_fat_checkpoint_guest.py
    python3 tools/test_mantleos_i8_variable_guest.py
    python3 tools/test_i8_variable_guest.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_i8_sha256_40_guest.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_mantleos_i8_auth_file_guest.py
    python3 tools/test_mantleos_i8_multishape_guest.py
    python3 tools/test_i8_multishape_guest.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_mantleos_exit_group.py
    python3 tools/test_mantleos_write_sequence.py
    python3 tools/test_mantleos_writev.py
    python3 tools/test_mantleos_write_empty.py
    python3 tools/test_mantleos_write_chunk.py
    python3 tools/test_mantleos_read_empty.py
    python3 tools/test_mantleos_readv_empty.py
    python3 tools/test_mantleos_fcntl.py
    python3 tools/test_mantleos_lseek.py
    python3 tools/test_mantleos_positional_io.py
    python3 tools/test_mantleos_stream_sync.py
    python3 tools/test_mantleos_compiled_console.py
    python3 tools/test_mantleos_compiled_startup.py
    python3 tools/test_mantleos_startup_bounds.py
    python3 tools/test_mantleos_fixed_dot.py
    python3 tools/test_mantleos_classifier.py
    python3 tools/test_mantleos_distribution.py
    python3 tools/test_mantleos_argv_classifier.py
    python3 tools/test_mantleos_batch_classifier.py
    python3 tools/test_mantleos_record_classifier.py
    python3 tools/test_mantleos_signal_stats.py
    python3 tools/test_mantleos_signal_trend.py
    python3 tools/test_mantleos_signal_smoothing.py
    python3 tools/test_mantleos_signal_lag.py
    python3 tools/test_mantleos_kernel_provenance.py
    python3 tools/test_mantleos_respawn.py
    python3 tools/test_mantleos_write_rejection_decoder.py
    python3 tools/test_chain_linked_block.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_linked_ed25519.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_linked_rsa.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_decoder_validation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_gqa_reference.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_i8_trusted_network.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_i8_blob_network.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_i8_checked_network.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_i8_packed_network.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_i8_network.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_i8_dot4.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_generation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_registered_ed25519.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_replay_ed25519.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_checkpoint_replay_ed25519.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_fork_adoption.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_llama2_topk_sampling.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_snapshot_fork_supply.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_layer_norm_stability.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_snapshot_supply.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_llama2_load_validation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_snapshot_fork_time_policy.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_rope_head_reuse.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_proposal_batch_time_policy.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_top_p_sort.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_snapshot_range_time_policy.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_mixed_finite.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_time_policy.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_replay_headers.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_replay_bindings.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_replay_endpoint.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_llama2_output_validation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_snapshot_range.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_fork_anchor.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_fork_current_anchor.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_anchored_fork.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_proven_fork.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_checkpoint_finality.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_segmented_finality.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_segmented_range.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_segmented_fork_paths.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_finality_certificate.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_certified_adoption.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_rotation_consumption.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_epoch_finality_advance.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_epoch_rotation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_validator_state_fork.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_validator_rotation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_top_p_stability.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_proposal_batch.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_proposal_preflight.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_proposal_state.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_replay_state.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_reorg_depth.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_dense_oracle.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_softmax_stability.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_silu_stability.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_attention_finite.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_linear_rows.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_dense_accumulation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_transformer_finite.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_last_logits_stability.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_greedy_argmax.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_argmax_finite.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_proposal.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_rmsnorm_stability.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_rmsnorm_weighted_tails.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_header_work.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_slice_bounds.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_snapshot_fork.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_scoring.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_q8_quantize_validation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_snapshot_replay.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_llama2_continuation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_snapshot.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_logprob_stability.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_llama2_scoring.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_mom_register_cmpxchg.py
    python3 tools/test_dinnerbell_widen_exact.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_dinnerbell_widen.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_dinnerbell_round.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_llama2_candidates.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_log_probabilities.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_llama2_decoder_validation.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    python3 tools/test_chain_journal_recovery.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
    ;;
  *) echo "Usage: bash tools/ci_check.sh inventory|proof" >&2; exit 2 ;;
esac
