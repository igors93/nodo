#ifndef NODO_TESTS_COMMON_V1_PROPOSAL_CONTEXT_HPP
#define NODO_TESTS_COMMON_V1_PROPOSAL_CONTEXT_HPP

#include "VectorFile.hpp"
#include "consensus/V1ProposalAdmission.hpp"

namespace nodo::test::v1 {

// Read the published history independently of the proposal under test.
inline consensus::V1ProposalAdmission::Context proposalContext(const VectorRecord &v) {
  using Admission = consensus::V1ProposalAdmission;
  using Codec = Admission::Codec;
  using Digest = Admission::Digest;
  Admission::Context c;
  c.chainId = v.text("chain_id");
  c.genesisHash = v.array<Digest>("genesis_hash_hex");
  c.ruleSetHash = v.array<Digest>("rule_set_hash_hex");
  c.genesisTime = static_cast<std::int64_t>(v.number("genesis_time"));
  if (!v.text("parent_header_hex").empty()) {
    c.parent = Codec::decodeHeader(v.bytes("parent_header_hex"));
  }
  if (!v.text("parent_set_hex").empty()) {
    c.parentValidators = Codec::decodeValidatorSet(v.bytes("parent_set_hex"));
  }
  c.validators = Codec::decodeValidatorSet(v.bytes("active_set_hex"));
  c.parameters = Codec::decodeParameterSet(v.bytes("parameters_hex"));
  c.schedule = std::get<Codec::ProposerScheduleStateValue>(
      Codec::decodeStateValue(12, Bytes(32, 0), v.bytes("schedule_hex")));
  return c;
}

} // namespace nodo::test::v1

#endif
