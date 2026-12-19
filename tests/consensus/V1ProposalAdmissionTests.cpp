#include "../common/TestFramework.hpp"
#include "../common/VectorFile.hpp"

#include "consensus/V1ConsensusFormalModel.hpp"
#include "consensus/V1ProposalAdmission.hpp"
#include "serialization/V1CanonicalCodec.hpp"

#include <algorithm>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

// Decides docs/spec/v1-proposal-vectors.json, which is generated without any
// C++ code, with the node's reference admission (roadmap 1.9 and 1.16).
namespace {

using Admission = nodo::consensus::V1ProposalAdmission;
using Codec = Admission::Codec;
using Digest = Codec::Digest;
using Outcome = Admission::Outcome;
using nodo::test::Bytes;
using nodo::test::require;
using nodo::test::VectorFile;
using nodo::test::VectorRecord;

bool decodes(const Bytes &raw) {
  try {
    (void)Codec::decodeTopLevel(raw);
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

std::vector<std::string> hex(const std::vector<Digest> &ids) {
  std::vector<std::string> result;
  for (const auto &id : ids) {
    result.push_back(nodo::serialization::V1EncodingPrimitives::hex(id));
  }
  return result;
}

Admission::Context context(const VectorRecord &v) {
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

void testPublishedDecisions(const VectorFile &file) {
  std::map<std::string, Admission::Context> contexts;
  for (const auto &v : file.section("contexts", 7)) {
    const auto &entry =
        contexts.emplace(v.text("name"), context(v)).first->second;
    require(Admission::create(entry).has_value() == (v.number("usable") == 1),
            "context " + v.text("name"));
  }

  std::set<std::string> outcomes;
  std::set<std::string> candidates;
  for (const auto &v : file.section("proposals", 53)) {
    const auto &name = v.text("name");
    const Bytes raw = v.bytes("bytes_hex");
    require(decodes(raw) == (v.number("decodes") == 1),
            "object-level decision of " + name);
    auto admission = Admission::create(contexts.at(v.text("context")));
    const auto result = admission ? admission->admit(raw) : Admission::Result{};
    const std::string outcome =
        admission ? std::string(Admission::name(result.outcome)) : "CONTEXT";
    require(outcome == v.text("outcome"),
            name + ": " + outcome + ", expected " + v.text("outcome"));
    outcomes.insert(outcome);
    if (outcome != "ADMITTED") {
      require(result.parentSigners.empty() && result.time == 0,
              name + " leaked execution inputs");
      continue;
    }
    require(hex({result.blockId}).front() == v.text("block_id_hex") &&
                result.time == static_cast<std::int64_t>(v.number("time")) &&
                hex(result.parentSigners) == v.lists.at("parent_signers_hex"),
            "admitted inputs of " + name);
    if (v.text("context") == "epoch_interior") {
      candidates.insert(v.text("block_id_hex"));
    }
  }
  require(outcomes.size() == 11 && candidates.size() == 6,
          "every outcome and each alternative certificate is covered");
}

// The same proposals through one validator: caching must not change anything.
void testCertificateCache(const VectorFile &file) {
  const auto &contexts = file.section("contexts", 7);
  const auto interior =
      std::find_if(contexts.begin(), contexts.end(), [](const auto &v) {
        return v.text("name") == "epoch_interior";
      });
  auto admission = Admission::create(context(*interior));
  require(admission.has_value(), "the interior context is usable");
  for (int pass = 0; pass < 2; ++pass) {
    for (const auto &v : file.section("proposals", 53)) {
      if (v.text("context") != "epoch_interior") {
        continue;
      }
      const auto result = admission->admit(v.bytes("bytes_hex"));
      require(Admission::name(result.outcome) == v.text("outcome"),
              "a warm cache changed " + v.text("name"));
      require(admission->cachedParentCertificates() <=
                  Admission::kMaxCachedParentCertificates,
              "alternative certificates must not grow the cache");
    }
  }
  require(admission->cachedParentCertificates() ==
              Admission::kMaxCachedParentCertificates,
          "six valid certificates fill the bounded cache");

  // A failed certificate is never stored, whatever was verified before it.
  auto fresh = Admission::create(context(*interior));
  for (const auto &v : file.section("proposals", 53)) {
    if (v.text("context") == "epoch_interior" && v.text("outcome") == "B_QC") {
      require(fresh->admit(v.bytes("bytes_hex")).outcome == Outcome::B_QC &&
                  fresh->cachedParentCertificates() == 0,
              "an unauthenticated certificate reached the cache");
    }
  }
}

// The object gate must resolve each certificate at its own height.
void testHistoricalSetsInObjectGate(const VectorFile &file) {
  const auto &contexts = file.section("contexts", 7);
  const auto edge =
      std::find_if(contexts.begin(), contexts.end(),
                   [](const auto &v) { return v.text("name") == "epoch_start"; });
  const auto c = context(*edge);
  const auto history = [&](std::uint64_t height) {
    return height == 1440   ? &c.parentValidators
           : height == 1441 ? &c.validators
                            : nullptr;
  };
  const auto withoutParent = [&](std::uint64_t height) {
    return height == 1441 ? &c.validators : nullptr;
  };
  const auto verify = [](const Bytes &raw, const Codec::ValidatorSetAt &sets) {
    return Codec::verifyCanonicalObjectForStage(Codec::PipelineStage::VOTING,
                                                raw, sets);
  };
  std::size_t checked = 0;
  for (const auto &v : file.section("proposals", 53)) {
    const auto &name = v.text("name");
    if (name != "boundary_old_set" && name != "boundary_reproposal" &&
        name != "boundary_new_set" && name != "boundary_rotated_key") {
      continue;
    }
    const Bytes raw = v.bytes("bytes_hex");
    require(verify(raw, history) == (v.text("outcome") == "ADMITTED"),
            "certificates use their own heights in " + name);
    require(!verify(raw, withoutParent),
            "an unknown parent set must fail closed in " + name);
    ++checked;
  }
  require(checked == 4, "boundary cases are present");
}

// Project the signed 1.16 trace into a concrete two-round model execution.
// The fixture omits local timeouts, so choose nil precommits in round zero.
void checkModelTrace(const Admission::Context &history,
                     const Codec::Proposal &created, const Codec::Proposal &again,
                     const Codec::QuorumCertificate &pv,
                     const Codec::QuorumCertificate &pc) {
  using Model = nodo::consensus::V1ConsensusFormalModel;
  using Kind = Model::Kind;
  constexpr auto value = Model::BlockId::VALID_B1;
  const auto &members = history.validators.entries;
  Model::ModelConfig config;
  config.roundCount = 2;
  for (std::size_t i = 0; i < members.size(); ++i) {
    config.validators.push_back({members[i].weight, false,
                                 history.schedule.entries.at(i).priority});
  }
  auto s = Model::initialState(config).value();
  const auto primary = s.proposer(0).value();
  const auto backup = s.proposer(1).value();
  require(members[primary].validatorId == created.proposer &&
              members[backup].validatorId == again.proposer &&
              created.body == again.body && created.parentQc == again.parentQc &&
              again.validPrevoteQc == pv && again.validRound == 0 &&
              Codec::verifySignedProposalHeader(Codec::signedProposalHeader(created),
                                                members[primary]) &&
              Codec::verifySignedProposalHeader(Codec::signedProposalHeader(again),
                                                members[backup]) &&
              Codec::verifyQuorumCertificate(pv, history.validators) &&
              Codec::verifyQuorumCertificate(pc, history.validators),
          "authenticated envelopes and QCs must use the modeled signers");
  const auto take = [&](Model::Event event) {
    require(Model::apply(s, config, event) &&
                Model::checkInvariants(s, config) == Model::InvariantViolation::NONE,
            "disabled or unsafe event in signed proposal trace");
  };
  take({Kind::SignProposal, primary, 0, value});
  take({Kind::SendProposal, primary, 0, value});
  for (std::size_t i = 0; i < members.size(); ++i) {
    take({Kind::ReceiveProposal, i, 0, value});
    take({Kind::Prevote, i, 0, value});
    take({Kind::SendPrevote, i, 0, value});
    take({Kind::PrecommitTimeout, i});
    take({Kind::SendPrecommit, i, 0, Model::BlockId::NIL});
    take({Kind::Advance, i});
  }
  require(Model::prevoteSignerWeight(s, config, 0, value) == pv.signedWeight,
          "round-zero signer weight");
  take({Kind::ReceivePrevoteQc, backup, 0, value});
  take({Kind::Observe, backup, 0, value});
  const auto witness = Model::postGstPath(s, config);
  require(witness.has_value(), "round-one continuation");
  for (const auto &event : witness->path) {
    take(event);
  }
  require(s == witness->finalState &&
              s.proposals.back() == Model::Proposal{
                  1, static_cast<std::uint8_t>(backup), value, 0} &&
              Model::precommitSignerWeight(s, config, 1, value) == pc.signedWeight &&
              std::all_of(s.validators.begin(), s.validators.end(),
                          [](const auto &v) {
                            return v.decided == value && v.decidedRound == 1;
                          }),
          "the signed block ID remains the decision through a new proposer");
}

void testRoundTrace(const VectorFile &file) {
  std::map<std::string, Codec::TopLevelObject> objects;
  std::string value;
  for (const auto &v : file.section("round_trace", 10)) {
    const Bytes raw = v.bytes("bytes_hex");
    require(decodes(raw) == (v.number("valid") == 1),
            "round trace " + v.text("name"));
    if (v.number("valid") == 1) {
      objects.emplace(v.text("name"), Codec::decodeTopLevel(raw));
    }
    if (v.text("name") == "new_value") {
      value = v.text("block_id_hex");
    }
  }
  const auto proposal = [&](const char *name) {
    return std::get<Codec::Proposal>(objects.at(name).object);
  };
  const auto certificate = [&](const char *name) {
    return std::get<Codec::QuorumCertificate>(objects.at(name).object);
  };
  const auto created = proposal("new_value");
  const auto again = proposal("reproposal");
  const auto child = proposal("child");
  const auto prevotes = certificate("prevote_certificate");
  const auto precommits = certificate("precommit_certificate");
  const auto artifact =
      std::get<Codec::FinalizedArtifact>(objects.at("finalized").object);
  const auto id = Codec::hashHeader(created.header);
  require(hex({id}).front() == value && again.header == created.header &&
              again.proposer != created.proposer && again.round == 1 &&
              prevotes.blockId == std::optional(id) && prevotes.round == 0 &&
              precommits.blockId == std::optional(id) &&
              precommits.round == 1 && artifact.header == created.header &&
              child.header.parentId == id && child.parentQc == precommits,
          "one value must survive both proposers, both certificates and finality");
  checkModelTrace(context(file.section("contexts", 7).front()), created,
                  again, prevotes, precommits);
  const auto &offense =
      std::get<Codec::Evidence>(objects.at("second_value_in_round").object);
  const auto first = Codec::decodeSignedProposalHeader(offense.firstSignedObject);
  const auto second = Codec::decodeSignedProposalHeader(offense.secondSignedObject);
  require(first.proposer == again.proposer && second.proposer == again.proposer &&
              first.header.proposer != second.header.proposer,
          "evidence names the authorizing signer, not the creator");
}

// B_SIZE needs a body above the smallest legal limit of 64,462 bytes, which is
// too large to publish. Everything else in the proposal is valid.
void testActiveBlockLimit(const VectorFile &file) {
  auto c = context(file.section("contexts", 7).front());
  c.parameters.maxTxBytes = 428;
  c.parameters.maxBlockBytes = 64'462;
  c.parameters.maxTxUnits = 44'552;
  auto proposal = Codec::decodeProposal(
      file.section("proposals", 53).front().bytes("bytes_hex"));
  std::optional<Codec::PrivateKeyBytes> proposer;
  for (unsigned char n = 1; n <= 4; ++n) {
    Codec::PrivateKeyBytes seed{};
    seed.fill(n);
    if (Codec::deriveValidatorId(Codec::deriveEd25519PublicKey(seed)) ==
        proposal.proposer) {
      proposer = seed;
    }
  }
  require(proposer.has_value(), "the fixture is signed by a published key");

  auto admission = Admission::create(c);
  require(admission.has_value(), "the smallest parameters are admissible");
  Codec::Transaction tx = proposal.body.transactions.front();
  proposal.body.transactions.clear();
  std::size_t size = 20;
  Outcome last = Outcome::B_ENCODING;
  std::size_t admitted = 0;
  // Fill the block, then pass its limit by less than one transaction.
  while (size <= c.parameters.maxBlockBytes) {
    tx.nonce = proposal.body.transactions.size() + 1U;
    size += Codec::encodeTransaction(tx).size() - 4U;
    proposal.body.transactions.push_back(tx);
    if (size + 300U < c.parameters.maxBlockBytes) {
      continue;
    }
    auto &header = proposal.header;
    std::vector<Bytes> leaves;
    for (const auto &item : proposal.body.transactions) {
      leaves.push_back(Codec::encodeTransaction(item));
    }
    header.parameterRoot = Codec::hashParameterSet(c.parameters);
    header.bodyBytes = static_cast<std::uint32_t>(size);
    header.bodyRoot = Codec::hashBlockBody(proposal.body);
    header.txRoot =
        nodo::serialization::V1EncodingPrimitives::merkleRoot("tx", leaves);
    proposal.signature = Codec::signDomainPreimage(
        "SIGN/PROPOSAL", Codec::encodeProposalUnsignedPreimage(proposal),
        *proposer);
    last = admission->admit(Codec::encodeProposal(proposal)).outcome;
    admitted += last == Outcome::ADMITTED ? 1U : 0U;
  }
  require(admitted >= 1 && last == Outcome::B_SIZE,
          "the active limit separates the last fitting block from the next");
}

void testContextMustMatchFinalizedHistory(const VectorFile &file) {
  const auto good = context(file.section("contexts", 7).at(2));
  require(good.parent && good.parent->height == 1440 &&
              Admission::create(good).has_value(),
          "the epoch start context is usable");
  const auto refused = [&](const char *what, const auto &change) {
    auto c = good;
    change(c);
    require(!Admission::create(std::move(c)).has_value(), what);
  };
  refused("another network", [](auto &c) { c.chainId = "prod"; });
  refused("other active rules", [](auto &c) { c.ruleSetHash.fill(1); });
  refused("an announced successor",
          [](auto &c) { c.parent->nextProtocolVersion = 2; });
  refused("a stale schedule",
          [](auto &c) { --c.schedule.lastFinalizedHeight; });
  refused("a schedule for other members",
          [](auto &c) { c.schedule.entries.front().validatorId.fill(0); });
  refused("a schedule with another total",
          [](auto &c) { ++c.schedule.totalWeight; });
  refused("nonzero priority sum",
          [](auto &c) { ++c.schedule.entries.front().priority; });
  refused("excessive priority spread", [](auto &c) {
    c.schedule.entries.front().priority += c.schedule.totalWeight * 3;
    c.schedule.entries.back().priority -= c.schedule.totalWeight * 3;
  });
  auto genesis = context(file.section("contexts", 7).at(0));
  ++genesis.schedule.entries.front().priority;
  --genesis.schedule.entries.back().priority;
  require(!Admission::create(genesis),
          "genesis requires all zero priorities, even for a centered vector");
  refused("a changed historical weight",
          [](auto &c) { ++c.parentValidators.entries.front().weight; });
  refused("no further height", [](auto &c) {
    c.parent->height = std::numeric_limits<std::uint64_t>::max();
  });
  // Parameters can differ from the parent's only after an epoch boundary.
  auto interior = context(file.section("contexts", 7).at(1));
  auto midEpochChange = interior;
  ++midEpochChange.parentValidators.entries.front().weight;
  midEpochChange.parent->validatorSetRoot =
      Codec::hashValidatorSet(midEpochChange.parentValidators);
  require(!Admission::create(midEpochChange),
          "a matching pair of set commitments cannot bypass a frozen epoch");
  ++interior.parameters.feeBase;
  require(!Admission::create(interior).has_value(),
          "parameters cannot change inside an epoch");
  auto boundary = good;
  ++boundary.parameters.feeBase;
  require(Admission::create(boundary).has_value(),
          "a boundary can activate other parameters");
}

} // namespace

int main() {
  try {
    const VectorFile file(nodo::test::readSpecFile("v1-proposal-vectors.json"));
    testPublishedDecisions(file);
    testCertificateCache(file);
    testHistoricalSetsInObjectGate(file);
    testRoundTrace(file);
    testActiveBlockLimit(file);
    testContextMustMatchFinalizedHistory(file);
    std::cout << "V1 proposal admission tests passed\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "V1 proposal admission tests failed: " << error.what() << "\n";
    return 1;
  }
}
