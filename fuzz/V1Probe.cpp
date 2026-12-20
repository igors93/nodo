#include "consensus/V1ConsensusFormalModel.hpp"
#include "consensus/V1ProposalAdmission.hpp"
#include "consensus/V1Execution.hpp"
#include "economics/V1ResourceFee.hpp"

#include <chrono>
#include "crypto/Hex.hpp"
#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1EncodingPrimitives.hpp"

#include <array>
#include <exception>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using Codec = nodo::serialization::V1CanonicalCodec;
using Bytes = std::vector<unsigned char>;

Bytes readObject() {
  std::string hex;
  if (!(std::cin >> hex)) {
    throw std::invalid_argument("missing conformance input");
  }
  return nodo::crypto::hexDecode(hex);
}

// Cross-check a locally executed epoch settlement (scripts/check_v1_capacity.py).
// The parent and child share the last epoch's frozen set.
int settlement() {
  using Admission = nodo::consensus::V1ProposalAdmission;
  const auto genesis = Codec::decodeGenesis(readObject());
  const auto parent = Codec::decodeHeader(readObject());
  const auto members = Codec::decodeValidatorSet(readObject());
  const auto schedule = std::get<Codec::ProposerScheduleStateValue>(
      Codec::decodeStateValue(12, Bytes(32), readObject()));
  const auto parameters = Codec::decodeParameterSet(readObject());
  auto admission = Admission::create(
      {genesis.chainId, Codec::hashGenesis(genesis), genesis.ruleSetHash,
       genesis.genesisTime, parent, members, members, parameters, schedule});
  if (!admission || members.entries.size() != 9619) {
    throw std::invalid_argument("invalid maximum settlement context");
  }
  const auto proposal = readObject();
  const auto accepted = admission->admit(proposal);
  if (accepted.outcome != Admission::Outcome::ADMITTED ||
      accepted.parentSigners.size() != members.entries.size()) {
    throw std::invalid_argument("maximum settlement admission failed: " +
                                std::string(Admission::name(accepted.outcome)));
  }
  const auto p = Codec::decodeProposal(proposal);
  const auto a = Codec::decodeFinalizedArtifact(readObject());
  if (p.header != a.header || p.body != a.body || p.parentQc != a.parentQc ||
      a.finalQc.votes.size() != members.entries.size() ||
      !Codec::verifyQuorumCertificate(a.finalQc, members) ||
      a.body.transactions.size() != 1 ||
      !Codec::verifyTransactionSignature(a.body.transactions.front()) ||
      a.header.bodyBytes != parameters.maxBlockBytes ||
      a.receipts.empty() || a.receipts.back().postStateRoot != a.header.stateRoot ||
      Codec::validateBlockCapacity(parameters, a.body, a.receipts, 9619,
                                   std::array<std::uint32_t, 1>{1}) !=
          a.header.resourceUnits) {
    throw std::invalid_argument("inconsistent finalized settlement");
  }
  // Re-signing the proposal around an invalid certificate must not hit
  // the cache entry for the previously authenticated parent.
  if (admission->admit(readObject()).outcome != Admission::Outcome::B_QC) {
    throw std::invalid_argument("altered parent certificate was not rejected");
  }
  using Engine = nodo::consensus::V1Execution;
  using Clock = std::chrono::steady_clock;
  const auto electorate = Codec::decodeValidatorSet(readObject());
  std::size_t count = 0;
  if (!(std::cin >> count) || count == 0 || count > 100000)
    throw std::invalid_argument("invalid maximum settlement parent size");
  std::vector<Codec::StateLeaf> checkpoint;
  checkpoint.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    checkpoint.push_back(Codec::decodeStateLeaf(readObject()));
  }
  const auto initial = Engine::State::restore(checkpoint);
  const auto length = parameters.epochLengthBlocks;
  const auto price = nodo::economics::V1ResourceFee::nextBaseFee(
      parent.baseFeePerUnit, parent.resourceUnits, parameters.maxBlockUnits, parameters.feePerUnit);
  if (initial.root() != parent.stateRoot || price != p.header.baseFeePerUnit ||
      initial.active != members || !length)
    throw std::invalid_argument("maximum settlement pre-state or price mismatch");
  Engine::History history{{1, electorate}, {(p.header.height - 1) / length, members}};
  std::vector<Engine::Offense> offenses;
  for (const auto &proof : p.body.evidence) {
    const auto first = Codec::decodeSignedProposalHeader(proof.firstSignedObject);
    history.try_emplace((first.header.height - 1) / length, members);
    if (!Codec::verifyObjectSignatures(Codec::encodeEvidence(proof),
          [&](std::uint64_t h) { return &history.at((h - 1) / length); }))
      throw std::invalid_argument("invalid settlement evidence");
    offenses.push_back({Codec::hashEvidence(proof), first.proposer, first.header.height, proof.kind});
  }
  auto inputs = p.body;
  inputs.systemRecords.clear();
  const auto start = Clock::now();
  const auto produced = Engine::build(initial, history, genesis, p.header,
                                       inputs, accepted.parentSigners, offenses);
  const auto middle = Clock::now();
  const auto replay = Engine::run(initial, history, genesis, a.header,
                                   a.body, accepted.parentSigners, offenses);
  const auto end = Clock::now();
  if (initial.root() != parent.stateRoot || produced.state.root() != a.header.stateRoot ||
      replay.state.root() != a.header.stateRoot || produced.receipts != a.receipts ||
      replay.receipts != a.receipts || produced.records != a.body.systemRecords ||
      replay.records != a.body.systemRecords || produced.units != a.header.resourceUnits ||
      replay.units != a.header.resourceUnits || produced.state.leaves() != replay.state.leaves())
    throw std::invalid_argument("native maximum settlement differs from oracle");
  using Millis = std::chrono::duration<double, std::milli>;
  std::cout << "Native settlement from " << checkpoint.size() << " leaves, "
            << members.entries.size() << " validators, " << offenses.size() << " proofs, "
            << replay.receipts.size() << " receipts. Build " << Millis(middle - start).count()
            << " ms, replay " << Millis(end - middle).count() << " ms.\n";
  std::cout << "Verified proposal, parent and final certificates, receipts and "
            << a.header.resourceUnits << " units.\n";
  return 0;
}

// Replace domain 12 in the supplied post-execution leaves with the bytes
// produced by C++. Return the recomputed full state root to the two engines.
void checkStateRoot(const Bytes &schedule) {
  using Encoding = nodo::serialization::V1EncodingPrimitives;
  std::size_t count = 0;
  if (!(std::cin >> count)) {
    throw std::invalid_argument("missing leaf count");
  }
  if (count == 0) {
    return; // Standalone arithmetic case.
  }
  std::vector<Bytes> leaves;
  bool found = false;
  for (std::size_t i = 0; i < count; ++i) {
    auto leaf = Codec::decodeStateLeaf(readObject());
    if (leaf.domain == 12) {
      if (found) {
        throw std::invalid_argument("duplicate schedule");
      }
      found = true;
      leaf.valueBytes = schedule;
      leaf.decodedValue = Codec::decodeStateValue(12, leaf.key, schedule);
    }
    leaves.push_back(Codec::encodeStateLeaf(leaf));
  }
  if (!found) {
    throw std::invalid_argument("missing schedule");
  }
  std::cout << ' ' << Encoding::hex(Encoding::merkleRoot("state", leaves));
}

// One frozen pre-state per line. Replay each finalizing round independently
// from that checkpoint, including after complete cycles of timeouts.
int schedules() {
  using Schedule = nodo::consensus::V1WeightedProposerSchedule;
  auto validators = [](const Codec::ValidatorSet &set) {
    std::vector<Schedule::Validator> result;
    for (const auto &entry : set.entries) {
      result.push_back({entry.validatorId, entry.weight});
    }
    return result;
  };
  std::uint64_t length = 0;
  while (std::cin >> length) {
    const auto current = Codec::decodeValidatorSet(readObject());
    const auto before = readObject();
    const auto leaf = std::get<Codec::ProposerScheduleStateValue>(
        Codec::decodeStateValue(12, Bytes(32), before));
    const auto next = Codec::decodeValidatorSet(readObject());
    std::vector<Schedule::Priority> priorities;
    for (const auto &entry : leaf.entries) {
      priorities.push_back(entry.priority);
    }
    const auto state = Schedule::restore(
        length, leaf.lastFinalizedHeight, Codec::hashValidatorSet(current),
        validators(current), priorities);
    if (!state || state->stateValueBytes() != before) {
      throw std::invalid_argument("schedule does not match current set");
    }
    const auto height = state->nextHeight();
    std::optional<Schedule::NextSet> change;
    if (height % length == 0 || current != next) {
      change = Schedule::NextSet{Codec::hashValidatorSet(next), validators(next)};
    }
    const auto n = current.entries.size();
    using Model = nodo::consensus::V1ConsensusFormalModel;
    std::optional<Model::State> model;
    if (n <= Model::kMaxValidators) {
      Model::ModelConfig config;
      config.roundCount = Model::kMaxRounds;
      for (std::size_t i = 0; i < n; ++i) {
        config.validators.push_back({current.entries[i].weight, false, priorities[i]});
      }
      model = Model::initialState(config);
      if (!model) {
        throw std::invalid_argument("model rejected schedule");
      }
    }
    std::vector<Schedule::Digest> order;
    for (std::size_t i = 0; i < n; ++i) {
      const auto id = state->proposer(height, i).value();
      order.push_back(id);
      std::cout << (i ? "," : "") << nodo::crypto::hexEncode(id.data(), id.size());
    }
    Bytes after;
    auto check = [&](std::uint64_t round) {
      auto branch = *state;
      const auto signer = order[round % n];
      if ((model && current.entries.at(model->proposer(round).value()).validatorId != signer) ||
          branch.proposer(height, round) != signer ||
          !branch.finalize(height, round, signer, change)) {
        throw std::invalid_argument("incorrect fallback or invalid transition");
      }
      if (after.empty()) {
        after = branch.stateValueBytes();
      } else if (after != branch.stateValueBytes()) {
        throw std::invalid_argument("finalizing round changed domain 12");
      }
    };
    for (std::size_t i = 0; i < 2 * n + 2; ++i) {
      check(i);
    }
    check(std::numeric_limits<std::uint64_t>::max());
    std::cout << ' ' << nodo::crypto::hexEncode(after);
    checkStateRoot(after);
    std::cout << '\n';
  }
  return std::cin.eof() ? 0 : 2;
}

} // namespace

// Prints the C++ codec's decision for each "<schema> <hex>" line of standard
// input, so scripts/verify_v1_vectors.py can compare it with its own decoder.
// "-" is the empty input.
int main(int argc, char **argv) {
  if (argc > 1) {
    try {
      if (argc == 2 && std::string(argv[1]) == "--settlement") {
        return settlement();
      }
      if (argc == 2 && std::string(argv[1]) == "--schedule") {
        return schedules();
      }
      return 2;
    } catch (const std::exception &e) {
      std::cerr << e.what() << '\n';
      return 1;
    }
  }
  const std::map<std::string, std::function<void(const Bytes &)>> decoders{
      {"top_level", [](const Bytes &raw) { (void)Codec::decodeTopLevel(raw); }},
      {"state_leaf",
       [](const Bytes &raw) { (void)Codec::decodeStateLeaf(raw); }},
      {"system_record",
       [](const Bytes &raw) { (void)Codec::decodeSystemRecord(raw); }},
      {"peer_record",
       [](const Bytes &raw) { (void)Codec::decodeSignedPeerRecord(raw); }},
  };

  std::string schema;
  std::string hex;
  while (std::cin >> schema >> hex) {
    const auto decoder = decoders.find(schema);
    if (decoder == decoders.end()) {
      std::cerr << "unknown schema: " << schema << "\n";
      return 2;
    }
    const Bytes raw = hex == "-" ? Bytes{} : nodo::crypto::hexDecode(hex);
    try {
      decoder->second(raw);
      std::cout << "accept\n";
    } catch (const std::exception &) {
      std::cout << "reject\n";
    }
  }
  return 0;
}
