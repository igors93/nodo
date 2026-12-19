#include "consensus/V1ProposalAdmission.hpp"
#include "crypto/Hex.hpp"
#include "serialization/V1CanonicalCodec.hpp"

#include <array>
#include <exception>
#include <functional>
#include <iostream>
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
  std::cout << "Verified proposal, parent and final certificates, receipts and "
            << a.header.resourceUnits << " units.\n";
  return 0;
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
