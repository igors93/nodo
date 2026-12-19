#include "FuzzSupport.hpp"

#include "crypto/OutofProcessSigner.hpp"
#include "node/FinalizationJournal.hpp"
#include "node/history/HistoryPruningEngine.hpp"

namespace {
using namespace nodo;

// Finalization and signer metadata use text files that accept different field
// orders and line endings. Their canonical output must preserve every value.
void checkFinalization(const std::string &text) {
  using Journal = node::FinalizationJournal;
  const auto parsed = fuzz::decode("FinalizationJournal::fromFileContents", [&] {
    return Journal::fromFileContents(text);
  });
  if (!parsed) {
    return;
  }
  // This part is normally reached only after confirming publication. Exercise
  // it without a manifest, mempool, filesystem or recovery operation.
  const auto ids = fuzz::decode("FinalizationJournal::transactionIds", [&] {
    return parsed->transactionIds();
  });
  if (!ids) {
    return;
  }
  const auto encoded = Journal::serialize(parsed->targetHeight, parsed->targetHash,
                                          parsed->targetStateRoot, *ids);
  const auto again = Journal::fromFileContents(encoded);
  fuzz::require(again.targetHeight == parsed->targetHeight &&
                    again.targetHash == parsed->targetHash &&
                    again.targetStateRoot == parsed->targetStateRoot &&
                    again.transactionIds() == *ids,
                "FinalizationJournal::fromFileContents", "changed commit target or IDs");
}

void checkWatermarks(const std::string &text) {
  using State = crypto::SignerWatermarks;
  const auto parsed = fuzz::decode("SignerWatermarks::fromFileContents", [&] {
    return State::fromFileContents(text);
  });
  if (parsed) {
    fuzz::require(State::fromFileContents(parsed->toFileContents()) == *parsed,
                  "SignerWatermarks::fromFileContents", "changed signer state");
  }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = nodo::fuzz::select(data, size, 3);
  if (!input || input->size > (1U << 20U) + 1) {
    return 0;
  }
  const auto text = input->text();
  switch (input->selector) {
  case 0:
    checkFinalization(text);
    break;
  case 1:
    nodo::fuzz::canonical(
        "PruningJournal::fromFileContents", text,
        [&] { return nodo::node::PruningJournal::fromFileContents(text); },
        [](const auto &journal) { return journal.toFileContents(); });
    break;
  case 2:
    checkWatermarks(text);
    break;
  }
  return 0;
}
