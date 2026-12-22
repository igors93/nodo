#include "FundingFixture.hpp"
#include "FuzzSupport.hpp"

#include <memory>

// Genesis and funding evidence (roadmap 2.15): the record codec, genesis
// verification under pins taken from the input and admission to the books.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  using namespace nodo;
  using nodo::funding::Decision;
  using nodo::funding::FundingBooks;
  namespace fixture = nodo::fuzz::funding;
  const auto input = fuzz::select(data, size, 3);
  if (!input || input->size > (1U << 17U)) {
    return 0;
  }
  const fuzz::Bytes bytes = input->bytes();
  const std::span<const std::uint8_t> view(bytes);
  switch (input->selector) {
  case 0:
    fuzz::canonical(
        "FundingEvidenceCodec::decode", bytes, [&] { return fixture::Codec::decode(bytes); },
        [](const auto &value) { return fixture::Codec::encode(value.record); });
    break;
  case 1:
    fuzz::decode("FundingVerifier::verifyGenesis", [&] {
      if (view.size() < 32) {
        throw std::invalid_argument("short genesis input");
      }
      const auto genesis = view.subspan(32);
      const auto pins = fixture::selfPins(genesis, *fixture::Bytes32::fromBytes(view.first(32)));
      return nodo::funding::verifyGenesis(genesis, pins).decision == Decision::ACCEPTED;
    });
    break;
  default: {
    const auto parts = fixture::split(view);
    if (!parts) {
      break;
    }
    const auto pins = fixture::selfPins(parts->genesis, parts->control);
    const fixture::Headers headers(pins.genesisTime);
    const auto books = fuzz::decode("FundingBooks::FundingBooks", [&] {
      return std::make_shared<FundingBooks>(parts->genesis, pins, headers, std::nullopt);
    });
    if (!books) {
      break;
    }
    const auto accepted = fuzz::decode("FundingBooks::apply", [&] {
      return (*books)->apply(parts->record) == Decision::ACCEPTED;
    });
    fuzz::require(accepted.has_value(), "FundingBooks::apply", "apply must decide");
    if (*accepted) {
      fuzz::require((*books)->apply(parts->record) != Decision::ACCEPTED, "FundingBooks::apply",
                    "a record was accepted twice");
    }
    break;
  }
  }
  return 0;
}
