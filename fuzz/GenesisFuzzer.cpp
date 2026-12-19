#include "FuzzSupport.hpp"
#include "V1Checks.hpp"

#include "config/GenesisDocumentCodec.hpp"
#include "serialization/KeyValueFileCodec.hpp"

#include <string>
#include <utility>

// Genesis documents are distributed out of band and read from disk before any
// other trust exists, so both the operator document and the v1 object count as
// untrusted input.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  using namespace nodo;
  const auto input = fuzz::select(data, size, 4);
  if (!input.has_value()) {
    return 0;
  }
  switch (input->selector) {
  case 0: {
    const auto genesis =
        fuzz::decode("GenesisDocumentCodec::decode", [&] {
          return config::GenesisDocumentCodec::decode(input->text());
        });
    if (!genesis.has_value()) {
      break;
    }
    // Line endings may differ, so the check is on the canonical document: it
    // must decode again to the same chain identity.
    fuzz::require(genesis->isValid(), "GenesisDocumentCodec::decode",
                  "an accepted genesis must be valid");
    const std::string document = config::GenesisDocumentCodec::encode(*genesis);
    const auto again = fuzz::canonical(
        "GenesisDocumentCodec::encode", document,
        [&] { return config::GenesisDocumentCodec::decode(document); },
        [](const auto &value) {
          return config::GenesisDocumentCodec::encode(value);
        });
    fuzz::require(again.has_value() &&
                      again->deterministicId() == genesis->deterministicId(),
                  "GenesisDocumentCodec::decode",
                  "the genesis identity must survive re-encoding");
    break;
  }
  case 1:
    fuzz::checkV1TopLevel(input->bytes(),
                          serialization::V1CanonicalCodec::Kind::GENESIS);
    break;
  case 3: {
    const auto pin = crypto::Hash256::fromHex(
        "68ab3d70b3f42ff514aa3f4ccbebfed8cf4d4b6884872b50b4c079f7e1c265d1").value();
    const auto value = fuzz::decode("GenesisDocumentCodec::decodeHistorical", [&] {
      return config::GenesisDocumentCodec::decodeHistorical(input->text(), pin);
    });
    if (value) {
      const auto document = config::GenesisDocumentCodec::encode(*value);
      fuzz::canonical("Historical genesis document", document,
                      [&] { return config::GenesisDocumentCodec::decodeHistorical(document, pin); },
                      [](const auto &v) { return config::GenesisDocumentCodec::encode(v); });
    }
    break;
  }
  default:
    (void)fuzz::decode("KeyValueFileCodec::parse", [&] {
      return serialization::KeyValueFileCodec::parse(input->text(), "V");
    });
    break;
  }
  return 0;
}
