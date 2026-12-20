#ifndef NODO_CONFIG_GENESIS_DOCUMENT_CODEC_HPP
#define NODO_CONFIG_GENESIS_DOCUMENT_CODEC_HPP

#include "config/NetworkParameters.hpp"

#include <filesystem>
#include <string>

namespace nodo::config {

/*
 * GenesisDocumentCodec reads and writes the operator genesis document: the
 * file that carries a network's genesis when that genesis is not built into
 * the binary (see GenesisRegistry::requiresOperatorGenesis).
 *
 * The operator supplies public keys, ownership and exact allocations of
 * both locked and liquid coins. Quorum, fee rules and limits come from the
 * code-defined profile matching the declared chain and protocol version.
 *
 * Decoding is strict: unknown fields, missing fields, non-canonical hex,
 * malformed addresses, and duplicate entries are rejected.
 */
class GenesisDocumentCodec {
public:
  static constexpr const char *VERSION = "NODO_GENESIS_DOCUMENT_V3";
  static constexpr const char *HISTORICAL_VERSION = "NODO_GENESIS_DOCUMENT_V2";

  // Serializes the genesis without judging it; decode() is the validator.
  // Throws std::invalid_argument if a field cannot be represented in the
  // document format (for example an empty memo).
  static std::string encode(const GenesisConfig &genesis);

  // Throws std::invalid_argument on any malformed or inconsistent document.
  static GenesisConfig decode(const std::string &contents);
  static GenesisConfig decodeHistorical(const std::string &contents,
                                        const crypto::Hash256 &pinnedGenesis);

  // Reads and decodes a genesis document file.
  // Throws std::invalid_argument or std::runtime_error on failure.
  static GenesisConfig loadFile(const std::filesystem::path &path);

private:
  static GenesisConfig read(const std::string &contents, bool historical);
};

} // namespace nodo::config

#endif
