#ifndef NODO_ECONOMICS_V1_RESOURCE_FEE_HPP
#define NODO_ECONOMICS_V1_RESOURCE_FEE_HPP

#include <cstdint>
#include <optional>
#include <span>

namespace nodo::economics {

// Checked reference for the future v1 consensus resource and fee rules.
// Inputs must come from a validated typed v1 codec and deterministic execution;
// this is not a compatibility adapter for the nodo/0.7 fee split.
class V1ResourceFee {
public:
  struct Parameters {
    std::uint32_t maxTxBytes;
    std::uint32_t maxBlockBytes;
    std::uint64_t maxTxUnits;
    std::uint64_t maxBlockUnits;
    std::uint64_t feeBase;
    std::uint64_t feePerUnitFloor;
  };

  struct TransactionWork {
    std::uint8_t type;
    std::uint32_t transactionBytes;
    std::uint32_t receiptBytes;
    std::uint32_t inputLots;
    std::uint32_t newLots;
    std::uint32_t effectIds;
  };

  struct SystemRecordWork {
    std::uint32_t nestedRecordBytes;
    std::uint32_t receiptBytes;
    std::uint32_t effectIds;
  };

  // ADR 0009. Top-level objects lose an eight-byte prefix and gain a
  // four-byte length when nested. Records have no top-level prefix.
  static constexpr std::uint32_t kMaxTransactionsPerBlock = 4096;
  static constexpr std::uint32_t kMaxEvidencePerBlock = 32;
  static constexpr std::uint32_t kMaxSystemRecordsPerBlock = 4096;
  static constexpr std::uint32_t kMaxAccountedValidators = 9'619;
  static constexpr std::uint32_t kMaxTxBytes = 262'144;
  static constexpr std::uint32_t kMaxBodyBytes = 1'048'576;
  static constexpr std::uint32_t kMaxEvidenceBytes = 8 + 1 + 2 * (4 + 721);
  static constexpr std::uint32_t kBodyFramingBytes = 8 + 3 * 4;
  static constexpr std::uint32_t kRecordBytes = 4 + 1 + 32 + 32 + 4 + 32;
  static constexpr std::uint32_t kUpgradeRecordBytes =
      kRecordBytes - 32 + (2 * 2 + 5 * 32 + 1);
  static constexpr std::uint32_t kMaxEpochRecords = 128 + 1 + 1 + 2;
  static constexpr std::uint32_t kReservedRegularRecords =
      kMaxEpochRecords + kMaxEvidencePerBlock;
  // One input and the longest typed payload on a 64-byte chain ID.
  static constexpr std::uint32_t kMinTxBytes = 181 + 64 + 32 + 45 + 106;
  static constexpr std::uint32_t kBodyOverhead =
      kBodyFramingBytes + kReservedRegularRecords * kRecordBytes +
      kMaxEvidencePerBlock * (kMaxEvidenceBytes - 4) + kUpgradeRecordBytes - 4;

  static constexpr std::uint32_t kMaxEffects = 256;
  static constexpr std::uint32_t kMaxInputLots = 128;
  static constexpr std::uint32_t kMaxNewLots = 2;
  static constexpr std::uint32_t kEmptyReceiptBytes = 92;
  static constexpr std::uint32_t kSystemReceiptBytes = kEmptyReceiptBytes + 32;
  static constexpr std::uint32_t kMaxUserReceiptBytes =
      kEmptyReceiptBytes + 32 * kMaxEffects;
  static constexpr std::uint32_t kReservedNestedReceipts =
      (kReservedRegularRecords + 1) * (kSystemReceiptBytes - 4) +
      kMaxUserReceiptBytes - 4;
  // Reserve the worst-case header, both complete QCs, envelope and a
  // singleton range reply, independent of which valid certificates arrive.
  static constexpr std::uint32_t kMaxBodyAndNestedReceipts =
      4'194'304 - 262 - 8 - 569 - 2 * 1'048'576;

  static constexpr std::uint64_t kSignatureUnits = 1024;
  static constexpr std::uint64_t kInputLotUnits = 128;
  static constexpr std::uint64_t kNewLotUnits = 256;
  static constexpr std::uint64_t kEffectUnits = 64;
  static constexpr std::uint64_t kValidatorUnits = 128;
  static constexpr std::uint64_t kEvidenceOverhead = 2 * kSignatureUnits + 512;
  static constexpr std::uint64_t kMaxSurcharge = 1536;
  static constexpr std::uint64_t kTxUnitOverhead =
      kMaxUserReceiptBytes + kSignatureUnits + kInputLotUnits * kMaxInputLots +
      kNewLotUnits * kMaxNewLots + kEffectUnits * kMaxEffects + kMaxSurcharge;
  static constexpr std::uint64_t kRecordUnits =
      kRecordBytes + kSystemReceiptBytes + kSignatureUnits + kEffectUnits;
  static constexpr std::uint64_t kReservedUnits =
      kReservedRegularRecords * kRecordUnits +
      kMaxEvidencePerBlock * (kMaxEvidenceBytes + kEvidenceOverhead) +
      (kRecordUnits + kUpgradeRecordBytes - kRecordBytes) +
      kValidatorUnits * kMaxAccountedValidators;
  static constexpr std::uint64_t kMinBlockUnits = 5'000'000;
  static constexpr std::uint64_t kMaxBlockUnits = 16'777'216;
  static constexpr std::uint64_t kMaxTxUnits = 4'194'304;

  static bool validParameters(const Parameters &parameters);
  static bool fitsFinalizedArtifact(std::uint64_t bodyBytes,
                                    std::uint64_t nestedReceiptBytes);
  static std::optional<std::uint64_t>
  transactionUnits(const Parameters &parameters, const TransactionWork &work);
  static std::optional<std::uint64_t> evidenceUnits(std::uint32_t evidenceBytes);
  static std::optional<std::uint64_t>
  systemRecordUnits(const SystemRecordWork &work);
  // Pass max(old set count, next set count) at an epoch boundary.
  static std::optional<std::uint64_t>
  livenessRecordUnits(const SystemRecordWork &work,
                      std::uint32_t accountedValidators);
  // Sum already metered work. The codec checks receipt space and mandatory
  // record structure against the locally executed body before using this.
  static std::optional<std::uint64_t> blockUnits(
      const Parameters &parameters, std::uint32_t bodyBytes,
      std::span<const std::uint64_t> transactions,
      std::span<const std::uint64_t> evidence,
      std::span<const std::uint64_t> systemRecords);
  static std::optional<std::uint64_t> nextBaseFee(
      std::uint64_t parentBaseFee, std::uint64_t parentUsedUnits,
      std::uint64_t parentMaxBlockUnits, std::uint64_t childFloor);
  static std::optional<std::uint64_t>
  minimumFee(const Parameters &parameters, std::uint64_t baseFeePerUnit,
             std::uint64_t transactionUnits);

  // The development codec uses the same numbered transaction types.
  static std::optional<std::uint64_t> typeSurcharge(std::uint8_t type);
};

} // namespace nodo::economics

#endif
