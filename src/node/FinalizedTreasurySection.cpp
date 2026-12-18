#include "node/FinalizedTreasurySection.hpp"
#include "serialization/ObjectCodec.hpp"

#include <limits>
#include <sstream>
#include <utility>

namespace nodo::node {

FinalizedTreasurySection::FinalizedTreasurySection()
    : m_treasurySpendTotal(utils::Amount::fromRawUnits(0)),
      m_hasEvidence(false),
      m_valid(true),
      m_rejectionReason("") {}

FinalizedTreasurySection::FinalizedTreasurySection(
    std::vector<economics::TreasuryExecutionEvidence> executionEvidence
)
    : m_executionEvidence(std::move(executionEvidence)),
      m_treasurySpendTotal(utils::Amount::fromRawUnits(0)),
      m_hasEvidence(true),
      m_valid(false),
      m_rejectionReason("")
{
    std::int64_t runningTotal = 0;

    for (std::size_t i = 0; i < m_executionEvidence.size(); ++i) {
        const auto& ev = m_executionEvidence[i];

        if (!ev.isValid()) {
            m_rejectionReason =
                "FinalizedTreasurySection: execution evidence at index " +
                std::to_string(i) + " is invalid: " + ev.rejectionReason();
            return;
        }

        const auto& rec = ev.spendRecord();
        if (!rec.isValid()) {
            m_rejectionReason =
                "FinalizedTreasurySection: spend record in evidence at index " +
                std::to_string(i) + " is invalid: " + rec.rejectionReason();
            return;
        }

        if (rec.amount().rawUnits() >
            std::numeric_limits<std::int64_t>::max() - runningTotal) {
            m_rejectionReason =
                "FinalizedTreasurySection: treasury spend total would overflow int64 "
                "at evidence index " + std::to_string(i);
            return;
        }

        runningTotal += rec.amount().rawUnits();
        m_spendRecords.push_back(rec);
    }

    m_treasurySpendTotal = utils::Amount::fromRawUnits(runningTotal);
    m_valid = true;
}

FinalizedTreasurySection::FinalizedTreasurySection(
    std::vector<economics::TreasurySpendRecord> spendRecords
)
    : m_spendRecords(std::move(spendRecords)),
      m_treasurySpendTotal(utils::Amount::fromRawUnits(0)),
      m_hasEvidence(false),
      m_valid(false),
      m_rejectionReason("")
{
    std::int64_t runningTotal = 0;

    for (std::size_t i = 0; i < m_spendRecords.size(); ++i) {
        const auto& rec = m_spendRecords[i];
        if (!rec.isValid()) {
            m_rejectionReason =
                "FinalizedTreasurySection: spend record at index " +
                std::to_string(i) + " is invalid: " + rec.rejectionReason();
            return;
        }
        if (rec.amount().rawUnits() >
            std::numeric_limits<std::int64_t>::max() - runningTotal) {
            m_rejectionReason =
                "FinalizedTreasurySection: treasury spend total would overflow int64 "
                "at record index " + std::to_string(i);
            return;
        }
        runningTotal += rec.amount().rawUnits();
    }

    m_treasurySpendTotal = utils::Amount::fromRawUnits(runningTotal);
    m_valid = true;
}

const std::vector<economics::TreasuryExecutionEvidence>&
FinalizedTreasurySection::executionEvidence() const {
    return m_executionEvidence;
}

const std::vector<economics::TreasurySpendRecord>&
FinalizedTreasurySection::spendRecords() const {
    return m_spendRecords;
}

std::size_t FinalizedTreasurySection::evidenceCount() const {
    return m_executionEvidence.size();
}

std::size_t FinalizedTreasurySection::spendRecordCount() const {
    return m_spendRecords.size();
}

utils::Amount FinalizedTreasurySection::treasurySpendTotal() const {
    return m_treasurySpendTotal;
}

bool FinalizedTreasurySection::hasEvidence() const {
    return m_hasEvidence;
}

bool FinalizedTreasurySection::isValid() const { return m_valid; }

const std::string& FinalizedTreasurySection::rejectionReason() const {
    return m_rejectionReason;
}

std::string FinalizedTreasurySection::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt32(static_cast<std::uint32_t>(m_executionEvidence.size()));
  for (const auto &item : m_executionEvidence) {
    writer.writeString(item.encode());
  }
  writer.writeUInt32(static_cast<std::uint32_t>(m_spendRecords.size()));
  for (const auto &item : m_spendRecords) {
    writer.writeString(item.encode());
  }
  writer.writeInt64(m_treasurySpendTotal.rawUnits());
  writer.writeBool(m_hasEvidence);
  return writer.byteString();
}

} // namespace nodo::node
