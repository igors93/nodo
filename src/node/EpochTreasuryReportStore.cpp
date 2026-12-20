#include "node/EpochTreasuryReportStore.hpp"

#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <limits>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::node {

namespace {

const std::string kSchemaId = "NODO_EPOCH_TREASURY_REPORT";

const std::set<std::string> kAllowedFields = {
    "epoch",
    "treasurySpendTotalRawUnits",
    "spendRecordCount",
    "spendRecordsDigest"
};

void writeFile(const std::filesystem::path& path, const std::string& contents) {
    storage::AtomicFile::writeTextFile(path, contents);
}

std::uint64_t requireUint64(
    const serialization::KeyValueFileDocument& doc,
    const std::string& key
) {
    const std::string& raw = doc.requireField(key);
    try {
        if (raw.empty()) {
            throw std::invalid_argument("empty");
        }
        for (const char c : raw) {
            if (c < '0' || c > '9') {
                throw std::invalid_argument("malformed");
            }
        }
        std::size_t parsedCharacters = 0;
        const unsigned long long parsed = std::stoull(raw, &parsedCharacters);
        if (parsedCharacters != raw.size() ||
            parsed > static_cast<unsigned long long>(
                std::numeric_limits<std::uint64_t>::max()
            )) {
            throw std::invalid_argument("malformed");
        }
        return static_cast<std::uint64_t>(parsed);
    } catch (const std::exception&) {
        throw std::runtime_error(
            "EpochTreasuryReportStore: field '" + key +
            "' is not a valid unsigned integer: " + raw
        );
    }
}

} // namespace

const std::string& EpochTreasuryReportStore::schemaId() {
    return kSchemaId;
}

std::string EpochTreasuryReportStore::encode(
    const economics::EpochTreasuryReport& report
) {
    if (!report.isValid()) {
        throw std::invalid_argument(
            "EpochTreasuryReportStore: cannot encode invalid report: " +
            report.rejectionReason()
        );
    }

    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("epoch",                     std::to_string(report.epoch()));
    fields.emplace_back("treasurySpendTotalRawUnits",
                        std::to_string(report.treasurySpendTotal().rawUnits()));
    fields.emplace_back("spendRecordCount",          std::to_string(report.spendRecordCount()));
    fields.emplace_back("spendRecordsDigest",
                        report.spendRecordsDigest().toHex());

    return serialization::KeyValueFileCodec::serialize(kSchemaId, fields);
}

economics::EpochTreasuryReport EpochTreasuryReportStore::decode(
    const std::string& contents
) {
    const serialization::KeyValueFileDocument doc =
        serialization::KeyValueFileCodec::parse(contents, kSchemaId);

    doc.requireOnlyFields(kAllowedFields);

    const std::uint64_t epoch      = requireUint64(doc, "epoch");
    const auto total = utils::Amount::parseRawUnits(doc.requireField("treasurySpendTotalRawUnits"));
    const std::uint64_t count      = requireUint64(doc, "spendRecordCount");

    if (count > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        throw std::runtime_error(
            "EpochTreasuryReportStore: spendRecordCount exceeds size_t range"
        );
    }

    const auto report = economics::EpochTreasuryReport::fromStoredFields(
        epoch,
        total,
        static_cast<std::size_t>(count),
        doc.requireHash("spendRecordsDigest")
    );

    if (!report.isValid()) {
        throw std::runtime_error(
            "EpochTreasuryReportStore: decoded report is invalid: " +
            report.rejectionReason()
        );
    }

    return report;
}

void EpochTreasuryReportStore::write(
    const std::filesystem::path& filePath,
    const economics::EpochTreasuryReport& report
) {
    writeFile(filePath, encode(report));
}

economics::EpochTreasuryReport EpochTreasuryReportStore::read(
    const std::filesystem::path& filePath
) {
    return decode(storage::AtomicFile::readTextFile(filePath));
}

} // namespace nodo::node
