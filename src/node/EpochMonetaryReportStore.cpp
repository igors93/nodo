#include "node/EpochMonetaryReportStore.hpp"

#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <limits>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace nodo::node {

namespace {

const std::string kSchemaId = "NODO_EPOCH_MONETARY_REPORT";

// All fields present in every persisted report.
const std::set<std::string> kAllowedFields = {
    "epoch",
    "startBlock",
    "endBlock",
    "startingSupplyRawUnits",
    "endingSupplyRawUnits",
    "totalMintedRawUnits",
    "totalBurnedRawUnits",
    "deltaCount",
    "mintRecordCount",
    "burnRecordCount",
    "policyVersion"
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
            "EpochMonetaryReportStore: field '" + key + "' is not a valid unsigned integer: " + raw
        );
    }
}

} // namespace

const std::string& EpochMonetaryReportStore::schemaId() {
    return kSchemaId;
}

std::string EpochMonetaryReportStore::encode(
    const economics::EpochMonetaryReport& report
) {
    if (!report.isValid()) {
        throw std::invalid_argument(
            "EpochMonetaryReportStore: cannot encode invalid report: " +
            report.rejectionReason()
        );
    }

    std::vector<std::pair<std::string, std::string>> fields;
    fields.emplace_back("epoch",                    std::to_string(report.epoch()));
    fields.emplace_back("startBlock",               std::to_string(report.startBlock()));
    fields.emplace_back("endBlock",                 std::to_string(report.endBlock()));
    fields.emplace_back("startingSupplyRawUnits",   std::to_string(report.startingSupply().rawUnits()));
    fields.emplace_back("endingSupplyRawUnits",     std::to_string(report.endingSupply().rawUnits()));
    fields.emplace_back("totalMintedRawUnits",      std::to_string(report.totalMinted().rawUnits()));
    fields.emplace_back("totalBurnedRawUnits",      std::to_string(report.totalBurned().rawUnits()));
    fields.emplace_back("deltaCount",               std::to_string(report.deltaCount()));
    fields.emplace_back("mintRecordCount",          std::to_string(report.mintRecordCount()));
    fields.emplace_back("burnRecordCount",          std::to_string(report.burnRecordCount()));
    fields.emplace_back("policyVersion",            report.policyVersion());

    return serialization::KeyValueFileCodec::serialize(kSchemaId, fields);
}

economics::EpochMonetaryReport EpochMonetaryReportStore::decode(
    const std::string& contents,
    const economics::MonetaryPolicy& policy
) {
    const serialization::KeyValueFileDocument doc =
        serialization::KeyValueFileCodec::parse(contents, kSchemaId);

    doc.requireOnlyFields(kAllowedFields);

    const std::uint64_t epoch      = requireUint64(doc, "epoch");
    const std::uint64_t startBlock = requireUint64(doc, "startBlock");
    const std::uint64_t endBlock   = requireUint64(doc, "endBlock");
    const auto starting = utils::Amount::parseRawUnits(doc.requireField("startingSupplyRawUnits"));
    const auto ending = utils::Amount::parseRawUnits(doc.requireField("endingSupplyRawUnits"));
    const auto minted = utils::Amount::parseRawUnits(doc.requireField("totalMintedRawUnits"));
    const auto burned = utils::Amount::parseRawUnits(doc.requireField("totalBurnedRawUnits"));
    const std::uint64_t deltaCount  = requireUint64(doc, "deltaCount");
    const std::uint64_t mintCount   = requireUint64(doc, "mintRecordCount");
    const std::uint64_t burnCount   = requireUint64(doc, "burnRecordCount");
    const std::string   policyVer   = doc.requireField("policyVersion");

    if (policyVer != policy.policyVersion()) {
        throw std::runtime_error(
            "EpochMonetaryReportStore: policyVersion mismatch: "
            "stored=" + policyVer + " expected=" + policy.policyVersion()
        );
    }

    if (deltaCount > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) ||
        mintCount > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) ||
        burnCount > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        throw std::runtime_error(
            "EpochMonetaryReportStore: persisted count exceeds size_t range"
        );
    }

    // fromStoredFields reconciles signed changes across the epoch. Burns
    // can precede mints in separate blocks, so a synthetic gross balance
    // would incorrectly reject a valid report near the monetary ceiling.
    economics::EpochMonetaryReport report =
        economics::EpochMonetaryReport::fromStoredFields(
            policy,
            policyVer,
            epoch,
            startBlock,
            endBlock,
            starting,
            ending,
            minted,
            burned,
            static_cast<std::size_t>(deltaCount),
            static_cast<std::size_t>(mintCount),
            static_cast<std::size_t>(burnCount)
        );

    if (!report.isValid()) {
        throw std::runtime_error(
            "EpochMonetaryReportStore: fromStoredFields rejected stored data: " +
            report.rejectionReason()
        );
    }

    return report;
}

void EpochMonetaryReportStore::write(
    const std::filesystem::path& filePath,
    const economics::EpochMonetaryReport& report
) {
    writeFile(filePath, encode(report));
}

economics::EpochMonetaryReport EpochMonetaryReportStore::read(
    const std::filesystem::path& filePath,
    const economics::MonetaryPolicy& policy
) {
    return decode(storage::AtomicFile::readTextFile(filePath), policy);
}

} // namespace nodo::node
