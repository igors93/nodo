// P1 tests: ProtocolEvidence field limits, strict deserialize, duplicate/unknown field rejection.
#include "economics/ProtocolEvidence.hpp"
#include "../common/HashTestSupport.hpp"

#include <cassert>
#include <stdexcept>
#include <string>

namespace {

using nodo::economics::ProtocolEvidence;
using nodo::economics::ProtocolEvidenceType;

ProtocolEvidence validEvidence() {
    return ProtocolEvidence(
        nodo::test::testHash("evid-001"),
        ProtocolEvidenceType::P2P_INVALID_MESSAGE,
        "peer-node-01",
        "local-node-01",
        100, 1,
        "p2p.inbound-validation",
        nodo::test::hexHash("abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"),
        "Peer sent malformed envelope.",
        1000000
    );
}

// Test 8: ProtocolEvidence rejects empty evidenceId.
void testRejectsEmptyEvidenceId() {
    const ProtocolEvidence e(
        nodo::crypto::Hash256(), ProtocolEvidenceType::P2P_INVALID_MESSAGE,
        "subject", "source", 0, 0, "rule", nodo::test::testHash("digest"), "reason", 0
    );
    assert(!e.isValid());
}

// Test 9: Oversized hex strings cannot parse into a 32-byte evidenceId, and zero ID is invalid.
void testRejectsOversizedEvidenceId() {
    const std::string longId(129, 'a');
    assert(!nodo::crypto::Hash256::fromHex(longId).has_value());
    const ProtocolEvidence e(
        nodo::crypto::Hash256(), ProtocolEvidenceType::P2P_INVALID_MESSAGE,
        "subject", "source", 0, 0, "rule", nodo::test::testHash("digest"), "reason", 0
    );
    assert(!e.isValid());
}

// Test 10: ProtocolEvidence rejects empty payloadDigest.
void testRejectsEmptyPayloadDigest() {
    const ProtocolEvidence e(
        nodo::test::testHash("evid-001"), ProtocolEvidenceType::P2P_INVALID_MESSAGE,
        "subject", "source", 0, 0, "rule",
        nodo::crypto::Hash256(),  // empty payloadDigest
        "reason", 0
    );
    assert(!e.isValid());
}

// Test 11: ProtocolEvidence rejects reason exceeding 512 chars.
void testRejectsOversizedReason() {
    const std::string longReason(513, 'x');
    const ProtocolEvidence e(
        nodo::test::testHash("evid-001"), ProtocolEvidenceType::P2P_INVALID_MESSAGE,
        "subject", "source", 0, 0, "rule", nodo::test::testHash("digest"),
        longReason, 0
    );
    assert(!e.isValid());
}

// Test 12: Valid evidence serializes and deserializes correctly.
void testSerializeDeserializeRoundTrip() {
    const ProtocolEvidence original = validEvidence();
    assert(original.isValid());
    const std::string serialized = original.encode();
    const ProtocolEvidence decoded = ProtocolEvidence::decode(serialized);
    assert(decoded.isValid());
    assert(decoded.evidenceId() == original.evidenceId());
    assert(decoded.subjectId() == original.subjectId());
    assert(decoded.sourceId() == original.sourceId());
    assert(decoded.ruleId() == original.ruleId());
    assert(decoded.payloadDigest() == original.payloadDigest());
    assert(decoded.reason() == original.reason());
}

// Test 13: Deserialize rejects unknown fields.
void testDeserializeRejectsUnknownField() {
    const std::string malformed =
        "ProtocolEvidence{evidenceId=x;unknownField=value}";
    bool threw = false;
    try {
        ProtocolEvidence::decode(malformed);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
}

// Test 14: Deserialize rejects duplicate fields.
void testDeserializeRejectsDuplicateField() {
    const std::string withDuplicate =
        "ProtocolEvidence{evidenceId=a;evidenceId=b}";
    bool threw = false;
    try {
        ProtocolEvidence::decode(withDuplicate);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
}

// Test 15: Decode rejects unknown evidenceType enum tag.
void testDeserializeRejectsUnknownEvidenceType() {
    const ProtocolEvidence original = validEvidence();
    std::string serialized = original.encode();
    // Binary prefix (8) + evidenceId (32) = offset 40 is evidenceType (u8).
    assert(serialized.size() > 40);
    serialized[40] = static_cast<char>(99);
    bool threw = false;
    try {
        ProtocolEvidence::decode(serialized);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
}

void testRejectsUnsafeSerializedReasonDelimiter() {
    const ProtocolEvidence e(
        nodo::test::testHash("evid-001"), ProtocolEvidenceType::P2P_INVALID_MESSAGE,
        "subject", "source", 0, 0, "rule", nodo::test::testHash("digest"),
        "reason;injectedField=value", 0
    );
    assert(!e.isValid());
}

void testDeserializeRejectsBlockHeightWithTrailingText() {
    const std::string serialized = validEvidence().encode() + std::string(1, '\0');
    bool threw = false;
    try {
        ProtocolEvidence::decode(serialized);
    } catch (const std::exception&) {
        threw = true;
    }
    assert(threw);
}

void testDeserializeRejectsCreatedAtWithTrailingText() {
    const std::string encoded = validEvidence().encode();
    const std::string truncated = encoded.substr(0, encoded.size() - 1);
    bool threw = false;
    try {
        ProtocolEvidence::decode(truncated);
    } catch (const std::exception&) {
        threw = true;
    }
    assert(threw);
}

} // namespace

int main() {
    testRejectsEmptyEvidenceId();
    testRejectsOversizedEvidenceId();
    testRejectsEmptyPayloadDigest();
    testRejectsOversizedReason();
    testSerializeDeserializeRoundTrip();
    testDeserializeRejectsUnknownField();
    testDeserializeRejectsDuplicateField();
    testDeserializeRejectsUnknownEvidenceType();
    testRejectsUnsafeSerializedReasonDelimiter();
    testDeserializeRejectsBlockHeightWithTrailingText();
    testDeserializeRejectsCreatedAtWithTrailingText();
    return 0;
}
