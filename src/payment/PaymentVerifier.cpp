#include "payment/PaymentVerifier.hpp"

#include "serialization/V1CanonicalCodec.hpp"
#include "serialization/V1MerkleTree.hpp"

#include <algorithm>
#include <array>

namespace nodo::payment {
namespace {

using Codec = PaymentDocumentCodec;
using V1 = serialization::V1CanonicalCodec;
using Tree = serialization::V1MerkleTree;

constexpr std::array<std::string_view, 13> kOpenNames = {
    "ACCEPTED",      "DUPLICATE",      "CONFLICT",   "CARRIER",    "MALFORMED",
    "WRONG_NETWORK", "BAD_SIGNATURE",  "UNKNOWN_ISSUER", "REVOKED_KEY", "CHANGED_KEY",
    "STALE_VIEW",    "ANCHOR_MISMATCH", "EXPIRED"};
constexpr std::array<std::string_view, 9> kEvidenceNames = {
    "ACCEPTED",        "MALFORMED",     "WRONG_NETWORK", "UNTRUSTED", "BAD_CONTINUITY",
    "BAD_CERTIFICATE", "BAD_INCLUSION", "BAD_TRANSFER",  "BAD_EFFECT"};
constexpr std::array<std::string_view, 4> kMatchNames = {"PAID", "REVIEW", "UNRESOLVED",
                                                         "REJECTED"};
constexpr std::array<std::string_view, 7> kAcknowledgementNames = {
    "ACCEPTED", "MALFORMED",    "BAD_SIGNATURE", "WRONG_ISSUER",
    "MISMATCH", "WRONG_STATUS", "BROKEN_CHAIN"};

V1::Digest toV1(const Bytes32 &value) {
  V1::Digest out{};
  std::copy(value.bytes().begin(), value.bytes().end(), out.begin());
  return out;
}

Bytes32 fromV1(const V1::Digest &value) { return *Bytes32::fromBytes(value); }

bool merkle(std::string_view kind, const V1::Digest &root, const InclusionProof &proof,
            const Bytes &element) {
  Tree::InclusionProof path;
  path.leafIndex = proof.index;
  path.treeSize = proof.count;
  for (const Bytes32 &sibling : proof.siblings) {
    path.siblings.push_back(toV1(sibling));
  }
  try {
    return Tree::verify(kind, root, path, element);
  } catch (const std::exception &) {
    return false;
  }
}

std::uint64_t readUint(std::span<const std::uint8_t> bytes) {
  std::uint64_t value = 0;
  for (const std::uint8_t byte : bytes) {
    value = (value << 8) | byte;
  }
  return value;
}

bool signedAs(std::string_view domain, std::span<const std::uint8_t> bytes, const Bytes32 &key,
              const Signature &signature) {
  return Codec::verify(domain, Codec::preimage(bytes), key, signature);
}

} // namespace

std::string_view decisionName(OpenDecision decision) {
  return kOpenNames.at(static_cast<std::size_t>(decision));
}
std::string_view decisionName(EvidenceDecision decision) {
  return kEvidenceNames.at(static_cast<std::size_t>(decision));
}
std::string_view decisionName(MatchResult result) {
  return kMatchNames.at(static_cast<std::size_t>(result));
}
std::string_view decisionName(AcknowledgementDecision decision) {
  return kAcknowledgementNames.at(static_cast<std::size_t>(decision));
}

OpenDecision RequestRegister::open(Carrier carrier, std::span<const std::uint8_t> bytes) {
  const CarrierResult opened = Codec::openCarrier(carrier, bytes);
  if (opened.status == CarrierStatus::CARRIER) {
    return OpenDecision::CARRIER;
  }
  if (opened.status == CarrierStatus::MALFORMED) {
    return OpenDecision::MALFORMED;
  }
  const auto decoded = Codec::decode(opened.document);
  const Request &r = std::get<Request>(decoded.document);
  if (r.profile != m_context.profile || r.chainId != m_context.chainId ||
      r.genesisHash != m_context.genesisHash) {
    return OpenDecision::WRONG_NETWORK;
  }
  if (!signedAs("PAY/SIGN/REQUEST", opened.document, r.issuerKey, r.signature)) {
    return OpenDecision::BAD_SIGNATURE;
  }
  if (m_context.issuers.empty()) {
    return OpenDecision::UNKNOWN_ISSUER;
  }
  const auto issuer = m_context.issuers.find(r.issuerKey);
  if (issuer != m_context.issuers.end() && issuer->second) {
    return OpenDecision::REVOKED_KEY;
  }
  if (issuer == m_context.issuers.end()) {
    return OpenDecision::CHANGED_KEY;
  }
  const auto key = std::make_pair(r.issuerKey, r.requestId);
  const auto known = m_opened.find(key);
  if (known != m_opened.end()) {
    return known->second == opened.document ? OpenDecision::DUPLICATE : OpenDecision::CONFLICT;
  }
  if (r.openingHeight > m_context.tip) {
    return OpenDecision::STALE_VIEW;
  }
  const auto anchor = m_context.history.find(r.openingHeight);
  if (anchor == m_context.history.end() || anchor->second != r.openingBlockId) {
    return OpenDecision::ANCHOR_MISMATCH;
  }
  if (m_context.tip >= r.lastHeight) {
    return OpenDecision::EXPIRED;
  }
  m_opened.emplace(key, opened.document);
  return OpenDecision::ACCEPTED;
}

EvidenceCheck verifyEvidence(std::span<const std::uint8_t> bytes, const EvidencePins &pins) {
  EvidenceCheck result;
  Decoded decoded;
  try {
    decoded = Codec::decode(bytes);
  } catch (const CodecError &) {
    return result;
  }
  if (decoded.kind() != Kind::EVIDENCE) {
    return result;
  }
  const Evidence &e = std::get<Evidence>(decoded.document);
  const auto decide = [&](EvidenceDecision decision) {
    result.decision = decision;
    return result;
  };
  std::vector<V1::Header> headers;
  for (const Bytes &raw : e.headers) {
    headers.push_back(V1::decodeHeader(raw));
  }
  const auto qc = V1::decodeQuorumCertificate(e.certificate);
  const auto set = V1::decodeValidatorSet(e.validatorSet);
  const auto tx = V1::decodeTransaction(e.transaction);
  const auto receipt = V1::decodeReceipt(e.receipt);
  const auto leaf = V1::decodeStateLeaf(e.outputLeaf);
  const auto network = [&](const std::string &chain, const V1::Digest &genesis) {
    return chain == e.chainId && fromV1(genesis) == e.genesisHash;
  };
  bool sameNetwork = e.profile == pins.profile && e.chainId == pins.chainId &&
                     e.genesisHash == pins.genesisHash && network(qc.chainId, qc.genesisHash) &&
                     network(tx.chainId, tx.genesisHash);
  for (const auto &header : headers) {
    sameNetwork = sameNetwork && network(header.chainId, header.genesisHash);
  }
  if (!sameNetwork) {
    return decide(EvidenceDecision::WRONG_NETWORK);
  }
  const V1::Header &last = headers.back();
  const Bytes32 setRoot = crypto::taggedHash("VALSET", e.validatorSet);
  if (setRoot != pins.trustedSetRoot || fromV1(last.validatorSetRoot) != setRoot) {
    return decide(EvidenceDecision::UNTRUSTED);
  }
  Bytes32 parent = e.anchorBlockId;
  for (std::size_t index = 0; index < headers.size(); ++index) {
    if (e.anchorHeight > UINT64_MAX - (index + 1) ||
        headers[index].height != e.anchorHeight + index + 1 ||
        fromV1(headers[index].parentId) != parent) {
      return decide(EvidenceDecision::BAD_CONTINUITY);
    }
    parent = crypto::taggedHash("BLOCK", e.headers[index]);
  }
  const Bytes32 blockId = parent;
  if (qc.step != 2 || qc.height != last.height || !qc.blockId ||
      fromV1(*qc.blockId) != blockId || fromV1(qc.setRoot) != setRoot ||
      qc.round < last.round || !V1::verifyQuorumCertificate(qc, set)) {
    return decide(EvidenceDecision::BAD_CERTIFICATE);
  }
  const Bytes32 txid = crypto::taggedHash("TXID", e.transaction);
  if (!merkle("tx", last.txRoot, e.transactionProof, e.transaction) ||
      !merkle("receipt", last.receiptRoot, e.receiptProof, e.receipt) ||
      e.receiptProof.index != e.transactionProof.index ||
      fromV1(receipt.txOrRecordId) != txid) {
    return decide(EvidenceDecision::BAD_INCLUSION);
  }
  if (tx.type != 1 || tx.payloadBytes.size() != 32 || !V1::verifyTransactionSignature(tx)) {
    return decide(EvidenceDecision::BAD_TRANSFER);
  }
  const Bytes32 recipient = *Bytes32::fromBytes(tx.payloadBytes);
  Bytes outputPreimage(txid.bytes().begin(), txid.bytes().end());
  outputPreimage.insert(outputPreimage.end(), {0, 0, 0, 0});
  const Bytes32 output = crypto::taggedHash("LOT", outputPreimage);
  bool effect = leaf.domain == 2 && leaf.key.size() == 32 &&
                *Bytes32::fromBytes(leaf.key) == output && leaf.valueBytes.size() == 89;
  if (effect) {
    const std::span<const std::uint8_t> value(leaf.valueBytes);
    const Bytes keyBytes(e.outputLeaf.begin(),
                         e.outputLeaf.begin() + static_cast<std::ptrdiff_t>(1 + 4 + 32));
    const Bytes32 effectId = crypto::taggedHash("EFFECT", keyBytes);
    effect = *Bytes32::fromBytes(value.subspan(0, 32)) == txid &&
             *Bytes32::fromBytes(value.subspan(32, 32)) == recipient &&
             readUint(value.subspan(64, 8)) == tx.amount &&
             readUint(value.subspan(72, 8)) == last.height && value[80] == 1 &&
             std::any_of(receipt.effectIds.begin(), receipt.effectIds.end(),
                         [&](const V1::Digest &id) { return fromV1(id) == effectId; }) &&
             merkle("state", receipt.postStateRoot, e.outputProof, e.outputLeaf);
  }
  if (!effect) {
    return decide(EvidenceDecision::BAD_EFFECT);
  }
  result.facts = PaymentFacts{e.profile, e.chainId,    e.genesisHash, e.anchorHeight,
                              e.anchorBlockId, last.height, blockId,  txid,
                              output,          recipient,   tx.amount};
  return decide(EvidenceDecision::ACCEPTED);
}

MatchResult matchPayment(const Request &request, std::span<const std::uint8_t> evidence,
                         const Bytes32 &trustedSetRoot) {
  const EvidenceCheck check = verifyEvidence(
      evidence, {request.profile, request.chainId, request.genesisHash, trustedSetRoot});
  if (check.decision != EvidenceDecision::ACCEPTED ||
      check.facts->recipient != request.destination) {
    return MatchResult::REJECTED;
  }
  const PaymentFacts &facts = *check.facts;
  if (facts.anchorHeight != request.openingHeight ||
      facts.anchorBlockId != request.openingBlockId) {
    return MatchResult::UNRESOLVED;
  }
  if (facts.amount != request.amount || facts.inclusionHeight <= request.openingHeight ||
      facts.inclusionHeight > request.lastHeight) {
    return MatchResult::REVIEW;
  }
  return MatchResult::PAID;
}

AcknowledgementDecision
verifyAcknowledgement(std::span<const std::uint8_t> acknowledgement,
                      std::span<const std::uint8_t> requestBytes,
                      std::span<const std::uint8_t> evidence, const Bytes32 &trustedSetRoot,
                      std::optional<std::span<const std::uint8_t>> previous) {
  Decoded decoded;
  try {
    decoded = Codec::decode(acknowledgement);
  } catch (const CodecError &) {
    return AcknowledgementDecision::MALFORMED;
  }
  if (decoded.kind() != Kind::ACKNOWLEDGEMENT) {
    return AcknowledgementDecision::MALFORMED;
  }
  const Acknowledgement &a = std::get<Acknowledgement>(decoded.document);
  if (!signedAs("PAY/SIGN/ACKNOWLEDGEMENT", acknowledgement, a.issuerKey, a.signature)) {
    return AcknowledgementDecision::BAD_SIGNATURE;
  }
  const auto requestDecoded = Codec::decode(requestBytes);
  const Request &r = std::get<Request>(requestDecoded.document);
  if (a.issuerKey != r.issuerKey) {
    return AcknowledgementDecision::WRONG_ISSUER;
  }
  const EvidenceCheck check =
      verifyEvidence(evidence, {r.profile, r.chainId, r.genesisHash, trustedSetRoot});
  if (!check.facts || a.profile != r.profile || a.chainId != r.chainId ||
      a.genesisHash != r.genesisHash || a.request != requestDecoded.id ||
      a.transactionId != check.facts->transactionId || a.outputId != check.facts->outputId ||
      a.inclusionHeight != check.facts->inclusionHeight || a.amount != check.facts->amount) {
    return AcknowledgementDecision::MISMATCH;
  }
  const MatchResult result = matchPayment(r, evidence, trustedSetRoot);
  if (!((a.status == 1 && result == MatchResult::PAID) ||
        (a.status == 2 && result == MatchResult::REVIEW))) {
    return AcknowledgementDecision::WRONG_STATUS;
  }
  if (a.revision > 1) {
    if (!previous) {
      return AcknowledgementDecision::BROKEN_CHAIN;
    }
    try {
      const auto p = Codec::decode(*previous);
      const auto *earlier = std::get_if<Acknowledgement>(&p.document);
      if (earlier == nullptr || p.id != *a.previous || earlier->issuerKey != a.issuerKey ||
          earlier->request != a.request || earlier->revision + 1 != a.revision ||
          !signedAs("PAY/SIGN/ACKNOWLEDGEMENT", *previous, earlier->issuerKey,
                    earlier->signature)) {
        return AcknowledgementDecision::BROKEN_CHAIN;
      }
    } catch (const CodecError &) {
      return AcknowledgementDecision::BROKEN_CHAIN;
    }
  }
  return AcknowledgementDecision::ACCEPTED;
}

} // namespace nodo::payment
