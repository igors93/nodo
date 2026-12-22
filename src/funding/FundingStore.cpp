#include "funding/FundingStore.hpp"

#include "FundingLedgerTables.hpp"

#include "../ledger/PagedLedger.hpp"
#include "../protection/ProtectionLedgerTables.hpp"

#include <stdexcept>

namespace nodo::funding {
namespace {

constexpr nodo::ledger::StoreFormat kFormat{"funding", "NODOFMAN", "FUND/STORE-MANIFEST",
                                            0x51FE, "FUND/STORE-CHECKPOINT"};

void appendUint(Bytes &out, std::uint64_t value, std::size_t width) {
  for (std::size_t index = width; index-- > 0;) {
    out.push_back(static_cast<std::uint8_t>(value >> (8 * index)));
  }
}

void appendHash(Bytes &out, const Bytes32 &value) {
  out.insert(out.end(), value.bytes().begin(), value.bytes().end());
}

// H("FUND/STORE-CONTEXT", genesis_id || protection_context || u8(has_base)
// || base). The base is the checkpoint clock, both reserves, the issuance
// and every founding lot state in lot order.
Bytes32 contextDigest(const FundingBooks &books, const FundingContext &context) {
  Bytes data;
  appendHash(data, books.genesisId());
  appendHash(data, protection::ProtectionEvidenceGate::contextDigest(context.protection));
  data.push_back(context.base ? 1 : 0);
  if (context.base) {
    const Checkpoint &base = *context.base;
    appendUint(data, base.clock.size(), 4);
    data.insert(data.end(), base.clock.begin(), base.clock.end());
    appendUint(data, base.protectionReserve, 8);
    appendUint(data, base.validatorReserve, 8);
    appendUint(data, base.minted, 8);
    appendUint(data, base.lots.size(), 4);
    for (const auto &[lot, state] : base.lots) {
      appendHash(data, lot);
      appendUint(data, state.withdrawn, 8);
      appendUint(data, state.slashed, 8);
      appendUint(data, state.sequence, 8);
    }
  }
  return crypto::taggedHash("FUND/STORE-CONTEXT", data);
}

// Both ledgers seen as the committed state of one paged store.
class SuccessorState final : public nodo::ledger::LedgerState {
public:
  SuccessorState(protection::ProtectionEvidenceGate &gate, FundingBooks &books)
      : m_gate(gate), m_books(books) {}

  std::vector<nodo::ledger::RowsBase *> tables() override {
    std::vector<nodo::ledger::RowsBase *> all = m_gate.tables().all();
    for (nodo::ledger::RowsBase *table : m_books.tables().all()) {
      all.push_back(table);
    }
    return all;
  }
  void commit() override {
    m_gate.commit();
    m_books.commit();
  }
  void reload() override {
    m_gate.reload();
    m_books.reload();
  }
  Bytes32 root() override {
    Bytes data;
    appendHash(data, m_gate.tables().root());
    appendHash(data, m_books.tables().root());
    return crypto::taggedHash("FUND/STORE-ROOT", data);
  }
  Bytes32 transcript() const override {
    Bytes data;
    appendHash(data, m_gate.transcript());
    appendHash(data, m_books.transcript());
    return crypto::taggedHash("FUND/STORE-TRANSCRIPT", data);
  }
  std::optional<std::uint64_t> height() const override { return m_gate.lastHeight(); }
  void verify() override {
    if (m_gate.lastHeight() != m_books.height()) {
      throw StoreBlocked("funding store ledgers are at different heights");
    }
    if (const auto problem = m_books.inconsistency(full)) {
      throw StoreBlocked("funding store books are inconsistent: " + *problem);
    }
  }

  bool full = false;

private:
  protection::ProtectionEvidenceGate &m_gate;
  FundingBooks &m_books;
};

} // namespace

struct FundingStore::Impl {
  protection::ProtectionEvidenceGate gate;
  FundingBooks books;
  SuccessorState state;
  nodo::ledger::PagedLedger pages;

  Impl(std::filesystem::path directory, const FundingContext &context,
       const protection::FinalizedChainView &chain, const HeaderView &headers)
      : gate(context.protection, chain),
        books(context.genesis, context.pins, headers, context.base, context.upgrades),
        state(gate, books),
        pages(std::move(directory), kFormat, contextDigest(books, context), state) {
    gate.keepJournal(false);
    // The initial books become tree rows, which a recovered or restored
    // version then replaces.
    books.commit();
  }

  // Full checks walk the history once, when a store opens or is restored.
  template <typename Function> void fully(Function &&function) {
    state.full = true;
    try {
      function();
    } catch (...) {
      state.full = false;
      throw;
    }
    state.full = false;
  }
};

FundingStore::FundingStore(std::unique_ptr<Impl> impl) : m(std::move(impl)) {}
FundingStore::FundingStore(FundingStore &&) noexcept = default;
FundingStore &FundingStore::operator=(FundingStore &&) noexcept = default;
FundingStore::~FundingStore() = default;

FundingStore FundingStore::open(std::filesystem::path directory, FundingContext context,
                                const protection::FinalizedChainView &chain,
                                const HeaderView &headers) {
  auto impl = std::make_unique<Impl>(std::move(directory), context, chain, headers);
  impl->fully([&] { impl->pages.recover(); });
  return FundingStore(std::move(impl));
}

FundingStore FundingStore::restoreCheckpoint(std::filesystem::path directory,
                                             FundingContext context,
                                             const protection::FinalizedChainView &chain,
                                             const HeaderView &headers,
                                             std::span<const std::uint8_t> checkpoint,
                                             const Bytes32 &trustedRoot) {
  auto impl = std::make_unique<Impl>(std::move(directory), context, chain, headers);
  impl->fully([&] { impl->pages.restore(checkpoint, trustedRoot); });
  return FundingStore(std::move(impl));
}

HeightDecisions FundingStore::applyHeight(const HeightRecords &records) {
  return applyBatch({records}).front();
}

std::vector<HeightDecisions> FundingStore::applyBatch(const std::vector<HeightRecords> &heights) {
  m->pages.require();
  auto expected = m->gate.lastHeight();
  for (const HeightRecords &entry : heights) {
    if (expected && entry.height != *expected + 1) {
      throw std::invalid_argument("funding store heights are consecutive");
    }
    expected = entry.height;
  }
  std::vector<HeightDecisions> decisions;
  try {
    for (const HeightRecords &entry : heights) {
      HeightDecisions codes;
      if (entry.protection.empty()) {
        m->gate.advance(entry.height);
      }
      for (const Bytes &record : entry.protection) {
        codes.protection.push_back(m->gate.apply(entry.height, record));
      }
      if (entry.funding.empty()) {
        m->books.advance(entry.height);
      }
      for (const Bytes &record : entry.funding) {
        codes.funding.push_back(m->books.apply(entry.height, record));
      }
      decisions.push_back(std::move(codes));
    }
  } catch (...) {
    m->pages.block();
    throw;
  }
  m->pages.publish();
  return decisions;
}

void FundingStore::compact() { m->pages.compact(); }

Bytes FundingStore::exportCheckpoint() { return m->pages.exportCheckpoint(); }

std::optional<std::uint64_t> FundingStore::height() const { return m->gate.lastHeight(); }

Bytes32 FundingStore::root() {
  m->state.commit();
  return m->state.root();
}

Bytes32 FundingStore::transcript() const { return m->state.transcript(); }

const StoreStats &FundingStore::stats() const { return m->pages.stats(); }

bool FundingStore::blocked() const { return m->pages.blocked(); }

std::map<std::string, std::uint64_t> FundingStore::rowCounts() { return m->pages.rowCounts(); }

FundingBooks &FundingStore::books() { return m->books; }

protection::ProtectionEvidenceGate &FundingStore::gate() { return m->gate; }

} // namespace nodo::funding
