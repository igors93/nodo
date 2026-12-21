#ifndef NODO_NODE_FINALIZATION_METRICS_HPP
#define NODO_NODE_FINALIZATION_METRICS_HPP

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace nodo::node {

enum class FinalizationStage {
  Production,
  Commit,
  SnapshotExport,
  Verification,
  Maintenance,
  Count
};

// Opt in for a single synchronous operation on the calling thread. In normal
// operation timers perform no allocation, clock read or cross-thread update.
class FinalizationMetrics {
public:
  struct Reading {
    std::chrono::steady_clock::time_point time;
    std::uint64_t allocatedBytes;
  };
  using ReadCounters = Reading (*)() noexcept;

  struct Measurement {
    std::chrono::nanoseconds elapsed{};
    std::uint64_t allocatedBytes = 0;
    std::uint64_t calls = 0;
  };

  explicit FinalizationMetrics(ReadCounters read) noexcept
      : m_read(read), m_previous(s_current) {
    s_current = this;
  }
  ~FinalizationMetrics() { s_current = m_previous; }
  FinalizationMetrics(const FinalizationMetrics &) = delete;
  FinalizationMetrics &operator=(const FinalizationMetrics &) = delete;

  const Measurement &operator[](FinalizationStage stage) const noexcept {
    return m_stages[static_cast<std::size_t>(stage)];
  }

private:
  friend class FinalizationStageTimer;
  inline static thread_local FinalizationMetrics *s_current = nullptr;
  ReadCounters m_read;
  FinalizationMetrics *m_previous;
  std::array<Measurement, static_cast<std::size_t>(FinalizationStage::Count)>
      m_stages{};
  Measurement *m_active = nullptr;
  Reading m_start{};

  // Charge each interval only to the innermost stage. Multiple invocations of
  // the same stage at one height contribute to a single latency sample.
  void transition(Measurement *next) noexcept {
    const auto now = m_read();
    if (m_active) {
      m_active->elapsed += std::chrono::duration_cast<std::chrono::nanoseconds>(
          now.time - m_start.time);
      m_active->allocatedBytes += now.allocatedBytes - m_start.allocatedBytes;
    }
    m_start = now;
    m_active = next;
  }
};

class FinalizationStageTimer {
public:
  explicit FinalizationStageTimer(FinalizationStage stage) noexcept
      : m_metrics(FinalizationMetrics::s_current),
        m_parent(m_metrics ? m_metrics->m_active : nullptr) {
    switchTo(stage);
  }
  ~FinalizationStageTimer() {
    if (m_metrics) {
      m_metrics->transition(m_parent);
    }
  }
  FinalizationStageTimer(const FinalizationStageTimer &) = delete;
  FinalizationStageTimer &operator=(const FinalizationStageTimer &) = delete;

  void switchTo(FinalizationStage stage) noexcept {
    if (m_metrics) {
      auto &next = m_metrics->m_stages[static_cast<std::size_t>(stage)];
      m_metrics->transition(&next);
      ++next.calls;
    }
  }

private:
  FinalizationMetrics *m_metrics;
  FinalizationMetrics::Measurement *m_parent;
};

} // namespace nodo::node

#endif
