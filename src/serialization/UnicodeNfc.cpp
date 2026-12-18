#include "serialization/UnicodeNfc.hpp"

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <map>
#include <string>
#include <utility>

namespace nodo::serialization {

namespace {

struct CombiningRange {
  std::uint32_t first;
  std::uint32_t last;
  std::uint8_t combiningClass;
};

struct Decomposition {
  std::uint32_t composed;
  std::uint32_t first;
  std::uint32_t second; // 0 when the character maps to a single other one
  bool composes;        // false for characters that NFC never produces
};

#include "UnicodeNfcData.inc"

// Hangul syllables are composed by arithmetic (Unicode Standard, section 3.12).
constexpr char32_t kSyllable = 0xAC00;
constexpr char32_t kLead = 0x1100;
constexpr char32_t kVowel = 0x1161;
constexpr char32_t kTrail = 0x11A7;
constexpr char32_t kLeads = 19;
constexpr char32_t kVowels = 21;
constexpr char32_t kTrails = 28;
constexpr char32_t kSyllables = kLeads * kVowels * kTrails;

std::uint8_t combiningClass(char32_t point) {
  const auto *range = std::upper_bound(
      std::begin(kCombiningClasses), std::end(kCombiningClasses), point,
      [](char32_t value, const CombiningRange &r) { return value < r.first; });
  return range != std::begin(kCombiningClasses) && point <= (range - 1)->last
             ? (range - 1)->combiningClass
             : 0;
}

void decompose(char32_t point, std::u32string &out) {
  if (point >= kSyllable && point < kSyllable + kSyllables) {
    const char32_t index = point - kSyllable;
    out += kLead + index / (kVowels * kTrails);
    out += kVowel + index % (kVowels * kTrails) / kTrails;
    if (index % kTrails != 0) {
      out += kTrail + index % kTrails;
    }
    return;
  }
  const auto *entry = std::lower_bound(
      std::begin(kDecompositions), std::end(kDecompositions), point,
      [](const Decomposition &d, char32_t value) { return d.composed < value; });
  if (entry == std::end(kDecompositions) || entry->composed != point) {
    out += point;
    return;
  }
  decompose(entry->first, out); // at most a few levels, fixed by the table
  if (entry->second != 0) {
    decompose(entry->second, out);
  }
}

// The composed character, or 0.
char32_t compose(char32_t first, char32_t second) {
  if (first >= kLead && first < kLead + kLeads && second >= kVowel &&
      second < kVowel + kVowels) {
    return kSyllable +
           ((first - kLead) * kVowels + (second - kVowel)) * kTrails;
  }
  if (first >= kSyllable && first < kSyllable + kSyllables &&
      (first - kSyllable) % kTrails == 0 && second > kTrail &&
      second < kTrail + kTrails) {
    return first + (second - kTrail);
  }
  static const std::map<std::pair<char32_t, char32_t>, char32_t> pairs = [] {
    std::map<std::pair<char32_t, char32_t>, char32_t> result;
    for (const Decomposition &d : kDecompositions) {
      if (d.composes) {
        result.emplace(std::make_pair(d.first, d.second), d.composed);
      }
    }
    return result;
  }();
  const auto found = pairs.find({first, second});
  return found == pairs.end() ? 0 : found->second;
}

std::u32string toNfc(std::u32string_view text) {
  std::u32string decomposed;
  for (const char32_t point : text) {
    decompose(point, decomposed);
  }

  // Canonical ordering: sort each run of combining marks by class.
  for (auto run = decomposed.begin(); run != decomposed.end();) {
    if (combiningClass(*run) == 0) {
      ++run;
      continue;
    }
    const auto end = std::find_if(run, decomposed.end(), [](char32_t point) {
      return combiningClass(point) == 0;
    });
    std::stable_sort(run, end, [](char32_t left, char32_t right) {
      return combiningClass(left) < combiningClass(right);
    });
    run = end;
  }

  // Canonical composition with the last starter, unless a mark between them
  // blocks it.
  std::u32string result;
  std::size_t starter = std::u32string::npos;
  std::uint8_t previousClass = 0;
  for (const char32_t point : decomposed) {
    const std::uint8_t currentClass = combiningClass(point);
    const bool blocked =
        starter == std::u32string::npos ||
        (starter + 1 != result.size() && previousClass >= currentClass);
    const char32_t composed = blocked ? 0 : compose(result[starter], point);
    if (composed != 0) {
      result[starter] = composed;
      continue;
    }
    if (currentClass == 0) {
      starter = result.size();
    }
    previousClass = currentClass;
    result += point;
  }
  return result;
}

} // namespace

bool isUnicodeNfc(std::u32string_view text) {
  // Nothing below U+0300 decomposes away, reorders or composes in NFC text.
  return std::all_of(text.begin(), text.end(),
                     [](char32_t point) { return point < 0x300; }) ||
         toNfc(text) == text;
}

} // namespace nodo::serialization
