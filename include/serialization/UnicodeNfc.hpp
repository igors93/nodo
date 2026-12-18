#ifndef NODO_SERIALIZATION_UNICODE_NFC_HPP
#define NODO_SERIALIZATION_UNICODE_NFC_HPP

#include <string_view>

namespace nodo::serialization {

// True when the code points are already in Unicode Normalization Form C.
// Characters newer than the generated tables count as ordinary starters.
bool isUnicodeNfc(std::u32string_view text);

} // namespace nodo::serialization

#endif
