#ifndef NODO_SERIALIZATION_KEY_VALUE_FILE_CODEC_HPP
#define NODO_SERIALIZATION_KEY_VALUE_FILE_CODEC_HPP

#include "crypto/Hash256.hpp"

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nodo::serialization {

/*
 * KeyValueFileCodec centralizes strict parsing for Nodo's current versioned
 * text files: manifest, finalized blocks and persistent mempool entries.
 */
class KeyValueFileDocument {
public:
    KeyValueFileDocument();

    KeyValueFileDocument(
        std::string version,
        std::map<std::string, std::string> fields
    );

    const std::string& version() const;
    const std::map<std::string, std::string>& fields() const;

    bool hasField(
        const std::string& key
    ) const;

    std::string requireField(
        const std::string& key
    ) const;

    // Text files spell a hash as 64 lowercase hex digits and an object as the
    // lowercase hex of its canonical bytes. These are the only places where
    // that spelling is read; any other one is refused.
    crypto::Hash256 requireHash(const std::string& key) const;
    // "NONE" spells an absent hash.
    std::optional<crypto::Hash256> requireOptionalHash(
        const std::string& key
    ) const;
    std::string requireBytes(const std::string& key) const;

    void requireOnlyFields(
        const std::set<std::string>& allowedFields
    ) const;

private:
    std::string m_version;
    std::map<std::string, std::string> m_fields;
};

/*
 * A parsed document whose values are views into the caller's buffer rather
 * than copies. Files that hold secrets (key files) parse into a view so their
 * values stay in the caller's wiped-on-release memory. The view is valid only
 * while that buffer is alive and unchanged.
 */
class KeyValueFileView {
public:
    KeyValueFileView();

    KeyValueFileView(
        std::string version,
        std::map<std::string, std::string_view> fields
    );

    const std::string& version() const;
    const std::map<std::string, std::string_view>& fields() const;

    bool hasField(
        const std::string& key
    ) const;

    std::string_view requireField(
        const std::string& key
    ) const;

    void requireOnlyFields(
        const std::set<std::string>& allowedFields
    ) const;

private:
    std::string m_version;
    std::map<std::string, std::string_view> m_fields;
};

class KeyValueFileCodec {
public:
    using FieldViews =
        std::vector<std::pair<std::string_view, std::string_view>>;

    static KeyValueFileDocument parse(
        const std::string& contents,
        const std::string& expectedVersion
    );

    /* Same rules as parse(); values are views into `contents`. */
    static KeyValueFileView parseView(
        std::string_view contents,
        const std::string& expectedVersion
    );

    // The field values read back by requireOptionalHash() and requireBytes().
    static std::string optionalHashText(
        const std::optional<crypto::Hash256>& value
    );
    static std::string bytesText(std::string_view bytes);

    static std::string serialize(
        const std::string& version,
        const std::vector<std::pair<std::string, std::string>>& fields
    );

    /*
     * Same output and rules as serialize(), delivered piece by piece to
     * `sink`, so a caller can assemble a file holding secrets in its own
     * secure buffer. No piece is kept or copied by the codec, and error
     * messages name the field, never its value.
     */
    static void serializeTo(
        std::string_view version,
        const FieldViews& fields,
        const std::function<void(std::string_view)>& sink
    );
};

} // namespace nodo::serialization

#endif
