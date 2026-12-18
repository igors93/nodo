#include "serialization/KeyValueFileCodec.hpp"
#include "crypto/Hex.hpp"

#include <stdexcept>

namespace nodo::serialization {

namespace {
constexpr const char* kAbsentHash = "NONE";
} // namespace

namespace {

bool isSafeKey(
    std::string_view key
) {
    if (key.empty()) {
        return false;
    }

    for (const char current : key) {
        const bool allowed =
            (current >= 'a' && current <= 'z') ||
            (current >= 'A' && current <= 'Z') ||
            (current >= '0' && current <= '9') ||
            current == '_' ||
            current == '-' ||
            current == '.';

        if (!allowed) {
            return false;
        }
    }

    return true;
}

void validateValue(
    std::string_view key,
    std::string_view value
) {
    if (value.empty()) {
        throw std::invalid_argument(
            "Empty value for key-value field: " + std::string(key));
    }

    if (value.find('\n') != std::string_view::npos ||
        value.find('\r') != std::string_view::npos) {
        throw std::invalid_argument(
            "Multiline value rejected for key-value field: " + std::string(key));
    }
}

} // namespace

KeyValueFileDocument::KeyValueFileDocument()
    : m_version(""),
      m_fields() {}

KeyValueFileDocument::KeyValueFileDocument(
    std::string version,
    std::map<std::string, std::string> fields
)
    : m_version(std::move(version)),
      m_fields(std::move(fields)) {}

const std::string& KeyValueFileDocument::version() const {
    return m_version;
}

const std::map<std::string, std::string>& KeyValueFileDocument::fields() const {
    return m_fields;
}

bool KeyValueFileDocument::hasField(
    const std::string& key
) const {
    return m_fields.find(key) != m_fields.end();
}

std::string KeyValueFileDocument::requireField(
    const std::string& key
) const {
    const auto found =
        m_fields.find(key);

    if (found == m_fields.end()) {
        throw std::invalid_argument("Missing key-value field: " + key);
    }

    return found->second;
}

crypto::Hash256 KeyValueFileDocument::requireHash(
    const std::string& key
) const {
    return crypto::Hash256::parseHex(requireField(key), key);
}

std::optional<crypto::Hash256> KeyValueFileDocument::requireOptionalHash(
    const std::string& key
) const {
    if (requireField(key) == kAbsentHash) return std::nullopt;
    return requireHash(key);
}

std::string KeyValueFileDocument::requireBytes(
    const std::string& key
) const {
    const std::string text = requireField(key);
    if (!crypto::isHexString(text) ||
        text.find_first_of("ABCDEF") != std::string::npos) {
        throw std::invalid_argument(
            "Field is not lowercase hexadecimal: " + key);
    }
    const std::vector<unsigned char> bytes = crypto::hexDecode(text);
    return std::string(bytes.begin(), bytes.end());
}

std::string KeyValueFileCodec::optionalHashText(
    const std::optional<crypto::Hash256>& value
) {
    return value.has_value() ? value->toHex() : std::string(kAbsentHash);
}

std::string KeyValueFileCodec::bytesText(std::string_view bytes) {
    return crypto::hexEncode(
        reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
}

void KeyValueFileDocument::requireOnlyFields(
    const std::set<std::string>& allowedFields
) const {
    for (const auto& [key, ignored] : m_fields) {
        (void)ignored;

        if (allowedFields.find(key) == allowedFields.end()) {
            throw std::invalid_argument("Unknown key-value field: " + key);
        }
    }
}

KeyValueFileView::KeyValueFileView()
    : m_version(""),
      m_fields() {}

KeyValueFileView::KeyValueFileView(
    std::string version,
    std::map<std::string, std::string_view> fields
)
    : m_version(std::move(version)),
      m_fields(std::move(fields)) {}

const std::string& KeyValueFileView::version() const {
    return m_version;
}

const std::map<std::string, std::string_view>& KeyValueFileView::fields() const {
    return m_fields;
}

bool KeyValueFileView::hasField(
    const std::string& key
) const {
    return m_fields.find(key) != m_fields.end();
}

std::string_view KeyValueFileView::requireField(
    const std::string& key
) const {
    const auto found =
        m_fields.find(key);

    if (found == m_fields.end()) {
        throw std::invalid_argument("Missing key-value field: " + key);
    }

    return found->second;
}

void KeyValueFileView::requireOnlyFields(
    const std::set<std::string>& allowedFields
) const {
    for (const auto& [key, ignored] : m_fields) {
        (void)ignored;

        if (allowedFields.find(key) == allowedFields.end()) {
            throw std::invalid_argument("Unknown key-value field: " + key);
        }
    }
}

KeyValueFileDocument KeyValueFileCodec::parse(
    const std::string& contents,
    const std::string& expectedVersion
) {
    const KeyValueFileView view =
        parseView(contents, expectedVersion);

    std::map<std::string, std::string> fields;
    for (const auto& [key, value] : view.fields()) {
        fields.emplace(key, std::string(value));
    }

    return KeyValueFileDocument(
        view.version(),
        std::move(fields)
    );
}

KeyValueFileView KeyValueFileCodec::parseView(
    std::string_view contents,
    const std::string& expectedVersion
) {
    if (expectedVersion.empty()) {
        throw std::invalid_argument("Expected key-value file version cannot be empty.");
    }

    std::map<std::string, std::string_view> fields;
    bool sawVersion = false;
    std::size_t lineNumber = 0;
    std::size_t position = 0;

    // Line splitting matches std::getline on '\n': a final line without a
    // terminator is still a line, and a trailing terminator adds none.
    while (position < contents.size()) {
        const std::size_t newline = contents.find('\n', position);
        const std::size_t lineEnd =
            newline == std::string_view::npos ? contents.size() : newline;
        std::string_view line = contents.substr(position, lineEnd - position);
        position = newline == std::string_view::npos ? contents.size() : newline + 1;
        ++lineNumber;

        if (!line.empty() &&
            line.back() == '\r') {
            line.remove_suffix(1);
        }

        if (line.empty()) {
            throw std::invalid_argument("Blank line in key-value file.");
        }

        if (!sawVersion) {
            if (line != expectedVersion) {
                throw std::invalid_argument(
                    "Unsupported key-value file version: " + std::string(line));
            }

            sawVersion = true;
            continue;
        }

        const std::size_t separator =
            line.find('=');

        if (separator == std::string_view::npos ||
            separator == 0 ||
            separator + 1 >= line.size()) {
            throw std::invalid_argument("Malformed key-value line: " + std::to_string(lineNumber));
        }

        const std::string_view key =
            line.substr(0, separator);

        const std::string_view value =
            line.substr(separator + 1);

        if (!isSafeKey(key)) {
            throw std::invalid_argument(
                "Unsafe key-value field name: " + std::string(key));
        }

        validateValue(key, value);

        if (!fields.emplace(std::string(key), value).second) {
            throw std::invalid_argument(
                "Duplicate key-value field: " + std::string(key));
        }
    }

    if (!sawVersion) {
        throw std::invalid_argument("Missing key-value file version.");
    }

    return KeyValueFileView(
        expectedVersion,
        std::move(fields)
    );
}

std::string KeyValueFileCodec::serialize(
    const std::string& version,
    const std::vector<std::pair<std::string, std::string>>& fields
) {
    FieldViews views;
    views.reserve(fields.size());
    for (const auto& [key, value] : fields) {
        views.emplace_back(key, value);
    }

    std::string output;
    serializeTo(
        version,
        views,
        [&output](std::string_view piece) { output.append(piece); }
    );
    return output;
}

void KeyValueFileCodec::serializeTo(
    std::string_view version,
    const FieldViews& fields,
    const std::function<void(std::string_view)>& sink
) {
    if (version.empty() ||
        version.find('\n') != std::string_view::npos ||
        version.find('\r') != std::string_view::npos) {
        throw std::invalid_argument("Invalid key-value file version.");
    }

    // Validate every field before emitting anything, so a rejected document
    // never leaves partial output (possibly secret) in the caller's sink.
    std::set<std::string_view> seen;
    for (const auto& [key, value] : fields) {
        if (!isSafeKey(key)) {
            throw std::invalid_argument(
                "Unsafe key-value field name: " + std::string(key));
        }

        validateValue(key, value);

        if (!seen.insert(key).second) {
            throw std::invalid_argument(
                "Duplicate key-value field: " + std::string(key));
        }
    }

    sink(version);
    sink("\n");

    for (const auto& [key, value] : fields) {
        sink(key);
        sink("=");
        sink(value);
        sink("\n");
    }
}

} // namespace nodo::serialization
