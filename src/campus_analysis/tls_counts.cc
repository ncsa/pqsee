// Count TLS records by version, suite, group, and Zeek's establishment flag.
#include <json-c/json.h>

#include <array>
#include <cstdint>
#include <sstream>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>

using Labels = std::set<std::string>;

std::string public_label(json_object *row, const char *field, const Labels &allowed) {
    json_object *value = nullptr;
    if (!json_object_object_get_ex(row, field, &value) || !value) return "(missing)";
    if (!json_object_is_type(value, json_type_string)) throw std::runtime_error("Invalid TLS field type");
    const std::string text(json_object_get_string(value), json_object_get_string_len(value));
    if (text.empty() || text == "-") return "(missing)";
    if (allowed.count(text)) return text;
    // Zeek represents unrecognized TLS code points as unknown-<uint16>.
    if (text.compare(0, 8, "unknown-") == 0 && text.size() > 8 && text.size() <= 13) {
        auto digits = text.substr(8);
        if (digits.find_first_not_of("0123456789") == digits.npos && std::stoul(digits) <= 65535)
            return "unknown-" + std::to_string(std::stoul(digits));
    }
    return "(unlisted)";
}

Labels read_labels(const char *names) {
    Labels labels;
    std::istringstream input(names);
    for (std::string label; input >> label;) labels.insert(label);
    return labels;
}

int main(int argc, char **argv) {
    if (argc != 4) return 1;
    const auto versions = read_labels(argv[1]);
    const auto ciphers = read_labels(argv[2]);
    const auto groups = read_labels(argv[3]);
    std::string line;
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);
    auto parser = json_tokener_new();
    json_tokener_set_flags(parser, JSON_TOKENER_STRICT);
    std::map<std::array<std::string,3>, std::array<std::uint64_t,2>> counts;
    while (std::getline(std::cin, line)) {
        auto row = json_tokener_parse_ex(parser, line.data(), line.size());
        if (!row || json_tokener_get_error(parser) != json_tokener_success ||
            !json_object_is_type(row, json_type_object)) return 2;
        json_object *status = nullptr;
        if (!json_object_object_get_ex(row, "established", &status) ||
            !json_object_is_type(status, json_type_boolean)) return 3;
        try {
            auto &n = counts[{public_label(row, "version", versions),
                              public_label(row, "cipher", ciphers),
                              public_label(row, "curve", groups)}];
            ++n[json_object_get_boolean(status) ? 1 : 0];
        } catch (const std::runtime_error &) {
            return 2;
        }
        json_object_put(row);
        json_tokener_reset(parser);
    }
    if (!std::cin.eof()) return 4;
    for (const auto &[key,n] : counts)
        std::cout << key[0] << '\t' << key[1] << '\t' << key[2] << '\t' << n[0] << '\t' << n[1] << '\n';
    json_tokener_free(parser);
}
