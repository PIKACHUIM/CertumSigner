#include "openpgp.h"

#include "digest.h"
#include "util.h"

#include <algorithm>

namespace cs {
namespace pgp {

namespace {

void append_u32_be(std::string &out, uint32_t value) {
    out.push_back(static_cast<char>((value >> 24) & 0xff));
    out.push_back(static_cast<char>((value >> 16) & 0xff));
    out.push_back(static_cast<char>((value >> 8) & 0xff));
    out.push_back(static_cast<char>(value & 0xff));
}

void append_u16_be(std::string &out, uint32_t value) {
    out.push_back(static_cast<char>((value >> 8) & 0xff));
    out.push_back(static_cast<char>(value & 0xff));
}

std::string encode_packet_header(uint8_t tag, size_t length) {
    std::string head;
    head.push_back(static_cast<char>(0xc0 | (tag & 0x3f)));
    if (length < 192) {
        head.push_back(static_cast<char>(length));
    } else if (length < 8384) {
        const size_t adjusted = length - 192;
        head.push_back(static_cast<char>((adjusted >> 8) + 192));
        head.push_back(static_cast<char>(adjusted & 0xff));
    } else {
        head.push_back(static_cast<char>(255));
        append_u32_be(head, static_cast<uint32_t>(length));
    }
    return head;
}

std::string encode_mpi(const std::string &big_endian) {
    size_t start = 0;
    while (start < big_endian.size() && big_endian[start] == '\0') start++;
    std::string out;
    if (start >= big_endian.size()) {
        out.push_back('\0');
        out.push_back('\0');
        return out;
    }
    const unsigned char first = static_cast<unsigned char>(big_endian[start]);
    unsigned bits = 0;
    for (unsigned char v = first; v != 0; v >>= 1) bits++;
    const size_t bytes = big_endian.size() - start;
    const uint32_t bit_length = static_cast<uint32_t>((bytes - 1) * 8 + bits);
    append_u16_be(out, bit_length);
    out.append(big_endian.data() + start, bytes);
    return out;
}

uint32_t crc24(const std::string &data) {
    uint32_t crc = 0xb704ce;
    for (unsigned char byte : data) {
        crc ^= static_cast<uint32_t>(byte) << 16;
        for (int i = 0; i < 8; i++) {
            crc <<= 1;
            if (crc & 0x1000000) crc ^= 0x1864cfb;
        }
    }
    return crc & 0xffffff;
}

void append_subpacket(std::string &body, uint8_t type, const std::string &data) {
    const size_t len = data.size() + 1;
    if (len < 192) {
        body.push_back(static_cast<char>(len));
    } else {
        body.push_back(static_cast<char>(255));
        append_u32_be(body, static_cast<uint32_t>(len));
    }
    body.push_back(static_cast<char>(type));
    body += data;
}

std::string hex_bytes(const std::string &hex) {
    std::vector<uint8_t> v = from_hex(hex);
    return std::string(reinterpret_cast<const char *>(v.data()), v.size());
}

} // namespace

std::string hashed_creation_time(uint32_t created) {
    std::string data;
    append_u32_be(data, created);
    std::string out;
    append_subpacket(out, 2, data);
    return out;
}

std::string unhashed_issuer_key_id(const OpenPgpIdentity &identity) {
    std::string key_hex = identity.key_id;
    if (key_hex.size() != 16 && identity.fingerprint.size() >= 16) {
        key_hex = identity.fingerprint.substr(identity.fingerprint.size() - 16);
    }
    std::string key_id = hex_bytes(key_hex);
    if (key_id.size() > 8) key_id = key_id.substr(key_id.size() - 8);
    if (key_id.size() < 8) key_id.insert(0, 8 - key_id.size(), '\0');
    std::string out;
    append_subpacket(out, 16, key_id);
    return out;
}

uint8_t hash_algo_id(const std::string &algorithm) {
    const std::string name = digest::normalize(algorithm);
    if (name == "sha1") return 2;
    if (name == "sha256") return 8;
    if (name == "sha384") return 9;
    if (name == "sha512") return 10;
    return 0;
}

std::string signature_trailer(uint8_t sig_type, const std::string &hashed_subpackets, uint8_t hash_algo) {
    std::string out;
    out.push_back('\x04');  // version 4
    out.push_back(static_cast<char>(sig_type));
    out.push_back('\x01');  // RSA
    out.push_back(static_cast<char>(hash_algo));
    append_u16_be(out, static_cast<uint32_t>(hashed_subpackets.size()));
    out += hashed_subpackets;
    out.push_back('\x04');
    out.push_back('\xff');
    append_u32_be(out, static_cast<uint32_t>(6 + hashed_subpackets.size()));
    return out;
}

std::string build_signature_packet(uint8_t sig_type, const std::string &hashed_subpackets,
                                   const std::string &unhashed_subpackets, const std::string &digest,
                                   const std::string &rsa_signature, uint8_t hash_algo) {
    std::string body;
    body.push_back('\x04');
    body.push_back(static_cast<char>(sig_type));
    body.push_back('\x01');
    body.push_back(static_cast<char>(hash_algo));
    append_u16_be(body, static_cast<uint32_t>(hashed_subpackets.size()));
    body += hashed_subpackets;
    append_u16_be(body, static_cast<uint32_t>(unhashed_subpackets.size()));
    body += unhashed_subpackets;
    if (digest.size() >= 2) {
        body.append(digest.data(), 2);
    } else {
        body.push_back('\0');
        body.push_back('\0');
    }
    body += encode_mpi(rsa_signature);
    return encode_packet_header(2, body.size()) + body;
}

std::string armor_signature(const std::string &packet) {
    const std::string base64 = base64_encode(packet);
    std::string out = "-----BEGIN PGP SIGNATURE-----\n\n";
    for (size_t i = 0; i < base64.size(); i += 64) {
        out += base64.substr(i, 64);
        out.push_back('\n');
    }
    const uint32_t check = crc24(packet);
    const std::string crc_bytes = std::string({static_cast<char>((check >> 16) & 0xff),
                                               static_cast<char>((check >> 8) & 0xff),
                                               static_cast<char>(check & 0xff)});
    out += "=" + base64_encode(crc_bytes) + "\n";
    out += "-----END PGP SIGNATURE-----\n";
    return out;
}

} // namespace pgp
} // namespace cs
