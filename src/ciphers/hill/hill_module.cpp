#include "../cipher_stream.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <numeric>

namespace {

using cipher_stream::BufferStream;
using cipher_stream::MemoryWiper;
using cipher_stream::StreamReader;
using cipher_stream::StreamWriter;

constexpr std::size_t KEY_SIZE = 4;
constexpr std::size_t HEADER_SIZE = 12;
constexpr std::array<std::uint8_t, 4> MAGIC{'H', 'I', 'L', '4'};

int inverse_mod_256(int value, int& inverse) {
    value %= 256;
    if (value < 0) {
        value += 256;
    }
    if (std::gcd(value, 256) != 1) {
        return 0;
    }

    for (int candidate = 1; candidate < 256; ++candidate) {
        if ((value * candidate) % 256 == 1) {
            inverse = candidate;
            return 1;
        }
    }
    return 0;
}

std::uint8_t mod_256(int value) {
    value %= 256;
    if (value < 0) {
        value += 256;
    }
    return static_cast<std::uint8_t>(value);
}

int allocate_copy(const std::uint8_t* data, std::size_t size, std::uint8_t** output) {
    if (output == nullptr || (data == nullptr && size != 0)) {
        return 0;
    }
    *output = nullptr;
    if (size == 0) {
        return 1;
    }

    auto* buffer = static_cast<std::uint8_t*>(std::malloc(size));
    if (buffer == nullptr) {
        return 0;
    }
    std::memcpy(buffer, data, size);
    *output = buffer;
    return 1;
}

int generate_keys_alloc(const std::uint8_t* parameters,
                  std::size_t parameters_size,
                  std::uint8_t** encryption_key,
                  std::size_t* encryption_key_size,
                  std::uint8_t** decryption_key,
                  std::size_t* decryption_key_size) {
    (void)parameters;
    if (parameters_size != 0 || encryption_key == nullptr ||
        encryption_key_size == nullptr || decryption_key == nullptr ||
        decryption_key_size == nullptr) {
        return 0;
    }

    *encryption_key = nullptr;
    *decryption_key = nullptr;
    *encryption_key_size = 0;
    *decryption_key_size = 0;

    try {
        std::array<std::uint8_t, KEY_SIZE> key{};
        std::array<std::uint8_t, KEY_SIZE> inverse{};
        MemoryWiper key_wiper{key.data(), key.size()};
        MemoryWiper inverse_wiper{inverse.data(), inverse.size()};
        int determinant_inverse = 0;

        do {
            if (RAND_bytes(key.data(), static_cast<int>(key.size())) != 1) return 0;
        } while (!inverse_mod_256(
            static_cast<int>(key[0]) * key[3] - static_cast<int>(key[1]) * key[2],
            determinant_inverse));

        inverse[0] = mod_256(determinant_inverse * key[3]);
        inverse[1] = mod_256(-determinant_inverse * key[1]);
        inverse[2] = mod_256(-determinant_inverse * key[2]);
        inverse[3] = mod_256(determinant_inverse * key[0]);

        if (!allocate_copy(key.data(), key.size(), encryption_key) ||
            !allocate_copy(inverse.data(), inverse.size(), decryption_key)) {
            if (*encryption_key != nullptr) OPENSSL_cleanse(*encryption_key, key.size());
            if (*decryption_key != nullptr) OPENSSL_cleanse(*decryption_key, inverse.size());
            std::free(*encryption_key);
            std::free(*decryption_key);
            *encryption_key = nullptr;
            *decryption_key = nullptr;
            return 0;
        }

        *encryption_key_size = key.size();
        *decryption_key_size = inverse.size();
        return 1;
    } catch (...) {
        return 0;
    }
}

void free_buffer_impl(std::uint8_t* buffer, std::size_t buffer_size) {
    if (buffer != nullptr) OPENSSL_cleanse(buffer, buffer_size);
    std::free(buffer);
}

std::uint64_t decode_length(const std::uint8_t* source) {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        value |= static_cast<std::uint64_t>(source[index]) << (index * 8);
    }
    return value;
}

void transform_pair(const std::uint8_t* key,
                    int first,
                    int second,
                    std::uint8_t* output) {
    output[0] = mod_256(first * key[0] + second * key[2]);
    output[1] = mod_256(first * key[1] + second * key[3]);
}

int encrypt_stream_impl(ConstBuffer key,
                        std::uint64_t input_size,
                        CipherReadCallback read_callback,
                        CipherWriteCallback write_callback,
                        void* context) {
    if (key.data == nullptr || key.size != KEY_SIZE ||
        read_callback == nullptr || write_callback == nullptr ||
        input_size > std::numeric_limits<std::size_t>::max()) return 0;
    int determinant_inverse = 0;
    if (!inverse_mod_256(static_cast<int>(key.data[0]) * key.data[3] -
                         static_cast<int>(key.data[1]) * key.data[2],
                         determinant_inverse)) return 0;

    std::array<std::uint8_t, HEADER_SIZE> header{};
    std::copy(MAGIC.begin(), MAGIC.end(), header.begin());
    for (std::size_t index = 0; index < sizeof(input_size); ++index) {
        header[4 + index] = static_cast<std::uint8_t>(input_size >> (index * 8));
    }
    StreamReader reader(read_callback, context);
    StreamWriter writer(write_callback, context);
    if (!writer.write(header.data(), header.size())) return 0;

    std::array<std::uint8_t, 65536> input_buffer{};
    MemoryWiper input_wiper{input_buffer.data(), input_buffer.size()};
    std::array<std::uint8_t, 65536> output_buffer{};
    std::uint64_t remaining = input_size;
    while (remaining >= 2) {
        const std::size_t chunk_size = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining & ~std::uint64_t{1}, input_buffer.size()));
        if (!reader.read_exact(input_buffer.data(), chunk_size)) return 0;
        for (std::size_t offset = 0; offset < chunk_size; offset += 2) {
            transform_pair(key.data, input_buffer[offset], input_buffer[offset + 1],
                           output_buffer.data() + offset);
        }
        if (!writer.write(output_buffer.data(), chunk_size)) return 0;
        remaining -= chunk_size;
    }
    if (remaining == 1) {
        std::uint8_t final_byte = 0;
        MemoryWiper final_byte_wiper{&final_byte, sizeof(final_byte)};
        std::array<std::uint8_t, 2> encrypted_pair{};
        if (!reader.read_exact(&final_byte, 1)) return 0;
        transform_pair(key.data, final_byte, 1, encrypted_pair.data());
        if (!writer.write(encrypted_pair.data(), encrypted_pair.size())) return 0;
    } else {
        const std::array<std::uint8_t, 2> padding{2, 2};
        std::array<std::uint8_t, 2> encrypted_pair{};
        transform_pair(key.data, padding[0], padding[1], encrypted_pair.data());
        if (!writer.write(encrypted_pair.data(), encrypted_pair.size())) return 0;
    }
    return reader.at_end() && writer.finish() ? 1 : 0;
}

int decrypt_stream_impl(ConstBuffer key,
                        CipherReadCallback read_callback,
                        CipherWriteCallback write_callback,
                        void* context) {
    if (key.data == nullptr || key.size != KEY_SIZE ||
        read_callback == nullptr || write_callback == nullptr) return 0;
    int determinant_inverse = 0;
    if (!inverse_mod_256(static_cast<int>(key.data[0]) * key.data[3] -
                         static_cast<int>(key.data[1]) * key.data[2],
                         determinant_inverse)) return 0;

    StreamReader reader(read_callback, context);
    StreamWriter writer(write_callback, context);
    std::array<std::uint8_t, HEADER_SIZE> header{};
    if (!reader.read_exact(header.data(), header.size()) ||
        !std::equal(MAGIC.begin(), MAGIC.end(), header.begin())) return 0;
    const std::uint64_t original_size = decode_length(header.data() + 4);
    const std::uint64_t padding = 2 - original_size % 2;
    if (original_size > std::numeric_limits<std::uint64_t>::max() - padding) return 0;
    const std::uint64_t encrypted_size = original_size + padding;

    std::uint64_t position = 0;
    while (position < encrypted_size) {
        std::array<std::uint8_t, 2> encrypted_pair{};
        std::array<std::uint8_t, 2> plaintext_pair{};
        MemoryWiper plaintext_wiper{plaintext_pair.data(), plaintext_pair.size()};
        if (!reader.read_exact(encrypted_pair.data(), encrypted_pair.size())) return 0;
        transform_pair(key.data, encrypted_pair[0], encrypted_pair[1],
                       plaintext_pair.data());
        for (std::size_t index = 0; index < plaintext_pair.size(); ++index) {
            const std::uint64_t byte_position = position + index;
            if (byte_position < original_size) {
                if (!writer.write(&plaintext_pair[index], 1)) return 0;
            } else if (plaintext_pair[index] != padding) {
                return 0;
            }
        }
        position += encrypted_pair.size();
    }
    return reader.at_end() && writer.finish() ? 1 : 0;
}

std::size_t output_size(std::size_t input_size, int operation_type) {
    if (operation_type == CIPHER_OPERATION_ENCRYPT) {
        const std::size_t padding = 2 - input_size % 2;
        if (input_size > std::numeric_limits<std::size_t>::max() - padding - HEADER_SIZE) {
            return 0;
        }
        return HEADER_SIZE + input_size + padding;
    }
    if (operation_type == CIPHER_OPERATION_DECRYPT) return input_size;
    return 0;
}

int transform_buffer(ConstBuffer key, ConstBuffer input, MutBuffer* output,
                     int operation) {
    if (output == nullptr || output->data == nullptr ||
        (input.data == nullptr && input.size != 0)) return CIPHER_MODULE_STATUS_ERROR;
    const std::size_t required = output_size(input.size, operation);
    if (required == 0 || output->size < required) return CIPHER_MODULE_STATUS_ERROR;

    BufferStream stream{input, *output};
    const int status = operation == CIPHER_OPERATION_ENCRYPT
        ? encrypt_stream(key, input.size, BufferStream::read, BufferStream::write, &stream)
        : decrypt_stream(key, BufferStream::read, BufferStream::write, &stream);
    if (status == CIPHER_MODULE_STATUS_OK) output->size = stream.output_position;
    return status;
}

}

extern "C" CIPHER_MODULE_EXPORT const AlgorithmInfo* get_algorithm_info(void) {
    static const AlgorithmInfo INFORMATION{
        CIPHER_MODULE_ABI_VERSION, sizeof(AlgorithmInfo),
        "Шифр Хилла (байтовый вариант)", 4};
    return &INFORMATION;
}

extern "C" CIPHER_MODULE_EXPORT std::size_t get_output_size(
    std::size_t input_size, int operation_type) {
    return output_size(input_size, operation_type);
}

extern "C" CIPHER_MODULE_EXPORT int generate_keys(
    const std::uint8_t* parameters, std::size_t parameters_size,
    std::uint8_t** encryption_key, std::size_t* encryption_key_size,
    std::uint8_t** decryption_key, std::size_t* decryption_key_size) {
    return generate_keys_alloc(parameters, parameters_size, encryption_key,
                               encryption_key_size, decryption_key,
                               decryption_key_size) != 0
        ? CIPHER_MODULE_STATUS_OK : CIPHER_MODULE_STATUS_ERROR;
}

extern "C" CIPHER_MODULE_EXPORT int encrypt(
    ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    return transform_buffer(key, input, output, CIPHER_OPERATION_ENCRYPT);
}

extern "C" CIPHER_MODULE_EXPORT int decrypt(
    ConstBuffer key, ConstBuffer input, MutBuffer* output) {
    return transform_buffer(key, input, output, CIPHER_OPERATION_DECRYPT);
}

extern "C" CIPHER_MODULE_EXPORT void free_buffer(
    std::uint8_t* buffer, std::size_t buffer_size) {
    free_buffer_impl(buffer, buffer_size);
}

extern "C" CIPHER_MODULE_EXPORT int encrypt_stream(
    ConstBuffer key, std::uint64_t input_size,
    CipherReadCallback read_callback, CipherWriteCallback write_callback,
    void* context) {
    try {
        return encrypt_stream_impl(key, input_size, read_callback,
                                   write_callback, context) != 0
            ? CIPHER_MODULE_STATUS_OK : CIPHER_MODULE_STATUS_ERROR;
    } catch (...) {
        return CIPHER_MODULE_STATUS_ERROR;
    }
}

extern "C" CIPHER_MODULE_EXPORT int decrypt_stream(
    ConstBuffer key, CipherReadCallback read_callback,
    CipherWriteCallback write_callback, void* context) {
    try {
        return decrypt_stream_impl(key, read_callback, write_callback, context) != 0
            ? CIPHER_MODULE_STATUS_OK : CIPHER_MODULE_STATUS_ERROR;
    } catch (...) {
        return CIPHER_MODULE_STATUS_ERROR;
    }
}
