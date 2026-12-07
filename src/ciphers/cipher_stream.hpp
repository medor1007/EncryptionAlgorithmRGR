#ifndef CIPHER_STREAM_HPP
#define CIPHER_STREAM_HPP

#include "cipher_module_api.h"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace cipher_stream {

struct MemoryWiper {
    void* data;
    std::size_t size;
    ~MemoryWiper() {
        if (data != nullptr && size != 0) OPENSSL_cleanse(data, size);
    }
};

class StreamReader {
public:
    StreamReader(CipherReadCallback callback, void* context)
        : callback_(callback), context_(context) {}
    ~StreamReader() { OPENSSL_cleanse(buffer_.data(), buffer_.size()); }

    bool read_exact(std::uint8_t* destination, std::size_t size) {
        std::size_t copied = 0;
        while (copied < size) {
            if (position_ == available_ && (!refill() || available_ == 0)) return false;
            const std::size_t chunk = std::min(size - copied, available_ - position_);
            std::copy_n(buffer_.begin() + static_cast<std::ptrdiff_t>(position_), chunk,
                        destination + copied);
            position_ += chunk;
            copied += chunk;
        }
        return true;
    }

    bool at_end() {
        return position_ == available_ && refill() && available_ == 0;
    }

private:
    bool refill() {
        position_ = 0;
        available_ = 0;
        if (ended_) return true;
        if (!callback_(context_, buffer_.data(), buffer_.size(), &available_) ||
            available_ > buffer_.size()) return false;
        if (available_ == 0) ended_ = true;
        return true;
    }

    CipherReadCallback callback_;
    void* context_;
    std::array<std::uint8_t, 65536> buffer_{};
    std::size_t position_ = 0;
    std::size_t available_ = 0;
    bool ended_ = false;
};

class StreamWriter {
public:
    StreamWriter(CipherWriteCallback callback, void* context)
        : callback_(callback), context_(context) {}
    ~StreamWriter() { OPENSSL_cleanse(buffer_.data(), buffer_.size()); }

    bool write(const std::uint8_t* data, std::size_t size) {
        std::size_t copied = 0;
        while (copied < size) {
            const std::size_t chunk = std::min(size - copied,
                                               buffer_.size() - buffered_);
            std::copy_n(data + copied, chunk,
                        buffer_.begin() + static_cast<std::ptrdiff_t>(buffered_));
            buffered_ += chunk;
            copied += chunk;
            if (buffered_ == buffer_.size() && !flush()) return false;
        }
        return true;
    }

    bool finish() { return flush(); }

private:
    bool flush() {
        if (buffered_ == 0) return true;
        if (!callback_(context_, buffer_.data(), buffered_)) return false;
        OPENSSL_cleanse(buffer_.data(), buffered_);
        buffered_ = 0;
        return true;
    }

    CipherWriteCallback callback_;
    void* context_;
    std::array<std::uint8_t, 65536> buffer_{};
    std::size_t buffered_ = 0;
};

struct BufferStream {
    ConstBuffer input;
    MutBuffer& output;
    std::size_t input_position = 0;
    std::size_t output_position = 0;

    static int read(void* context, std::uint8_t* buffer, std::size_t capacity,
                    std::size_t* bytes_read) {
        auto& stream = *static_cast<BufferStream*>(context);
        const std::size_t size = std::min(capacity, stream.input.size - stream.input_position);
        if (size != 0) std::memcpy(buffer, stream.input.data + stream.input_position, size);
        stream.input_position += size;
        *bytes_read = size;
        return 1;
    }

    static int write(void* context, const std::uint8_t* buffer, std::size_t size) {
        auto& stream = *static_cast<BufferStream*>(context);
        if (size > stream.output.size - stream.output_position) return 0;
        if (size != 0) std::memcpy(stream.output.data + stream.output_position, buffer, size);
        stream.output_position += size;
        return 1;
    }
};

}

#endif
