#include "core/operations.hpp"
#include "core/cipher_module.hpp"
#include "core/command_line.hpp"
#include "core/secure_memory.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <filesystem>
#include <array>
#include <fstream>
#include <cstdio>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#else
#define NOMINMAX
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#endif

namespace {

enum class Cipher {
    HILL,
    ELGAMAL,
};

struct VectorCleanser {
    SecureBytes& bytes;
    ~VectorCleanser() {
        if (!bytes.empty()) OPENSSL_cleanse(bytes.data(), bytes.size());
    }
};

struct FileCloser {
    void operator()(std::FILE* file) const {
        if (file != nullptr) std::fclose(file);
    }
};

using FilePtr = std::unique_ptr<std::FILE, FileCloser>;

struct FileStreamContext {
    std::istream* input;
    std::FILE* input_spool;
    std::FILE* output_spool;
};

std::size_t read_chunk(std::istream& source, std::uint8_t* buffer, std::size_t capacity) {
    source.read(reinterpret_cast<char*>(buffer), static_cast<std::streamsize>(capacity));
    return static_cast<std::size_t>(source.gcount());
}

bool input_ok(const std::istream& source) {
    return !source.bad() && (!source.fail() || source.eof());
}

int read_stream_callback(void* context, std::uint8_t* buffer,
                         std::size_t capacity, std::size_t* bytes_read) {
    if (context == nullptr || buffer == nullptr || bytes_read == nullptr) return 0;
    auto* stream = static_cast<FileStreamContext*>(context);
    if (stream->input_spool != nullptr) {
        *bytes_read = std::fread(buffer, 1, capacity, stream->input_spool);
        return std::ferror(stream->input_spool) == 0;
    }
    *bytes_read = read_chunk(*stream->input, buffer, capacity);
    return input_ok(*stream->input);
}

int write_stream_callback(void* context, const std::uint8_t* buffer,
                          std::size_t size) {
    if (context == nullptr || (buffer == nullptr && size != 0)) return 0;
    auto* stream = static_cast<FileStreamContext*>(context);
    return size == 0 || std::fwrite(buffer, 1, size, stream->output_spool) == size;
}

bool read_key_stream(std::istream& source, SecureBytes& data, std::size_t maximum_size) {
    std::array<std::uint8_t, 4096> buffer{};
    struct BufferWiper {
        std::array<std::uint8_t, 4096>& bytes;
        ~BufferWiper() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
    } wiper{buffer};
    while (true) {
        const std::size_t count = read_chunk(source, buffer.data(), buffer.size());
        if (count > maximum_size - data.size()) return false;
        data.insert(data.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
        if (count < buffer.size()) return input_ok(source);
    }
}

bool read_file(const std::string& path, SecureBytes& data, std::size_t maximum_size) {
    std::ifstream file;
    file.rdbuf()->pubsetbuf(nullptr, 0);
    file.open(std::filesystem::path(path), std::ios::binary);
    return file && read_key_stream(file, data, maximum_size);
}

FilePtr create_private_output(const std::filesystem::path& path) {
#ifndef _WIN32
    const int descriptor = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (descriptor < 0) return {};
    FILE* file = fdopen(descriptor, "wb");
    if (file == nullptr) {
        close(descriptor);
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
    }
#else
    FILE* file = std::fopen(path.string().c_str(), "wbx");
#endif
    if (file != nullptr && std::setvbuf(file, nullptr, _IONBF, 0) != 0) {
        std::fclose(file);
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
        return {};
    }
    return FilePtr(file);
}

// Поток C++ пишет в уже открытый закрытый от других пользователей файл.
class PrivateOutputBuffer : public std::streambuf {
public:
    explicit PrivateOutputBuffer(FILE* file) : file_(file) {}

protected:
    std::streamsize xsputn(const char* data, std::streamsize size) override {
        return static_cast<std::streamsize>(
            std::fwrite(data, 1, static_cast<std::size_t>(size), file_));
    }

    int sync() override { return std::fflush(file_) == 0 ? 0 : -1; }

private:
    FILE* file_;
};

template <typename Write>
bool write_file(const std::string& path, Write write) {
    const std::filesystem::path destination(path);
    const std::filesystem::path temporary = path + ".tmp";
    FilePtr file = create_private_output(temporary);
    if (!file) return false;
    PrivateOutputBuffer buffer(file.get());
    std::ostream output(&buffer);
    const bool written = write(output) && static_cast<bool>(output.flush());
    const bool closed = std::fclose(file.release()) == 0;
    if (!written || !closed) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        return false;
    }
#ifndef _WIN32
    if (chmod(temporary.c_str(), S_IRUSR | S_IWUSR) != 0) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        return false;
    }
#endif
#ifdef _WIN32
    if (!MoveFileExW(temporary.c_str(), destination.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        return false;
    }
#else
    if (std::rename(temporary.c_str(), destination.c_str()) != 0) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        return false;
    }
#endif
    return true;
}

bool prepare_output_directory(const std::string& output_path) {
    const std::filesystem::path parent = std::filesystem::path(output_path).parent_path();
    if (parent.empty()) {
        return true;
    }
    std::error_code error;
    std::filesystem::create_directories(parent, error);
    if (error) {
        std::cerr << "Не удалось создать папку для файла «" << output_path
                  << "»: " << error.message() << ".\n";
        return false;
    }
    return true;
}

std::filesystem::path module_path(Cipher cipher, const char* executable_path) {
    std::filesystem::path executable(executable_path);
    std::filesystem::path directory = executable.has_parent_path()
        ? executable.parent_path()
        : std::filesystem::current_path();
#ifdef _WIN32
    const char* filename = cipher == Cipher::HILL ? "cipher_hill.dll" : "cipher_elgamal.dll";
#elif __APPLE__
    const char* filename = cipher == Cipher::HILL ? "libcipher_hill.dylib" : "libcipher_elgamal.dylib";
#else
    const char* filename = cipher == Cipher::HILL ? "libcipher_hill.so" : "libcipher_elgamal.so";
#endif
    return directory / "modules" / filename;
}

struct OwnedModuleBuffer {
    const CipherModuleApi* api = nullptr;
    std::uint8_t* data = nullptr;
    std::size_t size = 0;

    ~OwnedModuleBuffer() {
        if (api != nullptr && data != nullptr) api->free_buffer(data, size);
    }
};

// Формат файла пары ключей: сигнатура, длины и содержимое двух ключей.
constexpr std::array<std::uint8_t, 8> KEY_PAIR_MAGIC{
    'C', 'R', 'Y', 'P', 'K', 'E', 'Y', '1'};

void append_u64(SecureBytes& output, std::uint64_t value) {
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        output.push_back(static_cast<std::uint8_t>(value >> (index * 8)));
    }
}

bool read_u64(const SecureBytes& input,
              std::size_t offset,
              std::uint64_t& value) {
    if (offset > input.size() || input.size() - offset < sizeof(value)) return false;
    value = 0;
    for (std::size_t index = 0; index < sizeof(value); ++index) {
        value |= static_cast<std::uint64_t>(input[offset + index]) << (index * 8);
    }
    return true;
}

bool generate_key_pair(const CipherModule& module,
                       SecureBytes& encryption_key,
                       SecureBytes& decryption_key) {
    const auto* api = module.api();
    OwnedModuleBuffer encryption{api};
    OwnedModuleBuffer decryption{api};
    std::size_t encryption_size = 0;
    std::size_t decryption_size = 0;
    if (api->generate_keys(nullptr, 0, &encryption.data, &encryption_size,
                           &decryption.data, &decryption_size) != CIPHER_MODULE_STATUS_OK ||
        encryption.data == nullptr || decryption.data == nullptr ||
        encryption_size == 0 || decryption_size == 0) {
        return false;
    }
    encryption.size = encryption_size;
    decryption.size = decryption_size;
    encryption_key.assign(encryption.data, encryption.data + encryption_size);
    decryption_key.assign(decryption.data, decryption.data + decryption_size);
    return true;
}

SecureBytes make_key_pair_record(
    const SecureBytes& encryption_key,
    const SecureBytes& decryption_key) {
    SecureBytes record(KEY_PAIR_MAGIC.begin(), KEY_PAIR_MAGIC.end());
    record.reserve(KEY_PAIR_MAGIC.size() + 2 * sizeof(std::uint64_t) +
                   encryption_key.size() + decryption_key.size());
    append_u64(record, encryption_key.size());
    append_u64(record, decryption_key.size());
    record.insert(record.end(), encryption_key.begin(), encryption_key.end());
    record.insert(record.end(), decryption_key.begin(), decryption_key.end());
    return record;
}

bool select_key(const SecureBytes& record,
                OperationMode mode,
                SecureBytes& key) {
    if (record.size() < KEY_PAIR_MAGIC.size() + 2 * sizeof(std::uint64_t) ||
        !std::equal(KEY_PAIR_MAGIC.begin(), KEY_PAIR_MAGIC.end(), record.begin())) {
        key = record;
        return !key.empty();
    }
    std::uint64_t encryption_size = 0;
    std::uint64_t decryption_size = 0;
    constexpr std::size_t LENGTHS_OFFSET = KEY_PAIR_MAGIC.size();
    constexpr std::size_t DATA_OFFSET = LENGTHS_OFFSET + 2 * sizeof(std::uint64_t);
    if (!read_u64(record, LENGTHS_OFFSET, encryption_size) ||
        !read_u64(record, LENGTHS_OFFSET + sizeof(std::uint64_t), decryption_size) ||
        encryption_size > record.size() - DATA_OFFSET ||
        decryption_size != record.size() - DATA_OFFSET - encryption_size) {
        return false;
    }
    const std::size_t selected_offset = mode == OperationMode::ENCRYPT
        ? DATA_OFFSET
        : DATA_OFFSET + static_cast<std::size_t>(encryption_size);
    const std::size_t selected_size = static_cast<std::size_t>(
        mode == OperationMode::ENCRYPT ? encryption_size : decryption_size);
    if (selected_size == 0) return false;
    key.assign(record.begin() + static_cast<std::ptrdiff_t>(selected_offset),
               record.begin() + static_cast<std::ptrdiff_t>(selected_offset + selected_size));
    return true;
}

bool spool_input(std::istream& source, FILE* spool, std::uint64_t& size,
                 std::array<std::uint8_t, 32>& digest) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> digest_context(
        EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!digest_context || EVP_DigestInit_ex(digest_context.get(), EVP_sha256(), nullptr) != 1) {
        return false;
    }
    std::array<std::uint8_t, 65536> buffer{};
    size = 0;
    while (true) {
        const std::size_t count = read_chunk(source, buffer.data(), buffer.size());
        if (count != 0) {
            if (size > std::numeric_limits<std::uint64_t>::max() - count ||
                EVP_DigestUpdate(digest_context.get(), buffer.data(), count) != 1 ||
                std::fwrite(buffer.data(), 1, count, spool) != count) {
                OPENSSL_cleanse(buffer.data(), buffer.size());
                return false;
            }
            size += count;
        }
        if (count < buffer.size()) {
            if (!input_ok(source)) {
                OPENSSL_cleanse(buffer.data(), buffer.size());
                return false;
            }
            break;
        }
    }
    OPENSSL_cleanse(buffer.data(), buffer.size());
    unsigned int digest_size = 0;
    return EVP_DigestFinal_ex(digest_context.get(), digest.data(), &digest_size) == 1 &&
           digest_size == digest.size() && std::fflush(spool) == 0 &&
           std::fseek(spool, 0, SEEK_SET) == 0;
}

bool copy_file_stream(FILE* source, std::ostream& destination) {
    if (std::fseek(source, 0, SEEK_SET) != 0) return false;
    std::array<std::uint8_t, 65536> buffer{};
    while (true) {
        const std::size_t count = std::fread(buffer.data(), 1, buffer.size(), source);
        if (count != 0 && !destination.write(reinterpret_cast<const char*>(buffer.data()),
                                              static_cast<std::streamsize>(count))) {
            OPENSSL_cleanse(buffer.data(), buffer.size());
            return false;
        }
        if (count < buffer.size()) {
            const bool success = std::ferror(source) == 0;
            OPENSSL_cleanse(buffer.data(), buffer.size());
            return success;
        }
    }
}

bool commit_cli_output(const std::string& path, FILE* spool) {
    if (path == "-") return copy_file_stream(spool, std::cout) && std::cout.flush();
    if (!prepare_output_directory(path)) return false;
    return write_file(path, [spool](std::ostream& output) {
        return copy_file_stream(spool, output);
    });
}

bool write_cli_bytes(const std::string& path,
                     const std::uint8_t* data,
                     std::size_t size) {
    const auto write = [data, size](std::ostream& output) {
        return size == 0 || static_cast<bool>(output.write(
            reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size)));
    };
    if (path == "-") return write(std::cout) && std::cout.flush();
    return prepare_output_directory(path) && write_file(path, write);
}

std::string default_key_destination(const CommandLineOptions& options) {
    return options.output_path == "-"
        ? "keys/" + options.algorithm + ".used.keys.bin"
        : options.output_path + ".keys.bin";
}

bool save_encryption_key(const CommandLineOptions& options, const SecureBytes& record) {
    const bool announce = options.save_key_path.empty() || options.save_key_path == "-";
    CommandLineOptions destination_options = options;
    if (announce) destination_options.save_key_path = default_key_destination(options);
    const auto& path = destination_options.save_key_path;
    if (announce && options.key_path != "-") {
        std::error_code error;
        if (std::filesystem::equivalent(options.key_path, path, error)) {
            // При повторном шифровании можно взять уже сохранённую пару.
            destination_options.key_path.clear();
        }
    }
    std::string error;
    if (!validate_file_paths(destination_options, error)) {
        std::cerr << error << '\n';
        return false;
    }

    if (!write_cli_bytes(path, record.data(), record.size())) {
        std::cerr << "Не удалось записать ключ шифрования в «" << path << "».\n";
        return false;
    }
    if (announce) std::cerr << "Ключ шифрования сохранён в «" << path << "».\n";
    return true;
}

bool load_operation_key(const CommandLineOptions& options, const CipherModule& module,
                        SecureBytes& key, SecureBytes& key_record) {
    const std::size_t key_size = module.api()->get_algorithm_info()->key_size;
    constexpr std::size_t header_size = KEY_PAIR_MAGIC.size() + 2 * sizeof(std::uint64_t);
    if (key_size > (std::numeric_limits<std::size_t>::max() - header_size) / 2) {
        std::cerr << "Библиотека указала недопустимую длину ключа.\n";
        return false;
    }
    const std::size_t maximum_key_size = header_size + 2 * key_size;
    const bool key_read = options.key_path == "-"
        ? read_key_stream(std::cin, key_record, maximum_key_size)
        : read_file(options.key_path, key_record, maximum_key_size);
    if (!key_read || !select_key(key_record, options.mode, key)) {
        std::cerr << "Не удалось прочитать ключ из «" << options.key_path << "».\n";
        return false;
    }
    return true;
}

} // namespace

int execute_cli(const CommandLineOptions& options, const char* executable_path) {
    std::string path_error;
    if (!validate_file_paths(options, path_error)) {
        std::cerr << path_error << '\n';
        return 2;
    }
    const Cipher cipher = options.algorithm == "hill" ? Cipher::HILL : Cipher::ELGAMAL;
    CipherModule module;
    std::string error;
    if (!module.load(module_path(cipher, executable_path).string(), error)) {
        std::cerr << "Не удалось загрузить модуль алгоритма: " << error << '\n';
        return 1;
    }

    SecureBytes encryption_key;
    SecureBytes decryption_key;
    SecureBytes key_record;
    VectorCleanser encryption_key_cleanser{encryption_key};
    VectorCleanser decryption_key_cleanser{decryption_key};
    if (options.mode == OperationMode::GENERATE_KEY || options.generate_key) {
        if (!generate_key_pair(module, encryption_key, decryption_key)) {
            std::cerr << "Не удалось сгенерировать ключи.\n";
            return 1;
        }
        key_record = make_key_pair_record(encryption_key, decryption_key);
        if (options.mode == OperationMode::GENERATE_KEY) {
            const std::string path = options.write_key ? "-" : options.save_key_path;
            if (path.empty() || !write_cli_bytes(path, key_record.data(), key_record.size())) {
                std::cerr << "Не удалось вывести или сохранить пару ключей.\n";
                return 1;
            }
            return 0;
        }
    } else {
        if (!load_operation_key(options, module, encryption_key, key_record)) return 1;
    }

    const auto* api = module.api();
    std::ifstream input_file;
    std::istream* input = &std::cin;
    if (options.input_path != "-") {
        input_file.rdbuf()->pubsetbuf(nullptr, 0);
        input_file.open(std::filesystem::path(options.input_path), std::ios::binary);
        input = &input_file;
    }
    const bool encrypting = options.mode == OperationMode::ENCRYPT;
    FilePtr input_spool(encrypting ? std::tmpfile() : nullptr);
    FilePtr output_spool(std::tmpfile());
    if (!*input || (encrypting && !input_spool) || !output_spool) {
        std::cerr << "Не удалось открыть входной или временный файл.\n";
        return 1;
    }
    // Временные файлы используют небуферизованные дескрипторы.
    if ((input_spool && std::setvbuf(input_spool.get(), nullptr, _IONBF, 0) != 0) ||
        std::setvbuf(output_spool.get(), nullptr, _IONBF, 0) != 0) {
        std::cerr << "Не удалось настроить двоичные потоки.\n";
        return 1;
    }
    std::uint64_t input_size = 0;
    std::array<std::uint8_t, 32> input_digest{};
    if (encrypting &&
        !spool_input(*input, input_spool.get(), input_size, input_digest)) {
        std::cerr << "Не удалось подготовить входные данные для шифрования.\n";
        return 1;
    }
    FileStreamContext transform_context{input, input_spool.get(), output_spool.get()};
    const ConstBuffer key_buffer{encryption_key.data(), encryption_key.size()};
    const bool transformed = options.mode == OperationMode::ENCRYPT
        ? api->encrypt_stream(key_buffer, input_size, input_digest.data(),
                              read_stream_callback, write_stream_callback,
                              &transform_context) == CIPHER_MODULE_STATUS_OK
        : api->decrypt_stream(key_buffer, read_stream_callback,
                              write_stream_callback, &transform_context) == CIPHER_MODULE_STATUS_OK;
    if (!transformed) {
        std::cerr << (options.mode == OperationMode::ENCRYPT
            ? "Не удалось зашифровать входные данные.\n"
            : "Не удалось расшифровать входные данные. Проверьте ключ и контейнер.\n");
        return 1;
    }
    if (encrypting && !save_encryption_key(options, key_record)) return 1;
    if (encrypting && options.save_key_path == "-" &&
        !write_cli_bytes("-", key_record.data(), key_record.size())) {
        std::cerr << "Не удалось вывести пару ключей в стандартный поток.\n";
        return 1;
    }
    if (std::fflush(output_spool.get()) != 0 ||
        !commit_cli_output(options.output_path, output_spool.get())) {
        std::cerr << "Не удалось записать результат.\n";
        return 1;
    }
    return 0;
}

bool transform_text(const CommandLineOptions& options, const char* executable_path,
                    const SecureBytes& bytes, SecureBytes& result) {
    const Cipher cipher = options.algorithm == "hill" ? Cipher::HILL : Cipher::ELGAMAL;
    CipherModule module;
    std::string error;
    if (!module.load(module_path(cipher, executable_path).string(), error)) {
        std::cerr << "Не удалось загрузить модуль алгоритма: " << error << '\n';
        return false;
    }
    SecureBytes key;
    SecureBytes key_record;
    if (!load_operation_key(options, module, key, key_record)) return false;

    const auto* api = module.api();
    const bool encrypting = options.mode == OperationMode::ENCRYPT;
    const int operation = encrypting ? CIPHER_OPERATION_ENCRYPT : CIPHER_OPERATION_DECRYPT;
    const std::size_t capacity = api->get_output_size(bytes.size(), operation);
    if (capacity == 0) {
        std::cerr << "Недопустимый размер входных данных.\n";
        return false;
    }
    result.resize(capacity);
    MutBuffer output{result.data(), result.size()};
    const ConstBuffer key_buffer{key.data(), key.size()};
    const ConstBuffer input{bytes.data(), bytes.size()};
    const int status = encrypting ? api->encrypt(key_buffer, input, &output)
                                  : api->decrypt(key_buffer, input, &output);
    if (status != CIPHER_MODULE_STATUS_OK) {
        std::cerr << "Не удалось обработать текст. Проверьте ключ и входные данные.\n";
        return false;
    }
    result.resize(output.size);
    return !encrypting || save_encryption_key(options, key_record);
}
