#include "core/cipher_module.hpp"
#include "core/command_line.hpp"
#include "core/password_auth.hpp"
#include "core/secure_memory.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <filesystem>
#include <array>
#include <chrono>
#include <future>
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

bool load_operation_key(const CommandLineOptions& options, const CipherModule& module,
                        SecureBytes& key) {
    SecureBytes key_record;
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
    VectorCleanser encryption_key_cleanser{encryption_key};
    VectorCleanser decryption_key_cleanser{decryption_key};
    if (options.mode == OperationMode::GENERATE_KEY || options.generate_key) {
        if (!generate_key_pair(module, encryption_key, decryption_key)) {
            std::cerr << "Не удалось сгенерировать ключи.\n";
            return 1;
        }
        auto key_record = make_key_pair_record(encryption_key, decryption_key);
        VectorCleanser key_record_cleanser{key_record};
        if (options.write_key) {
            if (!write_cli_bytes("-", key_record.data(), key_record.size())) {
                std::cerr << "Не удалось вывести ключи в стандартный поток.\n";
                return 1;
            }
            return 0;
        }
        if (options.save_key_path.empty() ||
            !write_cli_bytes(options.save_key_path, key_record.data(), key_record.size())) {
            std::cerr << "Не удалось сохранить пару ключей.\n";
            return 1;
        }
        if (options.mode == OperationMode::GENERATE_KEY) return 0;
    } else {
        if (!load_operation_key(options, module, encryption_key)) return 1;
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
    if (std::fflush(output_spool.get()) != 0 ||
        !commit_cli_output(options.output_path, output_spool.get())) {
        std::cerr << "Не удалось записать результат.\n";
        return 1;
    }
    return 0;
}

int read_menu_choice(int minimum, int maximum) {
    while (true) {
        std::cout << "Выберите пункт: ";
        std::string value;
        if (!std::getline(std::cin, value)) return -1;
        try {
            std::size_t parsed = 0;
            const int choice = std::stoi(value, &parsed);
            if (parsed == value.size() && choice >= minimum && choice <= maximum) {
                return choice;
            }
        } catch (const std::exception&) {
        }
        std::cout << "Введите число от " << minimum << " до " << maximum << ".\n";
    }
}

std::string read_menu_path(const std::string& prompt, const std::string& default_path) {
    std::cout << prompt << " [" << default_path << "]: ";
    std::string path;
    if (!std::getline(std::cin, path) || path.empty()) return default_path;
    return path;
}

template <typename Operation>
bool run_menu_operation(Operation operation) {
    auto task = std::async(std::launch::async, operation);
    while (task.wait_for(std::chrono::seconds(1)) == std::future_status::timeout) {
        std::cout << "Обработка продолжается...\n" << std::flush;
    }
    return task.get();
}

bool confirm_file_paths(const CommandLineOptions& options) {
    std::error_code error;
    if (!std::filesystem::is_regular_file(options.input_path, error)) {
        std::cerr << "Входной файл «" << options.input_path
                  << "» не найден или недоступен.\n";
        return false;
    }

    const auto status = std::filesystem::status(options.output_path, error);
    if (error && error != std::errc::no_such_file_or_directory) {
        std::cerr << "Не удалось проверить путь результата «" << options.output_path
                  << "»: " << error.message() << ".\n";
        return false;
    }
    if (std::filesystem::is_regular_file(status)) return true;
    if (std::filesystem::exists(status)) {
        std::cerr << "Укажите имя обычного файла для результата.\n";
        return false;
    }

    std::cout << "Файл «" << options.output_path << "» отсутствует.\n"
              << "Создать его и отсутствующие каталоги?\n"
              << "1. Создать\n0. Отменить\n";
    if (read_menu_choice(0, 1) == 1) return true;
    std::cout << "Операция отменена.\n";
    return false;
}

int hex_digit(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

bool decode_hex(const std::string& text, SecureBytes& bytes) {
    if (text.empty() || text.size() % 2 != 0) return false;
    bytes.reserve(text.size() / 2);
    for (std::size_t index = 0; index < text.size(); index += 2) {
        const int high = hex_digit(text[index]);
        const int low = hex_digit(text[index + 1]);
        if (high < 0 || low < 0) return false;
        bytes.push_back(static_cast<std::uint8_t>(16 * high + low));
    }
    return true;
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
    if (!load_operation_key(options, module, key)) return false;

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
    return true;
}

int run_interactive_menu(const char* executable_path) {
    while (true) {
        std::cout << "\nПрограмма шифрования и расшифрования\n"
                  << "1. Шифр Хилла\n"
                  << "2. Шифр Эль-Гамаля\n"
                  << "0. Выход\n";
        const int algorithm_choice = read_menu_choice(0, 2);
        if (algorithm_choice < 0) return 1;
        if (algorithm_choice == 0) {
            std::cout << "Вы вышли из программы.\n";
            return 0;
        }

        const std::string algorithm = algorithm_choice == 1 ? "hill" : "elgamal";
        const std::string default_key_path = "keys/" + algorithm + ".keys.bin";
        while (true) {
            std::cout << "\nВыбран шифр: "
                      << (algorithm_choice == 1 ? "Хилла" : "Эль-Гамаля") << "\n"
                      << "1. Зашифровать файл\n"
                      << "2. Расшифровать файл\n"
                      << "3. Зашифровать текст\n"
                      << "4. Расшифровать текст\n"
                      << "5. Создать пару ключей\n"
                      << "0. Назад\n";
            const int operation_choice = read_menu_choice(0, 5);
            if (operation_choice < 0) return 1;
            if (operation_choice == 0) break;

            CommandLineOptions options;
            options.algorithm = algorithm;
            if (operation_choice == 5) {
                options.mode = OperationMode::GENERATE_KEY;
                options.mode_set = true;
                options.save_key_path = read_menu_path(
                    "Куда сохранить пару ключей", default_key_path);
                if (!std::cin) return 1;
                if (run_menu_operation([&] { return execute_cli(options, executable_path) == 0; })) {
                    std::cout << "Пара ключей сохранена в «"
                              << options.save_key_path << "».\n";
                }
                continue;
            }

            const bool text_mode = operation_choice == 3 || operation_choice == 4;
            const bool encrypting = operation_choice == 1 || operation_choice == 3;
            options.mode = encrypting ? OperationMode::ENCRYPT : OperationMode::DECRYPT;
            options.mode_set = true;
            options.key_path = read_menu_path("Файл пары ключей", default_key_path);
            if (!std::cin) return 1;
            if (options.key_path == "-") {
                std::cerr << "В меню укажите путь к файлу ключей.\n";
                continue;
            }
            if (!text_mode) {
                options.input_path = read_menu_path(
                    operation_choice == 1 ? "Файл с исходными данными" : "Файл с шифротекстом",
                    operation_choice == 1 ? "input.txt" : "encrypted.bin");
                options.output_path = read_menu_path(
                    "Файл для результата",
                    operation_choice == 1 ? "encrypted.bin" : "decrypted.bin");
                if (!std::cin) return 1;
                std::string path_error;
                if (options.input_path == "-" || options.output_path == "-") {
                    std::cerr << "В меню укажите пути к входному и выходному файлам.\n";
                    continue;
                }
                if (!validate_file_paths(options, path_error)) {
                    std::cerr << path_error << '\n';
                    continue;
                }
                if (!confirm_file_paths(options)) continue;
            }
            std::error_code filesystem_error;
            const bool key_exists = std::filesystem::exists(options.key_path, filesystem_error);
            if (filesystem_error) {
                std::cerr << "Не удалось проверить файл ключей: "
                          << filesystem_error.message() << '\n';
                continue;
            }
            if (encrypting && !key_exists) {
                CommandLineOptions key_options;
                key_options.algorithm = algorithm;
                key_options.mode = OperationMode::GENERATE_KEY;
                key_options.mode_set = true;
                key_options.save_key_path = options.key_path;
                if (!run_menu_operation([&] { return execute_cli(key_options, executable_path) == 0; })) {
                    continue;
                }
                std::cout << "Для шифрования автоматически создана пара ключей.\n";
            } else if (!key_exists) {
                std::cerr << "Файл ключей не найден. Сначала выполните шифрование или создайте пару ключей.\n";
                continue;
            }

            if (text_mode) {
                std::cout << (encrypting ? "Введите исходный текст: "
                                        : "Введите шифротекст в HEX: ");
                std::string line;
                if (!std::getline(std::cin, line)) return 1;
                SecureBytes bytes;
                if (encrypting) {
                    bytes.assign(line.begin(), line.end());
                } else if (!decode_hex(line, bytes)) {
                    std::cerr << "Введите пары шестнадцатеричных цифр без пробелов.\n";
                    continue;
                }

                SecureBytes result;
                if (!run_menu_operation([&] {
                        return transform_text(options, executable_path, bytes, result);
                    })) continue;
                if (encrypting) {
                    constexpr char digits[] = "0123456789ABCDEF";
                    std::cout << "Шифротекст (HEX): ";
                    for (const std::uint8_t byte : result) {
                        std::cout << digits[byte >> 4] << digits[byte & 15];
                    }
                } else {
                    std::cout << "Исходный текст: ";
                    if (!result.empty()) {
                        std::cout.write(reinterpret_cast<const char*>(result.data()),
                                        static_cast<std::streamsize>(result.size()));
                    }
                }
                std::cout << '\n';
                continue;
            }

            if (run_menu_operation([&] { return execute_cli(options, executable_path) == 0; })) {
                std::cout << "Результат записан в «" << options.output_path << "».\n";
            }
        }
    }
}

}

int main(int argc, char* argv[]) {
#ifdef _WIN32
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
#endif
    const char* executable_path = argc > 0 ? argv[0] : "encryption_rgr";
    CommandLineOptions options;
    std::string error;
    const ParseResult result = parse_command_line(argc, argv, options, error);
    if (result == ParseResult::HELP) {
        std::cout << command_line_help(executable_path);
        return 0;
    }
    if (result == ParseResult::ERROR) {
        std::cerr << error << '\n' << command_line_help(executable_path);
        return 2;
    }
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    if (std::setvbuf(stdin, nullptr, _IONBF, 0) != 0 ||
        std::setvbuf(stdout, nullptr, _IONBF, 0) != 0) {
        std::cerr << "Не удалось настроить стандартные потоки.\n";
        return 1;
    }
    try {
        if (!authenticate_user()) {
            std::cerr << "Доступ к программе закрыт.\n";
            return 1;
        }
        if (options.menu) return run_interactive_menu(executable_path);
        return execute_cli(options, executable_path);
    } catch (const std::exception& exception) {
        std::cerr << "Операция прервана из-за ошибки: " << exception.what() << '\n';
        return 1;
    } catch (...) {
        std::cerr << "Операция прервана из-за неизвестной ошибки.\n";
        return 1;
    }
}
