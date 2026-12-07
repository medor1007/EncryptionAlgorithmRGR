#include "core/cipher_module.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace {

struct ModuleBuffer {
    const CipherModuleApi* api = nullptr;
    std::uint8_t* data = nullptr;
    std::size_t size = 0;

    ~ModuleBuffer() {
        if (api != nullptr && data != nullptr) {
            api->free_buffer(data, size);
        }
    }
};

struct MemoryStream {
    const std::vector<std::uint8_t>* input = nullptr;
    std::size_t position = 0;
    std::vector<std::uint8_t> output;
};

int read_memory_stream(void* context, std::uint8_t* buffer,
                       std::size_t capacity, std::size_t* bytes_read) {
    if (context == nullptr || buffer == nullptr || bytes_read == nullptr) return 0;
    auto* stream = static_cast<MemoryStream*>(context);
    const std::size_t count = std::min(capacity, stream->input->size() - stream->position);
    std::copy_n(stream->input->begin() + static_cast<std::ptrdiff_t>(stream->position),
                count, buffer);
    stream->position += count;
    *bytes_read = count;
    return 1;
}

int write_memory_stream(void* context, const std::uint8_t* buffer, std::size_t size) {
    if (context == nullptr || (buffer == nullptr && size != 0)) return 0;
    auto* stream = static_cast<MemoryStream*>(context);
    stream->output.insert(stream->output.end(), buffer, buffer + size);
    return 1;
}

bool check_stream_round_trip(const CipherModuleApi* api,
                             const std::vector<std::uint8_t>& encryption_key,
                             const std::vector<std::uint8_t>& decryption_key,
                             std::size_t input_size, bool deterministic) {
    std::vector<std::uint8_t> plaintext(input_size);
    for (std::size_t index = 0; index < plaintext.size(); ++index) {
        plaintext[index] = static_cast<std::uint8_t>((index * 37) & 0xff);
    }
    MemoryStream stream{&plaintext, 0, {}};
    const ConstBuffer encryption_key_buffer{encryption_key.data(), encryption_key.size()};
    const auto encrypt_stream = [&](MemoryStream& destination) {
        return api->encrypt_stream_for_test != nullptr
            ? api->encrypt_stream_for_test(encryption_key_buffer, plaintext.size(),
                                            17, read_memory_stream, write_memory_stream, &destination)
            : api->encrypt_stream(encryption_key_buffer, plaintext.size(),
                                   read_memory_stream, write_memory_stream, &destination);
    };
    if (encrypt_stream(stream) != CIPHER_MODULE_STATUS_OK) {
        std::cerr << "Ошибка потокового шифрования, длина " << input_size << '\n';
        return false;
    }
    if (deterministic) {
        MemoryStream repeated{&plaintext, 0, {}};
        if (encrypt_stream(repeated) != CIPHER_MODULE_STATUS_OK || repeated.output != stream.output) {
            std::cerr << "Потоковый тест не воспроизводится.\n";
            return false;
        }
    }
    const std::vector<std::uint8_t> ciphertext = stream.output;
    stream.input = &ciphertext;
    stream.position = 0;
    stream.output.clear();
    const ConstBuffer decryption_key_buffer{decryption_key.data(), decryption_key.size()};
    if (api->decrypt_stream(decryption_key_buffer, read_memory_stream,
                            write_memory_stream, &stream) != CIPHER_MODULE_STATUS_OK ||
        stream.output != plaintext) {
        std::cerr << "Ошибка потокового расшифрования, длина " << input_size << '\n';
        return false;
    }
    auto truncated = ciphertext;
    truncated.pop_back();
    MemoryStream incomplete{&truncated, 0, {}};
    if (api->decrypt_stream(decryption_key_buffer, read_memory_stream,
                            write_memory_stream, &incomplete) != CIPHER_MODULE_STATUS_ERROR) {
        std::cerr << "Модуль принял незавершённый шифротекст.\n";
        return false;
    }
    std::cout << "[OK] Потоковая обработка: " << input_size << " байт\n";
    return true;
}

bool transform(const CipherModuleApi* api,
               bool encrypting,
               const std::vector<std::uint8_t>& key,
               const std::uint8_t* input,
               std::size_t input_size,
               ModuleBuffer& output) {
    const int operation = encrypting ? CIPHER_OPERATION_ENCRYPT
                                    : CIPHER_OPERATION_DECRYPT;
    const std::size_t capacity = api->get_output_size(input_size, operation);
    if (capacity == 0) return false;
    output.data = static_cast<std::uint8_t*>(std::malloc(capacity));
    if (output.data == nullptr) return false;
    output.size = capacity;
    MutBuffer output_buffer{output.data, capacity};
    const ConstBuffer key_buffer{key.data(), key.size()};
    const ConstBuffer input_buffer{input, input_size};
    const int succeeded = encrypting
        ? (api->encrypt_for_test != nullptr
               ? api->encrypt_for_test(key_buffer, input_buffer, 17, &output_buffer)
               : api->encrypt(key_buffer, input_buffer, &output_buffer))
        : api->decrypt(key_buffer, input_buffer, &output_buffer);
    if (succeeded != CIPHER_MODULE_STATUS_OK) {
        api->free_buffer(output.data, output.size);
        output.data = nullptr;
        output.size = 0;
        return false;
    }
    output.size = output_buffer.size;
    return true;
}

bool check_round_trip(const CipherModuleApi* api,
                      const std::vector<std::uint8_t>& encryption_key,
                      const std::vector<std::uint8_t>& decryption_key,
                      const std::vector<std::uint8_t>& plaintext,
                      const char* case_name, bool deterministic) {
    ModuleBuffer encrypted{api};
    if (!transform(api, true, encryption_key, plaintext.data(),
                   plaintext.size(), encrypted)) {
        std::cerr << "Ошибка шифрования: " << case_name << '\n';
        return false;
    }
    if (deterministic) {
        ModuleBuffer repeated_encryption{api};
        if (!transform(api, true, encryption_key, plaintext.data(),
                       plaintext.size(), repeated_encryption) ||
            repeated_encryption.size != encrypted.size ||
            !std::equal(encrypted.data, encrypted.data + encrypted.size,
                        repeated_encryption.data)) {
            std::cerr << "Операция тестирования не детерминирована: " << case_name << '\n';
            return false;
        }
    }

    ModuleBuffer decrypted{api};
    if (!transform(api, false, decryption_key, encrypted.data,
                   encrypted.size, decrypted)) {
        std::cerr << "Ошибка расшифрования: " << case_name << '\n';
        return false;
    }
    if (decrypted.size != plaintext.size() ||
        (decrypted.size != 0 &&
         !std::equal(plaintext.begin(), plaintext.end(), decrypted.data))) {
        std::cerr << "После расшифрования данные отличаются: " << case_name << '\n';
        return false;
    }

    std::cout << "[OK] " << api->get_algorithm_info()->algorithm_name
              << ": " << case_name << '\n';
    return true;
}

bool check_module(const std::string& library_path) {
    CipherModule module;
    std::string error;
    if (!module.load(library_path, error)) {
        std::cerr << "Не удалось загрузить модуль «" << library_path << "»: "
                  << error << '\n';
        return false;
    }

    const CipherModuleApi* api = module.api();
    std::vector<std::uint8_t> encryption_key{1, 3, 2, 5};
    std::vector<std::uint8_t> decryption_key{251, 3, 2, 255};
    if (api->generate_keys_for_test != nullptr) {
        ModuleBuffer generated_encryption{api};
        ModuleBuffer generated_decryption{api};
        constexpr std::array<std::uint8_t, 4> PRIVATE_EXPONENT{2, 0, 0, 0};
        if (api->generate_keys_for_test(PRIVATE_EXPONENT.data(), PRIVATE_EXPONENT.size(),
                                        &generated_encryption.data, &generated_encryption.size,
                                        &generated_decryption.data, &generated_decryption.size) !=
            CIPHER_MODULE_STATUS_OK) {
            std::cerr << "Не удалось создать тестовые ключи.\n";
            return false;
        }
        encryption_key.assign(generated_encryption.data, generated_encryption.data + generated_encryption.size);
        decryption_key.assign(generated_decryption.data, generated_decryption.data + generated_decryption.size);
    }
    const std::string text = "Проверка шифрования: Hello, 2026!";
    const std::vector<std::uint8_t> text_data(text.begin(), text.end());
    const std::vector<std::uint8_t> binary_data{0, 1, 127, 128, 254, 255, 0, 10};
    return check_round_trip(api, encryption_key, decryption_key, text_data, "текст UTF-8", true) &&
           check_round_trip(api, encryption_key, decryption_key, binary_data, "двоичные данные", true) &&
           check_round_trip(api, encryption_key, decryption_key, {}, "пустые данные", true) &&
           check_stream_round_trip(api, encryption_key, decryption_key, 508, true);
}

}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        std::cerr << "Укажите пути к двум модулям шифрования.\n";
        return 2;
    }

    try {
        if (!check_module(argv[1]) || !check_module(argv[2])) {
            return 1;
        }
    } catch (const std::exception& error) {
        std::cerr << "Проверка завершилась с исключением: " << error.what() << '\n';
        return 1;
    } catch (...) {
        std::cerr << "Проверка завершилась с неизвестной ошибкой.\n";
        return 1;
    }

    std::cout << "Пройдено проверок: 8 из 8\n";
    return 0;
}
