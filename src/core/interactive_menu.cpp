#include "core/interactive_menu.hpp"
#include "core/operations.hpp"

#include <chrono>
#include <filesystem>
#include <future>
#include <iostream>
#include <string>

namespace {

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

} // namespace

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
