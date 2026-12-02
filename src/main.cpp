#include "core/command_line.hpp"
#include "core/interactive_menu.hpp"
#include "core/operations.hpp"
#include "core/password_auth.hpp"

#include <cstdio>
#include <exception>
#include <iostream>
#include <string>

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#endif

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
