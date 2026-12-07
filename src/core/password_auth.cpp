#include "core/password_auth.hpp"

#include <openssl/crypto.h>

#include <fstream>
#include <iostream>
#include <string>

bool authenticate_user() {
    // Пароль читается из терминала: стандартный ввод может содержать данные для шифрования.
#ifdef _WIN32
    std::ifstream terminal("CONIN$");
#else
    std::ifstream terminal("/dev/tty");
#endif
    if (!terminal) {
        std::cerr << "Для ввода пароля требуется подключённый терминал.\n";
        return false;
    }

    std::cerr << "Введите пароль: ";
    const std::string expected_password = "640504";
    std::string password;
    const char* error = nullptr;
    if (!std::getline(terminal, password)) {
        error = "Не удалось прочитать пароль.";
    } else if (password.size() < expected_password.size()) {
        error = "Пароль слишком короткий.";
    } else if (password.size() > expected_password.size()) {
        error = "Пароль слишком длинный.";
    } else if (password != expected_password) {
        error = "Введён неверный пароль.";
    }

    OPENSSL_cleanse(password.data(), password.size());
    if (error == nullptr) return true;
    std::cerr << error << '\n';
    return false;
}
