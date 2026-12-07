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
    std::string password;
    const bool accepted = std::getline(terminal, password) && password == "640504";
    OPENSSL_cleanse(password.data(), password.size());
    return accepted;
}
