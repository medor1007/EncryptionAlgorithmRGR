#ifndef OPERATIONS_HPP
#define OPERATIONS_HPP

#include "core/command_line.hpp"
#include "core/secure_memory.hpp"

int execute_cli(const CommandLineOptions& options, const char* executable_path);
bool transform_text(const CommandLineOptions& options, const char* executable_path,
                    const SecureBytes& bytes, SecureBytes& result);

#endif
