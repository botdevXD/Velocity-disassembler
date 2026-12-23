#pragma once
#include "velocity_sdk.h"
#include <cstdint>
#include <string>
#include <vector>

struct SignatureCheck { size_t made = 0, none = 0, longest = 0, total = 0; std::string wrong; };
SignatureCheck checkSignatures(const VdApi* api, const std::vector<uint64_t>& at, const uint8_t* image, size_t size, uint64_t base);
std::string checkPatterns();
