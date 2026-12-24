#include "crypto.h"
#include <iostream>
#include <vector>

int main()
{
    std::vector<unsigned char> pin_ext(20);
    generate_random_bytes(pin_ext.data(), 10);
    
    if (not derive_bytes_hkdf(pin_ext.data(), 10, 20)) {
        std::cout << "derive_bytes_hkdf error!";
    }
    for (const auto x : pin_ext) {
        std::cout << (int) x << " ";
    }

    return 0;
}
