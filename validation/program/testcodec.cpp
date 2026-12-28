// testcodec.dll packs plain text (lower-case letters and blanks) into five bits per character.

#include <cstddef>

namespace {

constexpr int codeBits = 5;

bool isPlain(char character) {
    return character == ' ' || (character >= 'a' && character <= 'z');
}

unsigned codeOf(char character) {
    return character == ' ' ? 0 : static_cast<unsigned>(character - 'a' + 1);
}

}  // namespace

// Returns the packed size, or 0 if the text is not plain. The packed form never needs more
// room than the text itself.
extern "C" __declspec(dllexport) size_t PackText(const char* text, size_t length, char* packed) {
    unsigned buffer = 0;
    int bits = 0;
    size_t size = 0;
    for (size_t i = 0; i < length; ++i) {
        if (!isPlain(text[i])) return 0;
        buffer = buffer << codeBits | codeOf(text[i]);
        bits += codeBits;
        if (bits >= 8) {
            bits -= 8;
            packed[size++] = static_cast<char>(buffer >> bits & 0xff);
        }
    }
    if (bits > 0) packed[size++] = static_cast<char>(buffer << (8 - bits) & 0xff);
    return size;
}
