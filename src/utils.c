#include "utils.h"

void* load_binary(const char *filename, size_t *size) {
    FILE *f = fopen(filename, "rb");
    if (!f) return NULL;
    
    fseek(f, 0, SEEK_END);
    *size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    void *content = malloc(*size);
    if (!content) {
        fclose(f);
        return NULL;
    }
    
    fread(content, 1, *size, f);
    fclose(f);
    return content;
}

int save_binary(const char *filename, void *data, size_t size) {
    FILE *f = fopen(filename, "wb");
    if (!f) return -1;
    
    fwrite(data, 1, size, f);
    fclose(f);
    return 0;
}

void bytes_to_hex(const unsigned char *bytes, size_t len, char *hex) {
    static const char hexchars[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        hex[2*i] = hexchars[(bytes[i] >> 4) & 0xF];
        hex[2*i + 1] = hexchars[bytes[i] & 0xF];
    }
    hex[2*len] = '\0';
}

void hex_to_bytes(const char *hex, unsigned char *bytes, size_t *len) {
    size_t hex_len = strlen(hex);
    *len = hex_len / 2;
    
    for (size_t i = 0; i < *len; i++) {
        unsigned int byte;
        sscanf(hex + 2*i, "%2x", &byte);
        bytes[i] = (unsigned char)byte;
    }
}
