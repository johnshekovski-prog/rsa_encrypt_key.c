#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/err.h>

#define KEYFILE "public.pem"
#define BUFFER_SIZE 256

// печат в hex формат
void print_hex(unsigned char *data, int length) {
    for (int i = 0; i < length; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

// зареждане на публичен ключ
RSA *load_public_key(const char *filename) {
    FILE *fp = fopen(filename, "rb");
    if (fp == NULL) {
        fprintf(stderr, "Cannot open %s\n", filename);
        return NULL;
    }

    RSA *rsa = PEM_read_RSAPublicKey(fp, NULL, NULL, NULL);
    fclose(fp);

    if (rsa == NULL) {
        fprintf(stderr, "Error reading public key\n");
        ERR_print_errors_fp(stderr);
    }

    return rsa;
}

// криптиране с RSA
int encrypt_message(RSA *rsa, const unsigned char *plaintext, unsigned char *ciphertext) {

    int len = RSA_public_encrypt(
        strlen((const char *)plaintext) + 1,
        plaintext,
        ciphertext,
        rsa,
        RSA_PKCS1_OAEP_PADDING
    );

    if (len == -1) {
        ERR_print_errors_fp(stderr);
        return -1;
    }

    return len;
}

int main() {

    unsigned char plaintext[BUFFER_SIZE];
    unsigned char ciphertext[BUFFER_SIZE];

    printf("Enter message: ");
    scanf(" %[^\n]", plaintext);  // позволява space

    RSA *rsa = load_public_key(KEYFILE);
    if (rsa == NULL) {
        return EXIT_FAILURE;
    }

    int encrypted_length = encrypt_message(rsa, plaintext, ciphertext);

    if (encrypted_length == -1) {
        fprintf(stderr, "Encryption failed\n");
        RSA_free(rsa);
        return EXIT_FAILURE;
    }

    printf("Encrypted message (hex): ");
    print_hex(ciphertext, encrypted_length);

    RSA_free(rsa);

    return EXIT_SUCCESS;
}