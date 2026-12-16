/*****************************************************************************
Filename    : main.c
Author      : Terrantsh (tanshanhe@foxmail.com)
Date        : 2018-9-22 18:18:54
Description : RSA binary round-trip example
*****************************************************************************/
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>

#include "rsa.h"
#include "keys.h"

/*
 * rsa_demo encrypt and decrypt
 * include rsa.c/bignum.c/rsa.h/bignum.h/keys.h
 */
static int rsa_demo(void){
    rsa_pk_t pk = {0};
    rsa_sk_t sk = {0};
    uint8_t output[RSA_MAX_MODULUS_LEN];

    // message to encrypt
    uint8_t input[] = {0x21, 0x55, 0x00, 0x53, 0x53, 0x53};

    unsigned char msg [RSA_MAX_MODULUS_LEN];
    uint32_t outputLen, msg_len;
    const uint32_t inputLen = sizeof(input);

    // copy keys.h message about public key and private key to the flash RAM
    pk.bits = KEY_M_BITS;
    memcpy(&pk.modulus         [RSA_MAX_MODULUS_LEN-sizeof(key_m) ],  key_m,  sizeof(key_m ));
    memcpy(&pk.exponent        [RSA_MAX_MODULUS_LEN-sizeof(key_e) ],  key_e,  sizeof(key_e ));
    sk.bits = KEY_M_BITS;
    memcpy(&sk.modulus         [RSA_MAX_MODULUS_LEN-sizeof(key_m) ],  key_m,  sizeof(key_m ));
    memcpy(&sk.public_exponet  [RSA_MAX_MODULUS_LEN-sizeof(key_e) ],  key_e,  sizeof(key_e ));
    memcpy(&sk.exponent        [RSA_MAX_MODULUS_LEN-sizeof(key_pe)],  key_pe, sizeof(key_pe));
    memcpy(&sk.prime1          [RSA_MAX_PRIME_LEN - sizeof(key_p1)],  key_p1, sizeof(key_p1));
    memcpy(&sk.prime2          [RSA_MAX_PRIME_LEN - sizeof(key_p2)],  key_p2, sizeof(key_p2));
    memcpy(&sk.prime_exponent1 [RSA_MAX_PRIME_LEN - sizeof(key_e1)],  key_e1, sizeof(key_e1));
    memcpy(&sk.prime_exponent2 [RSA_MAX_PRIME_LEN - sizeof(key_e2)],  key_e2, sizeof(key_e2));
    memcpy(&sk.coefficient     [RSA_MAX_PRIME_LEN - sizeof(key_c) ],  key_c,  sizeof(key_c ));

    if (rsa_public_encrypt(output, &outputLen, input, inputLen, &pk) != 0 ||
        rsa_private_decrypt(msg, &msg_len, output, outputLen, &sk) != 0 ||
        msg_len != inputLen || memcmp(msg, input, inputLen) != 0) {
        fprintf(stderr, "public key encryption round trip failed\n");
        return EXIT_FAILURE;
    }

    if (rsa_private_encrypt(output, &outputLen, input, inputLen, &sk) != 0 ||
        rsa_public_decrypt(msg, &msg_len, output, outputLen, &pk) != 0 ||
        msg_len != inputLen || memcmp(msg, input, inputLen) != 0) {
        fprintf(stderr, "private key encryption round trip failed\n");
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
/* rsa_demo function ended */

int main(int argc, char const *argv[])
{
    clock_t start, finish;
    double  duration;
    start = clock();    // init start time
    if (rsa_demo() != EXIT_SUCCESS) return EXIT_FAILURE;
    finish = clock();   // print end time
    duration = (double)(finish - start) / CLOCKS_PER_SEC;   // print encrypt and decrypt time
    printf("RSA-%d: %f seconds\n", KEY_M_BITS, duration);
    return 0;
}
