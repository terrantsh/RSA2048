#ifndef RSA_CONFIG_H
#define RSA_CONFIG_H

/* Enable exactly one size. Defaults to 2048 if none is specified. */
#if !defined(ENABLE_RSA1024) && !defined(ENABLE_RSA2048) && !defined(ENABLE_RSA4096)
#define ENABLE_RSA2048 1
#endif
#ifndef ENABLE_RSA1024
#define ENABLE_RSA1024 0
#endif
#ifndef ENABLE_RSA2048
#define ENABLE_RSA2048 0
#endif
#ifndef ENABLE_RSA4096
#define ENABLE_RSA4096 0
#endif

#if (ENABLE_RSA1024 != 0 && ENABLE_RSA1024 != 1) || \
    (ENABLE_RSA2048 != 0 && ENABLE_RSA2048 != 1) || \
    (ENABLE_RSA4096 != 0 && ENABLE_RSA4096 != 1) || \
    (ENABLE_RSA1024 + ENABLE_RSA2048 + ENABLE_RSA4096 != 1)
#error "Enable exactly one RSA key size (0 or 1)"
#endif

#if ENABLE_RSA1024
#define RSA_MAX_MODULUS_BITS 1024
#elif ENABLE_RSA2048
#define RSA_MAX_MODULUS_BITS 2048
#else
#define RSA_MAX_MODULUS_BITS 4096
#endif

#endif
