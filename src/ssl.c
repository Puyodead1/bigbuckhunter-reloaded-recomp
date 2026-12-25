/* ssl.c - OpenSSL for the game, native.
 *
 * The cabinet build linked OpenSSL 1.0.1f (libssl.so.1.0.0 / libcrypto.so.1.0.0). The exe links
 * OpenSSL 1.0.2u, built for Windows (openssl.sh), which keeps the 1.0.x interface and layouts and
 * fixes the bugs of 1.0.1f (Heartbleed among them). The game calls it directly: guest and host
 * share one address space and calling convention, and function pointers the game hands to
 * OpenSSL (its random number method, a verify callback) reach the recompiled code through the
 * runtime's host-to-guest trampoline. Only file names need translating: they are cabinet paths.
 */
#include "lx.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/comp.h>

static const char *host_path(const char *lpath, char *buf, size_t n, int mode) {
    if (!lpath) return NULL;
    if (lx_path(lpath, buf, n, mode) != 0) return lpath;
    VLOG("openssl: %s -> %s\n", lpath, buf);
    return buf;
}

static BIO *__cdecl o_BIO_new_file(const char *name, const char *mode) {
    char p[MAX_PATH];
    int m = !mode || mode[0] == 'r' ? (mode && strchr(mode, '+') ? LX_PATH_WRITE : LX_PATH_READ)
          : mode[0] == 'a' ? LX_PATH_WRITE : LX_PATH_CREATE;
    return BIO_new_file(host_path(name, p, sizeof p, m), mode);
}
static int __cdecl o_SSL_CTX_load_verify_locations(SSL_CTX *ctx, const char *file, const char *dir) {
    char pf[MAX_PATH], pd[MAX_PATH];
    return SSL_CTX_load_verify_locations(ctx, host_path(file, pf, sizeof pf, LX_PATH_READ),
                                         host_path(dir, pd, sizeof pd, LX_PATH_READ));
}
static int __cdecl o_SSL_CTX_use_certificate_chain_file(SSL_CTX *ctx, const char *file) {
    char p[MAX_PATH];
    return SSL_CTX_use_certificate_chain_file(ctx, host_path(file, p, sizeof p, LX_PATH_READ));
}
static int __cdecl o_SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *file, int type) {
    char p[MAX_PATH];
    return SSL_CTX_use_PrivateKey_file(ctx, host_path(file, p, sizeof p, LX_PATH_READ), type);
}

/* everything the game imports from the two libraries */
const LxSym lx_syms_ssl[] = {
    /* libssl */
    LXSYM("BIO_new_ssl_connect", BIO_new_ssl_connect),
    LXSYM("SSL_COMP_add_compression_method", SSL_COMP_add_compression_method),
    LXSYM("SSL_CTX_check_private_key", SSL_CTX_check_private_key),
    LXSYM("SSL_CTX_free", SSL_CTX_free),
    LXSYM("SSL_CTX_load_verify_locations", o_SSL_CTX_load_verify_locations),
    LXSYM("SSL_CTX_new", SSL_CTX_new),
    LXSYM("SSL_CTX_set_cipher_list", SSL_CTX_set_cipher_list),
    LXSYM("SSL_CTX_set_verify", SSL_CTX_set_verify),
    LXSYM("SSL_CTX_use_PrivateKey", SSL_CTX_use_PrivateKey),
    LXSYM("SSL_CTX_use_PrivateKey_file", o_SSL_CTX_use_PrivateKey_file),
    LXSYM("SSL_CTX_use_certificate", SSL_CTX_use_certificate),
    LXSYM("SSL_CTX_use_certificate_chain_file", o_SSL_CTX_use_certificate_chain_file),
    LXSYM("SSL_SESSION_free", SSL_SESSION_free),
    LXSYM("SSL_ctrl", SSL_ctrl),
    LXSYM("SSL_get1_session", SSL_get1_session),
    LXSYM("SSL_library_init", SSL_library_init),
    LXSYM("SSL_load_error_strings", SSL_load_error_strings),
    LXSYM("SSL_set_session", SSL_set_session),
    LXSYM("TLSv1_2_client_method", TLSv1_2_client_method),
    /* libcrypto */
    LXSYM("ASN1_INTEGER_set", ASN1_INTEGER_set),
    LXSYM("ASN1_STRING_set_default_mask_asc", ASN1_STRING_set_default_mask_asc),
    LXSYM("ASN1_UTCTIME_set", ASN1_UTCTIME_set),
    LXSYM("BIO_ctrl", BIO_ctrl),
    LXSYM("BIO_f_base64", BIO_f_base64),
    LXSYM("BIO_f_cipher", BIO_f_cipher),
    LXSYM("BIO_f_md", BIO_f_md),
    LXSYM("BIO_free", BIO_free),
    LXSYM("BIO_free_all", BIO_free_all),
    LXSYM("BIO_new", BIO_new),
    LXSYM("BIO_new_file", o_BIO_new_file),
    LXSYM("BIO_new_mem_buf", BIO_new_mem_buf),
    LXSYM("BIO_pop", BIO_pop),
    LXSYM("BIO_push", BIO_push),
    LXSYM("BIO_read", BIO_read),
    LXSYM("BIO_s_mem", BIO_s_mem),
    LXSYM("BIO_s_null", BIO_s_null),
    LXSYM("BIO_set_cipher", BIO_set_cipher),
    LXSYM("BIO_set_flags", BIO_set_flags),
    LXSYM("BIO_test_flags", BIO_test_flags),
    LXSYM("BIO_write", BIO_write),
    LXSYM("COMP_rle", COMP_rle),
    LXSYM("COMP_zlib", COMP_zlib),
    LXSYM("ERR_error_string_n", ERR_error_string_n),
    LXSYM("ERR_get_error", ERR_get_error),
    LXSYM("ERR_load_BIO_strings", ERR_load_BIO_strings),
    LXSYM("EVP_CIPHER_CTX_set_key_length", EVP_CIPHER_CTX_set_key_length),
    LXSYM("EVP_CIPHER_iv_length", EVP_CIPHER_iv_length),
    LXSYM("EVP_DigestFinal", EVP_DigestFinal),
    LXSYM("EVP_MD_CTX_md", EVP_MD_CTX_md),
    LXSYM("EVP_MD_size", EVP_MD_size),
    LXSYM("EVP_PKEY_assign", EVP_PKEY_assign),
    LXSYM("EVP_PKEY_free", EVP_PKEY_free),
    LXSYM("EVP_PKEY_new", EVP_PKEY_new),
    LXSYM("EVP_aes_128_cbc", EVP_aes_128_cbc),
    LXSYM("EVP_aes_256_cbc", EVP_aes_256_cbc),
    LXSYM("EVP_aes_256_cfb128", EVP_aes_256_cfb128),
    LXSYM("EVP_aes_256_ofb", EVP_aes_256_ofb),
    LXSYM("EVP_bf_cbc", EVP_bf_cbc),
    LXSYM("EVP_enc_null", EVP_enc_null),
    LXSYM("EVP_md5", EVP_md5),
    LXSYM("EVP_md_null", EVP_md_null),
    LXSYM("EVP_sha1", EVP_sha1),
    LXSYM("OPENSSL_add_all_algorithms_noconf", OPENSSL_add_all_algorithms_noconf),
    LXSYM("PEM_write_bio_PrivateKey", PEM_write_bio_PrivateKey),
    LXSYM("PEM_write_bio_X509", PEM_write_bio_X509),
    LXSYM("RAND_SSLeay", RAND_SSLeay),
    LXSYM("RAND_bytes", RAND_bytes),
    LXSYM("RAND_seed", RAND_seed),
    LXSYM("RAND_set_rand_method", RAND_set_rand_method),
    LXSYM("RSA_generate_key", RSA_generate_key),
    LXSYM("X509_NAME_add_entry_by_txt", X509_NAME_add_entry_by_txt),
    LXSYM("X509_STORE_CTX_get_error", X509_STORE_CTX_get_error),
    LXSYM("X509_free", X509_free),
    LXSYM("X509_get_serialNumber", X509_get_serialNumber),
    LXSYM("X509_get_subject_name", X509_get_subject_name),
    LXSYM("X509_new", X509_new),
    LXSYM("X509_set_issuer_name", X509_set_issuer_name),
    LXSYM("X509_set_pubkey", X509_set_pubkey),
    LXSYM("X509_set_version", X509_set_version),
    LXSYM("X509_sign", X509_sign),
    { NULL, NULL }
};
