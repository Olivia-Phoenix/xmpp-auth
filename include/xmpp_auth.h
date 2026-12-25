#ifndef XMPP_AUTH_H
#define XMPP_AUTH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XA_VERSION_STRING "0.1.0"
#define XA_TOKEN_LEN 32
#define XA_TOKEN_BUF 33
#define XA_LIMIT_UNLIMITED INT64_MAX
#define XA_SCRAM_ITERATIONS 4096
#define XA_SCRAM_SALT_LEN 16
#define XA_ERROR_DETAIL_MAX 256

typedef enum {
    XA_OK = 0,
    XA_NOT_FOUND,
    XA_INVALID_ARGUMENT,
    XA_PERMISSION,
    XA_CONFLICT,
    XA_EXPIRED,
    XA_ALREADY_USED,
    XA_DISABLED,
    XA_UNAVAILABLE,
    XA_NO_MEMORY
} xa_status;

typedef struct {
    xa_status code;
    char detail[XA_ERROR_DETAIL_MAX];
} xa_error;

typedef enum {
    XA_SCRAM_SHA_1 = 1,
    XA_SCRAM_SHA_256 = 2
} xa_scram_mech;

typedef struct {
    xa_scram_mech mech;
    unsigned char salt[XA_SCRAM_SALT_LEN];
    size_t salt_len;
    uint32_t iterations;
    unsigned char stored_key[32];
    size_t stored_key_len;
    unsigned char server_key[32];
    size_t server_key_len;
} xa_scram_verifier;

const char *xa_version(void);
void xa_error_clear(xa_error *err);

typedef enum {
    XA_GRANT_BOOL = 0,
    XA_GRANT_LIMIT,
    XA_GRANT_SCOPED
} xa_grant_kind;

typedef struct {
    const char *name;
    xa_grant_kind kind;
} xa_grant_info;

size_t xa_grant_count(void);
const xa_grant_info *xa_grant_at(size_t index);
int xa_grant_is_known(const char *name);

typedef enum {
    XA_SETTING_BOOL = 0,
    XA_SETTING_INT,
    XA_SETTING_ROLE
} xa_setting_kind;

typedef struct {
    const char *key;
    xa_setting_kind kind;
} xa_setting_info;

size_t xa_setting_count(void);
const xa_setting_info *xa_setting_at(size_t index);

typedef struct xa_db xa_db;
typedef struct xa_policy xa_policy;

xa_status xa_policy_open(xa_db *db, const char *bare_jid, xa_policy **out, xa_error *err);
void xa_policy_free(xa_policy *policy);
int xa_policy_active(const xa_policy *policy);
int xa_policy_can(const xa_policy *policy, const char *grant, const char *room_jid_or_null, int64_t now_ms);
int64_t xa_policy_limit(const xa_policy *policy, const char *limit_grant, int64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif
