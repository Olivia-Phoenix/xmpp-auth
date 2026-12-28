#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_util.h"

#define XA_TEST_TPL_MAX 16

static char templates[XA_TEST_TPL_MAX][512];
static int template_count;
static int template_atexit_registered;

void xa_test_path(const char *name, char *out, size_t cap) {
    if (out == NULL || cap == 0) return;
    if (name == NULL) name = "unnamed";
    snprintf(out, cap, "test_%s.db", name);
}

static void remove_db_files(const char *path) {
    char buf[700];
    remove(path);
    snprintf(buf, sizeof buf, "%s-wal", path);
    remove(buf);
    snprintf(buf, sizeof buf, "%s-shm", path);
    remove(buf);
}

static void remove_templates(void) {
    int i;

    for (i = 0; i < template_count; i++) {
        remove_db_files(templates[i]);
    }
    template_count = 0;
}

static int copy_file(const char *src, const char *dest) {
    FILE *in;
    FILE *out;
    unsigned char buf[4096];
    size_t n;
    int ok = 0;

#ifdef _MSC_VER
    if (fopen_s(&in, src, "rb") != 0) in = NULL;
    if (in == NULL) return -1;
    if (fopen_s(&out, dest, "wb") != 0) out = NULL;
#else
    in = fopen(src, "rb");
    if (in == NULL) return -1;
    out = fopen(dest, "wb");
#endif
    if (out == NULL) {
        fclose(in);
        return -1;
    }
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            ok = -1;
            break;
        }
    }
    if (ferror(in)) ok = -1;
    if (fclose(out) != 0) ok = -1;
    fclose(in);
    if (ok != 0) remove(dest);
    return ok;
}

static int template_is_built(const char *path) {
    int i;

    for (i = 0; i < template_count; i++) {
        if (strcmp(templates[i], path) == 0) return 1;
    }
    return 0;
}

static int build_template(const char *path, const char *key,
                          xa_test_seed_fn seed, void *ctx) {
    xa_error err;
    xa_status st;
    xa_db *tdb = NULL;
    int seed_ok;

    remove_db_files(path);
    xa_error_clear(&err);
    st = xa_sqlite_open(path, &tdb, &err);
    if (st != XA_OK) {
        fprintf(stderr, "xa_test_open_templated(%s): open template status %d: %s\n",
                key, (int)st, err.detail);
        remove_db_files(path);
        return (int)st;
    }
    seed_ok = seed(tdb, ctx);
    xa_close(tdb);
    if (seed_ok != 0) {
        fprintf(stderr, "xa_test_open_templated(%s): seed failed (%d)\n",
                key, seed_ok);
        remove_db_files(path);
        return (int)XA_UNAVAILABLE;
    }
    if (template_atexit_registered == 0) {
        if (atexit(remove_templates) != 0) {
            fprintf(stderr, "xa_test_open_templated(%s): atexit failed\n", key);
            remove_db_files(path);
            return (int)XA_UNAVAILABLE;
        }
        template_atexit_registered = 1;
    }
    if (template_count >= XA_TEST_TPL_MAX) {
        fprintf(stderr, "xa_test_open_templated(%s): too many templates\n", key);
        remove_db_files(path);
        return (int)XA_UNAVAILABLE;
    }
    snprintf(templates[template_count], sizeof templates[template_count],
             "%s", path);
    template_count++;
    return (int)XA_OK;
}

int xa_test_open(const char *name, xa_db **db) {
    char path[512];
    xa_error err;
    xa_status st;

    if (db == NULL) return XA_INVALID_ARGUMENT;
    *db = NULL;
    xa_test_path(name, path, sizeof path);
    remove_db_files(path);
    st = xa_sqlite_open(path, db, &err);
    if (st != XA_OK) {
        fprintf(stderr, "xa_test_open(%s): status %d: %s\n",
                name, (int)st, err.detail);
    }
    return (int)st;
}

int xa_test_open_templated(const char *name, const char *key,
                           xa_test_seed_fn seed, void *ctx, xa_db **db) {
    char path[512];
    char tpl[512];
    int written;
    xa_error err;
    xa_status st;

    if (db == NULL || key == NULL || seed == NULL) return XA_INVALID_ARGUMENT;
    *db = NULL;
    written = snprintf(tpl, sizeof tpl, "test_tpl_%s.db", key);
    if (written <= 0 || (size_t)written >= sizeof tpl) {
        fprintf(stderr, "xa_test_open_templated(%s): template key too long\n",
                key);
        return XA_INVALID_ARGUMENT;
    }
    if (!template_is_built(tpl)) {
        int built = build_template(tpl, key, seed, ctx);

        if (built != (int)XA_OK) return built;
    }
    xa_test_path(name, path, sizeof path);
    remove_db_files(path);
    if (copy_file(tpl, path) != 0) {
        fprintf(stderr, "xa_test_open_templated(%s): copy %s -> %s failed\n",
                name, tpl, path);
        remove_db_files(path);
        return (int)XA_UNAVAILABLE;
    }
    xa_error_clear(&err);
    st = xa_sqlite_open(path, db, &err);
    if (st != XA_OK) {
        fprintf(stderr, "xa_test_open_templated(%s): status %d: %s\n",
                name, (int)st, err.detail);
    }
    return (int)st;
}
