#pragma once

#include <cstdint>
#include <cstddef>
#include <dlfcn.h>
#include <stdexcept>
#include <string>

/*
 * Dynamic loader wrapper for libsqlite3.so.0 so the C++23 microkernel
 * compiles and links cleanly without requiring libsqlite3-dev headers.
 */

struct sqlite3;
struct sqlite3_stmt;

constexpr int SQLITE_OK         = 0;
constexpr int SQLITE_ERROR      = 1;
constexpr int SQLITE_BUSY       = 5;
constexpr int SQLITE_LOCKED     = 6;
constexpr int SQLITE_CONSTRAINT = 19;
constexpr int SQLITE_ABORT      = 4;
constexpr int SQLITE_ROW        = 100;
constexpr int SQLITE_DONE       = 101;

constexpr int SQLITE_OPEN_READONLY  = 0x00000001;
constexpr int SQLITE_OPEN_READWRITE = 0x00000002;
constexpr int SQLITE_OPEN_CREATE    = 0x00000004;
constexpr int SQLITE_OPEN_URI       = 0x00000040;
constexpr int SQLITE_OPEN_MEMORY    = 0x00000080;
constexpr int SQLITE_OPEN_NOMUTEX   = 0x00008000;
constexpr int SQLITE_OPEN_FULLMUTEX = 0x00010000;

constexpr int SQLITE_CHECKPOINT_PASSIVE  = 0;
constexpr int SQLITE_CHECKPOINT_FULL     = 1;
constexpr int SQLITE_CHECKPOINT_RESTART  = 2;
constexpr int SQLITE_CHECKPOINT_TRUNCATE = 3;

constexpr int SQLITE_INTEGER = 1;
constexpr int SQLITE_FLOAT   = 2;
constexpr int SQLITE_TEXT    = 3;
constexpr int SQLITE_BLOB    = 4;
constexpr int SQLITE_NULL    = 5;

using sqlite3_destructor_type = void(*)(void*);
#define CYBER_SQLITE_TRANSIENT ((sqlite3_destructor_type)-1)

namespace cyber::sqlite {

struct Api {
    void* handle = nullptr;

    const char* (*libversion)() = nullptr;
    int (*libversion_number)() = nullptr;
    int (*open_v2)(const char*, sqlite3**, int, const char*) = nullptr;
    int (*close_v2)(sqlite3*) = nullptr;
    int (*exec)(sqlite3*, const char*, int (*)(void*, int, char**, char**), void*, char**) = nullptr;
    void (*free)(void*) = nullptr;
    const char* (*errmsg)(sqlite3*) = nullptr;
    int (*errcode)(sqlite3*) = nullptr;
    int (*busy_timeout)(sqlite3*, int) = nullptr;
    int (*wal_checkpoint_v2)(sqlite3*, const char*, int, int*, int*) = nullptr;
    int (*prepare_v2)(sqlite3*, const char*, int, sqlite3_stmt**, const char**) = nullptr;
    int (*step)(sqlite3_stmt*) = nullptr;
    int (*finalize)(sqlite3_stmt*) = nullptr;
    int (*reset)(sqlite3_stmt*) = nullptr;
    int (*clear_bindings)(sqlite3_stmt*) = nullptr;
    int (*bind_int)(sqlite3_stmt*, int, int) = nullptr;
    int (*bind_int64)(sqlite3_stmt*, int, int64_t) = nullptr;
    int (*bind_double)(sqlite3_stmt*, int, double) = nullptr;
    int (*bind_text)(sqlite3_stmt*, int, const char*, int, sqlite3_destructor_type) = nullptr;
    int (*bind_null)(sqlite3_stmt*, int) = nullptr;
    int (*column_type)(sqlite3_stmt*, int) = nullptr;
    int (*column_int)(sqlite3_stmt*, int) = nullptr;
    int64_t (*column_int64)(sqlite3_stmt*, int) = nullptr;
    double (*column_double)(sqlite3_stmt*, int) = nullptr;
    const unsigned char* (*column_text)(sqlite3_stmt*, int) = nullptr;
    int (*column_bytes)(sqlite3_stmt*, int) = nullptr;
    int (*changes)(sqlite3*) = nullptr;
    int (*set_authorizer)(sqlite3*, int (*)(void*, int, const char*, const char*, const char*, const char*), void*) = nullptr;

    static const Api& get() {
        static Api api = load();
        return api;
    }

private:
    template <typename Fn>
    static void load_sym(void* h, const char* name, Fn& out) {
        out = reinterpret_cast<Fn>(dlsym(h, name));
        if (!out) {
            throw std::runtime_error(std::string("Failed to resolve SQLite symbol: ") + name);
        }
    }

    static Api load() {
        Api a;
        a.handle = dlopen("libsqlite3.so.0", RTLD_NOW | RTLD_GLOBAL);
        if (!a.handle) {
            a.handle = dlopen("libsqlite3.so", RTLD_NOW | RTLD_GLOBAL);
        }
        if (!a.handle) {
            throw std::runtime_error("Unable to load libsqlite3.so.0");
        }
        load_sym(a.handle, "sqlite3_libversion", a.libversion);
        load_sym(a.handle, "sqlite3_libversion_number", a.libversion_number);
        load_sym(a.handle, "sqlite3_open_v2", a.open_v2);
        load_sym(a.handle, "sqlite3_close_v2", a.close_v2);
        load_sym(a.handle, "sqlite3_exec", a.exec);
        load_sym(a.handle, "sqlite3_free", a.free);
        load_sym(a.handle, "sqlite3_errmsg", a.errmsg);
        load_sym(a.handle, "sqlite3_errcode", a.errcode);
        load_sym(a.handle, "sqlite3_busy_timeout", a.busy_timeout);
        load_sym(a.handle, "sqlite3_wal_checkpoint_v2", a.wal_checkpoint_v2);
        load_sym(a.handle, "sqlite3_prepare_v2", a.prepare_v2);
        load_sym(a.handle, "sqlite3_step", a.step);
        load_sym(a.handle, "sqlite3_finalize", a.finalize);
        load_sym(a.handle, "sqlite3_reset", a.reset);
        load_sym(a.handle, "sqlite3_clear_bindings", a.clear_bindings);
        load_sym(a.handle, "sqlite3_bind_int", a.bind_int);
        load_sym(a.handle, "sqlite3_bind_int64", a.bind_int64);
        load_sym(a.handle, "sqlite3_bind_double", a.bind_double);
        load_sym(a.handle, "sqlite3_bind_text", a.bind_text);
        load_sym(a.handle, "sqlite3_bind_null", a.bind_null);
        load_sym(a.handle, "sqlite3_column_type", a.column_type);
        load_sym(a.handle, "sqlite3_column_int", a.column_int);
        load_sym(a.handle, "sqlite3_column_int64", a.column_int64);
        load_sym(a.handle, "sqlite3_column_double", a.column_double);
        load_sym(a.handle, "sqlite3_column_text", a.column_text);
        load_sym(a.handle, "sqlite3_column_bytes", a.column_bytes);
        load_sym(a.handle, "sqlite3_changes", a.changes);
        load_sym(a.handle, "sqlite3_set_authorizer", a.set_authorizer);
        return a;
    }
};

} // namespace cyber::sqlite
