/*
 * sbom_cve_ac.cpp - Plan 31 Wave 14 L14.6 / CW_31_42 / REQ-31-61.
 *
 * Aho-Corasick multi-pattern secret/security scanner (shape-only hits) plus
 * an SBOM/CVE matcher over bundled semver advisories.  No matched secret
 * bytes ever leave this translation unit inside a result: Match carries only
 * a numeric pattern id, the static pattern name, an offset and a redacted
 * length.
 */

#include "cyber/sbom_cve_ac.hpp"

#include <algorithm>
#include <cctype>
#include <deque>
#include <limits>
#include <utility>

namespace cyber::fortress {

namespace {

constexpr std::size_t kNpos = std::string_view::npos;

bool is_id_char(unsigned char ch) {
    return std::isalnum(ch) != 0 || ch == '_';
}

bool class_ok(SuffixClass cls, unsigned char ch) {
    const bool alpha = std::isalpha(ch) != 0;
    const bool digit = std::isdigit(ch) != 0;
    switch (cls) {
        case SuffixClass::Alnum:
            return alpha || digit;
        case SuffixClass::Token:
            return alpha || digit || ch == '_' || ch == '-' || ch == '.';
        case SuffixClass::Base64:
            return alpha || digit || ch == '+' || ch == '/' || ch == '=' ||
                   ch == '-' || ch == '_';
        case SuffixClass::Hex:
            return digit || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
        case SuffixClass::NonSpace:
            return std::isspace(ch) == 0;
    }
    return false;
}

std::string_view as_text(std::span<const std::byte> bytes) {
    return std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

/*
 * PEM blocks are redacted from the BEGIN marker to the end of the matching
 * END marker so the reported length covers the whole private-key body
 * without ever copying it.
 */
std::size_t pem_redacted_length(const PatternDef& pattern,
                               std::span<const std::byte> bytes,
                               std::size_t start,
                               std::size_t end) {
    const std::string_view text = as_text(bytes);
    if (!pattern.needle.starts_with("-----BEGIN")) return pattern.needle.size();
    const std::size_t end_tag = text.find("-----END", end);
    if (end_tag == kNpos) return pattern.needle.size();
    const std::size_t close = text.find("-----", end_tag + 5);
    if (close == kNpos) return pattern.needle.size();
    return close + 5 - start;
}

void emit_matches(const AcAutomaton& automaton,
                  std::span<const std::byte> bytes,
                  std::size_t end,
                  const AcNode& node,
                  std::vector<Match>& out) {
    for (const std::uint32_t pattern_index : node.out) {
        const PatternDef& pattern = automaton.patterns[pattern_index];
        const std::size_t start = end - pattern.needle.size();

        /* Left token boundary: avoids matching "gets" inside "widgets". */
        if (is_id_char(static_cast<unsigned char>(pattern.needle.front())) && start > 0 &&
            is_id_char(std::to_integer<unsigned char>(bytes[start - 1]))) {
            continue;
        }

        switch (pattern.kind) {
            case PatternKind::SecretPrefix: {
                std::size_t suffix = 0;
                while (end + suffix < bytes.size() &&
                       class_ok(pattern.suffix_class,
                                std::to_integer<unsigned char>(bytes[end + suffix]))) {
                    ++suffix;
                }
                if (suffix < pattern.min_suffix) continue;
                out.push_back(Match{pattern.id, pattern.name, start,
                                    pattern.needle.size() + suffix});
                break;
            }
            case PatternKind::PemBlock:
                out.push_back(Match{pattern.id, pattern.name, start,
                                    pem_redacted_length(pattern, bytes, start, end)});
                break;
            case PatternKind::DangerousApi:
            case PatternKind::KeyFile: {
                const bool right_ok =
                    end >= bytes.size() ||
                    !is_id_char(std::to_integer<unsigned char>(bytes[end]));
                if (!right_ok) continue;
                out.push_back(Match{pattern.id, pattern.name, start, pattern.needle.size()});
                break;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* Bundled pattern catalogue                                          */
/* ------------------------------------------------------------------ */

class CatalogueBuilder {
public:
    void add_secret(std::string_view name, std::string_view needle,
                    std::uint32_t min_suffix, SuffixClass cls = SuffixClass::Alnum) {
        add(name, PatternKind::SecretPrefix, needle, min_suffix, cls);
    }

    void add_pem(std::string_view name, std::string_view needle) {
        add(name, PatternKind::PemBlock, needle, 0, SuffixClass::NonSpace);
    }

    void add_api(std::string_view token) {
        add(token, PatternKind::DangerousApi, token, 0, SuffixClass::NonSpace);
    }

    void add_keyfile(std::string_view name, std::string_view needle) {
        add(name, PatternKind::KeyFile, needle, 0, SuffixClass::NonSpace);
    }

    std::vector<PatternDef> take() { return std::move(patterns_); }

private:
    void add(std::string_view name, PatternKind kind, std::string_view needle,
             std::uint32_t min_suffix, SuffixClass cls) {
        const auto id = static_cast<std::uint32_t>(patterns_.size() + 1);
        patterns_.push_back(PatternDef{id, name, kind, needle, min_suffix, cls});
    }

    std::vector<PatternDef> patterns_;
};

/*
 * 260+ patterns. Grouped: PEM blocks, secret shapes, dangerous APIs.
 * Every needle is a literal shape; no secret value is embedded here.
 */
std::vector<PatternDef> bundled_patterns() {
    CatalogueBuilder b;

    /* ---- PEM / key-container markers ---- */
    b.add_pem("secret.pem_private_key", "-----BEGIN PRIVATE KEY-----");
    b.add_pem("secret.pem_rsa_private_key", "-----BEGIN RSA PRIVATE KEY-----");
    b.add_pem("secret.pem_ec_private_key", "-----BEGIN EC PRIVATE KEY-----");
    b.add_pem("secret.pem_dsa_private_key", "-----BEGIN DSA PRIVATE KEY-----");
    b.add_pem("secret.pem_openssh_private_key", "-----BEGIN OPENSSH PRIVATE KEY-----");
    b.add_pem("secret.pem_encrypted_private_key", "-----BEGIN ENCRYPTED PRIVATE KEY-----");
    b.add_pem("secret.pem_pgp_private_key", "-----BEGIN PGP PRIVATE KEY BLOCK-----");
    b.add_pem("secret.pem_pgp_message", "-----BEGIN PGP MESSAGE-----");
    b.add_pem("secret.pem_age_encrypted", "-----BEGIN AGE ENCRYPTED FILE-----");
    b.add_pem("secret.pem_ssh2_encrypted", "-----BEGIN SSH2 ENCRYPTED PRIVATE KEY-----");
    b.add_pem("secret.putty_v2", "PuTTY-User-Key-File-2:");
    b.add_pem("secret.putty_v3", "PuTTY-User-Key-File-3:");

    /* ---- Vendor token shapes ---- */
    b.add_secret("secret.openai_sk", "sk-", 16, SuffixClass::Token);
    b.add_secret("secret.openai_project", "sk-proj-", 16, SuffixClass::Token);
    b.add_secret("secret.openai_service", "sk-svcacct-", 16, SuffixClass::Token);
    b.add_secret("secret.openai_admin", "sk-admin-", 16, SuffixClass::Token);
    b.add_secret("secret.anthropic", "sk-ant-", 16, SuffixClass::Token);
    b.add_secret("secret.stripe_live", "sk_live_", 16, SuffixClass::Token);
    b.add_secret("secret.stripe_test", "sk_test_", 16, SuffixClass::Token);
    b.add_secret("secret.stripe_restricted_live", "rk_live_", 16, SuffixClass::Token);
    b.add_secret("secret.stripe_restricted_test", "rk_test_", 16, SuffixClass::Token);
    b.add_secret("secret.stripe_publishable_live", "pk_live_", 16, SuffixClass::Token);
    b.add_secret("secret.stripe_publishable_test", "pk_test_", 16, SuffixClass::Token);
    b.add_secret("secret.stripe_webhook", "whsec_", 16, SuffixClass::Base64);
    b.add_secret("secret.subq", "subq_", 16, SuffixClass::Token);
    b.add_secret("secret.verso_key", "verso.key_", 12, SuffixClass::Token);
    b.add_secret("secret.verso_live", "verso_live_", 12, SuffixClass::Token);
    b.add_secret("secret.bearer", "Bearer ", 16, SuffixClass::Token);
    b.add_secret("secret.bearer_header", "Authorization: Bearer ", 16, SuffixClass::Token);
    b.add_secret("secret.basic_header", "Authorization: Basic ", 16, SuffixClass::Base64);
    b.add_secret("secret.github_pat", "ghp_", 20, SuffixClass::Alnum);
    b.add_secret("secret.github_oauth", "gho_", 20, SuffixClass::Alnum);
    b.add_secret("secret.github_app", "ghu_", 20, SuffixClass::Alnum);
    b.add_secret("secret.github_server", "ghs_", 20, SuffixClass::Alnum);
    b.add_secret("secret.github_refresh", "ghr_", 20, SuffixClass::Alnum);
    b.add_secret("secret.github_fine_grained", "github_pat_", 22, SuffixClass::Token);
    b.add_secret("secret.gitlab_pat", "glpat-", 20, SuffixClass::Token);
    b.add_secret("secret.gitlab_runner", "glrt-", 20, SuffixClass::Token);
    b.add_secret("secret.gitlab_oauth", "glsoat-", 20, SuffixClass::Token);
    b.add_secret("secret.gitlab_deploy", "gldt-", 20, SuffixClass::Token);
    b.add_secret("secret.gitlab_trigger", "glptt-", 20, SuffixClass::Token);
    b.add_secret("secret.gitlab_ci", "glcbt-", 20, SuffixClass::Token);
    b.add_secret("secret.gitlab_feed", "glft-", 20, SuffixClass::Token);
    b.add_secret("secret.gitlab_impersonation", "glimt-", 20, SuffixClass::Token);
    b.add_secret("secret.gitlab_runner_registration", "GR1348941", 20, SuffixClass::Token);
    b.add_secret("secret.slack_bot", "xoxb-", 10, SuffixClass::Token);
    b.add_secret("secret.slack_user", "xoxp-", 10, SuffixClass::Token);
    b.add_secret("secret.slack_app", "xoxa-", 10, SuffixClass::Token);
    b.add_secret("secret.slack_refresh", "xoxr-", 10, SuffixClass::Token);
    b.add_secret("secret.slack_workspace", "xoxs-", 10, SuffixClass::Token);
    b.add_secret("secret.slack_oauth", "xoxe-", 10, SuffixClass::Token);
    b.add_secret("secret.slack_oauth_pair", "xoxe.xoxp-", 10, SuffixClass::Token);
    b.add_secret("secret.slack_app_level", "xapp-", 10, SuffixClass::Token);
    b.add_secret("secret.slack_webhook", "hooks.slack.com/services/", 10, SuffixClass::Token);
    b.add_secret("secret.discord_webhook", "discord.com/api/webhooks/", 10,
                 SuffixClass::Token);
    b.add_secret("secret.aws_access_key_id", "AKIA", 16, SuffixClass::Alnum);
    b.add_secret("secret.aws_access_key_id_asia", "ASIA", 16, SuffixClass::Alnum);
    b.add_secret("secret.aws_access_key_id_agpa", "AGPA", 16, SuffixClass::Alnum);
    b.add_secret("secret.aws_access_key_id_aida", "AIDA", 16, SuffixClass::Alnum);
    b.add_secret("secret.aws_access_key_id_aroa", "AROA", 16, SuffixClass::Alnum);
    b.add_secret("secret.aws_secret_access_key", "aws_secret_access_key=", 40,
                 SuffixClass::Base64);
    b.add_secret("secret.aws_secret_access_key_spaced", "aws_secret_access_key = ", 40,
                 SuffixClass::Base64);
    b.add_secret("secret.aws_session_token", "aws_session_token=", 40, SuffixClass::Base64);
    b.add_secret("secret.google_api_key", "AIza", 35, SuffixClass::Token);
    b.add_secret("secret.google_oauth", "ya29.", 20, SuffixClass::Token);
    b.add_secret("secret.azure_account_key", "AccountKey=", 40, SuffixClass::Base64);
    b.add_secret("secret.azure_sas", "SharedAccessSignature=", 20, SuffixClass::Base64);
    b.add_secret("secret.digitalocean", "dop_v1_", 40, SuffixClass::Hex);
    b.add_secret("secret.newrelic", "NRAK-", 20, SuffixClass::Alnum);
    b.add_secret("secret.postman", "PMAK-", 20, SuffixClass::Token);
    b.add_secret("secret.grafana_service", "glsa_", 20, SuffixClass::Token);
    b.add_secret("secret.grafana_sa_json", "eyJrIjoi", 20, SuffixClass::Base64);
    b.add_secret("secret.honeycomb", "hcaik_", 20, SuffixClass::Token);
    b.add_secret("secret.npm", "npm_", 30, SuffixClass::Token);
    b.add_secret("secret.pypi", "pypi-", 20, SuffixClass::Token);
    b.add_secret("secret.rubygems", "rubygems_", 20, SuffixClass::Token);
    b.add_secret("secret.jfrog", "AKCp", 20, SuffixClass::Token);
    b.add_secret("secret.sonarqube_token", "sqp_", 20, SuffixClass::Token);
    b.add_secret("secret.sonarqube_user", "squ_", 20, SuffixClass::Token);
    b.add_secret("secret.shopify_access", "shpat_", 20, SuffixClass::Alnum);
    b.add_secret("secret.shopify_custom", "shpca_", 20, SuffixClass::Alnum);
    b.add_secret("secret.shopify_private", "shppa_", 20, SuffixClass::Alnum);
    b.add_secret("secret.shopify_shared", "shpss_", 20, SuffixClass::Alnum);
    b.add_secret("secret.square_access", "sq0atp-", 20, SuffixClass::Token);
    b.add_secret("secret.square_secret", "sq0csp-", 20, SuffixClass::Token);
    b.add_secret("secret.braintree_access", "access_token$production$", 16,
                 SuffixClass::Token);
    b.add_secret("secret.plaid_sandbox", "access-sandbox-", 20, SuffixClass::Token);
    b.add_secret("secret.plaid_development", "access-development-", 20, SuffixClass::Token);
    b.add_secret("secret.plaid_production", "access-production-", 20, SuffixClass::Token);
    b.add_secret("secret.sendgrid", "SG.", 32, SuffixClass::Token);
    b.add_secret("secret.netlify", "nfp_", 20, SuffixClass::Token);
    b.add_secret("secret.vercel", "vercel_", 20, SuffixClass::Token);
    b.add_secret("secret.supabase", "sbp_", 20, SuffixClass::Token);
    b.add_secret("secret.flyio", "fo1_", 20, SuffixClass::Token);
    b.add_secret("secret.huggingface", "hf_", 20, SuffixClass::Token);
    b.add_secret("secret.replicate", "r8_", 20, SuffixClass::Token);
    b.add_secret("secret.groq", "gsk_", 20, SuffixClass::Token);
    b.add_secret("secret.perplexity", "pplx-", 20, SuffixClass::Token);
    b.add_secret("secret.cohere", "cohere_", 20, SuffixClass::Token);
    b.add_secret("secret.fireworks", "fw_", 20, SuffixClass::Token);
    b.add_secret("secret.xai", "xai-", 20, SuffixClass::Token);
    b.add_secret("secret.notion", "ntn_", 20, SuffixClass::Token);
    b.add_secret("secret.linear", "lin_api_", 20, SuffixClass::Token);
    b.add_secret("secret.atlassian", "ATATT", 20, SuffixClass::Token);
    b.add_secret("secret.bitbucket", "ATBB", 20, SuffixClass::Token);
    b.add_secret("secret.databricks", "dapi", 20, SuffixClass::Alnum);
    b.add_secret("secret.contentful", "CFPAT-", 20, SuffixClass::Token);
    b.add_secret("secret.figma", "figd_", 20, SuffixClass::Token);
    b.add_secret("secret.docker_pat", "dckr_pat_", 20, SuffixClass::Token);
    b.add_secret("secret.datadog_api", "dt0c01.", 20, SuffixClass::Token);
    b.add_secret("secret.hashicorp_vault", "hvs.", 20, SuffixClass::Token);
    b.add_secret("secret.hashicorp_vault_batch", "hvb.", 20, SuffixClass::Token);
    b.add_secret("secret.terraform_cloud", "atlasv1.", 20, SuffixClass::Token);
    b.add_secret("secret.age_secret", "AGE-SECRET-KEY-1", 20, SuffixClass::Token);
    b.add_secret("secret.jwt", "eyJhbGciOi", 20, SuffixClass::Token);
    b.add_secret("secret.jwt_header", "eyJ0eXAiOiJKV1Qi", 20, SuffixClass::Token);

    /* ---- Private-key file names (shape-only, token bounded) ---- */
    b.add_keyfile("secret.key_file_id_rsa", "id_rsa");
    b.add_keyfile("secret.key_file_id_dsa", "id_dsa");
    b.add_keyfile("secret.key_file_id_ecdsa", "id_ecdsa");
    b.add_keyfile("secret.key_file_id_ed25519", "id_ed25519");

    /* ---- Assignment / header shapes ---- */
    b.add_secret("secret.private_key_assign", "private_key=", 16, SuffixClass::Token);
    b.add_secret("secret.api_key_assign", "api_key=", 16, SuffixClass::Token);
    b.add_secret("secret.apikey_assign", "apikey=", 16, SuffixClass::Token);
    b.add_secret("secret.secret_key_assign", "secret_key=", 16, SuffixClass::Token);
    b.add_secret("secret.access_key_assign", "access_key=", 16, SuffixClass::Token);
    b.add_secret("secret.client_secret_assign", "client_secret=", 16, SuffixClass::Token);
    b.add_secret("secret.consumer_secret_assign", "consumer_secret=", 16,
                 SuffixClass::Token);
    b.add_secret("secret.consumer_key_assign", "consumer_key=", 16, SuffixClass::Token);
    b.add_secret("secret.auth_token_assign", "auth_token=", 16, SuffixClass::Token);
    b.add_secret("secret.oauth_token_assign", "oauth_token=", 16, SuffixClass::Token);
    b.add_secret("secret.refresh_token_assign", "refresh_token=", 16, SuffixClass::Token);
    b.add_secret("secret.session_token_assign", "session_token=", 16, SuffixClass::Token);
    b.add_secret("secret.sas_token_assign", "sas_token=", 16, SuffixClass::Token);
    b.add_secret("secret.connection_string_assign", "connection_string=", 16,
                 SuffixClass::Token);
    b.add_secret("secret.database_url_assign", "database_url=", 16, SuffixClass::Token);
    b.add_secret("secret.db_password_assign", "db_password=", 8, SuffixClass::Token);
    b.add_secret("secret.mysql_pwd_assign", "mysql_pwd=", 8, SuffixClass::Token);
    b.add_secret("secret.redis_password_assign", "redis_password=", 8, SuffixClass::Token);
    b.add_secret("secret.smtp_password_assign", "smtp_password=", 8, SuffixClass::Token);
    b.add_secret("secret.encryption_key_assign", "encryption_key=", 16, SuffixClass::Token);
    b.add_secret("secret.signing_key_assign", "signing_key=", 16, SuffixClass::Token);
    b.add_secret("secret.master_key_assign", "master_key=", 16, SuffixClass::Token);
    b.add_secret("secret.webhook_secret_assign", "webhook_secret=", 16,
                 SuffixClass::Token);
    b.add_secret("secret.slack_token_assign", "slack_token=", 16, SuffixClass::Token);
    b.add_secret("secret.github_token_assign", "github_token=", 16, SuffixClass::Token);
    b.add_secret("secret.gitlab_token_assign", "gitlab_token=", 16, SuffixClass::Token);
    b.add_secret("secret.npm_token_assign", "npm_token=", 16, SuffixClass::Token);
    b.add_secret("secret.pypi_token_assign", "pypi_token=", 16, SuffixClass::Token);
    b.add_secret("secret.docker_password_assign", "docker_password=", 8,
                 SuffixClass::Token);
    b.add_secret("secret.registry_password_assign", "registry_password=", 8,
                 SuffixClass::Token);
    b.add_secret("secret.vault_token_assign", "vault_token=", 16, SuffixClass::Token);
    b.add_secret("secret.jwt_secret_assign", "jwt_secret=", 16, SuffixClass::Token);
    b.add_secret("secret.cookie_secret_assign", "cookie_secret=", 16, SuffixClass::Token);
    b.add_secret("secret.csrf_secret_assign", "csrf_secret=", 16, SuffixClass::Token);
    b.add_secret("secret.app_secret_assign", "app_secret=", 16, SuffixClass::Token);
    b.add_secret("secret.session_secret_assign", "session_secret=", 16,
                 SuffixClass::Token);
    b.add_secret("secret.password_assign", "password=", 8, SuffixClass::Token);
    b.add_secret("secret.passwd_assign", "passwd=", 8, SuffixClass::Token);
    b.add_secret("secret.pwd_assign", "pwd=", 8, SuffixClass::Token);
    b.add_secret("secret.token_assign", "token=", 16, SuffixClass::Token);
    b.add_secret("secret.x_api_key_header", "X-Api-Key:", 16, SuffixClass::Token);
    b.add_secret("secret.api_key_header", "Api-Key:", 16, SuffixClass::Token);
    b.add_secret("secret.x_auth_token_header", "X-Auth-Token:", 16, SuffixClass::Token);
    b.add_secret("secret.secret_assign", "secret=", 8, SuffixClass::Token);

    /* ---- Dangerous C / POSIX APIs ---- */
    for (const std::string_view token :
         {"gets", "strcpy", "strcat", "stpcpy", "strncpy", "strncat", "wcscpy",
          "wcscat", "sprintf", "vsprintf", "swprintf", "vswprintf", "scanf", "sscanf",
          "fscanf", "vscanf", "vsscanf", "vfscanf", "tmpnam", "tempnam", "mktemp",
          "alloca", "getwd", "realpath", "strtok", "asctime", "ctime", "gmtime",
          "localtime", "rand", "srand", "gethostbyname", "gethostbyaddr", "inet_ntoa",
          "crypt", "getpass", "getlogin", "ttyname", "longjmp", "setjmp", "lstrcpy",
          "lstrcat", "wsprintf", "wvsprintf"}) {
        b.add_api(token);
    }

    /* ---- Dangerous process / privilege APIs ---- */
    for (const std::string_view token :
         {"system", "popen", "exec", "execl", "execle", "execlp", "execv", "execve",
          "execvp", "execvpe", "execveat", "posix_spawn", "posix_spawnp", "fork",
          "vfork", "putenv", "setuid", "seteuid", "setgid", "setegid", "setreuid",
          "setresuid", "setfsuid", "chroot", "dlopen", "ptrace", "clone",
          "personality", "mount", "umount2"}) {
        b.add_api(token);
    }

    /* ---- Dangerous polyglot / shell / crypto tokens ---- */
    for (const std::string_view token :
         {"os.system", "os.popen", "subprocess.call", "subprocess.Popen",
          "subprocess.run", "shell=True", "Runtime.getRuntime().exec",
          "child_process.exec", "child_process.spawn", "eval(", "exec(",
          "pickle.loads", "yaml.load(", "marshal.loads", "dangerouslySetInnerHTML",
          "document.write", "innerHTML", "outerHTML", "insertAdjacentHTML",
          "verify=False", "rejectUnauthorized: false", "InsecureSkipVerify: true",
          "SSL_VERIFY_NONE", "MD5(", "SHA1(", "DES_", "RC4", "ECB", "http://",
          "curl | sh", "wget | sh", "rm -rf /", "mkfs", "dd if=", "chmod 777",
          ":(){", "new Function(", "setTimeout(", "setInterval(", "YAML.load",
          "unserialize(", "base64_decode(", "shell_exec(", "passthru(", "proc_open(",
          "pcntl_exec(", "ObjectInputStream", "readObject(", "XMLDecoder(",
          "setAccessible(true)", "System.load(", "System.loadLibrary(",
          "mysqli_query(", "pg_query(", "curl_exec(", "file_get_contents(",
          "preg_replace(/e", "create_function(", "include(", "require(",
          "Math.random(", "Random(", "rand()"}) {
        b.add_api(token);
    }

    return b.take();
}

/* ------------------------------------------------------------------ */
/* Bundled advisory table                                             */
/* ------------------------------------------------------------------ */

inline constexpr std::array<Advisory, 9> kAdvisories{{
    {"CVE-2018-25032", "zlib", "1.2.0", "1.2.12",
     "Memory corruption in deflate with many distant matches"},
    {"CVE-2022-37434", "zlib", "1.2.12", "1.2.13",
     "Heap buffer over-read in inflateGetHeader"},
    {"CVE-2023-0286", "openssl", "3.0.0", "3.0.8",
     "X.400 address type confusion in X.509 GENERAL_NAME"},
    {"CVE-2023-2650", "openssl", "3.0.0", "3.0.9",
     "Excessive time spent in OBJ_obj2txt"},
    {"CVE-2023-27536", "libcurl", "7.0.0", "8.0.0",
     "GSS delegation credential leak"},
    {"CVE-2023-7104", "sqlite", "3.0.0", "3.44.0",
     "Session extension heap buffer overflow"},
    {"CVE-2024-3094", "xz", "5.6.0", "5.6.2",
     "Malicious backdoor in liblzma"},
    {"CVE-2023-29469", "libxml2", "2.0.0", "2.10.4",
     "Hashing of empty dict strings can lead to double free"},
    {"CVE-2023-38408", "openssh", "5.5", "9.3.1",
     "Remote code execution in ssh-agent PKCS#11 forwarding"},
}};

std::string lower_trim(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])) != 0) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])) != 0) {
        --end;
    }
    std::string out;
    out.reserve(end - begin);
    for (std::size_t i = begin; i < end; ++i) {
        out.push_back(static_cast<char>(
            std::tolower(static_cast<unsigned char>(text[i]))));
    }
    return out;
}

}  // namespace

/* ------------------------------------------------------------------ */
/* Aho-Corasick                                                       */
/* ------------------------------------------------------------------ */

AcNode::AcNode() { next.fill(-1); }

AcAutomaton build_automaton(std::vector<PatternDef> patterns) {
    AcAutomaton automaton;
    automaton.patterns = std::move(patterns);
    automaton.nodes.clear();
    automaton.nodes.emplace_back();

    /* Insert every needle; duplicate needles keep the first pattern. */
    std::vector<std::uint32_t> kept;
    kept.reserve(automaton.patterns.size());
    for (std::uint32_t i = 0; i < automaton.patterns.size(); ++i) {
        const PatternDef& pattern = automaton.patterns[i];
        if (pattern.needle.empty()) continue;
        bool duplicate = false;
        for (const std::uint32_t prior : kept) {
            if (automaton.patterns[prior].needle == pattern.needle) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        kept.push_back(i);

        std::int32_t state = 0;
        for (const char raw : pattern.needle) {
            const auto ch = static_cast<unsigned char>(raw);
            std::int32_t next =
                automaton.nodes[static_cast<std::size_t>(state)].next[ch];
            if (next == -1) {
                next = static_cast<std::int32_t>(automaton.nodes.size());
                automaton.nodes.emplace_back();
                automaton.nodes[static_cast<std::size_t>(state)].next[ch] = next;
            }
            state = next;
        }
        automaton.nodes[static_cast<std::size_t>(state)].out.push_back(i);
    }

    /* BFS failure links + output inheritance. */
    std::deque<std::int32_t> queue;
    for (std::int32_t ch = 0; ch < 256; ++ch) {
        std::int32_t& edge = automaton.nodes[0].next[static_cast<std::size_t>(ch)];
        if (edge != -1) {
            automaton.nodes[static_cast<std::size_t>(edge)].fail = 0;
            queue.push_back(edge);
        } else {
            edge = 0;
        }
    }
    while (!queue.empty()) {
        const std::int32_t state = queue.front();
        queue.pop_front();
        AcNode& node = automaton.nodes[static_cast<std::size_t>(state)];
        for (std::int32_t ch = 0; ch < 256; ++ch) {
            std::int32_t& edge = node.next[static_cast<std::size_t>(ch)];
            if (edge == -1) {
                edge = automaton.nodes[static_cast<std::size_t>(node.fail)]
                           .next[static_cast<std::size_t>(ch)];
            } else {
                const std::int32_t child = edge;
                automaton.nodes[static_cast<std::size_t>(child)].fail =
                    automaton.nodes[static_cast<std::size_t>(node.fail)]
                        .next[static_cast<std::size_t>(ch)];
                const auto& inherited =
                    automaton.nodes[static_cast<std::size_t>(
                                         automaton.nodes[static_cast<std::size_t>(child)]
                                             .fail)]
                        .out;
                auto& out = automaton.nodes[static_cast<std::size_t>(child)].out;
                out.insert(out.end(), inherited.begin(), inherited.end());
                queue.push_back(child);
            }
        }
    }

    /* Canonical, deterministic output order per state. */
    for (AcNode& node : automaton.nodes) {
        std::sort(node.out.begin(), node.out.end(), [&](std::uint32_t lhs,
                                                       std::uint32_t rhs) {
            return automaton.patterns[lhs].id < automaton.patterns[rhs].id;
        });
        node.out.erase(std::unique(node.out.begin(), node.out.end()), node.out.end());
    }

    automaton.built = true;
    return automaton;
}

AcAutomaton build_automaton() { return build_automaton(bundled_patterns()); }

const AcAutomaton& default_automaton() {
    static const AcAutomaton automaton = build_automaton();
    return automaton;
}

std::size_t bundled_pattern_count() { return default_automaton().pattern_count(); }

bool ac_has_secret_shape(std::string_view text) {
    const AcAutomaton& ac = default_automaton();
    const ScanReport rep = scan(ac, text);
    for (const Match& m : rep.matches) {
        for (const PatternDef& p : ac.patterns) {
            if (p.id == m.pattern_id) {
                if (p.kind == PatternKind::SecretPrefix ||
                    p.kind == PatternKind::PemBlock ||
                    p.kind == PatternKind::KeyFile) {
                    return true;
                }
                break;
            }
        }
    }
    return false;
}

bool ScanReport::has(std::uint32_t pattern_id) const noexcept {
    return std::any_of(matches.begin(), matches.end(), [pattern_id](const Match& match) {
        return match.pattern_id == pattern_id;
    });
}

std::size_t ScanReport::count(std::uint32_t pattern_id) const noexcept {
    return static_cast<std::size_t>(
        std::count_if(matches.begin(), matches.end(), [pattern_id](const Match& match) {
            return match.pattern_id == pattern_id;
        }));
}

namespace {

ScanReport scan_impl(const AcAutomaton& automaton,
                     std::span<const std::byte> bytes,
                     ScanStats* stats) {
    ScanReport report;
    if (stats != nullptr) *stats = ScanStats{};
    if (!automaton.built || automaton.nodes.empty()) return report;

    if (stats != nullptr) stats->bytes = bytes.size();
    std::int32_t state = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const auto ch = std::to_integer<unsigned char>(bytes[i]);
        state = automaton.nodes[static_cast<std::size_t>(state)].next[ch];
        if (stats != nullptr) ++stats->transitions;
        if (!automaton.nodes[static_cast<std::size_t>(state)].out.empty()) {
            if (stats != nullptr) ++stats->output_visits;
            emit_matches(automaton, bytes, i + 1,
                         automaton.nodes[static_cast<std::size_t>(state)],
                         report.matches);
        }
    }

    /* Canonical order independent of BFS/output inheritance details. */
    std::sort(report.matches.begin(), report.matches.end(),
              [](const Match& lhs, const Match& rhs) {
                  if (lhs.offset != rhs.offset) return lhs.offset < rhs.offset;
                  if (lhs.pattern_id != rhs.pattern_id) return lhs.pattern_id < rhs.pattern_id;
                  return lhs.redacted_length < rhs.redacted_length;
              });
    return report;
}

}  // namespace

ScanReport scan(const AcAutomaton& automaton, std::span<const std::byte> bytes) {
    return scan_impl(automaton, bytes, nullptr);
}

ScanReport scan(const AcAutomaton& automaton, std::span<const std::byte> bytes,
                ScanStats& stats) {
    return scan_impl(automaton, bytes, &stats);
}

ScanReport scan(const AcAutomaton& automaton, std::string_view text) {
    return scan(automaton,
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(text.data()),
                                           text.size()));
}

ScanReport scan(const AcAutomaton& automaton, std::string_view text,
                ScanStats& stats) {
    return scan(automaton,
                std::span<const std::byte>(reinterpret_cast<const std::byte*>(text.data()),
                                           text.size()),
                stats);
}

ScanReport scan(std::span<const std::byte> bytes) {
    return scan(default_automaton(), bytes);
}

ScanReport scan(std::string_view text) { return scan(default_automaton(), text); }

std::optional<std::uint32_t> find_pattern(const AcAutomaton& automaton,
                                         std::string_view name) {
    for (const PatternDef& pattern : automaton.patterns) {
        if (pattern.name == name) return pattern.id;
    }
    return std::nullopt;
}

/* ------------------------------------------------------------------ */
/* SBOM / CVE                                                         */
/* ------------------------------------------------------------------ */

std::optional<Semver> parse_semver(std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())) != 0) {
        text.remove_prefix(1);
    }
    if (!text.empty() && (text.front() == 'v' || text.front() == 'V')) {
        text.remove_prefix(1);
    }
    Semver out{};
    std::uint32_t* const parts[3] = {&out.major, &out.minor, &out.patch};
    for (int i = 0; i < 3; ++i) {
        if (i > 0) {
            if (text.empty() || text.front() != '.') return std::nullopt;
            text.remove_prefix(1);
        }
        if (text.empty() || std::isdigit(static_cast<unsigned char>(text.front())) == 0) {
            return std::nullopt;
        }
        std::uint64_t value = 0;
        while (!text.empty() &&
               std::isdigit(static_cast<unsigned char>(text.front())) != 0) {
            value = value * 10 + static_cast<std::uint64_t>(text.front() - '0');
            if (value > std::numeric_limits<std::uint32_t>::max()) return std::nullopt;
            text.remove_prefix(1);
        }
        *parts[i] = static_cast<std::uint32_t>(value);
    }
    /* A trailing pre-release/build suffix is tolerated and ignored. */
    return out;
}

int compare_semver(const Semver& lhs, const Semver& rhs) noexcept {
    if (lhs.major != rhs.major) return lhs.major < rhs.major ? -1 : 1;
    if (lhs.minor != rhs.minor) return lhs.minor < rhs.minor ? -1 : 1;
    if (lhs.patch != rhs.patch) return lhs.patch < rhs.patch ? -1 : 1;
    return 0;
}

std::span<const Advisory> bundled_advisories() {
    return std::span<const Advisory>(kAdvisories);
}

bool SbomReport::has_advisory(std::string_view advisory_id) const {
    return std::any_of(findings.begin(), findings.end(),
                       [advisory_id](const SbomFinding& finding) {
                           return finding.advisory_id == advisory_id;
                       });
}

SbomReport match_sbom(std::span<const Component> components) {
    SbomReport report;
    for (const Component& component : components) {
        const std::string name = lower_trim(component.name);
        const std::string version_text = lower_trim(component.version);
        if (name.empty()) {
            report.nodata.push_back("@" + version_text +
                                    ":NODATA:empty-component-name");
            continue;
        }
        if (version_text.empty()) {
            report.nodata.push_back(name + "@:NODATA:missing-version");
            continue;
        }
        const std::optional<Semver> version = parse_semver(version_text);
        if (!version.has_value()) {
            report.nodata.push_back(name + "@" + version_text +
                                    ":NODATA:unparsable-version");
            continue;
        }
        for (const Advisory& advisory : kAdvisories) {
            if (lower_trim(advisory.component) != name) continue;
            const std::optional<Semver> introduced = parse_semver(advisory.introduced);
            const std::optional<Semver> fixed = parse_semver(advisory.fixed);
            if (!introduced.has_value() || !fixed.has_value()) {
                report.nodata.push_back(name + "@" + version_text +
                                        ":NODATA:advisory-range-unparsable");
                continue;
            }
            if (compare_semver(*version, *introduced) >= 0 &&
                compare_semver(*version, *fixed) < 0) {
                report.findings.push_back(SbomFinding{
                    name, version_text, std::string(advisory.id),
                    std::string(advisory.summary)});
            }
        }
    }
    return report;
}

SbomReport match_sbom(const std::vector<Component>& components) {
    return match_sbom(std::span<const Component>(components));
}

}  // namespace cyber::fortress
