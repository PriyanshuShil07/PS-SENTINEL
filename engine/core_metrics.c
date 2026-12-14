#include <math.h>
#include <ctype.h>
#include <stddef.h>
#include <string.h>

static int min3(int a, int b, int c) {
    int m = a < b ? a : b;
    return m < c ? m : c;
}

/* Stack-allocated Levenshtein distance (zero heap allocations) */
static int levenshtein_dist(const char *s1, const char *s2) {
    size_t len1 = strlen(s1);
    size_t len2 = strlen(s2);
    if (len1 > 63) len1 = 63;
    if (len2 > 63) len2 = 63;

    int prev[64], curr[64];
    for (size_t j = 0; j <= len2; j++) prev[j] = (int)j;

    for (size_t i = 1; i <= len1; i++) {
        curr[0] = (int)i;
        for (size_t j = 1; j <= len2; j++) {
            int cost = (s1[i - 1] == s2[j - 1]) ? 0 : 1;
            curr[j] = min3(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
        }
        memcpy(prev, curr, (len2 + 1) * sizeof(int));
    }
    return prev[len2];
}

/* Shannon entropy for arbitrary binary buffers (0.0 - 8.0 bits/byte) */
double calc_buffer_entropy(const unsigned char *buf, size_t len) {
    if (!buf || len == 0) return 0.0;

    unsigned long freq[256] = {0};
    for (size_t i = 0; i < len; i++) {
        freq[buf[i]]++;
    }

    double entropy = 0.0;
    double dlen = (double)len;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / dlen;
            entropy -= p * (log(p) / log(2.0));
        }
    }
    return entropy;
}

/* Shannon entropy for C strings */
double calc_shannon_entropy(const char *str) {
    if (!str) return 0.0;
    return calc_buffer_entropy((const unsigned char *)str, strlen(str));
}

/* Identify file type by magic bytes (binary header signature) */
void detect_magic_type(const unsigned char *buf, size_t len, char *out_type, int out_size) {
    if (!out_type || out_size <= 0) return;
    const char *detected = "Unknown / Plain Text";

    if (buf && len >= 4) {
        if (buf[0] == 0x25 && buf[1] == 0x50 && buf[2] == 0x44 && buf[3] == 0x46) {
            detected = "PDF";
        } else if (buf[0] == 0x50 && buf[1] == 0x4B && (buf[2] == 0x03 || buf[2] == 0x05)) {
            detected = "ZIP/Office";
        } else if (buf[0] == 0x4D && buf[1] == 0x5A) {
            detected = "PE/EXE";
        } else if (buf[0] == 0x7F && buf[1] == 0x45 && buf[2] == 0x4C && buf[3] == 0x46) {
            detected = "ELF";
        } else if ((buf[0] == 0xCF && buf[1] == 0xFA && buf[2] == 0xED && buf[3] == 0xFE) ||
                   (buf[0] == 0xFE && buf[1] == 0xED && buf[2] == 0xFA && buf[3] == 0xCF) ||
                   (buf[0] == 0xCA && buf[1] == 0xFE && buf[2] == 0xBA && buf[3] == 0xBE)) {
            detected = "Mach-O";
        } else if (buf[0] == 0x89 && buf[1] == 0x50 && buf[2] == 0x4E && buf[3] == 0x47) {
            detected = "PNG";
        } else if (buf[0] == 0xFF && buf[1] == 0xD8 && buf[2] == 0xFF) {
            detected = "JPEG";
        } else if (buf[0] == 0x47 && buf[1] == 0x49 && buf[2] == 0x46 && buf[3] == 0x38) {
            detected = "GIF";
        } else if (buf[0] == 0x1F && buf[1] == 0x8B) {
            detected = "GZIP";
        } else if (buf[0] == 0x52 && buf[1] == 0x61 && buf[2] == 0x72 && buf[3] == 0x21) {
            detected = "RAR";
        } else if (len >= 16 && memcmp(buf, "SQLite format 3", 15) == 0) {
            detected = "SQLite";
        } else if (buf[0] == '#' && buf[1] == '!') {
            detected = "Script";
        }
    }

    strncpy(out_type, detected, (size_t)(out_size - 1));
    out_type[out_size - 1] = '\0';
}

/* Detect brand typosquatting in hostname labels using Levenshtein edit distance */
int detect_brand_typosquat(const char *host, char *matched_brand, int buf_size) {
    if (!host || !matched_brand || buf_size <= 0) return 0;
    matched_brand[0] = '\0';

    const char *brands[] = {
        "google", "paypal", "microsoft", "apple", "amazon", "github",
        "netflix", "instagram", "facebook", "linkedin", "dropbox",
        "binance", "coinbase", "hdfcbank", "icicibank", "onlinesbi"
    };
    const int num_brands = 16;

    char host_copy[256];
    size_t hlen = strlen(host);
    if (hlen >= sizeof(host_copy)) hlen = sizeof(host_copy) - 1;
    for (size_t i = 0; i < hlen; i++) {
        host_copy[i] = (char)tolower((unsigned char)host[i]);
    }
    host_copy[hlen] = '\0';

    char *p = host_copy;
    while (*p) {
        char label[64];
        size_t idx = 0;
        while (*p && *p != '.' && idx < 63) {
            label[idx++] = *p++;
        }
        label[idx] = '\0';
        if (*p == '.') p++;

        if (idx < 4) continue;

        for (int b = 0; b < num_brands; b++) {
            size_t blen = strlen(brands[b]);
            int dist = levenshtein_dist(label, brands[b]);
            if (dist == 1 || (dist == 2 && blen >= 7)) {
                strncpy(matched_brand, brands[b], (size_t)(buf_size - 1));
                matched_brand[buf_size - 1] = '\0';
                return dist;
            }
        }
    }
    return 0;
}

/* Score URL lexical phishing risk (0 - 100) */
int score_url_lexical(const char *url) {
    if (!url) return 0;
    size_t len = strlen(url);
    int score = 0;

    if (len > 75) score += 15;
    if (len > 125) score += 15;

    int digits = 0, hyphens = 0, dots = 0, at_signs = 0, percents = 0;
    char lower[2048];
    size_t copy_len = len < 2047 ? len : 2047;

    for (size_t i = 0; i < copy_len; i++) {
        char c = url[i];
        lower[i] = (char)tolower((unsigned char)c);
        if (isdigit((unsigned char)c)) digits++;
        else if (c == '-') hyphens++;
        else if (c == '.') dots++;
        else if (c == '@') at_signs++;
        else if (c == '%') percents++;
    }
    lower[copy_len] = '\0';

    if (at_signs > 0) score += 25;
    if (hyphens >= 4) score += 15;
    if (dots >= 5) score += 15;
    if (percents >= 4) score += 12;
    if (len > 0 && ((double)digits / (double)len) > 0.25) score += 15;

    if (strstr(lower, "xn--") != NULL) score += 25;
    if (strstr(lower, "http://") != NULL) score += 10;

    const char *lures[] = {
        "login", "verify", "secure", "update", "account",
        "wallet", "confirm", "bank", "signin", "suspend", "kyc"
    };
    for (int i = 0; i < 11; i++) {
        if (strstr(lower, lures[i]) != NULL) score += 7;
    }

    return score > 100 ? 100 : score;
}

/* Password bit-entropy with repeat, sequential ASCII, and keyboard-walk penalties */
void calc_password_metrics(const char *pwd, double *entropy_out, int *pattern_penalty_out) {
    *entropy_out = 0.0;
    *pattern_penalty_out = 0;
    if (!pwd) return;

    size_t len = strlen(pwd);
    if (len == 0) return;

    int has_lower = 0, has_upper = 0, has_digit = 0, has_symbol = 0;
    int repeats = 0, sequences = 0;
    char lower[256];
    size_t copy_len = len < 255 ? len : 255;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)pwd[i];
        if (i < copy_len) lower[i] = (char)tolower(c);

        if (islower(c)) has_lower = 1;
        else if (isupper(c)) has_upper = 1;
        else if (isdigit(c)) has_digit = 1;
        else has_symbol = 1;

        if (i > 0 && pwd[i] == pwd[i - 1]) repeats++;
        if (i >= 2) {
            int d1 = pwd[i - 1] - pwd[i - 2];
            int d2 = pwd[i] - pwd[i - 1];
            if ((d1 == 1 && d2 == 1) || (d1 == -1 && d2 == -1)) {
                sequences++;
            }
        }
    }
    lower[copy_len] = '\0';

    int penalty = (repeats * 4) + (sequences * 6);
    const char *walks[] = {"qwerty", "asdf", "zxcv", "1234", "admin", "pass", "welcome"};
    for (int i = 0; i < 7; i++) {
        if (strstr(lower, walks[i]) != NULL) penalty += 15;
    }

    int charset = 0;
    if (has_lower) charset += 26;
    if (has_upper) charset += 26;
    if (has_digit) charset += 10;
    if (has_symbol) charset += 32;
    if (charset == 0) return;

    double raw_entropy = (double)len * (log((double)charset) / log(2.0));
    double adjusted = raw_entropy - (double)penalty;
    if (adjusted < 0.0) adjusted = 0.0;

    *entropy_out = adjusted;
    *pattern_penalty_out = penalty;
}
