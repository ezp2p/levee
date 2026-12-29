#include "store.h"

#include "util.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <termios.h>
#include <unistd.h>
#include <filesystem>

namespace fs = std::filesystem;

namespace levee {

static bool valid_file_id(const std::string &s)
{
    unsigned char raw[32];
    return unhex(s, raw, 32);
}

/* "hashes", or a chunk number below a million */
static bool valid_piece(const std::string &p)
{
    if (p == "hashes")
        return true;
    if (p.empty() || p.size() > 6 || (p.size() > 1 && p[0] == '0'))
        return false;
    return std::all_of(p.begin(), p.end(), [](char c) { return c >= '0' && c <= '9'; });
}

/* ---- the key at rest (store.h) ---- */

namespace {

constexpr size_t SALT = 16, WRAPPED = 12 + 32 + 16, SECRET_MIN = 16;

bool secret_key(const std::string &secret, const unsigned char salt[SALT], unsigned char kw[32])
{
    if (secret.size() < SECRET_MIN)
        return false;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    size_t len = 32;
    static const char info[] = "puddle-unlock-secret-v1";
    bool ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha256()) == 1 &&
              EVP_PKEY_CTX_set1_hkdf_salt(c, salt, SALT) == 1 &&
              EVP_PKEY_CTX_set1_hkdf_key(c, (const unsigned char *)secret.data(), (int)secret.size()) == 1 &&
              EVP_PKEY_CTX_add1_hkdf_info(c, (const unsigned char *)info, (int)strlen(info)) == 1 && EVP_PKEY_derive(c, kw, &len) == 1 &&
              len == 32;
    EVP_PKEY_CTX_free(c);
    return ok;
}

bool passphrase_key(const std::string &pass, const unsigned char salt[SALT], unsigned log2_n, unsigned r, unsigned p, unsigned char kw[32])
{
    if (pass.empty() || log2_n < 10 || log2_n > 22 || r < 1 || r > 32 || p < 1 || p > 16)
        return false;
    uint64_t maxmem = (uint64_t)129 * r * ((uint64_t)1 << log2_n) * p + ((uint64_t)64 << 20);
    return EVP_PBE_scrypt(pass.data(), pass.size(), salt, SALT, (uint64_t)1 << log2_n, r, p, maxmem, kw, 32) == 1;
}

std::string aad_of(const std::string &kind, const std::string &id)
{
    return "levee-key-wrap-v1\n" + kind + "\n" + id;
}

bool aead(bool seal, const unsigned char kw[32], const unsigned char nonce[12], const std::string &aad, const unsigned char *in, size_t len,
          unsigned char *out, unsigned char tag[16])
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0, fin = 0;
    bool ok = c && EVP_CipherInit_ex(c, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr, seal ? 1 : 0) == 1 &&
              EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 && EVP_CipherInit_ex(c, nullptr, nullptr, kw, nonce, -1) == 1 &&
              EVP_CipherUpdate(c, nullptr, &n, (const unsigned char *)aad.data(), (int)aad.size()) == 1 &&
              EVP_CipherUpdate(c, out, &n, in, (int)len) == 1 && (seal || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1) &&
              EVP_CipherFinal_ex(c, out + n, &fin) == 1 && (!seal || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1);
    EVP_CIPHER_CTX_free(c);
    return ok;
}

/* the key a seed gives */
bool key_of(const unsigned char seed[32], Key &k)
{
    memcpy(k.seed, seed, 32);
    if (pp_ed25519_public(k.seed, k.pub) != 0 || pp_seal_key_from_seed(k.seed, PP_SEAL_INFO_LEVEE, k.seal_sk, k.seal_pk) != 0)
        return false;
    char id[PP_ID_LEN + 1];
    pp_key_id_b32(PP_LABEL_LEVEE, k.pub, id);
    k.id = id;
    return true;
}

bool unwrap(const Json::Value &j, const Unlock &u, unsigned char seed[32], std::string &err)
{
    if (!j["id"].isString() || !j["wraps"].isArray()) {
        err = "levee.key is damaged";
        return false;
    }
    std::string id = j["id"].asString();
    bool tried = false;
    for (const Json::Value &w : j["wraps"]) {
        unsigned char salt[SALT], wrapped[WRAPPED], kw[32];
        if (!w.isObject() || !w["kind"].isString() || !w["salt"].isString() || !w["wrapped"].isString() ||
            !unhex(w["salt"].asString(), salt, SALT) || !unhex(w["wrapped"].asString(), wrapped, WRAPPED))
            continue; /* a way this doesn't know */
        std::string kind = w["kind"].asString();
        bool have = false;
        if (kind == "secret" && !u.secret.empty())
            have = secret_key(u.secret, salt, kw);
        else if (kind == "passphrase" && !u.passphrase.empty() && w["scrypt"].isObject())
            have = passphrase_key(u.passphrase, salt, w["scrypt"].get("log2_n", 0).asUInt(), w["scrypt"].get("r", 0).asUInt(),
                                  w["scrypt"].get("p", 0).asUInt(), kw);
        if (!have)
            continue;
        tried = true;
        unsigned char tag[16];
        memcpy(tag, wrapped + 12 + 32, 16);
        bool ok = aead(false, kw, wrapped, aad_of(kind, id), wrapped + 12, 32, seed, tag);
        OPENSSL_cleanse(kw, sizeof kw);
        Key k;
        if (ok && key_of(seed, k) && k.id == id) {
            OPENSSL_cleanse(k.seed, 32);
            OPENSSL_cleanse(k.seal_sk, 32);
            return true;
        }
        OPENSSL_cleanse(seed, 32);
    }
    err = tried ? "levee.key could not be unlocked with what was given (a wrong passphrase or secret?)"
                : "levee.key is wrapped: give its secret (unlock_secret_file in levee.yaml, LEVEE_UNLOCK_SECRET_FILE or "
                  "LEVEE_UNLOCK_SECRET), or run leveed in a terminal to type its passphrase";
    return false;
}

bool read_seed(const std::string &dir, const Unlock &u, unsigned char seed[32], std::string &err)
{
    std::string path = dir + "/levee.key", text;
    if (!read_file(path, text) || text.empty()) {
        err = "could not read " + path;
        return false;
    }
    bool ok;
    if (text[0] == '{') {
        Json::Value j;
        ok = parse_object(text, j) && j.get("v", 0).asInt() == 1;
        if (!ok)
            err = path + " is damaged";
        else
            ok = unwrap(j, u, seed, err);
    } else {
        ok = text.size() >= 64 && unhex(std::string_view(text).substr(0, 64), seed, 32);
        if (!ok)
            err = path + " is damaged";
    }
    OPENSSL_cleanse(text.data(), text.size());
    return ok;
}

std::string ask_hidden(const char *prompt)
{
    int fd = open("/dev/tty", O_RDWR);
    if (fd < 0)
        return "";
    struct termios was, quiet;
    bool tty = tcgetattr(fd, &was) == 0;
    if (tty) {
        quiet = was;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(fd, TCSAFLUSH, &quiet);
    }
    if (write(fd, prompt, strlen(prompt)) < 0) {}
    std::string out;
    char ch;
    while (read(fd, &ch, 1) == 1 && ch != '\n')
        out += ch;
    if (tty)
        tcsetattr(fd, TCSAFLUSH, &was);
    if (write(fd, "\n", 1) < 0) {}
    close(fd);
    if (!out.empty() && out.back() == '\r')
        out.pop_back();
    return out;
}

} // namespace

bool unlock_from_env(const std::string &secret_file, bool ask, Unlock &out, std::string &err)
{
    std::string file = secret_file;
    if (file.empty() && getenv("LEVEE_UNLOCK_SECRET_FILE"))
        file = getenv("LEVEE_UNLOCK_SECRET_FILE");
    if (!file.empty()) {
        if (!read_file(file, out.secret)) {
            err = "could not read the unlock secret file " + file;
            return false;
        }
        while (!out.secret.empty() && (out.secret.back() == '\n' || out.secret.back() == '\r'))
            out.secret.pop_back();
    } else if (getenv("LEVEE_UNLOCK_SECRET")) {
        out.secret = getenv("LEVEE_UNLOCK_SECRET");
    }
    if (ask && out.secret.empty())
        out.passphrase = ask_hidden("levee.key passphrase: ");
    return true;
}

bool key_wrapped(const std::string &dir, std::string *id)
{
    std::string text;
    if (id)
        id->clear();
    if (!read_file(dir + "/levee.key", text) || text.empty() || text[0] != '{')
        return false;
    Json::Value j;
    if (id && parse_object(text, j) && j["id"].isString())
        *id = j["id"].asString();
    return true;
}

bool load_or_create_key(const std::string &dir, Key &k, std::string &err, const Unlock &unlock)
{
    std::error_code ec;
    fs::create_directories(dir, ec);
    std::string path = dir + "/levee.key", text;
    if (!read_file(path, text)) {
        unsigned char seed[32];
        if (!random_bytes(seed, sizeof seed) || !write_file(path, hex(seed, 32) + "\n", true)) {
            err = "could not make " + path;
            return false;
        }
        OPENSSL_cleanse(seed, sizeof seed);
    }
    OPENSSL_cleanse(text.data(), text.size());
    unsigned char seed[32];
    if (!read_seed(dir, unlock, seed, err))
        return false;
    bool ok = key_of(seed, k);
    OPENSSL_cleanse(seed, sizeof seed);
    if (!ok)
        err = path + " is damaged";
    return ok;
}

bool rewrap_key(const std::string &dir, const Unlock &unlock, const Unlock &ways, std::string &err, unsigned log2_n)
{
    unsigned char seed[32];
    if (!read_seed(dir, unlock, seed, err))
        return false;
    Key k;
    if (!key_of(seed, k)) {
        OPENSSL_cleanse(seed, sizeof seed);
        err = "levee.key is damaged";
        return false;
    }
    OPENSSL_cleanse(k.seal_sk, 32);
    std::string text;
    if (ways.secret.empty() && ways.passphrase.empty()) {
        text = hex(seed, 32) + "\n";
    } else {
        if (!ways.secret.empty() && ways.secret.size() < SECRET_MIN) {
            OPENSSL_cleanse(seed, sizeof seed);
            err = "an unlock secret needs at least 16 bytes";
            return false;
        }
        Json::Value j(Json::objectValue), wraps(Json::arrayValue);
        j["v"] = 1;
        j["id"] = k.id;
        for (int which = 0; which < 2; which++) {
            const std::string &given = which == 0 ? ways.secret : ways.passphrase;
            if (given.empty())
                continue;
            unsigned char salt[SALT], kw[32], wrapped[WRAPPED];
            bool ok = random_bytes(salt, SALT) && random_bytes(wrapped, 12) &&
                      (which == 0 ? secret_key(given, salt, kw) : passphrase_key(given, salt, log2_n, 8, 1, kw)) &&
                      aead(true, kw, wrapped, aad_of(which == 0 ? "secret" : "passphrase", k.id), seed, 32, wrapped + 12, wrapped + 12 + 32);
            OPENSSL_cleanse(kw, sizeof kw);
            if (!ok) {
                OPENSSL_cleanse(seed, sizeof seed);
                err = "could not wrap the key";
                return false;
            }
            Json::Value w(Json::objectValue);
            w["kind"] = which == 0 ? "secret" : "passphrase";
            w["salt"] = hex(salt, SALT);
            if (which == 1) {
                w["scrypt"]["log2_n"] = log2_n;
                w["scrypt"]["r"] = 8;
                w["scrypt"]["p"] = 1;
            }
            w["wrapped"] = hex(wrapped, WRAPPED);
            wraps.append(w);
        }
        j["wraps"] = wraps;
        text = to_json(j) + "\n";
    }
    OPENSSL_cleanse(seed, sizeof seed);
    OPENSSL_cleanse(k.seed, 32);
    bool ok = write_file(dir + "/levee.key", text, true);
    OPENSSL_cleanse(text.data(), text.size());
    if (!ok)
        err = "could not write " + dir + "/levee.key";
    return ok;
}

bool Store::open(const std::string &dir, std::string &err)
{
    dir_ = dir;
    std::error_code ec;
    fs::create_directories(dir + "/spool", ec);
    fs::create_directories(dir + "/files", ec);
    if (ec) {
        err = "could not make the folders in " + dir + ": " + ec.message();
        return false;
    }
    std::string text;
    Json::Value j;
    if (read_file(dir + "/join.json", text)) {
        if (!parse_object(text, j)) {
            err = dir + "/join.json is damaged";
            return false;
        }
        join_.puddle = j.get("puddle", "").asString();
        join_.chain = j.get("chain", "").asString();
        join_.turn_user = j.get("turn_user", "").asString();
        join_.turn_pass = j.get("turn_pass", "").asString();
        join_.token = j.get("token", "").asString();
        join_.replace = j.get("replace", false).asBool();
        join_.ever = j.get("ever", !join_.puddle.empty()).asBool();
        join_.expires = j.get("expires", 0).asInt64();
    }
    if (read_file(dir + "/peers.json", text)) {
        std::string why;
        if (!set_peers(text, why)) {
            err = dir + "/peers.json is damaged: " + why;
            return false;
        }
    }
    /* the spool: numbers carry on from the highest there */
    for (const auto &e : fs::directory_iterator(dir + "/spool", ec)) {
        std::string name = e.path().filename().string();
        if (name.size() < 6 || name.substr(name.size() - 5) != ".json")
            continue;
        uint64_t n = strtoull(name.c_str(), nullptr, 10);
        if (!n)
            continue;
        Spooled sp;
        sp.bytes = (uint64_t)e.file_size(ec);
        sp.what.n = n;
        Json::Value it;
        if (read_file(e.path().string(), text) && parse_object(text, it)) {
            sp.what.sender = it.get("sender", "").asString();
            sp.what.nonce = it.get("nonce", "").asString();
            sp.what.target = it.get("target", "").asString();
            sp.what.received = it.get("received", 0).asInt64();
            sp.what.sha256 = it.get("sha256", "").asString();
            std::string body;
            if (sp.what.sha256.empty() && unbase64_any(it.get("body", "").asString(), body)) /* kept before it was saved */
                sp.what.sha256 = sha256_hex(body);
            spool_nonces_.insert(sp.what.sender + ":" + sp.what.nonce);
        }
        spool_bytes_ += sp.bytes;
        next_n_ = std::max(next_n_, n + 1);
        spooled_[n] = std::move(sp);
    }
    /* numbers carry on from the last ones handed out, even with nothing kept: the Puddle's inbox says what it took by number */
    if (read_file(dir + "/next_n", text)) {
        uint64_t n = strtoull(text.c_str(), nullptr, 10);
        next_n_ = std::max(next_n_, n);
        reserved_n_ = n;
    }
    /* what was given up on and not yet told */
    if (read_file(dir + "/undelivered.json", text) && parse_object(text, j)) {
        for (const Json::Value &v : j["notices"]) {
            Notice no;
            no.sender = v.get("sender", "").asString();
            no.for_id = v.get("for", "").asString();
            no.seal = v.get("seal", "").asString();
            for (const Json::Value &a : v["addresses"])
                if (a.isString())
                    no.addresses.push_back(a.asString());
            no.given_up = v.get("given_up", 0).asInt64();
            no.next = v.get("next", 0).asInt64();
            no.attempts = v.get("attempts", 0).asInt();
            for (const Json::Value &i : v["items"]) {
                GivenUp g;
                g.nonce = i.get("nonce", "").asString();
                g.sha256 = i.get("sha256", "").asString();
                g.received = i.get("received", 0).asInt64();
                g.sender = no.sender;
                no.items.push_back(g);
            }
            if (!no.sender.empty() && !no.items.empty())
                notices_.push_back(std::move(no));
        }
        for (const Json::Value &v : j["dropped"]) {
            Dropped d;
            d.n = v.get("n", 0).asUInt64();
            d.from = v.get("from", "").asString();
            d.target = v.get("target", "").asString();
            d.nonce = v.get("nonce", "").asString();
            d.received = v.get("received", 0).asInt64();
            if (d.n) {
                next_n_ = std::max(next_n_, d.n + 1);
                dropped_.push_back(std::move(d));
            }
        }
    }
    return true;
}

uint64_t Store::next_n()
{
    if (next_n_ >= reserved_n_) {
        uint64_t r = next_n_ + 1024;
        if (write_file(dir_ + "/next_n", std::to_string(r) + "\n"))
            reserved_n_ = r;
    }
    return next_n_++;
}

std::string join_link(const std::string &data_dir, const std::string &address, const Key &key, const std::string &token)
{
    std::string link = "levee://" + address + "?id=" + key.id + "&k=" + base32(key.seal_pk, 32) + "&token=" + token;
    write_file(data_dir + "/join-link", link + "\n", true);
    return link;
}

bool open_join_token(Join &j, const std::string &supplied, double expiry_hours, int64_t now_ms, bool replace, std::string &err)
{
    if (!j.puddle.empty() && !replace) {
        err = "the Puddle " + j.puddle + " is joined; `join --replace` makes a link another may join with, which replaces it";
        return false;
    }
    if (!j.ever) {
        if (!supplied.empty())
            j.token = supplied;
        else if (j.token.empty())
            j.token = random_token();
        j.expires = 0;
    } else {
        j.token = random_token();
        j.expires = now_ms + (int64_t)(expiry_hours * 3600 * 1000);
    }
    j.replace = replace;
    if (j.token.empty()) {
        err = "no random numbers";
        return false;
    }
    return true;
}

bool Store::save_join()
{
    Json::Value j;
    j["puddle"] = join_.puddle;
    j["chain"] = join_.chain;
    j["turn_user"] = join_.turn_user;
    j["turn_pass"] = join_.turn_pass;
    j["token"] = join_.token;
    j["replace"] = join_.replace;
    j["ever"] = join_.ever;
    j["expires"] = (Json::Int64)join_.expires;
    return write_file(dir_ + "/join.json", to_json(j) + "\n", true);
}

bool Store::save_given_up()
{
    if (notices_.empty() && dropped_.empty()) {
        std::error_code ec;
        fs::remove(dir_ + "/undelivered.json", ec);
        return true;
    }
    Json::Value j;
    j["notices"] = Json::arrayValue;
    for (const Notice &no : notices_) {
        Json::Value v;
        v["sender"] = no.sender;
        v["for"] = no.for_id;
        v["seal"] = no.seal;
        v["addresses"] = Json::arrayValue;
        for (const std::string &a : no.addresses)
            v["addresses"].append(a);
        v["given_up"] = (Json::Int64)no.given_up;
        v["next"] = (Json::Int64)no.next;
        v["attempts"] = no.attempts;
        v["items"] = Json::arrayValue;
        for (const GivenUp &g : no.items) {
            Json::Value i;
            i["nonce"] = g.nonce;
            i["sha256"] = g.sha256;
            i["received"] = (Json::Int64)g.received;
            v["items"].append(i);
        }
        j["notices"].append(v);
    }
    j["dropped"] = Json::arrayValue;
    for (const Dropped &d : dropped_) {
        Json::Value v;
        v["n"] = (Json::UInt64)d.n;
        v["from"] = d.from;
        v["target"] = d.target;
        v["nonce"] = d.nonce;
        v["received"] = (Json::Int64)d.received;
        j["dropped"].append(v);
    }
    return write_file(dir_ + "/undelivered.json", to_json(j) + "\n", true);
}

const PeerInfo *Store::peer(const std::string &id) const
{
    auto it = peer_info_.find(id);
    return it == peer_info_.end() ? nullptr : &it->second;
}

bool Store::peer_levee(const std::string &levee_id, unsigned char key[32]) const
{
    for (const auto &[id, p] : peer_info_)
        if (!p.levee_id.empty() && p.levee_id == levee_id) {
            memcpy(key, p.levee_key.data(), 32);
            return true;
        }
    return false;
}

bool Store::set_peers(const std::string &json, std::string &err)
{
    Json::Value j;
    if (!parse_object(json, j) || !j["peers"].isArray() || (j.isMember("devices") && !j["devices"].isArray()) ||
        (j.isMember("pool") && !j["pool"].isArray())) {
        err = "not {peers: [...], devices: [...]}";
        return false;
    }
    std::map<std::string, std::array<unsigned char, 32>> keys;
    std::map<std::string, PeerInfo> info;
    for (const Json::Value &p : j["peers"]) {
        if (!p.isObject() || !p["id"].isString() || !p["chain"].isString())
            continue;
        std::string id = p["id"].asString(), chain = p["chain"].asString();
        pp_chain_head h;
        char why[200];
        if (pp_chain_verify(chain.data(), chain.size(), id.c_str(), &h, why, sizeof why) != 0)
            continue;
        std::array<unsigned char, 32> k;
        memcpy(k.data(), h.sign_pub, 32);
        keys[id] = k;
        /* where they are and which Levee answers for them: only to tell them we gave up on something of theirs */
        PeerInfo pi;
        pi.key = k;
        memcpy(pi.seal.data(), h.enc_pub, 32);
        pi.has_seal = true;
        for (const Json::Value &a : p["addresses"])
            if (a.isString() && !a.asString().empty() && a.asString().size() < 300 && pi.addresses.size() < 8)
                pi.addresses.push_back(a.asString());
        const Json::Value &lv = p["levee"];
        unsigned char lk[32];
        char want[PP_ID_LEN + 1];
        if (lv.isObject() && lv["id"].isString() && lv["key"].isString() && unbase64(lv["key"].asString(), lk, 32)) {
            pp_key_id_b32(PP_LABEL_LEVEE, lk, want);
            if (lv["id"].asString() == want) {
                pi.levee_id = want;
                memcpy(pi.levee_key.data(), lk, 32);
            }
        }
        info[id] = std::move(pi);
    }
    for (const Json::Value &d : j["devices"]) {
        if (!d.isObject() || !d["id"].isString() || !d["key"].isString())
            continue;
        std::array<unsigned char, 32> k;
        char id[PP_ID_LEN + 1];
        if (!unbase64(d["key"].asString(), k.data(), 32))
            continue;
        pp_key_id_b32(PP_LABEL_DEVICE, k.data(), id);
        if (d["id"].asString() != id)
            continue;
        keys[id] = k;
    }
    std::map<std::string, std::array<unsigned char, 32>> pool;
    for (const Json::Value &p : j["pool"]) {
        if (!p.isObject() || !p["id"].isString())
            continue;
        std::string id = p["id"].asString();
        if (p["key"].isString()) { /* a pool node (a Lagoon): no chain, its id is its key's */
            std::array<unsigned char, 32> k;
            char want[PP_ID_LEN + 1];
            if (!unbase64(p["key"].asString(), k.data(), 32))
                continue;
            pp_key_id_b32("puddle-pool-node-v1\n", k.data(), want);
            if (id == want)
                pool[id] = k;
            continue;
        }
        if (!p["chain"].isString())
            continue;
        std::string chain = p["chain"].asString();
        pp_chain_head h;
        char why[200];
        if (pp_chain_verify(chain.data(), chain.size(), id.c_str(), &h, why, sizeof why) != 0)
            continue;
        std::array<unsigned char, 32> k;
        memcpy(k.data(), h.sign_pub, 32);
        pool[id] = k;
    }
    pool_keys_ = std::move(pool);
    peer_keys_ = std::move(keys);
    peer_info_ = std::move(info);
    if (!write_file(dir_ + "/peers.json", json, true)) {
        err = "could not write peers.json";
        return false;
    }
    return true;
}

void Store::clear_peers()
{
    peer_keys_.clear();
    peer_info_.clear();
    pool_keys_.clear();
    std::error_code ec;
    fs::remove(dir_ + "/peers.json", ec);
}

static std::string spool_path(const std::string &dir, uint64_t n)
{
    return dir + "/spool/" + std::to_string(n) + ".json";
}

bool Store::spool(const Item &it)
{
    Json::Value j;
    j["n"] = (Json::UInt64)it.n;
    j["received"] = (Json::Int64)it.received;
    j["method"] = it.method;
    j["target"] = it.target;
    j["signature"] = it.signature;
    j["seal"] = it.seal;
    j["content_type"] = it.content_type;
    j["sender"] = it.sender;
    j["nonce"] = it.nonce;
    std::string hash = sha256_hex(it.body);
    j["sha256"] = hash;
    j["body"] = base64((const unsigned char *)it.body.data(), it.body.size());
    std::string text = to_json(j) + "\n";
    if (!write_file(spool_path(dir_, it.n), text, true))
        return false;
    Spooled sp;
    sp.bytes = text.size();
    sp.what.n = it.n;
    sp.what.sender = it.sender;
    sp.what.nonce = it.nonce;
    sp.what.sha256 = hash;
    sp.what.target = it.target;
    sp.what.received = it.received;
    spooled_[it.n] = std::move(sp);
    spool_bytes_ += text.size();
    spool_nonces_.insert(it.sender + ":" + it.nonce);
    return true;
}

std::vector<Item> Store::spooled_after(uint64_t after, size_t max_items, size_t max_bytes)
{
    std::vector<Item> out;
    size_t bytes = 0;
    for (auto it = spooled_.upper_bound(after); it != spooled_.end() && out.size() < max_items; ++it) {
        std::string text;
        Json::Value j;
        if (!read_file(spool_path(dir_, it->first), text) || !parse_object(text, j))
            continue;
        Item i;
        i.n = it->first;
        i.live = false;
        i.received = j.get("received", 0).asInt64();
        i.method = j.get("method", "").asString();
        i.target = j.get("target", "").asString();
        i.signature = j.get("signature", "").asString();
        i.seal = j.get("seal", "").asString();
        i.content_type = j.get("content_type", "").asString();
        i.sender = j.get("sender", "").asString();
        i.nonce = j.get("nonce", "").asString();
        if (!unbase64_any(j.get("body", "").asString(), i.body))
            continue;
        if (!out.empty() && bytes + i.body.size() > max_bytes)
            break;
        bytes += i.body.size();
        out.push_back(std::move(i));
    }
    return out;
}

void Store::drop_one(std::map<uint64_t, Spooled>::iterator it)
{
    std::error_code ec;
    fs::remove(spool_path(dir_, it->first), ec);
    spool_bytes_ -= std::min(spool_bytes_, it->second.bytes);
    spool_nonces_.erase(it->second.what.sender + ":" + it->second.what.nonce);
    spooled_.erase(it);
}

void Store::drop_spooled_upto(uint64_t n)
{
    while (!spooled_.empty() && spooled_.begin()->first <= n)
        drop_one(spooled_.begin());
}

void Store::drop_spool()
{
    while (!spooled_.empty())
        drop_one(spooled_.begin());
}

std::vector<GivenUp> Store::take_spool()
{
    std::vector<GivenUp> out;
    for (auto &[n, sp] : spooled_)
        out.push_back(sp.what);
    drop_spool();
    return out;
}

std::vector<GivenUp> Store::trim_spool(uint64_t max_bytes, int64_t before_ms)
{
    std::vector<GivenUp> out;
    while (!spooled_.empty()) {
        auto it = spooled_.begin();
        if (spool_bytes_ <= max_bytes && it->second.what.received >= before_ms)
            break;
        out.push_back(it->second.what);
        drop_one(it);
    }
    return out;
}

bool Store::spooled_nonce(const std::string &sender, const std::string &nonce) const
{
    return spool_nonces_.count(sender + ":" + nonce) > 0;
}

/* ---- files ---- */

std::optional<FileMeta> Store::file(const std::string &id)
{
    if (!valid_file_id(id))
        return std::nullopt;
    std::string text;
    Json::Value j;
    if (!read_file(file_dir(id) + "/meta.json", text) || !parse_object(text, j))
        return std::nullopt;
    FileMeta m;
    m.id = id;
    for (const Json::Value &f : j["for"])
        if (f.isString())
            m.for_whom.insert(f.asString());
    m.ready = j.get("ready", false).asBool();
    m.created = j.get("created", 0).asInt64();
    m.bytes = j.get("bytes", 0).asUInt64();
    return m;
}

bool Store::save_file(const FileMeta &m)
{
    if (!valid_file_id(m.id))
        return false;
    Json::Value j;
    j["for"] = Json::arrayValue;
    for (const std::string &f : m.for_whom)
        j["for"].append(f);
    j["ready"] = m.ready;
    j["created"] = (Json::Int64)m.created;
    j["bytes"] = (Json::UInt64)m.bytes;
    std::error_code ec;
    fs::create_directories(file_dir(m.id), ec);
    return write_file(file_dir(m.id) + "/meta.json", to_json(j) + "\n");
}

bool Store::put_piece(const std::string &file, const std::string &piece, const std::string &data, uint64_t max_file, uint64_t max_total)
{
    if (!valid_file_id(file) || !valid_piece(piece))
        return false;
    FileMeta m;
    if (auto have = this->file(file))
        m = *have;
    else
        m.id = file, m.created = wall_ms();
    std::string path = file_dir(file) + "/" + piece;
    std::error_code ec;
    uint64_t before = fs::exists(path, ec) ? (uint64_t)fs::file_size(path, ec) : 0;
    uint64_t bytes = m.bytes - std::min(m.bytes, before) + data.size();
       /* sealed: 16 bytes more for every 64 KiB, and for each piece */
    if (bytes > max_file + (max_file >> 12) + 4096 || files_bytes() - std::min(files_bytes(), before) + data.size() > max_total)
        return false;
    m.ready = false; /* a piece put again: ready must be said again */
    m.bytes = bytes;
    fs::create_directories(file_dir(file), ec);
    return write_file(path, data) && save_file(m);
}

bool Store::read_piece(const std::string &file, const std::string &piece, std::string &out)
{
    return valid_file_id(file) && valid_piece(piece) && read_file(file_dir(file) + "/" + piece, out);
}

void Store::remove_file(const std::string &id)
{
    if (!valid_file_id(id))
        return;
    std::error_code ec;
    fs::remove_all(file_dir(id), ec);
}

std::vector<FileMeta> Store::files()
{
    std::vector<FileMeta> out;
    std::error_code ec;
    for (const auto &e : fs::directory_iterator(dir_ + "/files", ec))
        if (auto m = file(e.path().filename().string()))
            out.push_back(*m);
    return out;
}

uint64_t Store::files_bytes()
{
    uint64_t total = 0;
    for (const FileMeta &m : files())
        total += m.bytes;
    return total;
}

void Store::drop_files()
{
    std::error_code ec;
    fs::remove_all(dir_ + "/files", ec);
    fs::create_directories(dir_ + "/files", ec);
}

} // namespace levee
