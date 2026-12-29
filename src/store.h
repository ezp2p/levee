#pragma once

/* What a Levee keeps, as plain files in its data folder (README.md, "The data folder"; the protocol's spec/06, "What a Levee
 * keeps"). No database. Not thread-safe: the Levee calls it under its own lock.
 *
 *   levee.key              the seed of its Ed25519 key, hex (0600): its id and sealing key come from it; or that seed wrapped
 *                          for a container secret or a passphrase (below)
 *   cert.pem, key.pem      TLS, self-signed unless the operator put their own (tls.h)
 *   join.json              the Puddle it serves (id and key chain), the relay's credentials, an open join token
 *   peers.json             who may reach the Puddle: its friends' chains and its phones' keys (sealed to the Levee on the way)
 *   spool/<n>.json         a one-way request that came while the Puddle was away, body and all (base64)
 *   undelivered.json       notices owed to senders: what was given up on, until each sender has taken theirs;
 *                          and what was given up on, for the Puddle's next inbox
 *   next_n                 the item numbers handed out so far, rounded up: they never start again
 *   files/<file>/          a file the Puddle left for friends: meta.json (who may fetch it), and its sealed pieces */

#include <puddle_proto.h>

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace levee {

struct Key {
    unsigned char seed[32] = {};
    unsigned char pub[32] = {};
    std::string id;
    unsigned char seal_sk[32] = {}, seal_pk[32] = {};
};

/* How levee.key may be kept (ezp2p/levee#18; the wiki's levee/design, "The key at rest"): as a hex line (the default), or
 * wrapped, so a copy of the data folder alone is not the Levee:
 *
 *   {"v":1,"id":"<the Levee's id>","wraps":[{"kind":"secret","salt":"<16 bytes>","wrapped":"<60 bytes>"},
 *                                           {"kind":"passphrase","salt":..,"scrypt":{"log2_n":17,"r":8,"p":1},"wrapped":..}]}
 *
 * Each way in gives a 32-byte key, as a Puddle's keyring does (the wiki's protocol/storage): a container secret (at least
 * 16 bytes) HKDF-SHA256(secret, salt, "puddle-unlock-secret-v1"); a passphrase scrypt(passphrase, salt). The seed is wrapped
 * under it: a random 12-byte nonce, then ChaCha20-Poly1305 with aad "levee-key-wrap-v1\n<kind>\n<id>". Unwrapping checks
 * the seed gives that id. */
struct Unlock {
    std::string secret;     /* a container secret ("" for none) */
    std::string passphrase; /* "" for none */
};

/* What there is to unlock levee.key with: from `secret_file` (the `unlock_secret_file` setting) or $LEVEE_UNLOCK_SECRET_FILE,
 * or $LEVEE_UNLOCK_SECRET; and when none is given and `ask` (a terminal is there), a passphrase asked for. false (and `err`)
 * if a secret file is named but can't be read. */
bool unlock_from_env(const std::string &secret_file, bool ask, Unlock &out, std::string &err);

/* Whether levee.key in `dir` is wrapped; the Levee's id without unlocking it. */
bool key_wrapped(const std::string &dir, std::string *id = nullptr);

/* Make levee.key in `dir` (which is made too) unless it is there; then read it, unwrapping it with `unlock` if it is wrapped. */
bool load_or_create_key(const std::string &dir, Key &out, std::string &err, const Unlock &unlock = {});

/* Keep levee.key wrapped for the ways `ways` gives (a secret, a passphrase or both, replacing those it had), or (`ways` empty)
 * as a plain hex line again. The key, and so the Levee, stays the same: `unlock` opens it as it is now. Whole or not at all. */
bool rewrap_key(const std::string &dir, const Unlock &unlock, const Unlock &ways, std::string &err, unsigned log2_n = 17);

struct Join {
    std::string puddle;      /* the Puddle's id; "" = none joined */
    std::string chain;       /* its key chain, as it last sent it */
    std::string turn_user, turn_pass;
    std::string token;       /* an open join token, "" for none */
    bool replace = false;    /* the token may replace the Puddle joined now */
    bool ever = false;       /* a Puddle has joined at some time: the first link is spent, later ones expire */
    int64_t expires = 0;     /* when the open token stops being good (ms); 0 = never (the first one) */
};

/* The token a join link carries now, made if need be. The first, before any Puddle ever joined, is the operator's
 * (`join_token`) or a random one, stays the same however often it is asked for, and never expires. A later one is new
 * each time and expires. false with the reason in `err`; `replace` allows one while a Puddle is joined. The caller saves
 * the join afterwards (Store::save_join). */
/* "levee://..." for `token`, also written to <data_dir>/join-link for automation to read. */
std::string join_link(const std::string &data_dir, const std::string &address, const Key &key, const std::string &token);

bool open_join_token(Join &j, const std::string &supplied, double expiry_hours, int64_t now_ms, bool replace, std::string &err);

/* A request for the Puddle: live (someone waits for the answer) or spooled (answered with a custody receipt). */
struct Item {
    uint64_t n = 0;
    bool live = false;
    int64_t received = 0;
    std::string method, target, signature, seal, content_type, range;
    std::string body;
    std::string sender, nonce; /* from the signature: what the replay memory and the logs know it by */
    /* a friend has fetched a whole file: told to the Puddle on inbox */
    std::string file_done, file_done_by;
};

/* Someone the Puddle takes requests from (peers): their current key, and from their newest address record where they are
 * and which Levee answers for them, for telling them we gave up on something of theirs (spec/06, "When the Levee gives up") */
struct PeerInfo {
    std::array<unsigned char, 32> key{};
    std::array<unsigned char, 32> seal{}; /* their sealing key, from their chain; zero for a phone */
    bool has_seal = false;
    std::vector<std::string> addresses;
    std::string levee_id;                 /* "" for none */
    std::array<unsigned char, 32> levee_key{};
};

/* A spooled request given up on */
struct GivenUp {
    uint64_t n = 0;
    std::string sender, nonce, sha256, target;
    int64_t received = 0;
};

/* What one sender is owed: the items given up on, and where to tell them */
struct Notice {
    std::string sender, for_id;   /* their id, and the Puddle the requests were for */
    std::string seal;             /* base64 of their sealing key */
    std::vector<std::string> addresses;
    std::vector<GivenUp> items;
    int64_t given_up = 0, next = 0;
    int attempts = 0;
};

/* For the Puddle's inbox: something of `from`'s was given up on */
struct Dropped {
    uint64_t n = 0;
    std::string from, target, nonce;
    int64_t received = 0;
};

struct FileMeta {
    std::string id;
    std::set<std::string> for_whom;
    bool ready = false;
    int64_t created = 0;
    uint64_t bytes = 0;
};

class Store {
public:
    bool open(const std::string &dir, std::string &err);
    const std::string &dir() const { return dir_; }

    Join &join() { return join_; }
    bool save_join();

    /* who may reach the Puddle: user id or device id -> current signing key */
    const std::map<std::string, std::array<unsigned char, 32>> &peers() const { return peer_keys_; }
    /* members of the Pools the Puddle seeds, who are not otherwise peers: let in for /pool/v1/ and nothing else */
    const std::map<std::string, std::array<unsigned char, 32>> &pool_callers() const { return pool_keys_; }
    /* more about a user in the peers list; nullptr for none (or a phone) */
    const PeerInfo *peer(const std::string &id) const;
    /* the key of `levee_id` if a peer's address record names it: 1, or 0 */
    bool peer_levee(const std::string &levee_id, unsigned char key[32]) const;
    /* Take a peers list as the Puddle sent it ({"peers": [{id, chain}], "devices": [{id, key}], "pool": [{id, chain}]}): false if malformed. A chain
     * that doesn't check is left out. */
    bool set_peers(const std::string &json, std::string &err);
    void clear_peers();

    /* the next item number. Numbers only grow, across restarts too (a block is reserved in next_n at a time), since the
     * Puddle's `after` says what it took by number. */
    uint64_t next_n();

    bool spool(const Item &it);
    std::vector<Item> spooled_after(uint64_t after, size_t max_items, size_t max_bytes);
    void drop_spooled_upto(uint64_t n);
    void drop_spool();
    uint64_t spool_bytes() const { return spool_bytes_; }
    /* the oldest first, while there is more than `max_bytes` or older than `before_ms`: what was given up on */
    std::vector<GivenUp> trim_spool(uint64_t max_bytes, int64_t before_ms);
    /* everything spooled, given up on at once (the Puddle left, or another took its place) */
    std::vector<GivenUp> take_spool();
    bool spooled_nonce(const std::string &sender, const std::string &nonce) const;

    /* notices owed to senders, and what the Puddle is to be told; saved with save_given_up */
    std::vector<Notice> &notices() { return notices_; }
    std::vector<Dropped> &dropped() { return dropped_; }
    bool save_given_up();

    /* files */
    std::string file_dir(const std::string &file) const { return dir_ + "/files/" + file; }
    std::optional<FileMeta> file(const std::string &id);
    bool put_piece(const std::string &file, const std::string &piece, const std::string &data, uint64_t max_file, uint64_t max_total);
    bool read_piece(const std::string &file, const std::string &piece, std::string &out);
    bool save_file(const FileMeta &m);
    void remove_file(const std::string &id);
    std::vector<FileMeta> files();
    uint64_t files_bytes();
    void drop_files();

private:
    std::string dir_;
    Join join_;
    std::map<std::string, std::array<unsigned char, 32>> peer_keys_;
    std::map<std::string, PeerInfo> peer_info_;
    std::map<std::string, std::array<unsigned char, 32>> pool_keys_;
    uint64_t next_n_ = 1;
    uint64_t reserved_n_ = 0; /* numbers below this are reserved in the file next_n */
    struct Spooled {
        uint64_t bytes = 0; /* on disk */
        GivenUp what;       /* what giving it up tells */
    };
    std::map<uint64_t, Spooled> spooled_;
    uint64_t spool_bytes_ = 0;
    std::set<std::string> spool_nonces_;   /* "<sender>:<nonce>" of what is spooled */
    std::vector<Notice> notices_;
    std::vector<Dropped> dropped_;

    void drop_one(std::map<uint64_t, Spooled>::iterator it);
};

} // namespace levee
