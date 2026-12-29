/* What a Levee keeps (store.h): its key, the join, the spool across a restart, and files. */

#include "harness.h"
#include "store.h"

#include <sys/stat.h>

using namespace levee;

int main()
{
    char tmpl[] = "/tmp/levee-store-XXXXXX";
    std::string dir = mkdtemp(tmpl);
    std::string err;

    Key k1, k2;
    CHECK(load_or_create_key(dir, k1, err) && load_or_create_key(dir, k2, err));
    CHECK(k1.id == k2.id && pp_id_valid(k1.id.c_str()) && !memcmp(k1.seal_pk, k2.seal_pk, 32));

    /* levee.key kept wrapped: opened by its secret or passphrase, not without; the Levee the same Levee; plain again */
    {
        Unlock none, secret, pass, both, wrong, short_secret;
        secret.secret = "a container secret, long enough";
        pass.passphrase = "correct horse";
        both.secret = secret.secret;
        both.passphrase = pass.passphrase;
        wrong.secret = "another secret, long enough too";
        short_secret.secret = "too short";
        CHECK(!rewrap_key(dir, none, short_secret, err) && err.find("16 bytes") != std::string::npos);
        CHECK(rewrap_key(dir, none, both, err, 10)); /* scrypt's cost lowered for the test */
        std::string id, text;
        CHECK(key_wrapped(dir, &id) && id == k1.id);
        CHECK(read_file(dir + "/levee.key", text) && text.find(hex(k1.seed, 32)) == std::string::npos);
        struct stat sb;
        CHECK(stat((dir + "/levee.key").c_str(), &sb) == 0 && (sb.st_mode & 077) == 0);
        Key k;
        CHECK(!load_or_create_key(dir, k, err) && err.find("wrapped") != std::string::npos);
        CHECK(!load_or_create_key(dir, k, err, wrong) && err.find("wrong") != std::string::npos);
        CHECK(load_or_create_key(dir, k, err, secret) && k.id == k1.id && !memcmp(k.seal_pk, k1.seal_pk, 32));
        CHECK(load_or_create_key(dir, k, err, pass) && k.id == k1.id && !memcmp(k.seed, k1.seed, 32));
        std::string forged = text;
        size_t at = forged.find(k1.id);
        forged[at + 1] = forged[at + 1] == 'a' ? 'b' : 'a';
        CHECK(write_file(dir + "/levee.key", forged, true) && !load_or_create_key(dir, k, err, secret));
        CHECK(write_file(dir + "/levee.key", text, true));
        CHECK(rewrap_key(dir, pass, secret, err) && !load_or_create_key(dir, k, err, pass) && load_or_create_key(dir, k, err, secret));
        CHECK(rewrap_key(dir, secret, none, err) && !key_wrapped(dir) && load_or_create_key(dir, k, err) && k.id == k1.id);
        Unlock got;
        CHECK(write_file(dir + "/secret", "from a file, long enough\n") && unlock_from_env(dir + "/secret", false, got, err) &&
              got.secret == "from a file, long enough");
        setenv("LEVEE_UNLOCK_SECRET", "from the environment, long", 1);
        Unlock env;
        CHECK(unlock_from_env("", false, env, err) && env.secret == "from the environment, long");
        unsetenv("LEVEE_UNLOCK_SECRET");
        CHECK(!unlock_from_env(dir + "/missing", false, got, err));
        std::filesystem::remove(dir + "/secret");
    }

    {
        Store s;
        CHECK(s.open(dir, err));
        s.join().puddle = "p";
        s.join().token = "t";
        CHECK(s.save_join());
        for (int i = 0; i < 3; i++) {
            Item it;
            it.n = s.next_n();
            it.received = 1000 + i;
            it.method = "POST";
            it.target = "/stream/v1/events";
            it.signature = "sig";
            it.sender = "alice";
            it.nonce = "nonce" + std::to_string(i);
            it.body = std::string(10, (char)('a' + i));
            CHECK(s.spool(it));
        }
        CHECK(s.spooled_nonce("alice", "nonce1") && !s.spooled_nonce("alice", "nonce9"));
    }
    Store s;
    CHECK(s.open(dir, err));
    CHECK(s.join().puddle == "p" && s.join().token == "t");
    auto all = s.spooled_after(0, 10, 1 << 20);
    CHECK(all.size() == 3 && all[1].body == std::string(10, 'b') && all[2].received == 1002);
    uint64_t n4 = s.next_n();
    CHECK(n4 >= 4); /* numbers carry on */
    s.drop_spooled_upto(all[0].n);
    CHECK(s.spooled_after(0, 10, 1 << 20).size() == 2 && !s.spooled_nonce("alice", "nonce0"));
    std::vector<levee::GivenUp> gone = s.trim_spool(0, 0); /* nothing may stay: given up, and what to say about it */
    CHECK(s.spooled_after(0, 10, 1 << 20).empty() && s.spool_bytes() == 0);
    CHECK(gone.size() == 2 && gone[0].sender == "alice" && gone[0].nonce == "nonce1" && gone[0].sha256 == sha256_hex(std::string(10, 'b')) &&
          gone[1].received == 1002 && gone[1].target == "/stream/v1/events");
    { /* with nothing kept, numbers still never start again: the Puddle says what it took by number */
        Store again;
        CHECK(again.open(dir, err) && again.next_n() > n4);
    }

    std::string f = sha256_hex("f");
    CHECK(s.put_piece(f, "hashes", "h", 100, 1000) && s.put_piece(f, "0", std::string(50, 'x'), 100, 1000));
    CHECK(!s.put_piece(f, "1", std::string(2 << 20, 'x'), 1 << 20, 8 << 20)); /* larger than a file may be */
    CHECK(!s.put_piece(f, "1", std::string(2000, 'x'), 1 << 20, 1000));       /* more than all files may be */
    CHECK(!s.put_piece("not-an-id", "0", "x", 100, 1000) && !s.put_piece(f, "../x", "x", 100, 1000) && !s.put_piece(f, "01", "x", 100, 1000));
    auto m = s.file(f);
    CHECK(m && !m->ready && m->bytes == 51);
    std::string back;
    CHECK(s.read_piece(f, "0", back) && back == std::string(50, 'x'));
    s.remove_file(f);
    CHECK(!s.file(f));

    /* a Pool's seed node is named by its key: let in only under the id that is that key's */
    {
        Store s2;
        CHECK(s2.open(dir + "/nodes", err));
        unsigned char seed[32], pub[32];
        for (int i = 0; i < 32; i++)
            seed[i] = (unsigned char)(50 + i);
        pp_ed25519_public(seed, pub);
        char id[PP_ID_LEN + 1], other[PP_ID_LEN + 1];
        pp_key_id_b32("puddle-pool-node-v1\n", pub, id);
        pp_key_id_b32("", pub, other);
        Json::Value j;
        j["peers"] = Json::arrayValue;
        j["pool"][0]["id"] = id;
        j["pool"][0]["key"] = base64(pub, 32);
        j["pool"][1]["id"] = other;
        j["pool"][1]["key"] = base64(pub, 32);
        CHECK(s2.set_peers(to_json(j), err));
        CHECK(s2.pool_callers().size() == 1 && s2.pool_callers().count(id) == 1);
    }

    std::filesystem::remove_all(dir);
    return finish("store_test");
}
