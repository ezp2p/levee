/* leveectl: setting up a Levee from its own machine (README.md, "Setting up").
 *
 *   leveectl [-c levee.yaml] init              make the key and certificate; says the Levee's id
 *   leveectl [-c levee.yaml] join [--replace]  a join link for the Puddle; --replace when another is joined now
 *   leveectl [-c levee.yaml] status            who is joined, what waits
 *   leveectl [-c levee.yaml] key               whether levee.key is wrapped
 *   leveectl [-c levee.yaml] key wrap [--secret-file F] [--passphrase]   keep levee.key wrapped (store.h)
 *   leveectl [-c levee.yaml] key unwrap        keep it as a plain hex line again */

#include "qr.h"
#include "config.h"
#include "store.h"
#include "tls.h"
#include "util.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <termios.h>
#include <unistd.h>
#include <vector>

using namespace levee;

static const char USAGE[] = "usage: leveectl [-c levee.yaml] init | join [--replace] | status | key [wrap [--secret-file F] "
                            "[--passphrase] | unwrap]\n";

/* what the terminal types, not shown */
static std::string read_hidden(const char *prompt)
{
    fputs(prompt, stderr);
    struct termios was, quiet;
    bool tty = tcgetattr(0, &was) == 0;
    if (tty) {
        quiet = was;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(0, TCSAFLUSH, &quiet);
    }
    std::string out;
    int ch;
    while ((ch = getchar()) != EOF && ch != '\n')
        out += (char)ch;
    if (tty)
        tcsetattr(0, TCSAFLUSH, &was);
    fputs("\n", stderr);
    return out;
}

/* leveectl key ...: how levee.key is kept (store.h) */
static int key_command(const Config &cfg, const Unlock &unlock, const std::vector<std::string> &args)
{
    std::string err, id;
    if (args.empty()) {
        bool wrapped = key_wrapped(cfg.data_dir, &id);
        Key k;
        if (!wrapped && !load_or_create_key(cfg.data_dir, k, err)) {
            fprintf(stderr, "leveectl: %s\n", err.c_str());
            return 1;
        }
        printf("id        %s\nlevee.key %s\n", wrapped ? id.c_str() : k.id.c_str(),
               wrapped ? "wrapped: leveed needs its secret or passphrase to start" : "plain: anyone with a copy of the data folder has it");
        return 0;
    }
    Unlock ways;
    if (args[0] == "wrap") {
        bool pass = false;
        for (size_t i = 1; i < args.size(); i++) {
            if (args[i] == "--secret-file" && i + 1 < args.size()) {
                if (!read_file(args[++i], ways.secret)) {
                    fprintf(stderr, "leveectl: could not read %s\n", args[i].c_str());
                    return 1;
                }
                while (!ways.secret.empty() && (ways.secret.back() == '\n' || ways.secret.back() == '\r'))
                    ways.secret.pop_back();
            } else if (args[i] == "--passphrase") {
                pass = true;
            } else {
                fputs(USAGE, stderr);
                return 2;
            }
        }
        if (pass) {
            ways.passphrase = read_hidden("new passphrase: ");
            if (ways.passphrase.empty() || ways.passphrase != read_hidden("again: ")) {
                fprintf(stderr, "leveectl: the two passphrases differ, or are empty\n");
                return 1;
            }
        }
        if (ways.secret.empty() && ways.passphrase.empty()) {
            fprintf(stderr, "leveectl: say how to unlock it: --secret-file <file>, --passphrase, or both\n");
            return 1;
        }
    } else if (args[0] != "unwrap" || args.size() != 1) {
        fputs(USAGE, stderr);
        return 2;
    }
    if (!rewrap_key(cfg.data_dir, unlock, ways, err)) {
        fprintf(stderr, "leveectl: %s\n", err.c_str());
        return 1;
    }
    printf("%s\n", ways.secret.empty() && ways.passphrase.empty() ? "levee.key is plain again"
                                                                  : "levee.key is wrapped: give leveed its secret or passphrase to start it");
    return 0;
}

int main(int argc, char **argv)
{
    std::string path = "levee.yaml", cmd;
    bool replace = false;
    std::vector<std::string> rest;
    for (int i = 1; i < argc; i++) {
        if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) && i + 1 < argc)
            path = argv[++i];
        else if (cmd == "key")
            rest.push_back(argv[i]);
        else if (!strcmp(argv[i], "--replace"))
            replace = true;
        else if (cmd.empty())
            cmd = argv[i];
        else
            cmd = "?";
    }
    if (cmd != "init" && cmd != "join" && cmd != "status" && cmd != "key") {
        fputs(USAGE, stderr);
        return 2;
    }
    Config cfg;
    Key key;
    Store store;
    std::string err;
    Unlock unlock; /* levee.key wrapped (store.h): unlocked as leveed unlocks it */
    if (!load_config(path, cfg, err) || !unlock_from_env(cfg.unlock_secret_file, key_wrapped(cfg.data_dir) && isatty(0), unlock, err)) {
        fprintf(stderr, "leveectl: %s\n", err.c_str());
        return 1;
    }
    if (cmd == "key")
        return key_command(cfg, unlock, rest);
    if (!load_or_create_key(cfg.data_dir, key, err, unlock) || !ensure_certificate(cfg.data_dir, err) ||
        !store.open(cfg.data_dir, err)) {
        fprintf(stderr, "leveectl: %s\n", err.c_str());
        return 1;
    }
    Join &j = store.join();
    if (cmd == "init") {
        printf("Levee %s, reached at %s\n", key.id.c_str(), address_with_port(cfg.address).c_str());
        return 0;
    }
    if (cmd == "status") {
        printf("Levee %s, reached at %s\n", key.id.c_str(), address_with_port(cfg.address).c_str());
        printf("Puddle: %s\n", j.puddle.empty() ? "none joined" : j.puddle.c_str());
        printf("friends and phones it knows: %zu\n", store.peers().size());
        printf("waiting for the Puddle: %zu (%.0f KB)\n", store.spooled_after(0, SIZE_MAX, SIZE_MAX).size(), (double)store.spool_bytes() / 1024);
        printf("files waiting for friends: %zu (%.1f MB)\n", store.files().size(), (double)store.files_bytes() / (1 << 20));
        printf("join link open: %s\n", j.token.empty() ? "no" : "yes");
        return 0;
    }
    /* join */
    if (!open_join_token(j, cfg.join_token, cfg.join_expiry_hours, wall_ms(), replace, err)) {
        fprintf(stderr, "leveectl: %s\n", err.c_str());
        return 1;
    }
    if (!store.save_join()) {
        fprintf(stderr, "leveectl: could not save the join link\n");
        return 1;
    }
    const std::string link = join_link(cfg.data_dir, cfg.address, key, j.token);
    printf("%s\n", link.c_str());
    fflush(stdout);
    if (isatty(1)) print_qr(stdout, link); /* a script reading the link gets only the link */
    if (j.expires)
        fprintf(stderr, "It expires in %g hours.\n", cfg.join_expiry_hours);
    fprintf(stderr, "Give this to the Puddle (Settings, Levee). It is good once.\n");
    return 0;
}
